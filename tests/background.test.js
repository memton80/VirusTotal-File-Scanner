const test = require('node:test');
const assert = require('node:assert/strict');
const { fauxNavigateur } = require('./faux-navigateur.js');

const muet = () => {};
globalThis.console = { ...console, log: muet, warn: muet, error: muet };
globalThis.browser = fauxNavigateur();
globalThis.VTUtils = require('../utils.js').VTUtils;
globalThis.scanCache = require('../cache.js').scanCache;
globalThis.rateLimiter = { checkAndWait: async () => {} };
globalThis.scanHistory = require('../history.js').scanHistory;
globalThis.VTFiltre = require('../filtre.js').VTFiltre;
globalThis.VTEtat = require('../etat.js').VTEtat;
globalThis.suivi = require('../suivi.js').suivi;
const fond = require('../background.js');

const CLE = 'a'.repeat(64);
const moteurs = (mauvais, total) => Object.fromEntries(Array.from({ length: total }, (_, i) =>
  [`M${i}`, { category: i < mauvais ? 'malicious' : 'undetected', result: i < mauvais ? 'Trojan' : null }]));
const rapport = (mauvais, total) => ({
  data: { attributes: { last_analysis_stats: { malicious: mauvais }, last_analysis_results: moteurs(mauvais, total) } }
});
const json = (statut, corps = {}) => new Response(JSON.stringify(corps), { status: statut });
const coupure = () => { throw new TypeError('NetworkError when attempting to fetch resource.'); };

// Route les requêtes : le site d'origine, la recherche par empreinte, l'envoi, le verdict
function monter({ site = () => new Response('contenu'), recherche = () => json(404), envoi = () => json(200, { data: { id: 'analyse-12345' } }),
  attente = () => json(200, { data: { attributes: { status: 'completed' } } }), donnees = {}, cle = CLE } = {}) {
  globalThis.browser = fauxNavigateur(donnees);
  VTUtils.getApiKey = async () => cle;
  const requetes = [];
  globalThis.fetch = async (url, o = {}) => {
    requetes.push(`${o.method || 'GET'} ${url}`);
    if (url.startsWith('https://site.test/')) return site();
    if (o.method === 'POST') return envoi();
    if (url.includes('/analyses/')) return attente();
    return recherche();
  };
  return requetes;
}

async function telecharger(filename = 'outil.zip', plus = {}) {
  await fond.surTelechargement({ id: 5, filename: `/home/moi/${filename}`, url: 'https://site.test/f', ...plus });
  return { historique: await scanHistory.getAll(), enCours: await suivi.liste(), notifs: browser.envoyees };
}

test('fichier connu : verdict enregistré et annoncé, suivi vidé', async () => {
  monter({ recherche: () => json(200, rapport(41, 70)) });
  const r = await telecharger();
  assert.equal(r.historique.length, 1);
  assert.deepEqual([r.historique[0].detections, r.historique[0].totalEngines], [41, 70]);
  assert.equal(r.notifs[0].title, 'stateDangerTitle');
  assert.match(r.notifs[0].message, /outil\.zip[\s\S]*41[\s\S]*70/);
  assert.deepEqual(r.enCours, []);
});

test('deuxième fois : le résultat vient du cache, sans interroger VirusTotal', async () => {
  const requetes = monter({ recherche: () => json(200, rapport(0, 70)) });
  await telecharger();
  requetes.length = 0;
  const r = await telecharger();
  assert.equal(r.historique.length, 2);
  assert.deepEqual(requetes, ['GET https://site.test/f']);
});

test('connu de VirusTotal mais sans aucun moteur : pas vérifié, pas mis en cache', async () => {
  monter({ recherche: () => json(200, rapport(0, 0)) });
  const r = await telecharger();
  assert.equal(r.historique[0].cause, 'noresult');
  assert.equal(VTEtat.classer(r.historique[0]), 'non_verifie');
  assert.equal(Object.keys(browser.donnees).some(c => c.startsWith('cache_')), false);
});

const echecs = {
  'le site d\'origine refuse': [{ site: () => json(403) }, 'source'],
  'le site d\'origine est injoignable': [{ site: coupure }, 'source'],
  'fichier vide': [{ site: () => new Response('') }, 'empty'],
  'clé refusée à l\'envoi': [{ envoi: () => json(401) }, 'auth'],
  'accès interdit à l\'envoi': [{ envoi: () => json(403) }, 'auth'],
  'limite atteinte à l\'envoi': [{ envoi: () => json(429) }, 'quota'],
  'panne de VirusTotal': [{ envoi: () => json(500) }, 'server'],
  'réponse sans identifiant': [{ envoi: () => json(200, {}) }, 'server'],
  'réponse illisible': [{ envoi: () => new Response('<html>') }, 'server'],
  'réseau coupé pendant l\'envoi': [{ envoi: coupure }, 'network'],
  'délai dépassé pendant l\'envoi': [{ envoi: () => { throw new DOMException('x', 'AbortError'); } }, 'timeout']
};
for (const [nom, [reponses, cause]] of Object.entries(echecs)) {
  test(`échec visible : ${nom}`, async () => {
    monter(reponses);
    const r = await telecharger();
    assert.equal(r.historique.length, 1);
    assert.deepEqual([r.historique[0].reason, r.historique[0].cause], ['failed', cause]);
    assert.deepEqual(r.enCours, []);
    assert.equal(r.notifs.at(-1).title, 'stateFailedTitle');
  });
}

test('adresse illisible (blob:, data:) : échec visible, sans requête', async () => {
  const requetes = monter();
  const r = await telecharger('export.csv', { url: 'blob:https://site.test/123' });
  assert.equal(r.historique[0].cause, 'source');
  assert.deepEqual(requetes, []);
});

test('413 : trop gros, pas un échec', async () => {
  monter({ envoi: () => json(413) });
  assert.equal((await telecharger()).historique[0].reason, 'too_large');
});

test('vérification seule : jamais d\'envoi, et l\'inconnu est annoncé', async () => {
  const requetes = monter({ donnees: { lookup_only: true } });
  const r = await telecharger();
  assert.equal(r.historique[0].reason, 'lookup_only');
  assert.equal(requetes.some(x => x.startsWith('POST')), false);
});

test('vérification seule et recherche en panne : on ne prétend pas que le fichier est inconnu', async () => {
  for (const [recherche, cause] of [[coupure, 'network'], [() => json(429), 'quota'], [() => json(401), 'auth'], [() => json(500), 'server']]) {
    const requetes = monter({ donnees: { lookup_only: true }, recherche });
    const r = await telecharger();
    assert.deepEqual([r.historique[0].reason, r.historique[0].cause], ['failed', cause]);
    assert.equal(requetes.some(x => x.startsWith('POST')), false);
  }
});

test('nom sensible : aucune requête, mot reconnu enregistré', async () => {
  const requetes = monter();
  const r = await telecharger('releve_bancaire.pdf');
  assert.deepEqual([r.historique[0].reason, r.historique[0].keyword], ['sensitive', 'bancaire']);
  assert.deepEqual(requetes, []);
  assert.deepEqual(r.enCours, []);
});

test('clé absente : notification, rien dans l\'historique', async () => {
  const requetes = monter({ cle: null });
  const r = await telecharger();
  assert.deepEqual(r.historique, []);
  assert.equal(r.notifs[0].title, 'stateKeyTitle');
  assert.deepEqual(requetes, []);
});

test('envoi accepté : l\'analyse reste en cours jusqu\'au verdict', async () => {
  let connu = false;
  monter({ recherche: () => (connu ? json(200, rapport(2, 68)) : json(404)) });
  const r = await telecharger();
  assert.deepEqual(r.historique, []);
  assert.deepEqual(r.enCours.map(x => x.filename), ['outil.zip']);
  const alarme = browser.alarmes.at(-1);
  assert.match(alarme.nom, /^vt_poll_/);

  connu = true;
  await fond.surAlarme({ name: alarme.nom });
  assert.equal((await scanHistory.getAll())[0].detections, 2);
  assert.deepEqual(await suivi.liste(), []);
  assert.equal(Object.keys(browser.donnees).some(c => c.startsWith('vt_poll_')), false);
});

test('attente du verdict : clé retirée, clé refusée, trop d\'essais, trois pannes', async () => {
  const etat = (plus = {}) => ({
    vt_poll_a: { analysisId: 'analyse-12345', itemMeta: { id: 5, filename: 'outil.zip' }, attempts: 0, consecutiveErrors: 0, delaySeconds: 5, ...plus },
    vt_active_5: { id: 5, filename: 'outil.zip', startedAt: 1, session: 'autre' }
  });
  for (const [options, cause] of [
    [{ cle: null, donnees: etat() }, 'auth'],
    [{ attente: () => json(401), donnees: etat() }, 'auth'],
    [{ donnees: etat({ attempts: 30 }) }, 'timeout'],
    [{ attente: () => json(500), donnees: etat({ consecutiveErrors: 2 }) }, 'server'],
    [{ attente: coupure, donnees: etat({ consecutiveErrors: 2 }) }, 'network']
  ]) {
    monter(options);
    await fond.surAlarme({ name: 'vt_poll_a' });
    assert.equal((await scanHistory.getAll())[0]?.cause, cause);
    assert.deepEqual(await suivi.liste(), []);
    assert.equal('vt_poll_a' in browser.donnees, false);
  }
});

test('attente du verdict : une seule panne ne fait que repousser', async () => {
  monter({ attente: () => json(500), donnees: {
    vt_poll_a: { analysisId: 'analyse-12345', itemMeta: { id: 5, filename: 'outil.zip' }, attempts: 0, consecutiveErrors: 0, delaySeconds: 5 }
  } });
  await fond.surAlarme({ name: 'vt_poll_a' });
  assert.deepEqual(await scanHistory.getAll(), []);
  assert.equal(browser.donnees.vt_poll_a.consecutiveErrors, 1);
  assert.equal(browser.alarmes.length, 1);
});

test('au démarrage : une analyse coupée devient un échec, une attente reprend', async () => {
  monter({ donnees: {
    vt_active_1: { id: 1, filename: 'coupee.zip', startedAt: 1, session: 'morte' },
    vt_active_2: { id: 2, filename: 'attend.zip', startedAt: 1, session: 'morte' },
    vt_poll_b: { analysisId: 'analyse-12345', itemMeta: { id: 2 } }
  } });
  await fond.demarrer();
  const h = await scanHistory.getAll();
  assert.deepEqual(h.map(x => [x.filename, x.cause]), [['coupee.zip', 'interrupted']]);
  assert.deepEqual((await suivi.liste()).map(x => x.id), [2]);
  assert.equal(browser.alarmes[0].nom, 'vt_poll_b');
});

test('en pause ou pas terminé : rien ne se passe', async () => {
  const requetes = monter({ donnees: { scanning_enabled: false } });
  browser.downloads.search = async () => [{ id: 5, filename: '/a/outil.zip', url: 'https://site.test/f' }];
  await fond.surChangement({ id: 5, state: { current: 'complete' } });
  browser.donnees.scanning_enabled = true;
  await fond.surChangement({ id: 5, state: { current: 'in_progress' } });
  await fond.surChangement({ id: 5 });
  assert.deepEqual(requetes, []);
  await fond.surChangement({ id: 5, state: { current: 'complete' } });
  assert.equal(requetes.length > 0, true);
});

test('Firefox ferme le script pendant une analyse : elle est retrouvée au réveil', async () => {
  monter({ site: () => { throw new DOMException('page fermée', 'AbortError'); } });
  const { set } = browser.storage.local;
  browser.storage.local.set = async o => { // le stockage ne répond plus pour l'historique
    if ('scan_history' in o) throw new Error('contexte détruit');
    return set(o);
  };
  await fond.surChangement({ id: 5, state: { current: 'complete' } });
  browser.downloads.search = async () => [{ id: 5, filename: '/a/outil.zip', url: 'https://site.test/f' }];
  await fond.surChangement({ id: 5, state: { current: 'complete' } });
  assert.deepEqual((await suivi.liste()).map(x => x.filename), ['outil.zip']);

  // Réveil : nouvelle session, stockage de nouveau disponible
  browser.storage.local.set = set;
  browser.donnees.vt_active_5.session = 'morte';
  await fond.demarrer();
  assert.deepEqual((await scanHistory.getAll()).map(x => [x.filename, x.cause]), [['outil.zip', 'interrupted']]);
  assert.deepEqual(await suivi.liste(), []);
});

test('une analyse longue maintient le script éveillé, puis le laisse dormir', async t => {
  t.mock.timers.enable({ apis: ['setInterval'] });
  let repondre;
  monter({ site: () => new Promise(r => { repondre = r; }), recherche: () => json(200, rapport(0, 70)) });
  const fin = telecharger();
  while (!repondre) await new Promise(r => setImmediate(r));
  t.mock.timers.tick(25000);
  assert.equal(browser.compteurs.maintien, 2);
  repondre(new Response('contenu'));
  await fin;
  t.mock.timers.tick(60000);
  assert.equal(browser.compteurs.maintien, 2);
});

test('la même attente réveillée deux fois ne compte qu\'une fois', async () => {
  monter({ recherche: () => json(200, rapport(2, 68)), donnees: {
    vt_poll_a: { analysisId: 'analyse-12345', itemMeta: { id: 5, filename: 'outil.zip', sha256: 'c'.repeat(64) }, attempts: 0, consecutiveErrors: 0, delaySeconds: 5 }
  } });
  await Promise.all([fond.surAlarme({ name: 'vt_poll_a' }), fond.surAlarme({ name: 'vt_poll_a' })]);
  assert.equal((await scanHistory.getAll()).length, 1);
  // et la place est libérée pour la suite
  browser.donnees.vt_poll_a = { analysisId: 'analyse-12345', itemMeta: { id: 6, filename: 'b.zip', sha256: 'c'.repeat(64) }, attempts: 0, consecutiveErrors: 0, delaySeconds: 5 };
  await fond.surAlarme({ name: 'vt_poll_a' });
  assert.equal((await scanHistory.getAll()).length, 2);
});

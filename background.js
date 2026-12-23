// === VirusTotal Auto Scanner - Script d'arrière-plan ===
// Chaque téléchargement terminé suit ce chemin :
//   filtre → relecture du fichier → cache → recherche par empreinte → envoi → attente du verdict
// Quelle que soit l'issue, une entrée arrive dans l'historique : rien n'échoue en silence.
// Seule exception, l'absence de clé API : le popup l'affiche déjà.

const VT_UPLOAD_ENDPOINT = "https://www.virustotal.com/api/v3/files";
const VT_ANALYSIS_ENDPOINT = "https://www.virustotal.com/api/v3/analyses";
const VT_FILE_ENDPOINT = "https://www.virustotal.com/api/v3/files";

// Limite d'upload de l'API publique VirusTotal
const VT_MAX_UPLOAD_SIZE = 32 * 1024 * 1024;
// Au-delà, on renonce même au lookup par hash (arrayBuffer() dupliquerait
// un blob déjà énorme en mémoire)
const VT_MAX_HASH_SIZE = 512 * 1024 * 1024;

console.log(`VirusTotal Scanner loaded (v${browser.runtime.getManifest().version})`);

// === OUTILS ===
async function requete(url, options, delaiMs) {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), delaiMs);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timeoutId);
  }
}

// Firefox ferme ce script après 30 s sans événement, même si une requête ou
// l'attente du quota est en cours. Un appel à une API d'extension repousse
// cette fermeture.
async function maintenirEveille(tache) {
  const minuteur = setInterval(() => browser.runtime.getPlatformInfo().catch(() => {}), 10000);
  try {
    return await tache();
  } finally {
    clearInterval(minuteur);
  }
}

const causeException = e => (e?.name === 'AbortError' ? 'timeout' : 'network');

function causeStatut(statut) {
  if (statut === 401 || statut === 403) return 'auth';
  if (statut === 429) return 'quota';
  return 'server';
}

// === ISSUES POSSIBLES ===
// `meta` : { id, filename, sha256 }

const NOTIF_VERDICT = {
  danger: 'stateDangerTitle',
  suspect: 'stateSuspectTitle',
  ok: 'verdictClean'
};

async function echec(meta, cause) {
  console.warn(`[Échec] ${meta.filename}: ${cause}`);
  await scanHistory.save({ filename: meta.filename, sha256: meta.sha256, skipped: true, reason: 'failed', cause });
  VTUtils.notify(`vt-echec-${meta.id}`, VTUtils.t('stateFailedTitle'),
    `${meta.filename}\n${VTUtils.t(VTEtat.cause({ cause })[1])}`);
}

async function nonEnvoye(meta, reason, keyword) {
  await scanHistory.save({ filename: meta.filename, sha256: meta.sha256, skipped: true, reason, keyword });
  VTUtils.notify(`vt-non-envoye-${meta.id}`, VTUtils.t('stateNotSentTitle'),
    `${meta.filename}\n${VTUtils.t(VTEtat.raison({ reason })[1])}`);
}

async function verdict(meta, { detections, totalEngines, perEngine }, enCache = false) {
  const entree = { filename: meta.filename, sha256: meta.sha256, detections, totalEngines, perEngine };
  const classe = VTEtat.classer(entree);
  if (classe === 'non_verifie') return echec(meta, 'noresult');

  await scanHistory.save(entree);
  if (!enCache) await scanCache.set(meta.sha256, entree);
  VTUtils.notify(`vt-verdict-${meta.id}`, VTUtils.t(NOTIF_VERDICT[classe]),
    `${meta.filename}\n${VTUtils.t('detectionCount', [detections, totalEngines])}`);
}

function lireRapport(corps) {
  const attributs = corps?.data?.attributes;
  if (!attributs) return null;
  const perEngine = attributs.last_analysis_results || {};
  return {
    detections: parseInt(attributs.last_analysis_stats?.malicious) || 0,
    totalEngines: Object.keys(perEngine).length,
    perEngine
  };
}

// === LOOKUP SHA-256 sur VirusTotal ===
// Renvoie { rapport }, { inconnu: true } ou { cause } si la réponse manque.
async function chercherParEmpreinte(sha256, apiKey) {
  try {
    await rateLimiter.checkAndWait();
    const r = await requete(`${VT_FILE_ENDPOINT}/${encodeURIComponent(sha256)}`,
      { headers: { "x-apikey": apiKey } }, 15000);
    if (r.status === 404) return { inconnu: true };
    if (!r.ok) return { cause: causeStatut(r.status) };
    const rapport = lireRapport(await r.json());
    return rapport ? { rapport } : { cause: 'server' };
  } catch (e) {
    console.warn("Lookup impossible:", e);
    return { cause: e instanceof SyntaxError ? 'server' : causeException(e) };
  }
}

// === Mise à jour de l'icône ===
async function updateIcon() {
  try {
    const enabled = await VTUtils.isScanningEnabled();
    const suffixe = enabled ? '' : '-paused';
    await browser.action.setIcon({
      path: { 48: `icons/icon-48${suffixe}.png`, 128: `icons/icon-128${suffixe}.png` }
    });
    await browser.action.setTitle({ title: VTUtils.t(enabled ? 'popupTitle' : 'statePauseTitle') });
  } catch (err) {
    console.error("Erreur mise à jour icône:", err);
  }
}

browser.storage.onChanged.addListener((changes, area) => {
  if (area === 'local' && changes.scanning_enabled) updateIcon();
});

// === Détecte les téléchargements terminés ===
async function surChangement(delta) {
  try {
    if (delta.state?.current !== "complete") return;
    if (!(await VTUtils.isScanningEnabled())) return;
    const [item] = await browser.downloads.search({ id: delta.id });
    if (item) await surTelechargement(item);
  } catch (err) {
    console.error("Erreur background onChanged:", err);
  }
}

async function surTelechargement(item) {
  const meta = { id: item.id, filename: VTUtils.sanitizeFilename(VTUtils.extractFilename(item.filename)), sha256: null };

  const apiKey = await VTUtils.getApiKey();
  if (!apiKey) {
    VTUtils.notify(`vt-no-api-${meta.id}`, VTUtils.t('stateKeyTitle'), VTUtils.t('stateKeyText'));
    return;
  }

  const motSensible = VTFiltre.motSensible(meta.filename);
  if (motSensible) {
    console.log(`[Filtre] « ${motSensible} » reconnu, fichier non envoyé`);
    await nonEnvoye(meta, 'sensitive', motSensible);
    return;
  }

  await suivi.debut(meta.id, meta.filename);
  let enAttente = false;
  try {
    enAttente = await maintenirEveille(() => verifier(meta, item.url, apiKey));
  } catch (e) {
    console.error("Erreur inattendue:", e);
    await echec(meta, 'server');
  }
  // Pas de `finally` : si l'issue n'a pas pu être enregistrée (Firefox ferme le
  // script), le suivi reste, et demarrer() retrouvera l'analyse au réveil.
  if (!enAttente) await suivi.fin(meta.id);
}

// Renvoie true si le fichier est envoyé et attend son verdict.
async function verifier(meta, adresse, apiKey) {
  // L'extension ne peut pas lire le disque : elle relit le fichier depuis son
  // adresse d'origine, ce que certains sites refusent.
  const url = VTUtils.sanitizeUrl(adresse);
  if (!url) return void await echec(meta, 'source');

  let blob;
  try {
    const resp = await requete(url, { credentials: 'include' }, 60000);
    if (!resp.ok) return void await echec(meta, 'source');
    blob = await resp.blob();
  } catch (e) {
    console.warn("Relecture impossible:", e);
    return void await echec(meta, e.name === 'AbortError' ? 'timeout' : 'source');
  }

  if (blob.size === 0) return void await echec(meta, 'empty');
  if (blob.size > VT_MAX_HASH_SIZE) return void await nonEnvoye(meta, 'too_large');

  meta.sha256 = await VTUtils.calculateSHA256(blob);
  let recherche = { cause: 'server' };
  if (meta.sha256) {
    const cached = await scanCache.get(meta.sha256);
    if (cached) return void await verdict(meta, cached, true);

    recherche = await chercherParEmpreinte(meta.sha256, apiKey);
    if (recherche.rapport) return void await verdict(meta, recherche.rapport);
  }

  // Seul l'envoi donnerait un verdict. S'il est exclu, on distingue un fichier
  // vraiment inconnu d'une recherche qui n'a pas abouti.
  const tropGros = blob.size > VT_MAX_UPLOAD_SIZE;
  if (tropGros || await VTUtils.isLookupOnlyEnabled()) {
    if (recherche.cause) return void await echec(meta, recherche.cause);
    return void await nonEnvoye(meta, tropGros ? 'too_large' : 'lookup_only');
  }

  return envoyer(meta, blob, apiKey);
}

// === Upload vers VirusTotal ===
async function envoyer(meta, blob, apiKey) {
  const fd = new FormData();
  fd.append("file", blob, meta.filename);

  let resp;
  try {
    await rateLimiter.checkAndWait();
    resp = await requete(VT_UPLOAD_ENDPOINT, { method: "POST", headers: { "x-apikey": apiKey }, body: fd }, 120000);
  } catch (e) {
    console.error("Envoi impossible:", e);
    return void await echec(meta, causeException(e));
  }

  if (resp.status === 413) return void await nonEnvoye(meta, 'too_large');
  if (!resp.ok) return void await echec(meta, causeStatut(resp.status));

  const data = await resp.json().catch(() => null);
  const analysisId = data?.data?.id;
  if (typeof analysisId !== 'string' || !ANALYSIS_ID_REGEX.test(analysisId)) {
    console.error("Identifiant d'analyse invalide:", data);
    return void await echec(meta, 'server');
  }

  await startPolling(analysisId, meta);
  return true;
}

// === POLLING BASÉ SUR LES ALARMES (MV3 compatible) ===
// Remplace le polling setTimeout qui était tué par Firefox entre les sleeps.
// L'état est persisté dans storage → survit au redémarrage du background script.

const POLL_KEY_PREFIX = 'vt_poll_';
const POLL_MAX_ATTEMPTS = 30;
const POLL_MAX_DELAY_SECONDS = 60;
const POLL_INITIAL_DELAY_SECONDS = 5;

// Regex permissive pour les IDs d'analyse VirusTotal.
// Deux formats existent : u-<sha256>-<ts> (lookup) et base64 standard avec
// padding pour les uploads (ex: "ZDA3...zNzM4NA==") — il faut donc accepter
// aussi + / = en plus de l'alphabet base64url.
const ANALYSIS_ID_REGEX = /^[A-Za-z0-9+/=_-]{8,300}$/;

async function startPolling(analysisId, meta) {
  const key = `${POLL_KEY_PREFIX}${analysisId}`;
  // La clé API N'est PAS stockée ici — elle est relue (et déchiffrée) via VTUtils.getApiKey() à chaque poll.
  await browser.storage.local.set({
    [key]: { analysisId, itemMeta: meta, attempts: 0, consecutiveErrors: 0, delaySeconds: POLL_INITIAL_DELAY_SECONDS }
  });
  browser.alarms.create(key, { delayInMinutes: POLL_INITIAL_DELAY_SECONDS / 60 });
}

// demarrer() relance toutes les attentes au réveil, y compris celle dont
// l'alarme vient de réveiller le script : sans ce garde, elle compterait double.
const pollsEnCours = new Set();

async function surAlarme(alarm) {
  if (!alarm.name.startsWith(POLL_KEY_PREFIX) || pollsEnCours.has(alarm.name)) return;
  pollsEnCours.add(alarm.name);
  try {
    await interroger(alarm.name);
  } finally {
    pollsEnCours.delete(alarm.name);
  }
}

async function interroger(key) {
  const state = (await browser.storage.local.get(key))[key];
  if (!state) return;

  const { analysisId, attempts, consecutiveErrors, delaySeconds } = state;
  const meta = {
    id: state.itemMeta?.id ?? analysisId,
    filename: VTUtils.sanitizeFilename(VTUtils.extractFilename(state.itemMeta?.filename)),
    sha256: state.itemMeta?.sha256 || null
  };

  const terminer = async issue => {
    await browser.storage.local.remove(key);
    await issue();
    await suivi.fin(meta.id);
  };
  const replanifier = async (erreurs, delai) => {
    await browser.storage.local.set({
      [key]: { ...state, attempts: attempts + 1, consecutiveErrors: erreurs, delaySeconds: delai }
    });
    browser.alarms.create(key, { delayInMinutes: delai / 60 });
  };
  const delaiSuivant = Math.min(delaySeconds * 1.5, POLL_MAX_DELAY_SECONDS);
  // Une panne passagère ne compte pas : on abandonne à la troisième de suite
  const panne = cause => (consecutiveErrors + 1 >= 3
    ? terminer(() => echec(meta, cause))
    : replanifier(consecutiveErrors + 1, delaiSuivant));

  // Clé API lue fraîchement — jamais stockée dans le state de polling
  const apiKey = await VTUtils.getApiKey();
  if (!apiKey) return terminer(() => echec(meta, 'auth'));
  if (attempts >= POLL_MAX_ATTEMPTS) return terminer(() => echec(meta, 'timeout'));
  if (attempts === 5) {
    VTUtils.notify(`vt-slow-${meta.id}`, VTUtils.t('stateScanTitle'), `${meta.filename}\n${VTUtils.t('notifSlow')}`);
  }

  let corps;
  try {
    await rateLimiter.checkAndWait();
    const r = await requete(`${VT_ANALYSIS_ENDPOINT}/${encodeURIComponent(analysisId)}`,
      { headers: { 'x-apikey': apiKey } }, 15000);
    if (r.status === 401) return terminer(() => echec(meta, 'auth'));
    if (r.status === 429) return replanifier(0, 120);
    if (!r.ok) return panne('server');
    corps = await r.json();
  } catch (e) {
    console.error('[Polling] Erreur:', e);
    return panne(e instanceof SyntaxError ? 'server' : causeException(e));
  }

  if (corps?.data?.attributes?.status !== 'completed') return replanifier(0, delaiSuivant);

  const sha256 = [
    corps?.meta?.file_info?.sha256,
    corps?.data?.id?.match(/u-([a-f0-9]{64})-/i)?.[1],
    corps?.data?.attributes?.sha256,
    meta.sha256
  ].find(s => /^[a-f0-9]{64}$/i.test(s || ''));
  meta.sha256 = sha256 || null;
  return terminer(() => (sha256 ? rapportFinal(meta, apiKey) : echec(meta, 'noresult')));
}

// === Rapport final ===
// L'analyse est terminée : le rapport existe, mais peut tarder quelques secondes.
async function rapportFinal(meta, apiKey) {
  let cause = 'server';
  for (let essai = 1; essai <= 3; essai++) {
    const { rapport, inconnu, cause: panne } = await chercherParEmpreinte(meta.sha256, apiKey);
    if (rapport) return verdict(meta, rapport);
    cause = inconnu ? 'noresult' : panne;
    if (cause === 'auth') break;
    if (essai < 3) await new Promise(resolve => setTimeout(resolve, cause === 'quota' ? 30000 : 5000));
  }
  await echec(meta, cause);
}

// === INITIALISATION ===
// Rejouée à chaque réveil : Firefox ferme ce script quand il est inactif.
async function demarrer() {
  await updateIcon();

  // Migre la clé API en clair (versions <= 1.8.7) vers le stockage chiffré
  // dès le démarrage — getApiKey() s'en charge et renvoie null si absente
  await VTUtils.getApiKey();

  // Analyses coupées par la fermeture du script
  for (const { id, filename } of await suivi.interrompus()) {
    await echec({ id, filename, sha256: null }, 'interrupted');
  }

  // Reprendre les polls en attente
  const all = await browser.storage.local.get();
  for (const [key, val] of Object.entries(all)) {
    if (key.startsWith(POLL_KEY_PREFIX) && val?.analysisId) {
      browser.alarms.create(key, { delayInMinutes: 0.1 });
    }
  }
}

browser.downloads.onChanged.addListener(surChangement);
browser.alarms.onAlarm.addListener(alarme => maintenirEveille(() => surAlarme(alarme))
  .catch(e => console.error('[Polling] Erreur:', e)));

// Le popup envoie « vt_reveil » à l'ouverture : si ce script était fermé, il
// redémarre, et demarrer() range les analyses coupées.
browser.runtime.onMessage.addListener(message => {
  if (message?.type === 'vt_reveil') return Promise.resolve(true);
});

// === PREMIÈRE INSTALLATION - Ouvrir le guide ===
browser.runtime.onInstalled.addListener(async (details) => {
  if (details.reason !== 'install') return;
  await browser.storage.local.set({ first_install: true, install_date: Date.now() });
  browser.runtime.openOptionsPage();
});

// Export pour les tests Node.js
if (typeof module !== 'undefined' && module.exports) {
  module.exports = { surChangement, surTelechargement, surAlarme, demarrer };
} else {
  demarrer().catch(e => console.error("Erreur au démarrage:", e));
}

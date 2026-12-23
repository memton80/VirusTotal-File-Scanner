const test = require('node:test');
const assert = require('node:assert/strict');

globalThis.console = { ...console, warn() {} };
const enregistrees = [];
globalThis.VTUtils = {
  isValidApiKey: require('../utils.js').VTUtils.isValidApiKey,
  setApiKey: async c => { enregistrees.push(c); }
};
const { VTCle } = require('../cle.js');
const CLE = 'ab'.repeat(32);

async function essayer(valeur, reponse) {
  enregistrees.length = 0;
  globalThis.fetch = async () => reponse();
  const r = await VTCle.valider(valeur);
  assert.equal(r.enregistree, enregistrees.length === 1);
  return [r.enregistree, r.verifiee, r.message];
}
const statut = s => () => new Response('{}', { status: s });

test('clé vide ou mal formée : rien n\'est envoyé ni enregistré', async () => {
  const interdit = () => { throw new Error('aucune requête attendue'); };
  assert.deepEqual(await essayer('', interdit), [false, false, 'errorApiKeyEmpty']);
  assert.deepEqual(await essayer('abc', interdit), [false, false, 'errorApiKeyInvalid']);
});

test('clé acceptée, même collée avec des espaces ou un retour à la ligne', async () => {
  assert.deepEqual(await essayer(` ${CLE.slice(0, 32)}\n ${CLE.slice(32)}\n`, statut(200)), [true, true, 'keyVerified']);
  assert.equal(enregistrees[0], CLE);
});

test('clé refusée : pas enregistrée', async () => {
  assert.deepEqual(await essayer(CLE, statut(401)), [false, false, 'errorApiKeyUnauthorized']);
  assert.deepEqual(await essayer(CLE, statut(403)), [false, false, 'errorApiKeyForbidden']);
});

test('VirusTotal ne répond pas clairement : enregistrée, sans prétendre l\'avoir vérifiée', async () => {
  const attendu = [true, false, 'keyUnverified'];
  assert.deepEqual(await essayer(CLE, statut(429)), attendu);
  assert.deepEqual(await essayer(CLE, statut(500)), attendu);
  assert.deepEqual(await essayer(CLE, () => { throw new TypeError('NetworkError'); }), attendu);
});

test('délai dépassé : pas enregistrée', async () => {
  assert.deepEqual(await essayer(CLE, () => { throw new DOMException('x', 'AbortError'); }), [false, false, 'errorApiKeyTimeout']);
});

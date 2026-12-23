const test = require('node:test');
const assert = require('node:assert/strict');
const { VTEtat } = require('../etat.js');

const r = (detections, totalEngines, plus = {}) => ({ id: 'x', filename: 'f', detections, totalEngines, seen: false, ...plus });
const choisir = o => VTEtat.choisir({ cle: true, surveille: true, historique: [], actifs: [], ...o });
const DANGER = r(41, 70, { id: 'd' }), SUSPECT = r(2, 68, { id: 's' }), SAIN = r(0, 72, { id: 'o' });
const ECHEC = { id: 'e', filename: 'f', skipped: true, reason: 'failed', cause: 'network', detections: 0, totalEngines: 0, seen: false };
const ACTIF = { id: 1, filename: 'a.zip', startedAt: 1 };

test('verdicts : les seuils restent ceux d\'avant', () => {
  assert.equal(VTEtat.classer(r(0, 70)), 'ok');
  assert.equal(VTEtat.classer(r(1, 70)), 'suspect');
  assert.equal(VTEtat.classer(r(6, 70)), 'suspect');
  assert.equal(VTEtat.classer(r(7, 70)), 'danger');
  assert.equal(VTEtat.classer(r(70, 70)), 'danger');
});

test('un résultat sans aucun moteur n\'est jamais « ok »', () => {
  assert.equal(VTEtat.classer(r(0, 0)), 'non_verifie');
  assert.equal(VTEtat.classer({ filename: 'vieux' }), 'non_verifie');
  assert.equal(VTEtat.classer(null), 'non_verifie');
});

test('non envoyé et non vérifié sont distincts', () => {
  assert.equal(VTEtat.classer({ skipped: true }), 'non_envoye');
  assert.equal(VTEtat.classer({ skipped: true, reason: 'too_large' }), 'non_envoye');
  assert.equal(VTEtat.classer(ECHEC), 'non_verifie');
});

test('priorité : chaque état passe devant le suivant', () => {
  assert.equal(choisir({ cle: false, surveille: false, historique: [DANGER], actifs: [ACTIF] }).etat, 'cle');
  assert.equal(choisir({ surveille: false, historique: [DANGER], actifs: [ACTIF] }).etat, 'danger');
  assert.equal(choisir({ surveille: false, historique: [SUSPECT], actifs: [ACTIF] }).etat, 'pause');
  assert.equal(choisir({ historique: [SUSPECT], actifs: [ACTIF] }).etat, 'scan');
  assert.equal(choisir({ historique: [ECHEC, SUSPECT] }).etat, 'suspect');
  assert.equal(choisir({ historique: [ECHEC, SAIN] }).etat, 'echec');
  assert.equal(choisir({ historique: [] }).etat, 'vide');
  assert.equal(choisir({ historique: [SAIN, ECHEC] }).etat, 'ok');
});

test('une alerte non consultée survit à un fichier sain plus récent', () => {
  const v = choisir({ historique: [SAIN, DANGER] });
  assert.deepEqual([v.etat, v.entree.id, v.nouvelle], ['danger', 'd', true]);
});

test('une alerte consultée ne revient pas, sauf si c\'est le dernier fichier', () => {
  const vue = { ...DANGER, seen: true };
  assert.equal(choisir({ historique: [SAIN, vue] }).etat, 'ok');
  const v = choisir({ historique: [vue, SAIN] });
  assert.deepEqual([v.etat, v.nouvelle], ['danger', false]);
});

test('les entrées d\'une ancienne version ne déclenchent pas d\'alerte', () => {
  const ancienne = { filename: 'f', detections: 41, totalEngines: 70 };
  assert.equal(choisir({ historique: [SAIN, ancienne] }).etat, 'ok');
});

test('plusieurs alertes : la plus récente d\'abord', () => {
  assert.equal(choisir({ historique: [{ ...DANGER, id: 'd2' }, DANGER] }).entree.id, 'd2');
});

test('un dernier fichier non envoyé n\'est pas « rien à signaler »', () => {
  const v = choisir({ historique: [{ id: 'n', skipped: true, reason: 'sensitive' }, SAIN] });
  assert.deepEqual([v.etat, v.entree.id], ['non_envoye', 'n']);
});

test('chaque cause d\'échec a un libellé et une explication', () => {
  for (const c of ['source', 'network', 'timeout', 'auth', 'quota', 'empty', 'interrupted', 'server', 'noresult']) {
    assert.equal(VTEtat.CAUSES[c].length, 2);
  }
  assert.deepEqual(VTEtat.cause({ cause: null, totalEngines: 0 }), VTEtat.CAUSES.noresult);
  assert.deepEqual(VTEtat.cause({ cause: 'constructor' }), VTEtat.CAUSES.noresult);
});

test('compte les analyses en cours', () => {
  assert.equal(choisir({ actifs: [ACTIF, { ...ACTIF, id: 2 }] }).actifs, 2);
});

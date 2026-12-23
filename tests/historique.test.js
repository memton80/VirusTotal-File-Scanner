const test = require('node:test');
const assert = require('node:assert/strict');
const { fauxNavigateur } = require('./faux-navigateur.js');

globalThis.console = { ...console, log() {}, warn() {} };
globalThis.VTUtils = require('../utils.js').VTUtils;
const { scanHistory } = require('../history.js');

test('deux fichiers qui finissent en même temps sont tous les deux gardés', async () => {
  globalThis.browser = fauxNavigateur();
  await Promise.all([
    scanHistory.save({ filename: 'a.zip', detections: 0, totalEngines: 70 }),
    scanHistory.save({ filename: 'b.zip', detections: 0, totalEngines: 70 })
  ]);
  const h = await scanHistory.getAll();
  assert.deepEqual(h.map(x => x.filename).sort(), ['a.zip', 'b.zip']);
  assert.notEqual(h[0].id, h[1].id);
  assert.equal(h[0].seen, false);
});

test('garde les 20 derniers', async () => {
  globalThis.browser = fauxNavigateur();
  for (let i = 0; i < 21; i++) await scanHistory.save({ filename: `${i}.zip`, totalEngines: 70 });
  const h = await scanHistory.getAll();
  assert.equal(h.length, 20);
  assert.equal(h[0].filename, '20.zip');
});

test('garde la cause d\'un échec et le mot reconnu', async () => {
  globalThis.browser = fauxNavigateur();
  await scanHistory.save({ filename: 'a', skipped: true, reason: 'failed', cause: 'network' });
  await scanHistory.save({ filename: 'b', skipped: true, reason: 'sensitive', keyword: 'RIB' });
  const [b, a] = await scanHistory.getAll();
  assert.equal(a.cause, 'network');
  assert.equal(b.keyword, 'RIB');
});

test('marquerVue ne touche que son entrée', async () => {
  globalThis.browser = fauxNavigateur();
  await scanHistory.save({ filename: 'a', detections: 9, totalEngines: 10 });
  await scanHistory.save({ filename: 'b', detections: 9, totalEngines: 10 });
  const [b] = await scanHistory.getAll();
  await scanHistory.marquerVue(b.id);
  assert.deepEqual((await scanHistory.getAll()).map(x => x.seen), [true, false]);
  await scanHistory.marquerVue('inconnu');
  await scanHistory.marquerVue(undefined);
  assert.deepEqual((await scanHistory.getAll()).map(x => x.seen), [true, false]);
});

test('un nom accentué ou cyrillique est gardé tel quel', async () => {
  globalThis.browser = fauxNavigateur();
  await scanHistory.save({ filename: 'C:\\Users\\moi\\été & паспорт.pdf', totalEngines: 1 });
  assert.equal((await scanHistory.getAll())[0].filename, 'été & паспорт.pdf');
});

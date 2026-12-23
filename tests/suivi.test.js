const test = require('node:test');
const assert = require('node:assert/strict');
const { fauxNavigateur } = require('./faux-navigateur.js');
const { suivi } = require('../suivi.js');

test('début, liste et fin', async () => {
  globalThis.browser = fauxNavigateur({ autre: 1 });
  await suivi.debut(7, 'a.zip');
  const l = await suivi.liste();
  assert.deepEqual(l.map(x => [x.id, x.filename]), [[7, 'a.zip']]);
  assert.equal(typeof l[0].startedAt, 'number');
  await suivi.fin(7);
  assert.deepEqual(await suivi.liste(), []);
  assert.equal(browser.donnees.autre, 1);
});

test('la plus récente en premier', async () => {
  globalThis.browser = fauxNavigateur({
    vt_active_1: { id: 1, filename: 'a', startedAt: 10, session: 'x' },
    vt_active_2: { id: 2, filename: 'b', startedAt: 20, session: 'x' }
  });
  assert.deepEqual((await suivi.liste()).map(x => x.id), [2, 1]);
});

test('une analyse de cette session n\'est pas interrompue', async () => {
  globalThis.browser = fauxNavigateur();
  await suivi.debut(1, 'a.zip');
  assert.deepEqual(await suivi.interrompus(), []);
  assert.equal((await suivi.liste()).length, 1);
});

test('une analyse d\'une session morte est rendue une seule fois', async () => {
  globalThis.browser = fauxNavigateur({ vt_active_1: { id: 1, filename: 'a.zip', startedAt: 1, session: 'morte' } });
  assert.deepEqual((await suivi.interrompus()).map(x => x.filename), ['a.zip']);
  assert.deepEqual(await suivi.interrompus(), []);
});

test('une analyse qui attend son verdict n\'est pas interrompue', async () => {
  globalThis.browser = fauxNavigateur({
    vt_active_1: { id: 1, filename: 'a.zip', startedAt: 1, session: 'morte' },
    vt_poll_abc: { analysisId: 'abc', itemMeta: { id: 1, filename: 'a.zip' } }
  });
  assert.deepEqual(await suivi.interrompus(), []);
  assert.equal((await suivi.liste()).length, 1);
});

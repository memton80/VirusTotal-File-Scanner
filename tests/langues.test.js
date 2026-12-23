const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const racine = path.join(__dirname, '..');
const lire = f => fs.readFileSync(path.join(racine, f), 'utf8');
const langues = fs.readdirSync(path.join(racine, '_locales'));
const messages = Object.fromEntries(langues.map(l => [l, JSON.parse(lire(`_locales/${l}/messages.json`))]));
const reference = messages.fr;

const sources = fs.readdirSync(racine).filter(f => /\.(js|html)$/.test(f)).map(lire).join('\n') + lire('manifest.json');
const citees = new Set([
  ...[...sources.matchAll(/data-i18n(?:-title)?="(\w+)"/g)].map(m => m[1]),
  ...[...sources.matchAll(/__MSG_(\w+)__/g)].map(m => m[1])
]);

test('les 8 langues sont là', () => {
  assert.deepEqual(langues.sort(), ['de', 'en', 'es', 'fr', 'it', 'pl', 'pt', 'ru']);
});

for (const l of ['de', 'en', 'es', 'it', 'pl', 'pt', 'ru']) {
  test(`${l} : mêmes clés et mêmes emplacements que le français`, () => {
    assert.deepEqual(Object.keys(messages[l]).sort(), Object.keys(reference).sort());
    const emplacements = m => [...m.message.matchAll(/\$\d/g)].map(x => x[0]).sort();
    for (const cle of Object.keys(reference)) {
      assert.deepEqual(emplacements(messages[l][cle]), emplacements(reference[cle]), cle);
      assert.ok(messages[l][cle].message.trim(), cle);
    }
  });
}

test('toute clé citée dans une page existe', () => {
  assert.deepEqual([...citees].filter(c => !(c in reference)), []);
});

test('toute clé citée dans le code existe, toute clé définie sert', () => {
  const chaines = new Set([...sources.matchAll(/'([a-z]\w+)'/g)].map(m => m[1]));
  const prefixes = /^(state|btn|cause|reason|verdict|confirm|key|errorApiKey|errorSave|errorLoad|guide\w*[a-z]$|opt[A-Z]|notif|detection|history)/;
  const ignorees = new Set(['guide', 'key', 'keydown', 'keys', 'keystore']);
  assert.deepEqual([...chaines].filter(c => /[A-Z]/.test(c) && prefixes.test(c) && !ignorees.has(c) && !(c in reference)), []);
  // Nom et description : gardés pour le catalogue, le manifeste les écrit en anglais
  const catalogue = ['extensionName', 'extensionDescription'];
  assert.deepEqual(Object.keys(reference).filter(c => !catalogue.includes(c) && !citees.has(c) && !chaines.has(c)), []);
});

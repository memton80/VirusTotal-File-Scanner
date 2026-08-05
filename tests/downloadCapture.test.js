// Banc d'essai de downloadCapture avec un StreamFilter simulé.
//
// Ne valide PAS le comportement réel de Firefox (impossible sans navigateur) :
// valide la logique de l'extension — intégrité du pass-through, exactitude du
// hash, plafonds mémoire, corrélation, et comportement en cas d'échec.
//
// Usage : node tests/downloadCapture.test.js

const crypto = require('crypto');

global.VTSha256 = require('../sha256.js').VTSha256;
const { downloadCapture, VT_CAPTURE_MAX_BUFFER } = require('../downloadCapture.js');

let pass = 0, fail = 0;
const quiet = { log: console.log, warn: console.warn, error: console.error };
console.warn = () => {}; console.log = () => {}; console.debug = () => {};
console.group = () => {}; console.groupEnd = () => {};

function check(label, actual, expected) {
  if (actual === expected) { pass++; return; }
  fail++;
  quiet.error(`  ECHEC ${label}\n    attendu : ${expected}\n    obtenu  : ${actual}`);
}

class MockFilter {
  constructor() {
    this.written = [];
    this.closed = false;
    this.disconnected = false;
    this.error = '';
  }
  write(data) {
    if (this.closed) throw new Error('filtre ferme');
    if (this.disconnected) throw new Error('filtre deconnecte');
    this.written.push(Buffer.from(new Uint8Array(data)));
  }
  close() {
    if (this.disconnected) throw new Error('filtre deconnecte');
    this.closed = true;
  }
  disconnect() { this.disconnected = true; }
  bytes() { return Buffer.concat(this.written); }
}

function makeApi() {
  const filters = new Map();
  // Plusieurs listeners peuvent être enregistrés sur le même événement
  // (l'interception bloquante + l'observateur passif de diagnostic) : les
  // empiler, ne pas les écraser.
  const before = [];
  const headers = [];
  const fireBefore = (d) => { for (const fn of before) fn(d); };
  return {
    onBeforeRequest: { addListener: (fn) => before.push(fn) },
    onHeadersReceived: { addListener: (fn) => headers.push(fn) },
    filterResponseData: (id) => { const f = new MockFilter(); filters.set(id, f); return f; },
    // Rejoue la séquence réelle de Firefox : le filtre est accroché AVANT la
    // requête, la décision ne tombe qu'aux en-têtes.
    _fire: (d) => {
      fireBefore({ requestId: d.requestId, url: d.url, type: d.type });
      for (const fn of headers) fn(d);
    },
    _fireBeforeOnly: fireBefore,
    _filter: (id) => filters.get(id)
  };
}

function reset() {
  downloadCapture._recent = [];
  downloadCapture._trace = [];
  downloadCapture._finished = [];
  downloadCapture._byRequestId.clear();
  downloadCapture._totalBuffered = 0;
}

function hdr(obj) {
  return Object.entries(obj).map(([name, value]) => ({ name, value }));
}

// Rejoue un téléchargement. `failAtByte` déclenche filter.onerror en cours de flux.
function simulate(api, opts) {
  const {
    requestId, url, type = 'main_frame', statusCode = 200,
    headers = {}, data = Buffer.alloc(0), chunkSize = 65536, failAtByte = null
  } = opts;

  api._fire({ requestId, url, type, statusCode, responseHeaders: hdr(headers) });
  const f = api._filter(requestId);
  if (!f) return null;

  for (let off = 0; off < data.length; off += chunkSize) {
    // Fidélité à Firefox : après disconnect(), le filtre ne reçoit plus rien
    // et le reste de la réponse file vers le disque sans passer par nous.
    if (f.disconnected) {
      f.written.push(data.subarray(off));
      return f;
    }
    if (failAtByte !== null && off >= failAtByte) {
      if (f.onerror) f.onerror();
      return f;
    }
    const c = data.subarray(off, Math.min(off + chunkSize, data.length));
    f.ondata({ data: c.buffer.slice(c.byteOffset, c.byteOffset + c.byteLength) });
  }
  if (f.onstop) f.onstop();
  return f;
}

(async () => {

  // --- 1. Téléchargement nominal : hash exact + pass-through intact ---
  {
    reset();
    const api = makeApi();
    downloadCapture.start(api);
    const data = crypto.randomBytes(300000);
    const f = simulate(api, {
      requestId: '1', url: 'https://ex.com/setup.exe',
      headers: { 'content-disposition': 'attachment; filename="setup.exe"' },
      data, chunkSize: 8192
    });
    const cap = await downloadCapture.takeFor({ url: 'https://ex.com/setup.exe' });
    check('nominal: capture obtenue', String(cap !== null), 'true');
    check('nominal: hash exact', cap.sha256, crypto.createHash('sha256').update(data).digest('hex'));
    check('nominal: taille', String(cap.size), String(data.length));
    check('nominal: PASS-THROUGH INTACT', f.bytes().equals(data) ? 'ok' : 'CORROMPU', 'ok');
    check('nominal: filtre ferme', String(f.closed), 'true');
    check('nominal: blob present', String(cap.blob !== null), 'true');
    check('nominal: blob taille', String(cap.blob.size), String(data.length));
    check('nominal: memoire liberee', String(downloadCapture._totalBuffered), '0');
  }

  // --- 2. Détection : ce qui doit / ne doit pas être capturé ---
  {
    const cases = [
      ['page HTML', { type: 'main_frame', headers: { 'content-type': 'text/html; charset=utf-8' } }, false],
      ['image', { type: 'main_frame', headers: { 'content-type': 'image/png' } }, false],
      ['PDF (affiche)', { type: 'main_frame', headers: { 'content-type': 'application/pdf' } }, false],
      ['JSON', { type: 'main_frame', headers: { 'content-type': 'application/json' } }, false],
      ['octet-stream', { type: 'main_frame', headers: { 'content-type': 'application/octet-stream' } }, true],
      ['zip', { type: 'main_frame', headers: { 'content-type': 'application/zip' } }, true],
      ['exe', { type: 'main_frame', headers: { 'content-type': 'application/x-msdownload' } }, true],
      ['attachment sur HTML', { type: 'main_frame', headers: { 'content-type': 'text/html', 'content-disposition': 'attachment; filename="r.html"' } }, true],
      ['gestionnaire de dl', { type: 'other', headers: { 'content-type': 'image/png' } }, true],
      ['redirection 302', { type: 'main_frame', statusCode: 302, headers: { 'content-type': 'application/octet-stream' } }, false],
      ['erreur 404', { type: 'main_frame', statusCode: 404, headers: { 'content-type': 'application/octet-stream' } }, false]
    ];
    for (const [label, opts, expected] of cases) {
      reset();
      const api = makeApi();
      downloadCapture.start(api);
      api._fire({ requestId: 'x', url: 'https://ex.com/f', type: opts.type, statusCode: opts.statusCode || 200, responseHeaders: hdr(opts.headers) });
      const f = api._filter('x');
      // Le filtre est toujours créé en amont ; ce qui distingue un
      // téléchargement d'une page ordinaire, c'est de ne PAS s'être retiré.
      check(`detection: ${label} (filtre cree)`, String(f !== undefined), 'true');
      check(`detection: ${label}`, String(f.disconnected === false), String(expected));
    }
  }

  // --- 3. Fichier > 32 Mio : hash seul, pas de blob, flux intact ---
  {
    reset();
    const api = makeApi();
    downloadCapture.start(api);
    const data = crypto.randomBytes(VT_CAPTURE_MAX_BUFFER + 1024 * 1024);
    const f = simulate(api, {
      requestId: '3', url: 'https://ex.com/big.iso',
      headers: { 'content-type': 'application/octet-stream' },
      data, chunkSize: 1024 * 1024
    });
    const cap = await downloadCapture.takeFor({ url: 'https://ex.com/big.iso' });
    check('gros: hash exact', cap.sha256, crypto.createHash('sha256').update(data).digest('hex'));
    check('gros: hashOnly', String(cap.hashOnly), 'true');
    check('gros: pas de blob', String(cap.blob), 'null');
    check('gros: PASS-THROUGH INTACT', f.bytes().equals(data) ? 'ok' : 'CORROMPU', 'ok');
    check('gros: memoire liberee', String(downloadCapture._totalBuffered), '0');
  }

  // --- 4. Content-Length annoncé au-delà de la limite : aucun buffering ---
  {
    reset();
    const api = makeApi();
    downloadCapture.start(api);
    const data = crypto.randomBytes(200000);
    simulate(api, {
      requestId: '4', url: 'https://ex.com/huge.bin',
      headers: { 'content-type': 'application/octet-stream', 'content-length': String(VT_CAPTURE_MAX_BUFFER * 4) },
      data
    });
    check('content-length: aucun buffering', String(downloadCapture._totalBuffered), '0');
    const cap = await downloadCapture.takeFor({ url: 'https://ex.com/huge.bin' });
    check('content-length: hash quand meme exact', cap.sha256, crypto.createHash('sha256').update(data).digest('hex'));
    check('content-length: hashOnly', String(cap.hashOnly), 'true');
  }

  // --- 5. Budget mémoire global partagé ---
  {
    reset();
    const api = makeApi();
    downloadCapture.start(api);
    const big = crypto.randomBytes(30 * 1024 * 1024);
    for (const id of ['a', 'b', 'c']) {
      simulate(api, {
        requestId: id, url: `https://ex.com/${id}.bin`,
        headers: { 'content-type': 'application/octet-stream' },
        data: big, chunkSize: 2 * 1024 * 1024
      });
    }
    check('budget: plafond respecte', String(downloadCapture._totalBuffered <= 64 * 1024 * 1024), 'true');
    const ca = await downloadCapture.takeFor({ url: 'https://ex.com/a.bin' });
    const cc = await downloadCapture.takeFor({ url: 'https://ex.com/c.bin' });
    const expect = crypto.createHash('sha256').update(big).digest('hex');
    check('budget: hash a exact', ca.sha256, expect);
    check('budget: hash c exact', cc.sha256, expect);
    check('budget: c sans blob (budget epuise)', String(cc.hashOnly), 'true');
  }

  // --- 6. Erreur en cours de flux : aucune capture rendue ---
  {
    reset();
    const api = makeApi();
    downloadCapture.start(api);
    const data = crypto.randomBytes(300000);
    const f = simulate(api, {
      requestId: '6', url: 'https://ex.com/broken.bin',
      headers: { 'content-type': 'application/octet-stream' },
      data, chunkSize: 65536, failAtByte: 131072
    });
    const cap = await downloadCapture.takeFor({ url: 'https://ex.com/broken.bin' });
    check('erreur: aucune capture', String(cap), 'null');
    check('erreur: filtre deconnecte', String(f.disconnected), 'true');
    check('erreur: memoire liberee', String(downloadCapture._totalBuffered), '0');
  }

  // --- 7. Exception dans NOTRE code : le fichier doit passer intact ---
  {
    reset();
    const api = makeApi();
    downloadCapture.start(api);
    const data = crypto.randomBytes(200000);
    const realUpdate = global.VTSha256.prototype.update;
    let calls = 0;
    global.VTSha256.prototype.update = function (c) {
      if (++calls === 2) throw new Error('panne simulee du hachage');
      return realUpdate.call(this, c);
    };
    const f = simulate(api, {
      requestId: '7', url: 'https://ex.com/x.bin',
      headers: { 'content-type': 'application/octet-stream' },
      data, chunkSize: 32768
    });
    global.VTSha256.prototype.update = realUpdate;
    check('exception: PASS-THROUGH INTACT', f.bytes().equals(data) ? 'ok' : 'CORROMPU', 'ok');
    const cap = await downloadCapture.takeFor({ url: 'https://ex.com/x.bin' });
    check('exception: aucune capture mensongere', String(cap), 'null');
  }

  // --- 8. Aucun flux observé (cache, reprise) : null, jamais de re-fetch ---
  {
    reset();
    const api = makeApi();
    downloadCapture.start(api);
    const cap = await downloadCapture.takeFor({ url: 'https://ex.com/jamais-vu.bin' });
    check('sans capture: null', String(cap), 'null');
  }

  // --- 9. Course : onChanged arrive avant onstop ---
  {
    reset();
    const api = makeApi();
    downloadCapture.start(api);
    const data = crypto.randomBytes(100000);
    api._fire({
      requestId: '9', url: 'https://ex.com/race.bin', type: 'main_frame',
      statusCode: 200, responseHeaders: hdr({ 'content-type': 'application/octet-stream' })
    });
    const f = api._filter('9');
    const c = data.subarray(0);
    f.ondata({ data: c.buffer.slice(c.byteOffset, c.byteOffset + c.byteLength) });
    // onstop arrive 50 ms APRÈS la demande de capture
    setTimeout(() => f.onstop(), 50);
    const cap = await downloadCapture.takeFor({ url: 'https://ex.com/race.bin' }, 2000);
    check('course: capture obtenue malgre l ordre inverse', String(cap !== null), 'true');
    check('course: hash exact', cap && cap.sha256, crypto.createHash('sha256').update(data).digest('hex'));
  }

  // --- 10. Corrélation via finalUrl (redirection) ---
  {
    reset();
    const api = makeApi();
    downloadCapture.start(api);
    const data = crypto.randomBytes(50000);
    simulate(api, {
      requestId: '10', url: 'https://cdn.ex.com/final.bin',
      headers: { 'content-type': 'application/octet-stream' }, data
    });
    const cap = await downloadCapture.takeFor({
      url: 'https://ex.com/redirect', finalUrl: 'https://cdn.ex.com/final.bin'
    });
    check('redirection: correlee via finalUrl', String(cap !== null), 'true');
    check('redirection: hash exact', cap && cap.sha256, crypto.createHash('sha256').update(data).digest('hex'));
  }

  // --- 11. Même URL téléchargée deux fois : la plus récente gagne ---
  {
    reset();
    const api = makeApi();
    downloadCapture.start(api);
    const d1 = crypto.randomBytes(1000);
    const d2 = crypto.randomBytes(1000);
    simulate(api, { requestId: 'v1', url: 'https://ex.com/v.bin', headers: { 'content-type': 'application/octet-stream' }, data: d1 });
    await new Promise((r) => setTimeout(r, 5));
    simulate(api, { requestId: 'v2', url: 'https://ex.com/v.bin', headers: { 'content-type': 'application/octet-stream' }, data: d2 });
    const cap = await downloadCapture.takeFor({ url: 'https://ex.com/v.bin' });
    check('doublon: la plus recente gagne', cap.sha256, crypto.createHash('sha256').update(d2).digest('hex'));
  }

  // --- 12. Fichier vide ---
  {
    reset();
    const api = makeApi();
    downloadCapture.start(api);
    simulate(api, {
      requestId: '12', url: 'https://ex.com/empty.bin',
      headers: { 'content-type': 'application/octet-stream' }, data: Buffer.alloc(0)
    });
    const cap = await downloadCapture.takeFor({ url: 'https://ex.com/empty.bin' });
    check('vide: hash du vide', cap.sha256, crypto.createHash('sha256').update(Buffer.alloc(0)).digest('hex'));
    check('vide: taille 0', String(cap.size), '0');
  }

  // --- 13. Flux qui ne se termine jamais : delai, null, memoire rendue ---
  {
    reset();
    const api = makeApi();
    downloadCapture.start(api);
    const data = crypto.randomBytes(500000);
    api._fire({
      requestId: '13', url: 'https://ex.com/stalled.bin', type: 'main_frame',
      statusCode: 200, responseHeaders: hdr({ 'content-type': 'application/octet-stream' })
    });
    const f = api._filter('13');
    const c = data.subarray(0);
    f.ondata({ data: c.buffer.slice(c.byteOffset, c.byteOffset + c.byteLength) });
    check('bloque: octets en memoire avant', String(downloadCapture._totalBuffered > 0), 'true');
    // onstop n'arrive jamais
    const cap = await downloadCapture.takeFor({ url: 'https://ex.com/stalled.bin' }, 60);
    check('bloque: null apres delai', String(cap), 'null');
    check('bloque: memoire rendue', String(downloadCapture._totalBuffered), '0');
    // Un chunk tardif ne doit plus rien empiler
    const c2 = data.subarray(0, 1000);
    f.ondata({ data: c2.buffer.slice(c2.byteOffset, c2.byteOffset + 1000) });
    check('bloque: aucun octet orphelin', String(downloadCapture._totalBuffered), '0');
  }

  // --- 14. Navigation ordinaire : retrait avant tout octet, page intacte ---
  {
    reset();
    const api = makeApi();
    downloadCapture.start(api);
    const page = Buffer.from('<!doctype html><html>…</html>'.repeat(500));
    const f = simulate(api, {
      requestId: '14', url: 'https://ex.com/page',
      headers: { 'content-type': 'text/html; charset=utf-8' },
      data: page, chunkSize: 4096
    });
    check('bypass: retire du flux', String(f.disconnected), 'true');
    check('bypass: PAGE INTACTE', f.bytes().equals(page) ? 'ok' : 'CORROMPUE', 'ok');
    check('bypass: rien en memoire', String(downloadCapture._totalBuffered), '0');
    check('bypass: capture oubliee', String(downloadCapture._byRequestId.size), '0');
    const cap = await downloadCapture.takeFor({ url: 'https://ex.com/page' });
    check('bypass: aucune capture', String(cap), 'null');
  }

  // --- 15. Octets avant les en-têtes : hash ampute -> refus, flux intact ---
  {
    reset();
    const api = makeApi();
    downloadCapture.start(api);
    const data = crypto.randomBytes(50000);
    api._fireBeforeOnly({ requestId: '15', url: 'https://ex.com/early.bin', type: 'main_frame' });
    const f = api._filter('15');
    const c = data.subarray(0);
    // Du corps arrive alors que les en-têtes ne sont pas passes
    f.ondata({ data: c.buffer.slice(c.byteOffset, c.byteOffset + c.byteLength) });
    check('precoce: PASS-THROUGH INTACT', f.bytes().equals(data) ? 'ok' : 'CORROMPU', 'ok');
    const cap = await downloadCapture.takeFor({ url: 'https://ex.com/early.bin' }, 60);
    check('precoce: aucun hash mensonger', String(cap), 'null');
  }

  // --- 16. Divergence d'URL : meme ressource, query different ---
  // Cas reel observe sur un asset GitHub : l'URL vue par webRequest et celle
  // rapportee par le DownloadItem different dans leur query signee.
  {
    reset();
    const api = makeApi();
    downloadCapture.start(api);
    const data = crypto.randomBytes(80000);
    const vue = 'https://release-assets.example.com/asset/7z.exe?sig=AAA%3BNaNilename%3D7z.exe';
    const rapportee = 'https://release-assets.example.com/asset/7z.exe?sig=AAA%3B%20filename%3D7z.exe';
    simulate(api, {
      requestId: '16', url: vue,
      headers: { 'content-type': 'application/octet-stream' }, data
    });
    const cap = await downloadCapture.takeFor({ url: rapportee });
    check('divergence: appariee malgre la query', String(cap !== null), 'true');
    check('divergence: hash exact', cap && cap.sha256, crypto.createHash('sha256').update(data).digest('hex'));
  }

  // --- 17. Ressources distinctes : pas d'appariement abusif ---
  {
    reset();
    const api = makeApi();
    downloadCapture.start(api);
    simulate(api, {
      requestId: '17', url: 'https://ex.com/a/fichier-A.bin',
      headers: { 'content-type': 'application/octet-stream' },
      data: crypto.randomBytes(1000)
    });
    const cap = await downloadCapture.takeFor({ url: 'https://ex.com/a/fichier-B.bin' }, 60);
    check('distinctes: aucun appariement', String(cap), 'null');
  }

  quiet.log(`\n${pass} reussis, ${fail} echoues`);
  process.exit(fail === 0 ? 0 : 1);
})();

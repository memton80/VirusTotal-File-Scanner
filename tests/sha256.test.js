// Vérifie VTSha256 contre node:crypto (référence OpenSSL).
// Usage : node tests/sha256.test.js          (rapide)
//         VT_SLOW=1 node tests/sha256.test.js (inclut le test >512 Mo)

const crypto = require('crypto');
const { VTSha256 } = require('../sha256.js');

let pass = 0, fail = 0;

function check(label, actual, expected) {
  if (actual === expected) {
    pass++;
  } else {
    fail++;
    console.error(`  ECHEC ${label}\n    attendu : ${expected}\n    obtenu  : ${actual}`);
  }
}

function refHash(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

// --- 1. Vecteurs FIPS 180-4 ---
check('vide', new VTSha256().digest(),
  'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
check('"abc"', new VTSha256().update(Buffer.from('abc')).digest(),
  'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
check('448 bits', new VTSha256()
  .update(Buffer.from('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq')).digest(),
  '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1');
check('1M x "a"', new VTSha256().update(Buffer.alloc(1000000, 0x61)).digest(),
  'cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0');

// --- 2. Tailles limites du padding ---
for (const n of [0, 1, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129, 191, 192]) {
  const buf = crypto.randomBytes(n);
  check(`taille ${n}`, new VTSha256().update(buf).digest(), refHash(buf));
}

// --- 3. Tailles aléatoires 0..2000 ---
for (let i = 0; i < 300; i++) {
  const buf = crypto.randomBytes(Math.floor(Math.random() * 2000));
  check(`aleatoire#${i}`, new VTSha256().update(buf).digest(), refHash(buf));
}

// --- 4. Découpage en chunks arbitraires (le cas réel du StreamFilter) ---
for (let i = 0; i < 100; i++) {
  const buf = crypto.randomBytes(1 + Math.floor(Math.random() * 5000));
  const h = new VTSha256();
  let off = 0;
  while (off < buf.length) {
    // chunks de taille très variable, y compris 0 et 1
    const n = Math.min(buf.length - off, Math.floor(Math.random() * 200));
    h.update(buf.subarray(off, off + n));
    off += n;
    if (n === 0) h.update(new Uint8Array(0));
  }
  check(`chunks#${i}`, h.digest(), refHash(buf));
}

// --- 5. Gros fichier en chunks de 64 Kio ---
{
  const buf = crypto.randomBytes(5 * 1024 * 1024);
  const h = new VTSha256();
  for (let off = 0; off < buf.length; off += 65536) {
    h.update(buf.subarray(off, Math.min(off + 65536, buf.length)));
  }
  check('5 Mio', h.digest(), refHash(buf));
  check('byteLength 5 Mio', String(h.byteLength), String(buf.length));
}

// --- 6. Garde-fous d'API ---
{
  const h = new VTSha256();
  h.digest();
  let threw = false;
  try { h.digest(); } catch { threw = true; }
  check('digest() deux fois lance', String(threw), 'true');
  threw = false;
  try { h.update(Buffer.from('x')); } catch { threw = true; }
  check('update() apres digest() lance', String(threw), 'true');
}

// --- 7. Franchissement de 2^29 octets : encodage de la longueur sur 64 bits ---
// C'est le seul chemin où un bug serait silencieux (hash faux uniquement
// au-delà de 512 Mio). Lent, donc opt-in.
if (process.env.VT_SLOW === '1') {
  const CHUNK = Buffer.alloc(1024 * 1024, 0xa5);
  const TOTAL = 513; // Mio, juste au-dessus de 2^29 octets
  const h = new VTSha256();
  const ref = crypto.createHash('sha256');
  for (let i = 0; i < TOTAL; i++) {
    h.update(CHUNK);
    ref.update(CHUNK);
  }
  check(`${TOTAL} Mio (>2^29)`, h.digest(), ref.digest('hex'));
} else {
  console.log('  (test >512 Mio ignore — relancer avec VT_SLOW=1)');
}

console.log(`\n${pass} reussis, ${fail} echoues`);
process.exit(fail === 0 ? 0 : 1);

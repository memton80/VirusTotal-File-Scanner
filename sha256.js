// === SHA-256 incrémental (streaming) ===
//
// Pourquoi ne pas utiliser crypto.subtle.digest() ?
// WebCrypto n'expose aucune API de hachage en flux : digest() exige le message
// complet en mémoire d'un seul tenant. Pour hacher un téléchargement au fil de
// l'eau — pendant que les octets transitent vers le disque — il faut une
// implémentation qui accepte update() / digest().
//
// Conséquence directe : on hache un fichier de 4 Go avec 64 octets de mémoire
// tampon, là où l'ancien code bufferisait le blob entier puis le dupliquait
// via arrayBuffer().
//
// Conformité vérifiée contre node:crypto sur les vecteurs FIPS 180-4, les
// tailles limites du padding (55/56/57/63/64/65 octets) et des découpages
// aléatoires en chunks. Voir tests/sha256.test.js.

const VT_SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]);

class VTSha256 {
  constructor() {
    this._h = new Uint32Array([
      0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    ]);
    this._buf = new Uint8Array(64);
    this._bufLen = 0;
    this._byteLen = 0;
    this._w = new Uint32Array(64);
    this._done = false;
  }

  // Compresse un bloc de 64 octets situé à `off` dans `block`.
  _compress(block, off) {
    const w = this._w;
    const h = this._h;

    for (let i = 0; i < 16; i++) {
      const j = off + i * 4;
      w[i] = (block[j] << 24) | (block[j + 1] << 16) | (block[j + 2] << 8) | block[j + 3];
    }
    for (let i = 16; i < 64; i++) {
      const x = w[i - 15];
      const y = w[i - 2];
      const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
      const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    let a = h[0], b = h[1], c = h[2], d = h[3];
    let e = h[4], f = h[5], g = h[6], hh = h[7];

    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (hh + S1 + ch + VT_SHA256_K[i] + w[i]) | 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) | 0;

      hh = g; g = f; f = e; e = (d + t1) | 0;
      d = c; c = b; b = a; a = (t1 + t2) | 0;
    }

    h[0] = h[0] + a; h[1] = h[1] + b; h[2] = h[2] + c; h[3] = h[3] + d;
    h[4] = h[4] + e; h[5] = h[5] + f; h[6] = h[6] + g; h[7] = h[7] + hh;
  }

  // `chunk` : Uint8Array. Peut être appelé autant de fois que voulu, avec des
  // tailles quelconques (y compris 0), sans allocation proportionnelle.
  update(chunk) {
    if (this._done) throw new Error('VTSha256: update() après digest()');
    if (!chunk || chunk.length === 0) return this;

    const len = chunk.length;
    this._byteLen += len;
    let off = 0;

    if (this._bufLen > 0) {
      const need = 64 - this._bufLen;
      if (len < need) {
        this._buf.set(chunk, this._bufLen);
        this._bufLen += len;
        return this;
      }
      this._buf.set(chunk.subarray(0, need), this._bufLen);
      this._compress(this._buf, 0);
      this._bufLen = 0;
      off = need;
    }

    while (off + 64 <= len) {
      this._compress(chunk, off);
      off += 64;
    }

    if (off < len) {
      this._buf.set(chunk.subarray(off), 0);
      this._bufLen = len - off;
    }

    return this;
  }

  get byteLength() {
    return this._byteLen;
  }

  // Finalise et renvoie le hash en hexadécimal minuscule.
  digest() {
    if (this._done) throw new Error('VTSha256: digest() appelé deux fois');
    this._done = true;

    const byteLen = this._byteLen;
    const buf = this._buf;
    let bl = this._bufLen;

    buf[bl++] = 0x80;
    if (bl > 56) {
      while (bl < 64) buf[bl++] = 0;
      this._compress(buf, 0);
      bl = 0;
    }
    while (bl < 56) buf[bl++] = 0;

    // Longueur en bits sur 64 bits. byteLen peut dépasser 2^29 (512 Mo), donc
    // byteLen * 8 déborderait un uint32 : on scinde en deux mots de 32 bits.
    const hi = Math.floor(byteLen / 0x20000000);
    const lo = ((byteLen % 0x20000000) * 8) >>> 0;
    buf[56] = (hi >>> 24) & 0xff;
    buf[57] = (hi >>> 16) & 0xff;
    buf[58] = (hi >>> 8) & 0xff;
    buf[59] = hi & 0xff;
    buf[60] = (lo >>> 24) & 0xff;
    buf[61] = (lo >>> 16) & 0xff;
    buf[62] = (lo >>> 8) & 0xff;
    buf[63] = lo & 0xff;

    this._compress(buf, 0);

    let out = '';
    for (let i = 0; i < 8; i++) {
      out += this._h[i].toString(16).padStart(8, '0');
    }
    return out;
  }
}

// Export pour les tests Node.js
if (typeof module !== 'undefined' && module.exports) {
  module.exports = { VTSha256 };
}

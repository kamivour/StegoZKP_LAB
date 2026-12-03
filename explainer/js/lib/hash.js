// SHA3-256, SHAKE-256 (FIPS 202) and SHA-256 (FIPS 180-4) in plain JavaScript.
// The lattice code hashes with SHA3 / SHAKE exactly like src/lattice_zk/ (hashlib),
// and the known-answer files pin SHA-256 digests, so all three are needed in the browser.

// ------------------------------------------------------------------ Keccak-f[1600]
// A lane is two 32-bit halves: state[2i] = low, state[2i + 1] = high, lane i = x + 5y.

const RC = [
  [0x00000001, 0x00000000], [0x00008082, 0x00000000], [0x0000808a, 0x80000000], [0x80008000, 0x80000000],
  [0x0000808b, 0x00000000], [0x80000001, 0x00000000], [0x80008081, 0x80000000], [0x00008009, 0x80000000],
  [0x0000008a, 0x00000000], [0x00000088, 0x00000000], [0x80008009, 0x00000000], [0x8000000a, 0x00000000],
  [0x8000808b, 0x00000000], [0x0000008b, 0x80000000], [0x00008089, 0x80000000], [0x00008003, 0x80000000],
  [0x00008002, 0x80000000], [0x00000080, 0x80000000], [0x0000800a, 0x00000000], [0x8000000a, 0x80000000],
  [0x80008081, 0x80000000], [0x00008080, 0x80000000], [0x80000001, 0x00000000], [0x80008008, 0x80000000],
];
// ROT[x + 5y]: rotation offsets of the rho step.
const ROT = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14];

function keccakF(s) {
  const C = new Uint32Array(10);
  const B = new Uint32Array(50);
  for (let round = 0; round < 24; round++) {
    // theta
    for (let x = 0; x < 5; x++) {
      C[2 * x] = s[2 * x] ^ s[2 * x + 10] ^ s[2 * x + 20] ^ s[2 * x + 30] ^ s[2 * x + 40];
      C[2 * x + 1] = s[2 * x + 1] ^ s[2 * x + 11] ^ s[2 * x + 21] ^ s[2 * x + 31] ^ s[2 * x + 41];
    }
    for (let x = 0; x < 5; x++) {
      const p = (x + 4) % 5, n = (x + 1) % 5;
      const lo = C[2 * p] ^ ((C[2 * n] << 1) | (C[2 * n + 1] >>> 31));
      const hi = C[2 * p + 1] ^ ((C[2 * n + 1] << 1) | (C[2 * n] >>> 31));
      for (let y = 0; y < 25; y += 5) { s[2 * (x + y)] ^= lo; s[2 * (x + y) + 1] ^= hi; }
    }
    // rho and pi: B[y, 2x + 3y] = rot(A[x, y])
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        const i = x + 5 * y, r = ROT[i];
        const lo = s[2 * i], hi = s[2 * i + 1];
        let nlo, nhi;
        if (r === 0) { nlo = lo; nhi = hi; }
        else if (r < 32) { nlo = (lo << r) | (hi >>> (32 - r)); nhi = (hi << r) | (lo >>> (32 - r)); }
        else if (r === 32) { nlo = hi; nhi = lo; }
        else { const m = r - 32; nlo = (hi << m) | (lo >>> (32 - m)); nhi = (lo << m) | (hi >>> (32 - m)); }
        const j = y + 5 * ((2 * x + 3 * y) % 5);
        B[2 * j] = nlo; B[2 * j + 1] = nhi;
      }
    }
    // chi
    for (let y = 0; y < 25; y += 5) {
      for (let x = 0; x < 5; x++) {
        const a = 2 * (x + y), b = 2 * (((x + 1) % 5) + y), c = 2 * (((x + 2) % 5) + y);
        s[a] = B[a] ^ (~B[b] & B[c]);
        s[a + 1] = B[a + 1] ^ (~B[b + 1] & B[c + 1]);
      }
    }
    // iota
    s[0] ^= RC[round][0];
    s[1] ^= RC[round][1];
  }
}

// Sponge with rate 136 bytes (SHA3-256 and SHAKE-256 share it).
class Sponge {
  constructor(suffix) {
    this.rate = 136;
    this.suffix = suffix;
    this.state = new Uint32Array(50);
    this.pos = 0;
    this.squeezing = false;
  }
  xorByte(i, v) {
    const lane = i >> 3, off = i & 7;
    this.state[2 * lane + (off >> 2)] ^= v << (8 * (off & 3));
  }
  byteAt(i) {
    const lane = i >> 3, off = i & 7;
    return (this.state[2 * lane + (off >> 2)] >>> (8 * (off & 3))) & 0xff;
  }
  update(bytes) {
    if (this.squeezing) throw new Error("sponge already squeezing");
    for (let i = 0; i < bytes.length; i++) {
      this.xorByte(this.pos++, bytes[i]);
      if (this.pos === this.rate) { keccakF(this.state); this.pos = 0; }
    }
    return this;
  }
  finish() {
    this.xorByte(this.pos, this.suffix);
    this.xorByte(this.rate - 1, 0x80);
    keccakF(this.state);
    this.pos = 0;
    this.squeezing = true;
  }
  read(count) {
    if (!this.squeezing) this.finish();
    const out = new Uint8Array(count);
    for (let i = 0; i < count; i++) {
      if (this.pos === this.rate) { keccakF(this.state); this.pos = 0; }
      out[i] = this.byteAt(this.pos++);
    }
    return out;
  }
}

export const sha3_256 = (...parts) => {
  const s = new Sponge(0x06);
  for (const p of parts) s.update(p);
  return s.read(32);
};

// shake256(seed) -> object with read(n): an endless output stream, like hashlib's
// shake_256(seed).digest(n) read in pieces.
export function shake256(...parts) {
  const s = new Sponge(0x1f);
  for (const p of parts) s.update(p);
  return s;
}

// ------------------------------------------------------------------ SHA-256

const K256 = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

export function sha256(...parts) {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const padded = new Uint8Array(((total + 9 + 63) >> 6) << 6);
  let off = 0;
  for (const p of parts) { padded.set(p, off); off += p.length; }
  padded[total] = 0x80;
  const bits = total * 8;
  const view = new DataView(padded.buffer);
  view.setUint32(padded.length - 8, Math.floor(bits / 2 ** 32));
  view.setUint32(padded.length - 4, bits >>> 0);
  const H = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
  const W = new Uint32Array(64);
  const rotr = (v, n) => (v >>> n) | (v << (32 - n));
  for (let block = 0; block < padded.length; block += 64) {
    for (let t = 0; t < 16; t++) W[t] = view.getUint32(block + 4 * t);
    for (let t = 16; t < 64; t++) {
      const s0 = rotr(W[t - 15], 7) ^ rotr(W[t - 15], 18) ^ (W[t - 15] >>> 3);
      const s1 = rotr(W[t - 2], 17) ^ rotr(W[t - 2], 19) ^ (W[t - 2] >>> 10);
      W[t] = (W[t - 16] + s0 + W[t - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let t = 0; t < 64; t++) {
      const t1 = (h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + K256[t] + W[t]) >>> 0;
      const t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    H[0] += a; H[1] += b; H[2] += c; H[3] += d; H[4] += e; H[5] += f; H[6] += g; H[7] += h;
  }
  const out = new Uint8Array(32);
  const ov = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) ov.setUint32(4 * i, H[i]);
  return out;
}

// ------------------------------------------------------------------ bytes

export const utf8 = (s) => new TextEncoder().encode(s);
export const toHex = (b) => Array.from(b, (v) => v.toString(16).padStart(2, "0")).join("");
export const fromHex = (h) => Uint8Array.from(h.match(/../g) || [], (p) => parseInt(p, 16));
export function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}
// Big-endian unsigned integer of `width` bytes (width <= 8, value < 2^53).
export function beUint(value, width) {
  const out = new Uint8Array(width);
  let v = value;
  for (let i = width - 1; i >= 0; i--) { out[i] = v % 256; v = Math.floor(v / 256); }
  return out;
}

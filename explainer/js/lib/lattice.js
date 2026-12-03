// Browser port of the lattice core in src/lattice_zk/: params.py, ring.py, sampling.py,
// codec.py, bdlop.py and opening_proof.py. Every byte that is hashed, sampled or packed
// follows the Python code, so this file reproduces research/bdlop_params/kat_v*.json
// exactly (tests/run_tests.mjs checks that).
//
// Polynomials are Int32Array(N). Reduced polynomials hold values in [0, q); signed ones
// (randomness, masks, responses) hold small integers. A vector is an array of polynomials.
//
// This is a teaching copy: like the Python reference it is not constant time.

import { sha3_256, shake256, sha256, utf8, concat, beUint, toHex } from "./hash.js";

const PARAMETER_DOMAIN = utf8("zkstego/lattice-zk/bdlop-open/v1/parameters\0");
const KEY_DOMAIN = utf8("zkstego/lattice-zk/bdlop-open/v1/key\0");
const RANDOMNESS_DOMAIN = utf8("zkstego/lattice-zk/bdlop-open/v1/randomness\0");
const CHALLENGE_DOMAIN = utf8("zkstego/lattice-zk/bdlop-open/v1/fiat-shamir\0");
const MASK_DOMAIN = utf8("zkstego/lattice-zk/bdlop-open/v1/mask\0");
const CHALLENGE_POLY_DOMAIN = utf8("zkstego/lattice-zk/challenge-poly/v1\0");
const HEDGE_DOMAIN = utf8("zkstego/lattice-zk/hedged-mask-key/v2\0");
const HEDGE_OPENING = utf8("bdlop-open");

export const CHALLENGE_SEED_BYTES = 32;
export const PAYLOAD_LENGTH_BYTES = 2;
export const MAX_ATTEMPTS = 512;
export const MIN_CHALLENGE_SPACE_BITS = 256;

const bitLength = (v) => (v <= 0 ? 0 : Math.floor(Math.log2(v)) + 1);

// ------------------------------------------------------------------ parameters

function log2Binomial(n, k) {
  let total = 0;
  for (let i = 0; i < k; i++) total += Math.log2((n - i) / (i + 1));
  return total;
}

export function makeParams({ name, degree, modulus, msisRank, mlweRank, challengeWeight, maskBound }) {
  const nameBytes = utf8(name);
  const setupSeed = sha3_256(PARAMETER_DOMAIN, utf8("setup-seed\0"), nameBytes);
  const width = msisRank + mlweRank + 1;
  const responseBound = maskBound - challengeWeight - 1;
  const modulusBits = bitLength(modulus - 1);
  const responseBits = bitLength(2 * responseBound);
  const payloadBytesPerCoefficient = Math.floor((modulusBits - 1) / 8);
  const kept = (2 * responseBound + 1) / (2 * maskBound);
  const p = {
    name, degree, modulus, msisRank, mlweRank, challengeWeight, maskBound, setupSeed,
    width,
    shiftBound: challengeWeight,
    responseBound,
    bindingNormBound: 8 * challengeWeight * responseBound,
    modulusBits,
    responseBits,
    commitmentBytes: Math.ceil(((msisRank + 1) * degree * modulusBits) / 8),
    proofBytes: CHALLENGE_SEED_BYTES + Math.ceil((width * degree * responseBits) / 8),
    payloadBytesPerCoefficient,
    maxPayloadBytes: degree * payloadBytesPerCoefficient - PAYLOAD_LENGTH_BYTES,
    challengeSpaceBits: log2Binomial(degree, challengeWeight) + challengeWeight,
    acceptanceProbability: Math.exp(width * degree * Math.log(kept)),
  };
  p.parameterId = sha3_256(
    PARAMETER_DOMAIN,
    beUint(nameBytes.length, 2), nameBytes,
    beUint(degree, 4), beUint(modulus, 8), beUint(msisRank, 4),
    beUint(mlweRank, 4), beUint(challengeWeight, 4), beUint(maskBound, 8),
    setupSeed,
  );
  p.parameterIdHex = toHex(p.parameterId);
  return Object.freeze(p);
}

const Q30 = 2 ** 30 - 35;
export const PARAMS = {
  v1: makeParams({ name: "bdlop-open-128-v1", degree: 256, modulus: Q30, msisRank: 6, mlweRank: 6, challengeWeight: 60, maskBound: 2 ** 17 }),
  v2: makeParams({ name: "bdlop-open-128-v2", degree: 256, modulus: Q30, msisRank: 6, mlweRank: 7, challengeWeight: 60, maskBound: 2 ** 17 }),
  v3: makeParams({ name: "bdlop-open-128-v3", degree: 256, modulus: Q30, msisRank: 7, mlweRank: 7, challengeWeight: 60, maskBound: 2 ** 17 }),
  toy: makeParams({ name: "bdlop-open-toy-v1", degree: 64, modulus: 1048573, msisRank: 1, mlweRank: 1, challengeWeight: 12, maskBound: 2 ** 12 }),
};
export const PRODUCTION = PARAMS.v3;

// ------------------------------------------------------------------ ring R_q = Z_q[X]/(X^N + 1)

export const mod = (a, q) => { const r = a % q; return r < 0 ? r + q : r; };

// Map residues to [-(q-1)/2, (q-1)/2] (ring.center).
export const center = (v, q) => { const r = mod(v, q); return r > Math.floor(q / 2) ? r - q : r; };

export const reduce = (poly, q) => Int32Array.from(poly, (v) => mod(v, q));

// Negacyclic product of two reduced polynomials. a_i is split into 15-bit halves so every
// partial sum stays below 2^53 and doubles stay exact; X^N = -1 turns wrapped terms into q - b_j.
export function polyMul(a, b, q) {
  const N = a.length;
  const hi = new Float64Array(N), lo = new Float64Array(N);
  const negB = new Float64Array(N);
  for (let j = 0; j < N; j++) negB[j] = b[j] === 0 ? 0 : q - b[j];
  for (let i = 0; i < N; i++) {
    const ai = a[i];
    if (ai === 0) continue;
    const ah = ai >>> 15, al = ai & 0x7fff;
    for (let j = 0, k = i; j < N - i; j++, k++) { hi[k] += ah * b[j]; lo[k] += al * b[j]; }
    for (let j = N - i, k = 0; j < N; j++, k++) { hi[k] += ah * negB[j]; lo[k] += al * negB[j]; }
  }
  const out = new Int32Array(N);
  for (let k = 0; k < N; k++) out[k] = ((hi[k] % q) * 32768 + (lo[k] % q)) % q;
  return out;
}

// Product with a sparse polynomial c (coefficients in {-1, 0, 1}), as exact integers.
export function sparseMul(c, v) {
  const N = c.length;
  const out = new Float64Array(N);
  for (let i = 0; i < N; i++) {
    const ci = c[i];
    if (ci === 0) continue;
    for (let j = 0; j < N; j++) {
      const k = i + j;
      if (k < N) out[k] += ci * v[j];
      else out[k - N] -= ci * v[j];
    }
  }
  return out;
}

function matVec(matrix, vector, q) {
  return matrix.map((row) => {
    const acc = new Int32Array(vector[0].length);
    row.forEach((entry, col) => {
      const prod = polyMul(entry, vector[col], q);
      for (let i = 0; i < acc.length; i++) acc[i] = (acc[i] + prod[i]) % q;
    });
    return acc;
  });
}

// ------------------------------------------------------------------ sampling (sampling.py)

// Python reads (count - accepted + 16) draws per batch and drops the surplus, so the
// batch boundaries decide which stream bytes later samplers see. Keep that order.
function rejectionSample(stream, count, bits, bound) {
  const width = (bits + 7) >> 3;
  const mask = bits >= 32 ? 0xffffffff : 2 ** bits - 1;
  const out = [];
  while (out.length < count) {
    const draws = count - out.length + 16;
    const raw = stream.read(draws * width);
    const batch = [];
    for (let d = 0; d < draws; d++) {
      let v = 0;
      for (let b = width - 1; b >= 0; b--) v = v * 256 + raw[d * width + b];
      v = bits >= 32 ? v : (v % 2 ** 32) & mask;
      if (v < bound) batch.push(v);
    }
    out.push(...batch);
  }
  return out.slice(0, count);
}

const uniformPoly = (stream, q, N) => Int32Array.from(rejectionSample(stream, N, bitLength(q - 1), q));

function ternaryVector(stream, rows, N) {
  const flat = rejectionSample(stream, rows * N, 2, 3);
  return Array.from({ length: rows }, (_, r) => Int32Array.from(flat.slice(r * N, (r + 1) * N), (v) => v - 1));
}

function maskVector(stream, gamma, rows, N) {
  const flat = rejectionSample(stream, rows * N, bitLength(gamma), 2 * gamma);
  return Array.from({ length: rows }, (_, r) => Int32Array.from(flat.slice(r * N, (r + 1) * N), (v) => gamma - v));
}

// Exactly `weight` coefficients +-1 (ML-DSA SampleInBall style).
export function challengePoly(seed, N, weight) {
  const stream = shake256(CHALLENGE_POLY_DOMAIN, seed);
  const signs = rejectionSample(stream, weight, 1, 2);
  const poly = new Int32Array(N);
  for (let step = 0, index = N - weight; index < N; step++, index++) {
    const swap = rejectionSample(stream, 1, bitLength(index), index + 1)[0];
    poly[index] = poly[swap];
    poly[swap] = 1 - 2 * signs[step];
  }
  return poly;
}

// ------------------------------------------------------------------ codec (codec.py)

// Fixed-width packing, most significant bit first, zero padding in the last byte.
export function packUints(values, bits) {
  const out = new Uint8Array(Math.ceil((values.length * bits) / 8));
  let bitPos = 0;
  for (const value of values) {
    if (value < 0 || value >= 2 ** bits) throw new Error("value does not fit the fixed bit width");
    for (let b = bits - 1; b >= 0; b--) {
      if (Math.floor(value / 2 ** b) % 2) out[bitPos >> 3] |= 0x80 >> (bitPos & 7);
      bitPos++;
    }
  }
  return out;
}

export function unpackUints(data, count, bits, bound) {
  if (data.length !== Math.ceil((count * bits) / 8)) throw new Error("packed field has the wrong length");
  const values = new Array(count);
  let bitPos = 0;
  for (let i = 0; i < count; i++) {
    let v = 0;
    for (let b = 0; b < bits; b++, bitPos++) v = v * 2 + ((data[bitPos >> 3] >> (7 - (bitPos & 7))) & 1);
    if (v >= bound) throw new Error("packed coefficient is out of range");
    values[i] = v;
  }
  for (; bitPos < data.length * 8; bitPos++) {
    if ((data[bitPos >> 3] >> (7 - (bitPos & 7))) & 1) throw new Error("packed field has nonzero padding");
  }
  return values;
}

// length (2 bytes, big endian) || payload, zero padded, cut into big-endian coefficients.
export function encodePayload(params, payload) {
  if (payload.length > params.maxPayloadBytes) throw new Error("payload does not fit the message polynomial");
  const width = params.payloadBytesPerCoefficient;
  const framed = new Uint8Array(params.degree * width);
  framed.set(beUint(payload.length, PAYLOAD_LENGTH_BYTES));
  framed.set(payload, PAYLOAD_LENGTH_BYTES);
  const poly = new Int32Array(params.degree);
  for (let i = 0; i < params.degree; i++) {
    let v = 0;
    for (let b = 0; b < width; b++) v = v * 256 + framed[i * width + b];
    poly[i] = v;
  }
  return poly;
}

export function decodePayload(params, message) {
  const width = params.payloadBytesPerCoefficient;
  const framed = new Uint8Array(params.degree * width);
  message.forEach((v, i) => {
    if (v < 0 || v >= 2 ** (8 * width)) throw new Error("not a canonical payload encoding");
    for (let b = width - 1, x = v; b >= 0; b--, x = Math.floor(x / 256)) framed[i * width + b] = x % 256;
  });
  const length = framed[0] * 256 + framed[1];
  const body = framed.subarray(PAYLOAD_LENGTH_BYTES);
  if (length > params.maxPayloadBytes || body.subarray(length).some((v) => v !== 0)) {
    throw new Error("not a canonical payload encoding");
  }
  return body.slice(0, length);
}

// 8-byte big-endian encodings that numpy's astype(">u8") / astype(">i8") produce.
function int64BE(vector) {
  const rows = vector.length, N = vector[0].length;
  const out = new Uint8Array(rows * N * 8);
  const view = new DataView(out.buffer);
  let off = 0;
  for (const row of vector) {
    for (const v of row) {
      view.setInt32(off, v < 0 ? -1 : 0);
      view.setInt32(off + 4, v);
      off += 8;
    }
  }
  return out;
}

// ------------------------------------------------------------------ BDLOP commitment (bdlop.py)

const keyCache = new Map();

// B1 = [I_n | B1'], b2 = [0^n | 1 | b2'], both tails expanded from the parameter id.
export function deriveKey(params) {
  if (keyCache.has(params.parameterIdHex)) return keyCache.get(params.parameterIdHex);
  const stream = shake256(KEY_DOMAIN, params.parameterId);
  const block = (rows, cols) => Array.from({ length: rows }, () =>
    Array.from({ length: cols }, () => uniformPoly(stream, params.modulus, params.degree)));
  const b1Tail = block(params.msisRank, params.mlweRank + 1);
  const b2Tail = block(1, params.mlweRank);
  const key = { b1Tail, b2Tail };
  keyCache.set(params.parameterIdHex, key);
  return key;
}

export function keyDigest(params) {
  const { b1Tail, b2Tail } = deriveKey(params);
  return sha256(int64BE(b1Tail.flat()), int64BE(b2Tail.flat()));
}

// B1 * v for a reduced (k, N) vector.
export function applyB1(params, v) {
  const { b1Tail } = deriveKey(params);
  const n = params.msisRank, q = params.modulus;
  const tail = matVec(b1Tail, v.slice(n), q);
  return tail.map((row, i) => row.map((x, j) => (x + v[i][j]) % q));
}

export function applyB2(params, v) {
  const { b2Tail } = deriveKey(params);
  const n = params.msisRank, q = params.modulus;
  const [tail] = matVec(b2Tail, v.slice(n + 1), q);
  return tail.map((x, j) => (x + v[n][j]) % q);
}

export function randomBytes(count) {
  const out = new Uint8Array(count);
  globalThis.crypto.getRandomValues(out);
  return out;
}

// Ternary commitment randomness r in {-1, 0, 1}^(k x N); fresh entropy unless a seed is given.
export function sampleRandomness(params, seed = randomBytes(32)) {
  return ternaryVector(shake256(RANDOMNESS_DOMAIN, seed), params.width, params.degree);
}

export function commit(params, message, randomness) {
  const q = params.modulus;
  const r = randomness.map((row) => reduce(row, q));
  const t1 = applyB1(params, r);
  const t2 = applyB2(params, r).map((x, j) => (x + message[j]) % q);
  return { t1, t2 };
}

export function commitmentToBytes(params, commitment) {
  const flat = [...commitment.t1.flatMap((row) => Array.from(row)), ...commitment.t2];
  return packUints(flat, params.modulusBits);
}

export function commitmentFromBytes(params, data) {
  const N = params.degree, n = params.msisRank;
  const values = unpackUints(data, (n + 1) * N, params.modulusBits, params.modulus);
  const t1 = Array.from({ length: n }, (_, i) => Int32Array.from(values.slice(i * N, (i + 1) * N)));
  return { t1, t2: Int32Array.from(values.slice(n * N)) };
}

// ------------------------------------------------------------------ opening proof (opening_proof.py)

function challengeSeed(params, statement, commitmentBytes, w) {
  return shake256(
    CHALLENGE_DOMAIN, params.parameterId,
    beUint(statement.length, 8), statement,
    commitmentBytes, int64BE(w),
  ).read(CHALLENGE_SEED_BYTES);
}

// Binds the mask stream to entropy, statement and witness, so one mask never meets two
// challenges. bdlop-open-128-v1 keeps the earlier untagged form (kat_v1.json).
export function hedgedMaskKey(params, entropy, statement, commitmentBytes, randomness) {
  const parts = [];
  if (params !== PARAMS.v1) {
    parts.push(HEDGE_DOMAIN);
    for (const label of [HEDGE_OPENING, params.parameterId]) parts.push(beUint(label.length, 8), label);
  }
  parts.push(entropy, beUint(statement.length, 8), statement);
  for (const item of [commitmentBytes, int64BE(randomness)]) parts.push(beUint(item.length, 8), item);
  return sha3_256(...parts);
}

const maxAbs = (vector) => vector.reduce((m, row) => row.reduce((mm, v) => Math.max(mm, Math.abs(v)), m), 0);

// Fiat-Shamir with aborts. onAttempt({attempt, maxAbs, accepted}) reports each try.
export function prove(params, statement, commitment, randomness, { maskSeed, onAttempt } = {}) {
  const q = params.modulus;
  const commitmentBytes = commitmentToBytes(params, commitment);
  const entropy = maskSeed ?? randomBytes(32);
  const maskKey = hedgedMaskKey(params, entropy, statement, commitmentBytes, randomness);
  for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
    const stream = shake256(MASK_DOMAIN, maskKey, beUint(attempt, 4));
    const mask = maskVector(stream, params.maskBound, params.width, params.degree);
    const w = applyB1(params, mask.map((row) => reduce(row, q)));
    const seed = challengeSeed(params, statement, commitmentBytes, w);
    const c = challengePoly(seed, params.degree, params.challengeWeight);
    const z = mask.map((row, i) => {
      const shift = sparseMul(c, randomness[i]);
      return Int32Array.from(row, (v, j) => v + shift[j]);
    });
    const largest = maxAbs(z);
    const accepted = largest <= params.responseBound;
    if (onAttempt) onAttempt({ attempt, maxAbs: largest, accepted });
    if (accepted) {
      const shifted = z.flatMap((row) => Array.from(row, (v) => v + params.responseBound));
      return { proof: concat(seed, packUints(shifted, params.responseBits)), attempts: attempt, challenge: c, z, w };
    }
  }
  throw new Error("rejection sampling did not terminate");
}

// Returns {valid, reason}; malformed input is a rejection, never an exception.
export function verify(params, statement, commitment, proof) {
  if (proof.length !== params.proofBytes) return { valid: false, reason: "proof has the wrong length" };
  const q = params.modulus, N = params.degree;
  const seed = proof.subarray(0, CHALLENGE_SEED_BYTES);
  let shifted;
  try {
    shifted = unpackUints(proof.subarray(CHALLENGE_SEED_BYTES), params.width * N, params.responseBits, 2 * params.responseBound + 1);
  } catch (err) {
    return { valid: false, reason: err.message };
  }
  const z = Array.from({ length: params.width }, (_, i) =>
    Int32Array.from(shifted.slice(i * N, (i + 1) * N), (v) => v - params.responseBound));
  const c = challengePoly(seed, N, params.challengeWeight);
  const bz = applyB1(params, z.map((row) => reduce(row, q)));
  const w = bz.map((row, i) => {
    const ct = sparseMul(c, commitment.t1[i]);
    return Int32Array.from(row, (v, j) => mod(v - ct[j], q));
  });
  const expected = challengeSeed(params, statement, commitmentToBytes(params, commitment), w);
  const valid = expected.every((v, i) => v === seed[i]);
  return { valid, reason: valid ? "ok" : "challenge seed does not match" };
}

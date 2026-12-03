// Checks the browser lattice library against the Python known-answer vectors.
//   node explainer/tests/run_tests.mjs            (TOY + v3, all three cases)
//   FULL=1 node explainer/tests/run_tests.mjs     (also v1 and v2)
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { sha3_256, shake256, sha256, utf8, toHex, fromHex } from "../js/lib/hash.js";
import * as L from "../js/lib/lattice.js";

const here = dirname(fileURLToPath(import.meta.url));
const katDir = join(here, "..", "..", "research", "bdlop_params");
let failures = 0;
function check(label, actual, expected) {
  const ok = actual === expected;
  if (!ok) failures++;
  console.log(`${ok ? "[PASS]" : "[FAIL]"} ${label}${ok ? "" : `\n       got      ${actual}\n       expected ${expected}`}`);
}

// Hash self-tests (FIPS 202 / 180-4 empty-string and "abc" vectors).
check("sha3-256('')", toHex(sha3_256(new Uint8Array())), "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
check("sha3-256('abc')", toHex(sha3_256(utf8("abc"))), "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
check("shake256('', 64)", toHex(shake256(new Uint8Array()).read(64)),
  "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be");
check("sha256('abc')", toHex(sha256(utf8("abc"))), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
const long = new Uint8Array(1000).fill(0x61);
check("sha3-256(1000 x 'a') crosses blocks", toHex(sha3_256(long)), toHex(sha3_256(long.subarray(0, 500), long.subarray(500))));

// Sizes the paper and crypto_bench_v3.json report.
check("v3 commitment bytes", L.PRODUCTION.commitmentBytes, 7680);
check("v3 proof bytes", L.PRODUCTION.proofBytes, 8672);

const kase = (label, cs) => toHex(sha3_256(utf8(`zkstego/lattice-zk/kat/v1/${label}/${cs}`)));
const seedOf = (label, cs) => fromHex(kase(label, cs));

function runKat(params, file) {
  const kat = JSON.parse(readFileSync(join(katDir, file), "utf8"));
  check(`${file} parameter_id`, params.parameterIdHex, kat.parameter_id);
  check(`${file} key_sha256`, toHex(L.keyDigest(params)), kat.key_sha256);
  for (const v of kat.vectors) {
    const payload = v.name === "max-payload"
      ? Uint8Array.from({ length: params.maxPayloadBytes }, (_, i) => i % 251)
      : utf8(v.name === "short-payload" ? "zkstego" : "");
    const statement = fromHex(v.statement_hex);
    check(`${file} ${v.name} payload_sha256`, toHex(sha256(payload)), v.payload_sha256);
    const message = L.encodePayload(params, payload);
    check(`${file} ${v.name} payload round trip`, toHex(L.decodePayload(params, message)), toHex(payload));
    const r = L.sampleRandomness(params, seedOf("randomness", v.name));
    const commitment = L.commit(params, message, r);
    const cBytes = L.commitmentToBytes(params, commitment);
    check(`${file} ${v.name} commitment_sha256`, toHex(sha256(cBytes)), v.commitment_sha256);
    const t0 = performance.now();
    const result = L.prove(params, statement, commitment, r, { maskSeed: seedOf("mask", v.name) });
    const t1 = performance.now();
    check(`${file} ${v.name} opening_proof_sha256`, toHex(sha256(result.proof)), v.opening_proof_sha256);
    check(`${file} ${v.name} opening_attempts`, result.attempts, v.opening_attempts);
    const ok = L.verify(params, statement, L.commitmentFromBytes(params, cBytes), result.proof);
    const t2 = performance.now();
    check(`${file} ${v.name} verify`, ok.valid, true);
    const flipped = result.proof.slice();
    flipped[100] ^= 1;
    check(`${file} ${v.name} tampered proof rejected`, L.verify(params, statement, commitment, flipped).valid, false);
    const other = L.verify(params, utf8("another statement"), commitment, result.proof);
    check(`${file} ${v.name} other statement rejected`, other.valid, false);
    console.log(`       prove ${(t1 - t0).toFixed(0)} ms (${result.attempts} attempts), verify ${(t2 - t1).toFixed(0)} ms`);
  }
}

// TOY has no KAT file: round trip only.
{
  const p = L.PARAMS.toy;
  const r = L.sampleRandomness(p);
  const m = L.encodePayload(p, utf8("toy"));
  const c = L.commit(p, m, r);
  const pr = L.prove(p, utf8("s"), c, r);
  check("toy prove + verify", L.verify(p, utf8("s"), c, pr.proof).valid, true);
  check("toy proof length", pr.proof.length, p.proofBytes);
}

runKat(L.PARAMS.v3, "kat_v3.json");
if (process.env.FULL) {
  runKat(L.PARAMS.v1, "kat_v1.json");
  runKat(L.PARAMS.v2, "kat_v2.json");
}

console.log(failures ? `\n${failures} check(s) failed` : "\nall checks passed");
process.exit(failures ? 1 : 0);

# Alternatives to the current design

Date: 2026-10-27, updated 2026-11-20 for the v3 re-run. Scope: what else could fill each layer of VideoLevel (proof
system, plain authentication, provenance, steganographic carrier), and how
each option compares on size, speed, setup, assumptions, post-quantum (PQ)
status and maturity.

This file builds on `docs/LATTICE_BACKEND_SURVEY.md`, which records why no
existing lattice ZK implementation passed the four gates (zero knowledge,
application relation, runs on this host, fits the carrier) in September and
October 2026. That survey is about implementations that could be dropped in.
This file is wider: it compares schemes and designs, including ones that are
not PQ or not ZK, so the paper can say where the chosen design sits.

## How to read the numbers

- **Measured** means measured on this host by this repository
  (`benchmark/results/v3/baselines.json`, `benchmark/results/v3/crypto_bench.json`,
  `benchmark/results/v3/groth16_rerun.json`; host in `ARTIFACT.md` section 2).
- **Reported** means taken from the cited paper or project page. These come
  from different machines, languages and statements, so compare orders of
  magnitude only.
- **Unverified** means recalled or seen only in a secondary source. Check the
  primary source before quoting it in the paper.
- Sizes are in bytes (B) or kilobytes (KB = 1000 B). The carrier budget is in
  kilobits.

## The budget every option must fit

Measured capacity for CIF clips at QP 22 (`benchmark/results/v3/SUMMARY.md`):

| Carrier | Capacity per 100 frames | Bytes per 100 frames |
|---|---|---|
| Magnitude LSB (default) | about 10 to 51 kbit | about 1.25 to 6.4 KB |
| T1 sign | about 470 to 550 kbit | about 59 to 69 KB |

Current payloads: the `bdlop-open-128-v3` registered envelope (ZKLR) is
8 741 B (about 70 kbit) and the in-band envelope (ZKLB) is 16 421 B (about
131 kbit). With magnitude carriers, ZKLR needs roughly 140 to 700 CIF frames;
with T1 carriers it fits in under 20 frames. T1 carriers are detected by the
CNN steganalyser (chapter 17 of the explainer; `SECURITY_REVIEW.md` R14), so
the magnitude budget is the one that matters for covertness.

Rule of thumb used below: **frames needed (magnitude, CIF) is about
payload_kbit / (0.10 to 0.51)**.

## 1. Post-quantum zero-knowledge proof systems

### 1.1 What the system proves today

Knowledge of an opening of a BDLOP commitment (Baum, Damgård, Lyubashevsky,
Oechsner, Peikert, SCN 2018), made non-interactive with Fiat–Shamir with
aborts, where the challenge hash also covers the video statement (canonical
digest, carrier positions, session challenge, registry pins). The relation is
small and fixed. The soundness is relaxed (the extracted opening has a larger
norm and a challenge-difference factor), not exact.

### 1.2 Comparison table

| Scheme | Proof size | Prove / verify | Setup | Assumption | PQ | Maturity | Fits magnitude budget? |
|---|---|---|---|---|---|---|---|
| **This work, BDLOP opening, v3** | 8 672 B proof, 8 741 B ZKLR (measured) | prove median 137 to 144 ms (p95 330 to 380 ms, rejection sampling, 6.5 attempts on average) / verify 18 ms, pure Python (measured, `crypto_bench.json`, `baselines.json`) | transparent (seeded key) | MSIS, MLWE | yes | self-implemented, unaudited | yes, about 140 to 700 frames |
| LNP22 framework (Lyubashevsky, Nguyen, Plançon, CRYPTO 2022) | "a few dozen KB" for exact-norm statements (reported) | not compared | transparent | MSIS, MLWE | yes | paper; C code in LaZer; Go port failed soundness probe (survey) | marginal, roughly 300 to 4 000 frames at 20 to 50 KB |
| LNS21 (PKC 2021) | under about 50 KB, then about 30% smaller (reported) | not compared | transparent | MSIS, MLWE | yes | paper | marginal |
| LaBRADOR (Beullens, Seiler, CRYPTO 2023) | 47 to 58 KB for 2^10 to 2^20 R1CS constraints (reported) | not compared | transparent | MSIS | yes | C code needs AVX-512; size results without ZK masking (survey) | marginal, about 750 to 4 600 frames; T1 fits in about 90 frames |
| Greyhound (Nguyen, Seiler, CRYPTO 2024) | about 53 KB (ePrint) to 93 KB for degree 2^30 (reported) | verifier O(sqrt N) | transparent | MSIS | yes | paper and code; polynomial commitment, ZK needs extra work | marginal; T1 fits |
| Hachi (ePrint 2026/156) | size not confirmed in the primary source; claims a 12.5 times faster verifier than Greyhound (reported) | see left | transparent | lattice | yes | new paper | marginal; T1 fits |
| SLAP (Albrecht et al., EUROCRYPT 2024) | polylog PCS from MSIS (reported) | not compared | transparent | MSIS | yes | paper | not compared |
| LatticeFold (Boneh, Chen, ePrint 2024/257) | folding scheme, not a standalone proof | n/a | transparent | MSIS | yes | proof-of-concept code, not ZK (survey) | n/a |
| LaZer library (Lyubashevsky, Seiler, Steuer, CCS 2024) | depends on backend (LNP22 or LaBRADOR) | fast C | transparent | lattice | yes | maintained C library with Python interface; needs AVX-512 | as backend |
| ISW21 lattice zkSNARK (recorded earlier design) | 21 331 B proof, 23 907 B envelope, 2.4 MB vk (measured) | 328 ms / 0.6 ms; setup 9 s (measured) | trusted, designated verifier | knowledge-based linear-only LWE, broken by quantum oblivious sampling (ePrint 2024/030) | no longer | research code | about 375 to 1 900 frames |
| STARKs (Ben-Sasson et al., ePrint 2018/046) | about 45 to 110 KB (reported; Stwo example 107 KB) | fast prover, polylog verify | transparent | hash functions (ROM) | yes, plausibly | production (StarkWare, others) | no for short clips; T1 fits in about 160 to 190 frames |
| Ligero (CCS 2017) | 35 to 44 KB for a SHA-256 preimage (reported) | sqrt-size | transparent | hash functions | yes, plausibly | libraries exist | marginal |
| Aurora (EUROCRYPT 2019) | about 100 KB base (reported) | polylog | transparent | hash functions | yes, plausibly | libiop | no for short clips |
| Brakedown (CRYPTO 2023) | larger than Ligero; linear-time prover (reported) | linear prover | transparent | hash functions, codes | yes, plausibly | research code | no |
| Picnic3 (MPC-in-the-head signature) | about 13 KB signature (reported) | ms range | transparent | hash and block cipher | yes | NIST round 3 alternate, not standardised | yes, about 200 to 1 000 frames |
| Limbo (CCS 2021) | 19 KB for AES; 23 to 43 KB for SHA-256 preimage (reported) | ms range | transparent | hash functions | yes | research code | marginal |
| FAEST (VOLE-in-the-head signature) | about 4 to 6 KB signature (reported) | ms range | transparent | AES and hash | yes | NIST additional-signatures round 3 (announced 2026-05-14) | yes |

### 1.3 Lattice hardness next to the NIST standards

The question "how strong is the LWE part" is answered by putting the v3 estimates next to the
published core-SVP figures of the standardised lattice schemes. Bits are log2 of the best attack
cost; "quantum" uses the quantum sieving exponent (0.265 b instead of 0.292 b).

| Scheme | Problem | Classical bits | Quantum bits | NIST category | Source |
|---|---|---|---|---|---|
| ML-KEM-512 (Kyber512) | M-LWE | 118 | 107 | 1 | NIST IR 8413, Table 10 |
| ML-DSA-44 (Dilithium2) | M-LWE / M-SIS | 123 | 112 | 2 | Dilithium round-3 spec, Table 1 |
| **This work v3, hiding, dual-hybrid (lattice-estimator)** | M-LWE | **164.9** | **150.3** | between 2 and 3 | `research/bdlop_params/lattice_estimator_crosscheck_v3.json` |
| **This work v3, hiding, primal (core-SVP)** | M-LWE | **169** | **153** | between 2 and 3 | `research/bdlop_params/bdlop_open_128_v3.estimate.json` |
| **This work v3, binding (core-SVP)** | M-SIS | **172** | **156** | between 2 and 3 | same |
| ML-DSA-65 (Dilithium3) | M-LWE / M-SIS | 182 | 165 | 3 | Dilithium round-3 spec, Table 1 |
| ML-KEM-768 (Kyber768) | M-LWE | 183 | 166 | 3 | NIST IR 8413, Table 10 |
| ML-DSA-87 (Dilithium5) | M-LWE / M-SIS | 252 | 229 | 5 | Dilithium round-3 spec, Table 1 |

Reading it:

- The problems are the same as in ML-KEM and ML-DSA (Module-LWE for hiding, Module-SIS for
  binding), and so is the cost model. The weakest v3 figure, 150 quantum bits, is above ML-KEM-512
  and ML-DSA-44 (107 and 112) and below ML-KEM-768 and ML-DSA-65 (166 and 165).
- The claimed level is the lowest of the three, from an independent tool (lattice-estimator,
  dual-hybrid attack), not the more favourable primal figure.
- The categories are a comparison only. NIST categories are defined by the cost of breaking AES
  or SHA, and this parameter set was not submitted to or reviewed by NIST.
- v1 (123 to 127 quantum bits after the dual-hybrid attack) was retired for this reason; v1 and
  v2 stay in `params.py` only so old stego videos still verify.

### 1.4 Reading the comparison table

- **No general-purpose lattice SNARK is smaller than the BDLOP opening proof
  for this relation.** LaBRADOR, Greyhound, Hachi and STARKs all land at 45 to
  110 KB because they prove arbitrary circuits. Our relation is one linear
  commitment opening, which a sigma-style proof covers in under 9 KB.
- **Exact-norm lattice proofs (LNP22, LNS21) cost 2 to 6 times more.** They
  would remove the relaxed-soundness caveat (`SECURITY_REVIEW.md` R14) and
  allow exact range and binary statements on the payload. The repo's own
  `binary_proof.py` and `payload_range_proof.py` approximate this today.
- **MPC-in-the-head and VOLE-in-the-head schemes (Picnic, Limbo, FAEST) are
  competitive in size** but they prove knowledge of a block-cipher or hash
  preimage, not a lattice commitment opening. Using them means changing the
  credential from "BDLOP opening" to "AES key behind a public ciphertext" or
  "preimage of a hash". That is a valid design. It loses the commitment's
  homomorphism, which the equality and linkage proofs rely on.
- **General SNARKs only pay off for richer statements.** If the proof must
  also show that the canonical video digest was computed correctly, or that a
  pixel-level edit was allowed (as in VerITAS, zk-Cinema, ZK-JPEG below), the
  statement becomes a large circuit. Then LaBRADOR, Greyhound or a STARK is
  the right tool, and the carrier must be T1 or the clip must be long.

## 2. Classical (not PQ) baselines

| Scheme | Proof / signature size | Prove / verify | Setup | Assumption | Notes |
|---|---|---|---|---|---|
| Groth16 BN254 (prior StegoZKP project, re-run on the v3 host) | 129 B proof (measured) | prove median 767 ms (p95 797 ms, about 4.5 cores busy) / verify 393 ms, snarkjs 0.7.6 on CPU, wall time including Node start-up (measured, `groth16_rerun.json`) | trusted, per circuit | pairings, knowledge of exponent; about 100 to 110 classical bits after exTNFS | smallest; broken by Shor |
| PLONK (ePrint 2019/953), same circuit re-run | 2 254 B proof JSON (measured; about 0.5 to 1 KB compact, reported) | prove median 6.93 s / verify 395 ms, snarkjs on CPU (measured, `groth16_rerun.json`) | universal trusted setup | pairings | broken by Shor |
| Bulletproofs (ePrint 2017/1066) | about 672 B for a 64-bit range proof (reported) | linear verify | transparent | discrete log | broken by Shor |

Groth16 fits in a handful of frames and is about 60 times smaller than the v3
envelope. The lattice design pays that size to survive a quantum adversary.
The re-run uses the earlier project's own circuit and snarkjs on the same host
as the v3 sweep. snarkjs uses the CPU only (the host's GPU stays idle), so the
times are an upper bound for Groth16; GPU or native provers are faster.

## 3. Plain post-quantum signatures (no zero knowledge)

| Scheme | Signature | Public key | Sign / verify | Status |
|---|---|---|---|---|
| ML-DSA-44 (FIPS 204) | 2 420 B | 1 312 B | 5.7 ms / 0.10 ms median (measured, `baselines.json`) | NIST standard |
| ML-DSA-65 (FIPS 204) | 3 309 B | 1 952 B | 7.8 ms / 0.16 ms median (measured, `baselines.json`) | NIST standard; already used for the registry |
| Falcon-512 (FN-DSA, draft FIPS 206) | about 666 B | 897 B | fast (reported) | standard in progress; floating-point signing is hard to make constant time |
| SLH-DSA-128s (FIPS 205) | 7 856 B | 32 B | slow signing (reported) | NIST standard; hash-only assumption |

**This is the baseline the ZK design must beat, and the paper should say so.**
In registered mode the verifier already learns which credential signed
(`SECURITY_REVIEW.md` R12). A holder could instead sign the same statement
(video digest, positions hash, session challenge, registry pins) with an
ML-DSA-65 key listed in the registry. That gives:

- about 3.3 KB in the carrier instead of 8.7 KB (2.6 times smaller), so
  roughly 55 to 270 CIF frames with magnitude carriers;
- about 0.16 ms verify instead of about 18 ms (about 110 times faster);
- a standardised, audited primitive instead of self-implemented code.

What the ZK design adds over a plain signature:

1. **Hidden payload.** The BDLOP commitment hides the committed message. A
   signature over a message reveals or fixes it in the clear.
2. **Composable statements.** The commitment supports the equality, linkage,
   binary and range proofs in `src/lattice_zk/`. A signature cannot prove
   properties of a hidden value.
3. **A path to unlinkability.** With a future anonymous-credential layer
   (for example lattice group signatures built on LNP22), the verifier could
   check membership without learning which credential. A plain signature can
   never give that.

If none of these is needed for a deployment, the plain ML-DSA signature is
the simpler and smaller choice. Today only item 1 is used in the end-to-end
flow, so the paper's motivation should lean on it and on items 2 and 3 as
future work.

## 4. Provenance and authenticity alternatives

| Approach | What it carries | Survives metadata stripping | Survives transcoding | PQ | Notes |
|---|---|---|---|---|---|
| **This work (stego proof)** | full ZK proof, about 70 to 131 kbit | yes | no (fragile by design); `src/robust/` is a separate semi-fragile mode | yes | verify from the video alone |
| C2PA content credentials, spec 2.3 (2026-01-05; 2026 guidance cites 2.4) | signed manifest in a metadata box; hard bindings (hashes) and soft bindings (watermarks, fingerprints) | no, unless a soft binding points back to a stored manifest | hard binding no; soft binding partly | not yet: no ML-DSA algorithm in the C2PA specification; the building blocks exist (RFC 9964 ML-DSA for JOSE/COSE, RFC 10073 composite ML-DSA, RFC 9882 ML-DSA in CMS) | industry standard, wide tooling |
| Neural video watermark: Video Seal (Meta, arXiv 2412.09492) | 256 bits in v1.0 (96 in the first release); related image models carry 100 bits (TrustMark) to 256 bits (MBRS) | yes | yes, designed for it | n/a (no crypto) | cannot carry a proof; can carry an id or a key |
| Pixel Seal (arXiv 2512.16874) | short bit string | yes | yes | n/a | same limit |
| Perceptual hashing: PDQ (256-bit image), TMK+PDQF (about 256 KB per video), vPDQ | nothing embedded; a lookup key into a database | yes | yes, approximately | n/a | needs a server-side database; similarity, not proof |
| ZK provenance for edits: VerITAS (ePrint 2024/1066), zk-Cinema (ePrint 2026/1598), ZK-JPEG (ePrint 2026/2039, SCN 2026) | a SNARK that an edited image or video came from a signed original by allowed edits | depends on transport, usually metadata | proves allowed edits, including some re-encodes | mostly no (pairing or KZG based) | proves much richer statements; proofs not carried inside the pixels |

How these relate:

- **C2PA is complementary.** It is the deployed standard, but its manifest
  lives in metadata and is lost when a platform strips it. VideoLevel's
  in-pixel proof is one way to keep a binding through stripping. A C2PA soft
  binding could point to the VideoLevel registry entry.
- **Robust watermarks cannot replace the proof.** They carry 100 to 256 bits,
  about 270 to 700 times less than the v3 envelope. A hybrid is possible: a robust
  watermark carries a registry pointer and the fragile stego proof carries
  the ZK evidence. That is close to what `src/robust/` already explores.
- **ZK provenance papers solve a different problem.** VerITAS, zk-Cinema and
  ZK-JPEG prove that a transformation from a signed original was allowed. They
  do not hide the proof inside the media. No prior work combining a ZK proof
  with steganographic carriage was found in this search; state that as "to
  our knowledge" only.

## 5. Steganography alternatives

| Carrier or coder | Typical capacity | Detectability | Notes |
|---|---|---|---|
| **Magnitude LSB of CAVLC coefficients (current default)** | 10 to 51 kbit per 100 CIF frames (measured) | not detected by the CNN at real strength (measured) | low capacity |
| **T1 sign carriers (current option)** | 470 to 550 kbit per 100 CIF frames (measured) | clearly detected by the CNN (measured) | high capacity, poor covertness |
| Motion vectors | grows with inter frames; needs P/B frames | known MV steganalysis features | conflicts with the current `all-intra` default; `idr-carriers-inter-raw-v1` keeps carriers in IDR frames |
| Intra prediction modes with STC (IJDCF 2021) | moderate | IPM steganalysis exceeds 90% detection above 25% embedding rate (reported) | works in all-intra video |
| Entropy-coding domain (CAVLC or CABAC codeword substitution) | low to moderate | depends on carrier | repo has CABAC parsing (`src/bitstream/cabac/`) |
| Syndrome-trellis codes (Filler, Judas, Fridrich, IEEE TIFS 2011) | coder, not carrier | lowers distortion for the same payload | already in the repo as `--carrier adaptive` (`src/core/adaptive_carriers.py`); measured 0.27 to 0.39 changes per bit against 0.50 for direct embedding, and 0.9 to 2.4 dB higher PSNR on modified frames |

Takeaways:

- **STC is already implemented and measured.** The `adaptive` carrier
  (`src/core/adaptive_carriers.py`) writes the payload as an STC syndrome over
  the stable magnitude carriers. On three CIF clips it cut changes per bit
  from about 0.50 to 0.27 to 0.39, raised PSNR on modified frames by 0.9 to
  2.4 dB, and moved the worst learned-steganalysis error rate towards 0.5
  (paired split: 0.323 direct, 0.388 STC uniform, from the earlier v1 run; re-run under v3 in
  `benchmark/results/v3/adaptive_e2e.json` and `adaptive_sim.json`).
  It improves covertness, not capacity. The open question is whether to make
  it the default carrier.
- **More carriers, not more bits per carrier, is what the payload needs.**
  Combining magnitude LSB with a second low-detectability domain (for
  example intra modes at a low rate) could shorten the clip length needed for
  ZKLR. Each added domain needs its own steganalysis check.
- **HEVC and AV1** offer more coefficient positions per frame at the same
  quality, but need new bitstream parsers and patchers. Out of scope for the
  current code.

Survey reference: the 2017 Multimedia Tools and Applications taxonomy of
video steganography covers MV, IPM, coefficient and entropy-coding carriers.

## 6. Recommendation

1. **Keep the BDLOP opening proof as the core.** For the relation the system
   proves, nothing PQ found here is smaller, and the general lattice SNARKs
   are 5 to 10 times larger.
2. **Add the plain ML-DSA-65 signature as an explicit baseline in the
   paper.** Report its size (3.3 KB) and verify time (0.5 ms) next to the
   v3 envelope, and state which property (hidden payload, composability,
   future unlinkability) justifies the extra 5.4 KB.
3. **Treat LNP22 through LaZer as the upgrade path** when an AVX-512 Linux
   host is available. It gives exact soundness and native range and binary
   proofs at a few dozen KB, which fits T1 carriers or long magnitude clips.
4. **Consider making the STC (`adaptive`) carrier the default** before
   trying new carrier domains; it is already measured to be less detectable.
5. **Position VideoLevel next to C2PA, not against it.** Describe VideoLevel as an
   in-pixel binding that survives metadata stripping, and that a C2PA soft
   binding could reference.
6. Done 2026-11-20: the end-to-end table was re-run with v3 (`SECURITY_REVIEW.md` R5), so
   every comparison above uses the production parameter set (`benchmark/results/v3/`).

## Sources

Lattice ZK:

- Baum et al., BDLOP commitments, SCN 2018: <https://eprint.iacr.org/2016/997>
- Lyubashevsky, Nguyen, Plançon, LNP22, CRYPTO 2022: <https://eprint.iacr.org/2022/284>
- Lyubashevsky, Nguyen, Seiler, LNS21, PKC 2021: <https://eprint.iacr.org/2020/1448>
- Beullens, Seiler, LaBRADOR, CRYPTO 2023: <https://eprint.iacr.org/2022/1341>
- Nguyen, Seiler, Greyhound, CRYPTO 2024: <https://eprint.iacr.org/2024/1293>
- Hachi: <https://eprint.iacr.org/2026/156>
- Albrecht, Fenzi, Lapiha, Nguyen, SLAP, EUROCRYPT 2024: <https://eprint.iacr.org/2023/1469>
- Boneh, Chen, LatticeFold: <https://eprint.iacr.org/2024/257>
- Lyubashevsky, Seiler, Steuer, LaZer, CCS 2024: <https://eprint.iacr.org/2024/1846>
- Quantum oblivious sampling attack on linear-only assumptions: <https://eprint.iacr.org/2024/030>

Hash-based and MPC-in-the-head:

- Ben-Sasson et al., STARKs: <https://eprint.iacr.org/2018/046>
- Stwo prover: <https://github.com/starkware-libs/stwo>
- Ligero: <https://eprint.iacr.org/2022/1608>
- Aurora: <https://eprint.iacr.org/2018/828>
- Brakedown: <https://eprint.iacr.org/2021/1043>
- Limbo, CCS 2021: <https://eprint.iacr.org/2021/215>
- Picnic: <https://microsoft.github.io/Picnic/>
- FAEST: <https://faest.info/>

Classical:

- Groth16: <https://eprint.iacr.org/2016/260>
- PLONK: <https://eprint.iacr.org/2019/953>
- Bulletproofs: <https://eprint.iacr.org/2017/1066>

Signatures and standards:

- FIPS 204 (ML-DSA): <https://csrc.nist.gov/pubs/fips/204/final>
- FIPS 205 (SLH-DSA): <https://csrc.nist.gov/pubs/fips/205/final>
- Falcon: <https://falcon-sign.info/>
- RFC 9882, ML-DSA in CMS: <https://www.rfc-editor.org/rfc/rfc9882>
- RFC 9964, ML-DSA for JOSE and COSE: <https://www.rfc-editor.org/rfc/rfc9964>
- RFC 10073, composite ML-DSA: <https://www.rfc-editor.org/rfc/rfc10073>
- NIST IR 8413, round-3 report (Kyber core-SVP figures): <https://doi.org/10.6028/NIST.IR.8413>
- lattice-estimator: <https://github.com/malb/lattice-estimator>

Provenance and watermarking:

- C2PA specifications (2.3, 2026-01-05): <https://c2pa.org/specifications/>
- Video Seal: <https://arxiv.org/abs/2412.09492>
- Pixel Seal: <https://arxiv.org/abs/2512.16874>
- TrustMark: <https://arxiv.org/abs/2311.18297>
- MBRS: <https://arxiv.org/abs/2108.08211>
- PDQ, TMK+PDQF, vPDQ (Meta ThreatExchange): <https://github.com/facebook/ThreatExchange>
- VerITAS: <https://eprint.iacr.org/2024/1066>
- zk-Cinema: <https://eprint.iacr.org/2026/1598>
- ZK-JPEG: <https://eprint.iacr.org/2026/2039>

Steganography:

- Filler, Judas, Fridrich, "Minimizing additive distortion in steganography
  using syndrome-trellis codes", IEEE TIFS 6(3), 2011:
  <https://doi.org/10.1109/TIFS.2011.2134094>
- Intra-prediction-mode steganography with STC, IJDCF 2021 (cited by title;
  look up the exact entry before quoting).
- Video steganography taxonomy, Multimedia Tools and Applications, 2017 (cited
  by venue; look up the exact entry before quoting).

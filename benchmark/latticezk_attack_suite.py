"""Adversarial verification suite under the production parameter set.

Embeds one registered proof (``BDLOP_OPEN_128``, T1 sign carriers) into the
checked-in 30-frame CIF fixture with the real H.264 transport, then runs
attacks that a verifier must reject.  Each attack works only on the stego
file or on the verifier's inputs, as a real attacker would.  Video changes
must give ``valid=False``; verifier-side forgeries (a registry signed by
another key, a parameter set below production strength) must raise
``ValueError`` before any video is read.

    python -m benchmark.latticezk_attack_suite --output benchmark/results/v3/attack_suite.json

Stateless checks use ``expected_session`` with ``allow_replay=True`` so the
one honest session is not consumed by the tamper checks; the replay and
unissued-session checks use the real SQLite session store.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import random
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable

from src.core.analysis_cache import clear_video_analysis_cache
from src.lattice_zk import bdlop, codec
from src.lattice_zk import video_pipeline as pipeline
from src.lattice_zk.params import BDLOP_OPEN_128, TOY
from src.registry.lattice_pq import LatticeSigner
from src.registry.zkp_registry import SignedZkpRelationRegistry
from src.registry.zkp_sessions import SessionChallengeStore
from src.transport import blind_sync_streaming as transport
from src.transport import gop_policy
from src.transport.blind_sync import BlindOperatingContract

ROOT = Path(__file__).resolve().parents[1]
FIXTURE_A = ROOT / "data" / "external" / "trust_corpus" / "mdn_friday_cif_q22_g1_30f.h264"
FIXTURE_B = ROOT / "data" / "external" / "trust_corpus" / "mdn_flower_cif_q22_g1_30f.h264"
T1_CONTRACT = BlindOperatingContract(
    version="t1-sign-video-only-v2", signbit_only=True, require_bitstream_patchable=True,
    patchability_headroom=64, max_modifications_per_block=1, stable_carriers_only=True,
)
FRAMES_PER_SEGMENT = 10
CHUNK_BYTES = 3_000
RANDOM_FLIPS = 24


def _profile() -> pipeline.CarrierProfile:
    return pipeline.CarrierProfile(
        T1_CONTRACT, frames_per_segment=FRAMES_PER_SEGMENT, chunk_bytes=CHUNK_BYTES,
        registered=True,
    )


def _issuer(params, profile, commitment, signer_id: str):
    public, private = LatticeSigner.generate_keypair()
    registry = SignedZkpRelationRegistry.create(
        epoch=1, relations=[pipeline.relation_descriptor(params, profile, commitment)]
    ).sign(private, signer_id=signer_id)
    return public, registry


def _credential(params) -> pipeline.Credential:
    randomness = bdlop.sample_randomness(params)
    message = codec.encode_payload(params, b"attack-suite device credential")
    return pipeline.Credential(bdlop.commit(params, message, randomness), randomness)


def _reencode(source: Path, target: Path, qp: int = 22) -> None:
    subprocess.run(
        ["ffmpeg", "-hide_banner", "-nostdin", "-loglevel", "error", "-y",
         "-protocol_whitelist", "file", "-f", "h264", "-i", str(source),
         "-c:v", "libx264", "-profile:v", "baseline", "-g", "1", "-bf", "0",
         "-qp", str(qp), "-threads", "1", "-f", "h264", str(target)],
        check=True,
    )


def _access_units(data: bytes) -> list[tuple[int, int]]:
    """Byte spans [start, end) of IDR slice NAL units, in stream order."""
    return [s for s in gop_policy.nal_unit_spans(data) if data[s[0]] & 0x1F == gop_policy.NAL_SLICE_IDR]


def run(output: Path, seed: int) -> dict[str, Any]:
    params, profile = BDLOP_OPEN_128, _profile()
    rng = random.Random(seed)
    credential = _credential(params)
    issuer_public, registry = _issuer(params, profile, credential.commitment, "attack-suite-issuer")
    pins = pipeline.pins_from_registry(
        registry, issuer_public, params, profile, minimum_epoch=1, credential=credential.commitment,
    )
    sync_key = os.urandom(32)
    results: list[dict[str, Any]] = []

    def record(name: str, group: str, expected: str, outcome: str, detail: str, seconds: float):
        passed = outcome == expected
        results.append({"attack": name, "group": group, "expected": expected, "outcome": outcome,
                        "passed": passed, "detail": detail[:300], "seconds": round(seconds, 2)})
        print(f"[{'PASS' if passed else 'FAIL'}] {name}: {outcome} ({detail[:120]})", flush=True)

    with tempfile.TemporaryDirectory(prefix="latticezk-attack-") as work_dir:
        work = Path(work_dir)
        store = SessionChallengeStore(work / "sessions.sqlite3", ttl_seconds=3600)
        grant = store.issue(context_binding=pipeline.session_binding(params, pins))
        stego = work / "stego_a.h264"
        started = time.perf_counter()
        embedded = pipeline.embed_video_proof(
            FIXTURE_A, stego, None, params=params, pins=pins, profile=profile,
            session_challenge=grant.challenge, sync_key=sync_key, credential=credential,
        )
        embed_seconds = time.perf_counter() - started
        clear_video_analysis_cache()
        stego_bytes = stego.read_bytes()

        def verify(path: Path, *, key: bytes = sync_key, session: bytes = grant.challenge,
                   verifier_pins=pins, commitment=credential.commitment) -> pipeline.VerifyResult:
            try:
                return pipeline.verify_video_proof(
                    path, params=params, pins=verifier_pins, profile=profile, sync_key=key,
                    expected_session=session, allow_replay=True, credential=commitment,
                )
            finally:
                clear_video_analysis_cache()

        def video_attack(name: str, group: str, make: Callable[[Path], Path | None], **kwargs):
            started = time.perf_counter()
            target = work / f"{name}.h264"
            path = make(target) or target
            result = verify(path, **kwargs)
            outcome = "accepted" if result.valid else "rejected"
            record(name, group, "rejected", outcome, result.reason, time.perf_counter() - started)

        def write(data: bytes) -> Callable[[Path], None]:
            def make(target: Path) -> None:
                target.write_bytes(data)
            return make

        # 0. Honest stateless check (control): the untouched stego verifies.
        started = time.perf_counter()
        honest = verify(stego)
        record("honest_stateless", "control", "accepted", "accepted" if honest.valid else "rejected",
               honest.reason, time.perf_counter() - started)

        # 1. Session handling through the real one-use store.
        started = time.perf_counter()
        first = pipeline.verify_video_proof(
            stego, params=params, pins=pins, profile=profile, sync_key=sync_key,
            session_store=store, credential=credential.commitment,
        )
        clear_video_analysis_cache()
        record("honest_session_store", "control", "accepted", "accepted" if first.valid else "rejected",
               first.reason, time.perf_counter() - started)
        started = time.perf_counter()
        replay = pipeline.verify_video_proof(
            stego, params=params, pins=pins, profile=profile, sync_key=sync_key,
            session_store=store, credential=credential.commitment,
        )
        clear_video_analysis_cache()
        record("replay_same_session", "session", "rejected", "accepted" if replay.valid else "rejected",
               replay.reason, time.perf_counter() - started)
        other_store = SessionChallengeStore(work / "other.sqlite3", ttl_seconds=3600)
        other_store.issue(context_binding=pipeline.session_binding(params, pins))
        started = time.perf_counter()
        unissued = pipeline.verify_video_proof(
            stego, params=params, pins=pins, profile=profile, sync_key=sync_key,
            session_store=other_store, credential=credential.commitment,
        )
        clear_video_analysis_cache()
        record("session_never_issued_by_this_verifier", "session", "rejected",
               "accepted" if unissued.valid else "rejected", unissued.reason,
               time.perf_counter() - started)
        started = time.perf_counter()
        wrong = verify(stego, session=os.urandom(len(grant.challenge)))
        record("different_expected_challenge", "session", "rejected",
               "accepted" if wrong.valid else "rejected", wrong.reason, time.perf_counter() - started)

        # 2. Verifier keys and pins.
        started = time.perf_counter()
        other_key = verify(stego, key=os.urandom(32))
        record("wrong_sync_key", "keys", "rejected", "accepted" if other_key.valid else "rejected",
               other_key.reason, time.perf_counter() - started)
        attacker_public, attacker_registry = _issuer(params, profile, credential.commitment, "attacker")
        started = time.perf_counter()
        try:
            pipeline.pins_from_registry(
                attacker_registry, issuer_public, params, profile, minimum_epoch=1,
                credential=credential.commitment,
            )
            outcome, detail = "accepted", "attacker-signed registry resolved under the issuer key"
        except ValueError as error:
            outcome, detail = "ValueError", str(error)
        record("registry_signed_by_attacker_key", "keys", "ValueError", outcome, detail,
               time.perf_counter() - started)
        started = time.perf_counter()
        try:
            pipeline.verify_video_proof(
                stego, params=TOY, pins=pins, profile=profile, sync_key=sync_key,
                expected_session=grant.challenge, allow_replay=True, credential=credential.commitment,
            )
            outcome, detail = "accepted", "TOY parameters accepted without opt-in"
        except ValueError as error:
            outcome, detail = "ValueError", str(error)
        record("downgrade_to_toy_parameters", "keys", "ValueError", outcome, detail,
               time.perf_counter() - started)

        # 3. Credential theft: an unregistered holder proves its own key with
        # pins it built itself; the verifier uses the issuer's pins.
        thief = _credential(params)
        thief_public, thief_registry = _issuer(params, profile, thief.commitment, "thief")
        thief_pins = pipeline.pins_from_registry(
            thief_registry, thief_public, params, profile, minimum_epoch=1, credential=thief.commitment,
        )
        forged = work / "forged_thief.h264"
        pipeline.embed_video_proof(
            FIXTURE_A, forged, None, params=params, pins=thief_pins, profile=profile,
            session_challenge=grant.challenge, sync_key=sync_key, credential=thief,
        )
        clear_video_analysis_cache()
        video_attack("unregistered_holder_own_proof", "credential", lambda _t: forged)
        started = time.perf_counter()
        try:
            pipeline.embed_video_proof(
                FIXTURE_A, work / "no_opening.h264", None, params=params, pins=pins, profile=profile,
                session_challenge=grant.challenge, sync_key=sync_key,
                credential=pipeline.Credential(credential.commitment, thief.randomness),
            )
            outcome, detail = "embedded", "proof created without the opening"
        except ValueError as error:
            outcome, detail = "ValueError", str(error)
        clear_video_analysis_cache()
        record("registered_key_without_its_opening", "credential", "ValueError", outcome, detail,
               time.perf_counter() - started)

        # 4. Envelope transplant: move A's envelope bytes onto video B.
        extracted = transport.extract_chunked_video_payload(stego, sync_key, T1_CONTRACT, **profile.options())
        clear_video_analysis_cache()
        transplanted = work / "transplant_b.h264"
        transport.embed_chunked_video_payload(
            FIXTURE_B, transplanted, extracted.payload, sync_key, T1_CONTRACT,
            chunk_size=CHUNK_BYTES, **profile.options(),
        )
        clear_video_analysis_cache()
        video_attack("envelope_moved_to_other_video", "binding", lambda _t: transplanted)
        video_attack("cover_without_envelope", "binding", lambda _t: FIXTURE_A)

        # 5. Video edits.
        units = _access_units(stego_bytes)
        video_attack("reencode_same_qp", "edit", lambda t: _reencode(stego, t))
        video_attack("truncate_last_5_percent", "edit", write(stego_bytes[: len(stego_bytes) * 95 // 100]))
        last_start, last_end = units[-1]
        video_attack("drop_last_frame", "edit", write(stego_bytes[: last_start - 4] + stego_bytes[last_end:]))
        first_start, first_end = units[0]
        video_attack("drop_first_frame", "edit",
                     write(stego_bytes[: first_start - 4] + stego_bytes[first_end:]))
        mid_start, mid_end = units[len(units) // 2]
        frame = stego_bytes[mid_start - 4: mid_end]
        video_attack("duplicate_middle_frame", "edit", write(stego_bytes[:mid_end] + frame + stego_bytes[mid_end:]))
        other = FIXTURE_B.read_bytes()
        b_start, b_end = _access_units(other)[-1]
        video_attack("append_frame_from_other_video", "edit", write(stego_bytes + other[b_start - 4: b_end]))

        # 6. Single-bit flips anywhere in the file.
        flips = sorted(rng.sample(range(len(stego_bytes)), RANDOM_FLIPS))
        flips += [units[0][0] + 8, len(stego_bytes) - 1, len(stego_bytes) // 2]
        for position in flips:
            data = bytearray(stego_bytes)
            data[position] ^= 1 << rng.randrange(8)
            video_attack(f"bit_flip_at_byte_{position}", "bit-flip", write(bytes(data)))

    flips_total = sum(1 for item in results if item["group"] == "bit-flip")
    summary = {
        "attacks": len(results),
        "passed": sum(item["passed"] for item in results),
        "failed": [item["attack"] for item in results if not item["passed"]],
        "bit_flips_rejected": f"{sum(item['passed'] for item in results if item['group'] == 'bit-flip')}/{flips_total}",
    }
    report = {
        "parameter_set": params.name,
        "parameter_id": params.parameter_id.hex(),
        "fixture": str(FIXTURE_A.relative_to(ROOT)).replace("\\", "/"),
        "fixture_sha256": hashlib.sha256(FIXTURE_A.read_bytes()).hexdigest(),
        "transplant_target": str(FIXTURE_B.relative_to(ROOT)).replace("\\", "/"),
        "carrier": "t1", "frames_per_segment": FRAMES_PER_SEGMENT, "chunk_bytes": CHUNK_BYTES,
        "codec_policy": profile.codec_policy,
        "envelope_bytes": embedded.envelope_bytes, "carriers_used": embedded.carriers_used,
        "embed_seconds": round(embed_seconds, 2), "seed": seed,
        "python": sys.version.split()[0], "platform": platform.platform(),
        "summary": summary, "results": results,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--seed", type=int, default=20261119)
    arguments = parser.parse_args()
    report = run(arguments.output, arguments.seed)
    summary = report["summary"]
    print(f"{summary['passed']}/{summary['attacks']} attacks handled as expected; failed: {summary['failed']}")
    return 0 if not summary["failed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

"""Resource limits on the video tools and a fuzz of the full verifier (R3).

* :mod:`src.core.video_tools`: limit parsing, timeout kill, memory cap,
  bounded stderr, missing tool;
* the default transport: input options, size, frame and resolution caps,
  a playlist disguised as ``.h264`` is not followed;
* :func:`verify_video_proof` on a real TOY stego clip: limits yield
  ``valid=False``, a malformed limit setting raises ``ValueError``, and
  mutated copies of the stego never verify and never raise.

``ZKSTEGO_FUZZ_CASES`` sets the number of mutated clips (default 4; each case is a full verify, about 9 s on CIF).
"""

from __future__ import annotations

import os
import random
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from src.core import video_tools
from src.core.analysis_cache import clear_video_analysis_cache
from src.lattice_zk import bdlop, codec
from src.lattice_zk import video_pipeline as pipeline
from src.lattice_zk.params import TOY
from src.registry.lattice_pq import LatticeSigner
from src.registry.zkp_registry import SignedZkpRelationRegistry
from src.transport import blind_sync_streaming as transport
from src.transport.blind_sync import BlindOperatingContract

LIMIT_VARIABLES = (
    "ZKSTEGO_VIDEO_TOOL_TIMEOUT_SECONDS",
    "ZKSTEGO_VIDEO_TOOL_MAX_MEMORY_BYTES",
    "ZKSTEGO_VIDEO_MAX_INPUT_BYTES",
    "ZKSTEGO_VIDEO_MAX_FRAMES",
    "ZKSTEGO_VIDEO_MAX_FRAME_PIXELS",
)
CONTRACT = BlindOperatingContract(
    version="stable-carriers-video-only-v1", require_bitstream_patchable=True,
    patchability_headroom=64, max_modifications_per_block=1, stable_carriers_only=True,
)
KEY = bytes(range(32))
SESSION = bytes(range(32, 64))
FUZZ_CASES = int(os.environ.get("ZKSTEGO_FUZZ_CASES", "4"))

needs_ffmpeg = pytest.mark.skipif(
    shutil.which("ffmpeg") is None or shutil.which("ffprobe") is None,
    reason="ffmpeg and ffprobe are required",
)


@pytest.fixture(autouse=True)
def default_limits(monkeypatch):
    for name in LIMIT_VARIABLES:
        monkeypatch.delenv(name, raising=False)


def _python(code: str) -> list[str]:
    return [sys.executable, "-I", "-c", code]


# --------------------------------------------------------------------------- #
# src.core.video_tools
def test_limits_have_defaults_and_reject_malformed_settings(monkeypatch) -> None:
    assert video_tools.current_limits() == video_tools.VideoToolLimits()
    monkeypatch.setenv("ZKSTEGO_VIDEO_TOOL_MAX_MEMORY_BYTES", "0")
    assert video_tools.current_limits().max_memory_bytes == 0
    for name, value in (
        ("ZKSTEGO_VIDEO_MAX_FRAMES", "0"),
        ("ZKSTEGO_VIDEO_MAX_FRAMES", "-1"),
        ("ZKSTEGO_VIDEO_TOOL_TIMEOUT_SECONDS", "ten"),
        ("ZKSTEGO_VIDEO_MAX_INPUT_BYTES", "1e9"),
    ):
        monkeypatch.setenv(name, value)
        with pytest.raises(ValueError, match=name):
            video_tools.current_limits()
        monkeypatch.delenv(name)


def test_tool_past_the_timeout_is_killed() -> None:
    with pytest.raises(RuntimeError, match="timed out after 1 s"):
        video_tools.run_video_tool(_python("import time; time.sleep(60)"), timeout_seconds=1)


@pytest.mark.skipif(sys.platform == "darwin", reason="RLIMIT_AS is not enforced on macOS")
def test_tool_above_the_memory_limit_fails(monkeypatch) -> None:
    allocate = _python("buffer = bytearray(768 << 20); buffer[::4096] = b'x' * len(buffer[::4096])")
    assert video_tools.run_video_tool(allocate).returncode == 0
    monkeypatch.setenv("ZKSTEGO_VIDEO_TOOL_MAX_MEMORY_BYTES", str(256 << 20))
    assert video_tools.run_video_tool(allocate).returncode != 0


def test_tool_output_is_bounded() -> None:
    flood = _python("import sys; sys.stderr.write('e' * (4 << 20)); sys.stdout.write('o' * (3 << 20))")
    result = video_tools.run_video_tool(flood)
    assert result.returncode == 0
    assert len(result.stderr) == 8_192
    assert len(result.stdout) == 1 << 20


def test_missing_tool_is_a_runtime_error() -> None:
    with pytest.raises(RuntimeError, match="not found"):
        video_tools.run_video_tool(["zkstego-no-such-tool"])


# --------------------------------------------------------------------------- #
# Default transport
def _encode(path: Path, size: str, frames: int) -> Path:
    subprocess.run(
        [
            "ffmpeg", "-hide_banner", "-loglevel", "error", "-nostdin", "-y", "-f", "lavfi",
            "-i", f"testsrc2=size={size}:rate=25,noise=alls=30:allf=t",
            "-frames:v", str(frames), "-pix_fmt", "yuv420p", "-c:v", "libx264",
            "-profile:v", "baseline", "-coder", "0", "-bf", "0", "-g", "1",
            "-qp", "22", "-threads", "1", "-f", "h264", str(path),
        ],
        check=True, timeout=300,
    )
    return path


def test_untrusted_inputs_are_opened_as_raw_h264_files_only() -> None:
    assert video_tools.RAW_H264_INPUT == ("-protocol_whitelist", "file", "-f", "h264")


@needs_ffmpeg
def test_probe_enforces_frame_and_resolution_limits(monkeypatch, tmp_path) -> None:
    clip = _encode(tmp_path / "clip.h264", "176x144", 12)
    assert transport._probe_frame_count(clip, "ffprobe") == 12
    monkeypatch.setenv("ZKSTEGO_VIDEO_MAX_FRAMES", "11")
    with pytest.raises(ValueError, match="ZKSTEGO_VIDEO_MAX_FRAMES"):
        transport._probe_frame_count(clip, "ffprobe")
    monkeypatch.delenv("ZKSTEGO_VIDEO_MAX_FRAMES")
    monkeypatch.setenv("ZKSTEGO_VIDEO_MAX_FRAME_PIXELS", str(176 * 144 - 1))
    with pytest.raises(ValueError, match="ZKSTEGO_VIDEO_MAX_FRAME_PIXELS"):
        transport._probe_frame_count(clip, "ffprobe")


@needs_ffmpeg
def test_oversized_input_is_refused_before_probing(monkeypatch, tmp_path) -> None:
    clip = tmp_path / "clip.h264"
    clip.write_bytes(b"\x00" * 1000)
    monkeypatch.setenv("ZKSTEGO_VIDEO_MAX_INPUT_BYTES", "999")
    monkeypatch.setattr(transport, "_run", lambda *_args, **_kwargs: pytest.fail("tool was run"))
    with pytest.raises(ValueError, match="ZKSTEGO_VIDEO_MAX_INPUT_BYTES"):
        transport._split_video_into_segments(clip, tmp_path, 10)


@needs_ffmpeg
def test_playlist_named_h264_is_not_followed(tmp_path) -> None:
    target = _encode(tmp_path / "target.h264", "176x144", 3)
    playlist = tmp_path / "playlist.h264"
    playlist.write_text(
        f"#EXTM3U\n#EXT-X-TARGETDURATION:1\n#EXTINF:1,\n{target.as_posix()}\n#EXT-X-ENDLIST\n",
        encoding="utf-8",
    )
    with pytest.raises((ValueError, RuntimeError)):
        transport._probe_frame_count(playlist, "ffprobe")


# --------------------------------------------------------------------------- #
# Full verifier on a real stego clip
@pytest.fixture(scope="module")
def stego_run(tmp_path_factory):
    """Registered TOY proof in a 30-frame all-intra CIF clip, three segments."""
    if shutil.which("ffmpeg") is None or shutil.which("ffprobe") is None:
        pytest.skip("ffmpeg and ffprobe are required")
    directory = tmp_path_factory.mktemp("limits")
    cover = _encode(directory / "cover.h264", "352x288", 30)
    profile = pipeline.CarrierProfile(
        CONTRACT, frames_per_segment=10, chunk_bytes=140, registered=True,
    )
    randomness = bdlop.sample_randomness(TOY)
    commitment = bdlop.commit(TOY, codec.encode_payload(TOY, b"limits credential"), randomness)
    public, private = LatticeSigner.generate_keypair()
    registry = SignedZkpRelationRegistry.create(
        epoch=1, relations=[pipeline.relation_descriptor(TOY, profile, commitment)]
    ).sign(private, signer_id="limits-test")
    pins = pipeline.pins_from_registry(
        registry, public, TOY, profile, minimum_epoch=1, allow_toy_parameters=True,
        credential=commitment,
    )
    stego = directory / "stego.h264"
    pipeline.embed_video_proof(
        cover, stego, None, params=TOY, pins=pins, profile=profile, session_challenge=SESSION,
        sync_key=KEY, credential=pipeline.Credential(commitment, randomness),
    )
    clear_video_analysis_cache()

    def verify(path: Path) -> pipeline.VerifyResult:
        return pipeline.verify_video_proof(
            path, params=TOY, pins=pins, profile=profile, sync_key=KEY,
            allow_replay=True, expected_session=SESSION, credential=commitment, allow_toy_parameters=True,
        )

    return {"stego": stego, "verify": verify, "directory": directory}


def test_stego_verifies_under_default_limits(stego_run) -> None:
    result = stego_run["verify"](stego_run["stego"])
    assert result.valid, result.reason


@pytest.mark.parametrize(
    "name, value",
    [
        ("ZKSTEGO_VIDEO_MAX_INPUT_BYTES", "1000"),
        ("ZKSTEGO_VIDEO_MAX_FRAMES", "29"),
        ("ZKSTEGO_VIDEO_MAX_FRAME_PIXELS", "100000"),
    ],
)
def test_video_above_a_limit_is_rejected_not_raised(monkeypatch, stego_run, name, value) -> None:
    monkeypatch.setenv(name, value)
    result = stego_run["verify"](stego_run["stego"])
    assert not result.valid
    assert name in result.reason


def test_malformed_limit_setting_is_verifier_misconfiguration(monkeypatch, stego_run) -> None:
    monkeypatch.setenv("ZKSTEGO_VIDEO_MAX_FRAMES", "lots")
    with pytest.raises(ValueError, match="ZKSTEGO_VIDEO_MAX_FRAMES"):
        stego_run["verify"](stego_run["stego"])


def _mutate(data: bytes, rng: random.Random) -> bytes:
    kind = rng.randrange(7)
    position = rng.randrange(len(data))
    if kind == 0:  # flip a few bits
        mutated = bytearray(data)
        for _ in range(rng.randint(1, 8)):
            mutated[rng.randrange(len(data))] ^= 1 << rng.randrange(8)
        return bytes(mutated)
    if kind == 1:  # overwrite a run with random bytes
        run = rng.randint(1, 64)
        return data[:position] + rng.randbytes(run) + data[position + run:]
    if kind == 2:  # truncate
        return data[:position]
    if kind == 3:  # delete a range
        return data[:position] + data[position + rng.randint(1, 4096):]
    if kind == 4:  # duplicate a range
        return data[:position] + data[position:position + rng.randint(1, 4096)] + data[position:]
    if kind == 5:  # insert a NAL unit with random content
        return data[:position] + b"\x00\x00\x01" + rng.randbytes(rng.randint(1, 256)) + data[position:]
    starts = [index for index in range(len(data) - 4) if data[index:index + 3] == b"\x00\x00\x01"]
    header = rng.choice(starts) + 3  # change one NAL header byte
    return data[:header] + bytes([rng.randrange(256)]) + data[header + 1:]


def test_mutated_stego_never_verifies_and_never_raises(stego_run) -> None:
    original = stego_run["stego"].read_bytes()
    rng = random.Random(0x5EED)
    outcomes = []
    for case in range(FUZZ_CASES):
        mutated = _mutate(original, rng)
        if mutated == original:
            continue
        path = stego_run["directory"] / f"fuzz_{case:04d}.h264"
        path.write_bytes(mutated)
        clear_video_analysis_cache()
        result = stego_run["verify"](path)
        assert isinstance(result, pipeline.VerifyResult)
        assert not result.valid, f"case {case} verified"
        assert isinstance(result.reason, str) and result.reason
        outcomes.append(result.reason.split(":")[0])
        path.unlink()
    assert outcomes

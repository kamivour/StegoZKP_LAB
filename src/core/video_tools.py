"""Resource limits for the ffmpeg/ffprobe runs that read untrusted video.

The verifier hands a video it did not produce to ffmpeg's demuxer and decoder.
Every such run goes through :func:`run_video_tool`, which applies:

* a wall-clock timeout, after which the tool is killed;
* a memory limit: ``RLIMIT_AS`` on Linux and other POSIX systems except
  macOS (where it is not enforced), a Job Object process-memory limit on
  Windows; the Job Object also kills the tool if this process dies;
* stdout and stderr spooled to temporary files, so a decoder that floods its
  error log cannot fill this process's memory.

Callers add ``-protocol_whitelist file -f h264`` (:data:`RAW_H264_INPUT`) in
front of each input, so the demuxer cannot be steered to another protocol or
to a playlist format that opens further files.  :func:`require_input_size`
and :func:`require_stream_shape` bound the input before and after probing.

All limits come from the environment and are read on every call:

========================================  ===================  =====================
variable                                  default              meaning
========================================  ===================  =====================
``ZKSTEGO_VIDEO_TOOL_TIMEOUT_SECONDS``    600                  wall time per run
``ZKSTEGO_VIDEO_TOOL_MAX_MEMORY_BYTES``   8 GiB                per tool process; 0 = off
``ZKSTEGO_VIDEO_MAX_INPUT_BYTES``         4 GiB                size of the video file
``ZKSTEGO_VIDEO_MAX_FRAMES``              100 000              decoded frames
``ZKSTEGO_VIDEO_MAX_FRAME_PIXELS``        9 437 184            width x height (4096 x 2304)
========================================  ===================  =====================

A malformed value raises ``ValueError`` from :func:`current_limits`; the
pipeline calls it before reading the video, so a bad setting is a verifier
misconfiguration and not a ``valid=False`` result.  A video that exceeds a
limit raises ``ValueError`` (size, frames, resolution) or ``RuntimeError``
(timeout, tool killed), which the verifier reports as ``valid=False``.

On Windows the tool starts before it is placed in the Job Object; the gap is
the few milliseconds before it opens its input.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

if os.name == "posix":
    import resource
else:  # pragma: no cover - imported only where it exists
    resource = None  # type: ignore[assignment]

# Input options placed before every ``-i`` of an untrusted file.  The
# transports only ever handle raw Annex B H.264.
RAW_H264_INPUT = ("-protocol_whitelist", "file", "-f", "h264")

_MAX_STDOUT_BYTES = 1 << 20
_STDERR_TAIL_BYTES = 8_192

_ENV_TIMEOUT = "ZKSTEGO_VIDEO_TOOL_TIMEOUT_SECONDS"
_ENV_MEMORY = "ZKSTEGO_VIDEO_TOOL_MAX_MEMORY_BYTES"
_ENV_INPUT = "ZKSTEGO_VIDEO_MAX_INPUT_BYTES"
_ENV_FRAMES = "ZKSTEGO_VIDEO_MAX_FRAMES"
_ENV_PIXELS = "ZKSTEGO_VIDEO_MAX_FRAME_PIXELS"


@dataclass(frozen=True)
class VideoToolLimits:
    timeout_seconds: int = 600
    max_memory_bytes: int = 8 << 30
    max_input_bytes: int = 4 << 30
    max_frames: int = 100_000
    max_frame_pixels: int = 4096 * 2304


def _env_int(name: str, default: int, *, allow_zero: bool = False) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw.strip(), 10)
    except ValueError as error:
        raise ValueError(f"{name} must be a decimal integer, got {raw!r}") from error
    if value < 0 or (value == 0 and not allow_zero):
        raise ValueError(f"{name} must be {'non-negative' if allow_zero else 'positive'}, got {value}")
    return value


def current_limits() -> VideoToolLimits:
    """Limits from the environment; ``ValueError`` on a malformed setting."""
    defaults = VideoToolLimits()
    return VideoToolLimits(
        timeout_seconds=_env_int(_ENV_TIMEOUT, defaults.timeout_seconds),
        max_memory_bytes=_env_int(_ENV_MEMORY, defaults.max_memory_bytes, allow_zero=True),
        max_input_bytes=_env_int(_ENV_INPUT, defaults.max_input_bytes),
        max_frames=_env_int(_ENV_FRAMES, defaults.max_frames),
        max_frame_pixels=_env_int(_ENV_PIXELS, defaults.max_frame_pixels),
    )


def require_input_size(path: str | Path) -> int:
    """Reject a video file above ``ZKSTEGO_VIDEO_MAX_INPUT_BYTES`` before any tool reads it."""
    size = Path(path).stat().st_size
    limit = current_limits().max_input_bytes
    if size > limit:
        raise ValueError(f"video is {size} bytes, above the {limit}-byte limit ({_ENV_INPUT})")
    return size


def require_stream_shape(width: int, height: int, frames: int) -> None:
    """Reject decoded dimensions or frame counts above the configured limits."""
    limits = current_limits()
    if width * height > limits.max_frame_pixels:
        raise ValueError(
            f"video frame {width}x{height} exceeds {limits.max_frame_pixels} pixels ({_ENV_PIXELS})"
        )
    if frames > limits.max_frames:
        raise ValueError(f"video has {frames} frames, above the {limits.max_frames}-frame limit ({_ENV_FRAMES})")


def _posix_preexec(memory_bytes: int):
    if resource is None or not memory_bytes or sys.platform == "darwin":
        return None
    _soft, hard = resource.getrlimit(resource.RLIMIT_AS)
    limit = memory_bytes if hard == resource.RLIM_INFINITY else min(memory_bytes, hard)

    def apply() -> None:
        resource.setrlimit(resource.RLIMIT_AS, (limit, limit))

    return apply


class _WindowsJob:
    """A Job Object that caps per-process memory and kills its processes on close."""

    _EXTENDED_LIMIT_INFORMATION = 9
    _LIMIT_PROCESS_MEMORY = 0x0100
    _LIMIT_DIE_ON_UNHANDLED_EXCEPTION = 0x0400
    _LIMIT_KILL_ON_JOB_CLOSE = 0x2000

    def __init__(self, memory_bytes: int) -> None:
        import ctypes
        from ctypes import wintypes

        class BasicLimit(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_longlong),
                ("PerJobUserTimeLimit", ctypes.c_longlong),
                ("LimitFlags", wintypes.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", wintypes.DWORD),
                ("SchedulingClass", wintypes.DWORD),
            ]

        class IoCounters(ctypes.Structure):
            _fields_ = [(name, ctypes.c_ulonglong) for name in (
                "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                "ReadTransferCount", "WriteTransferCount", "OtherTransferCount",
            )]

        class ExtendedLimit(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", BasicLimit),
                ("IoInfo", IoCounters),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateJobObjectW.argtypes = (ctypes.c_void_p, wintypes.LPCWSTR)
        kernel32.CreateJobObjectW.restype = wintypes.HANDLE
        kernel32.SetInformationJobObject.argtypes = (
            wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
        )
        kernel32.SetInformationJobObject.restype = wintypes.BOOL
        kernel32.AssignProcessToJobObject.argtypes = (wintypes.HANDLE, wintypes.HANDLE)
        kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
        kernel32.CloseHandle.restype = wintypes.BOOL
        self._ctypes = ctypes
        self._kernel32 = kernel32
        self._handle = kernel32.CreateJobObjectW(None, None)
        if not self._handle:
            raise RuntimeError(f"CreateJobObjectW failed: error {ctypes.get_last_error()}")
        info = ExtendedLimit()
        flags = self._LIMIT_KILL_ON_JOB_CLOSE | self._LIMIT_DIE_ON_UNHANDLED_EXCEPTION
        if memory_bytes:
            flags |= self._LIMIT_PROCESS_MEMORY
            info.ProcessMemoryLimit = memory_bytes
        info.BasicLimitInformation.LimitFlags = flags
        if not kernel32.SetInformationJobObject(
            self._handle, self._EXTENDED_LIMIT_INFORMATION, ctypes.byref(info), ctypes.sizeof(info)
        ):
            error = ctypes.get_last_error()
            self.close()
            raise RuntimeError(f"SetInformationJobObject failed: error {error}")

    def assign(self, process: subprocess.Popen) -> None:
        handle = int(process._handle)  # type: ignore[attr-defined]
        if not self._kernel32.AssignProcessToJobObject(self._handle, handle):
            raise RuntimeError(
                f"AssignProcessToJobObject failed: error {self._ctypes.get_last_error()}"
            )

    def close(self) -> None:
        if self._handle:
            self._kernel32.CloseHandle(self._handle)
            self._handle = None


def run_video_tool(
    command: list[str], *, timeout_seconds: int | None = None
) -> subprocess.CompletedProcess[str]:
    """Run ``command`` under the configured limits and return its result.

    The return code is not checked.  Raises ``RuntimeError`` when the tool is
    missing, cannot be confined, or runs past the timeout (it is killed).
    stdout is kept up to 1 MiB, stderr as its last 8 KiB.
    """
    limits = current_limits()
    timeout = limits.timeout_seconds if timeout_seconds is None else timeout_seconds
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        job = _WindowsJob(limits.max_memory_bytes) if os.name == "nt" else None
        try:
            try:
                process = subprocess.Popen(
                    command,
                    stdin=subprocess.DEVNULL,
                    stdout=stdout,
                    stderr=stderr,
                    preexec_fn=_posix_preexec(limits.max_memory_bytes),
                )
            except FileNotFoundError as error:
                raise RuntimeError(f"required video tool not found: {command[0]}") from error
            try:
                if job is not None:
                    job.assign(process)
                returncode = process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise RuntimeError(
                    f"{Path(command[0]).name} timed out after {timeout} s ({_ENV_TIMEOUT})"
                ) from None
            except BaseException:
                process.kill()
                process.wait()
                raise
        finally:
            if job is not None:
                job.close()
        stdout.seek(0)
        out = stdout.read(_MAX_STDOUT_BYTES)
        stderr.seek(0, os.SEEK_END)
        stderr.seek(max(0, stderr.tell() - _STDERR_TAIL_BYTES))
        err = stderr.read()
    return subprocess.CompletedProcess(
        command, returncode,
        out.decode("utf-8", errors="replace"), err.decode("utf-8", errors="replace"),
    )

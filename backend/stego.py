from __future__ import annotations

import hashlib
import json
import multiprocessing
import os
import queue
import signal
import shutil
import struct
import subprocess
import threading
import warnings
import zlib
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures import wait as futures_wait
from concurrent.futures.process import BrokenProcessPool
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from metrics import collector as metrics_collector
from tracing import traced

import numpy as np

from config import (
    STEGO_CPU_LIMIT_SECONDS_DEFAULT,
    STEGO_MEMORY_LIMIT_BYTES_DEFAULT,
    STEGO_POOL_MAX_WORKERS_DEFAULT,
)
from envelope import (
    MAGIC_V1,
    MAGIC_V2,
    MAX_PAYLOAD_BYTES,
    pack_envelope,
    unpack_envelope,
    canonical_metadata_hash,
)
from metadata_errors import (
    METADATA_INVALID_FIELD,
    METADATA_OVERSIZED,
    MetadataError,
)

BORDER_BLOCK = 6
BORDER_STRIDE = 2
_ENVELOPE_HEADER_BITS = (7 + 4 + 32) * 8
# Maximum pixels per decoded video frame (7680x4320 = 8K UHD, ~99.5 MB per raw
# RGB24 frame). Probed streams exceeding this budget are rejected before any
# frame buffer is allocated.
MAX_VIDEO_FRAME_PIXELS = 7680 * 4320
# Maximum number of decoded video frames scanned during metadata extraction
# before failing with StegoLimitExceededError.
MAX_EXTRACT_SCAN_FRAMES = 240

DEFAULT_STEGO_MEMORY_LIMIT_BYTES = STEGO_MEMORY_LIMIT_BYTES_DEFAULT
DEFAULT_STEGO_CPU_LIMIT_SECONDS = STEGO_CPU_LIMIT_SECONDS_DEFAULT
DEFAULT_STEGO_POOL_MAX_WORKERS = STEGO_POOL_MAX_WORKERS_DEFAULT
# Bound of the channel that relays per-frame embed progress from a pool child
# to the caller. When it is full the child coalesces: the update is dropped and
# a later frame (or the final count returned with the result) supersedes it.
DEFAULT_STEGO_PROGRESS_QUEUE_SIZE = max(1, int(os.getenv("STEGO_PROGRESS_QUEUE_SIZE", "64")))
_PROGRESS_POLL_SECONDS = 0.05

_STEGO_POOL: ProcessPoolExecutor | None = None
_STEGO_POOL_LOCK = threading.Lock()
_PROGRESS_MANAGER: Any = None
_PROGRESS_MANAGER_LOCK = threading.Lock()


def configure_stego_limits(
    *,
    memory_limit_bytes: int | None = None,
    cpu_limit_seconds: int | None = None,
    pool_max_workers: int | None = None,
) -> None:
    """Apply validated stego resource limits from application configuration."""
    global DEFAULT_STEGO_MEMORY_LIMIT_BYTES
    global DEFAULT_STEGO_CPU_LIMIT_SECONDS
    global DEFAULT_STEGO_POOL_MAX_WORKERS
    if memory_limit_bytes is not None:
        DEFAULT_STEGO_MEMORY_LIMIT_BYTES = memory_limit_bytes
    if cpu_limit_seconds is not None:
        DEFAULT_STEGO_CPU_LIMIT_SECONDS = cpu_limit_seconds
    if pool_max_workers is not None:
        DEFAULT_STEGO_POOL_MAX_WORKERS = pool_max_workers
    _reset_stego_pool()


class StegoError(RuntimeError):
    """Base exception for steganography processing errors."""


class StegoLimitExceededError(StegoError):
    """Raised when a steganography worker exceeds memory or CPU limits."""


def _init_stego_worker(memory_limit_bytes: int, cpu_limit_seconds: int) -> None:
    # A forked child inherits the parent's Python SIGTERM handler (the job
    # worker installs one for graceful shutdown). Restore the default so the
    # executor can terminate the children of a broken pool.
    try:
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
    except (ValueError, OSError):
        pass
    if os.name == "nt":
        warnings.warn(
            "resource.setrlimit are not supported on Windows; stego worker running without OS-level rlimits",
            RuntimeWarning,
            stacklevel=2,
        )
        return
    try:
        import resource

        if memory_limit_bytes and memory_limit_bytes > 0:
            resource.setrlimit(resource.RLIMIT_AS, (memory_limit_bytes, memory_limit_bytes))
        if cpu_limit_seconds and cpu_limit_seconds > 0:
            resource.setrlimit(resource.RLIMIT_CPU, (cpu_limit_seconds, cpu_limit_seconds))
    except (ImportError, ValueError, OSError):
        pass


def _get_stego_pool(
    memory_limit_bytes: int | None = None,
    cpu_limit_seconds: int | None = None,
) -> ProcessPoolExecutor:
    global _STEGO_POOL
    with _STEGO_POOL_LOCK:
        if _STEGO_POOL is None:
            mem_limit = (
                memory_limit_bytes
                if memory_limit_bytes is not None
                else DEFAULT_STEGO_MEMORY_LIMIT_BYTES
            )
            cpu_limit = (
                cpu_limit_seconds
                if cpu_limit_seconds is not None
                else DEFAULT_STEGO_CPU_LIMIT_SECONDS
            )
            _STEGO_POOL = ProcessPoolExecutor(
                max_workers=DEFAULT_STEGO_POOL_MAX_WORKERS,
                initializer=_init_stego_worker,
                initargs=(mem_limit, cpu_limit),
            )
        return _STEGO_POOL


def _reset_stego_pool() -> None:
    global _STEGO_POOL
    with _STEGO_POOL_LOCK:
        pool = _STEGO_POOL
        _STEGO_POOL = None
    if pool is not None:
        pool.shutdown(wait=False, cancel_futures=True)


def _get_progress_manager() -> Any:
    """Return the shared manager that hosts the bounded progress queues."""
    global _PROGRESS_MANAGER
    with _PROGRESS_MANAGER_LOCK:
        if _PROGRESS_MANAGER is None:
            _PROGRESS_MANAGER = multiprocessing.Manager()
        return _PROGRESS_MANAGER


def _reset_progress_manager() -> None:
    global _PROGRESS_MANAGER
    with _PROGRESS_MANAGER_LOCK:
        manager = _PROGRESS_MANAGER
        _PROGRESS_MANAGER = None
    if manager is not None:
        try:
            manager.shutdown()
        except (OSError, EOFError):
            pass  # already gone


@dataclass(frozen=True)
class VideoInfo:
    width: int
    height: int
    fps: str
    frame_count: int | None


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def canonical_metadata_hash_compat(metadata: dict[str, Any]) -> str:
    return canonical_metadata_hash(metadata)


def _embed_metadata_process(
    source_path: Path | str,
    output_path: Path | str,
    metadata: dict[str, Any],
    progress_callback: Callable[[int, int | None], None] | None = None,
) -> None:
    """Embed ``metadata`` into the video.

    ``progress_callback(frames_done, frames_total)`` is called after each frame is
    written; ``frames_total`` is ``None`` when ffprobe cannot report a frame count.
    """
    ffmpeg = _require("ffmpeg")
    info = _probe_video(source_path)
    version = metadata.get("version", 2)
    payload = pack_envelope(metadata, version=version)
    bits = _bytes_to_bits(payload)

    border_capacity = _border_capacity(info.width, info.height) * (info.frame_count or 1)
    lsb_capacity = info.width * info.height * 3 * (info.frame_count or 1)
    if len(bits) > border_capacity and len(bits) > lsb_capacity:
        raise ValueError("metadata payload is larger than the available video steganography capacity")

    process_in = _start_decode(ffmpeg, source_path, info)
    process_out = _start_encode(ffmpeg, output_path, info)
    timer_in = _kill_after_timeout(process_in, 60.0)
    timer_out = _kill_after_timeout(process_out, 60.0)
    frame_size = info.width * info.height * 3
    bit_cursor = 0
    frames_done = 0

    try:
        while True:
            raw = process_in.stdout.read(frame_size)
            if not raw:
                break
            if len(raw) != frame_size:
                raise RuntimeError("ffmpeg returned a partial frame")

            frame = np.frombuffer(raw, dtype=np.uint8).copy().reshape((info.height, info.width, 3))
            bit_cursor = _embed_border_bits(frame, bits, bit_cursor)
            _embed_lsb_bits(frame, bits)
            process_out.stdin.write(frame.tobytes())
            frames_done += 1
            if progress_callback is not None:
                progress_callback(frames_done, info.frame_count)

        process_out.stdin.close()
        decode_status = process_in.wait(timeout=30)
        encode_status = process_out.wait(timeout=30)
        if decode_status != 0:
            raise RuntimeError("ffmpeg failed while decoding the source video")
        if encode_status != 0:
            raise RuntimeError("ffmpeg failed while encoding the steganographic video")
    finally:
        timer_in.cancel()
        timer_out.cancel()
        _close_process(process_in)
        _close_process(process_out)


def _extract_metadata_process(
    source_path: str,
    *,
    max_scan_frames: int = MAX_EXTRACT_SCAN_FRAMES,
) -> dict[str, Any] | None:
    ffmpeg = _require("ffmpeg")
    info = _probe_video(source_path)
    process = _start_decode(ffmpeg, source_path, info)
    timer = _kill_after_timeout(process, 60.0)
    frame_size = info.width * info.height * 3
    positions = _border_positions(info.width, info.height)
    border_bits: list[int] = []
    lsb_bits: list[int] = []
    lsb_target_bits: int | None = None
    lsb_done = False
    frames_scanned = 0

    try:
        while True:
            raw = process.stdout.read(frame_size)
            if not raw or len(raw) != frame_size:
                break
            if frames_scanned >= max_scan_frames:
                raise StegoLimitExceededError(
                    f"metadata extraction exceeded maximum scanned frame limit ({max_scan_frames})"
                )
            frames_scanned += 1
            frame = np.frombuffer(raw, dtype=np.uint8).reshape((info.height, info.width, 3))
            border_bits.extend(
                _extract_border_bits_from_frame(frame, positions, info.width, info.height)
            )
            border_value = _unpack_progressive(border_bits)
            if border_value is not None:
                return border_value

            if not lsb_done:
                lsb_target_bits, lsb_done = _accumulate_lsb_bits(
                    frame, lsb_bits, lsb_target_bits
                )

        if lsb_target_bits is not None and len(lsb_bits) >= lsb_target_bits:
            return unpack_envelope(_bits_to_bytes(lsb_bits[:lsb_target_bits]))
        return None
    finally:
        timer.cancel()
        _close_process(process)


def _embed_metadata_with_progress_channel(
    source_path: str,
    output_path: str,
    metadata: dict[str, Any],
    progress_queue: Any,
) -> tuple[int, int | None] | None:
    """Pool-child entry point: embed and relay progress without ever blocking.

    Each frame's ``(frames_done, frames_total)`` is offered to the bounded
    ``progress_queue`` with ``put_nowait``. A full queue (or a lost channel)
    drops the update; the parent never needs every frame because a newer count
    supersedes an older one. The last count is returned with the result so the
    parent can still report the final frame when its update was dropped.
    """
    last: tuple[int, int | None] | None = None
    channel_open = True

    def relay(frames_done: int, frames_total: int | None) -> None:
        nonlocal last, channel_open
        last = (frames_done, frames_total)
        if not channel_open:
            return
        try:
            progress_queue.put_nowait(last)
        except queue.Full:
            pass
        except (OSError, EOFError):
            channel_open = False

    _embed_metadata_process(source_path, output_path, metadata, progress_callback=relay)
    return last


def _run_embed_with_progress(
    pool: ProcessPoolExecutor,
    source_path: str,
    output_path: str,
    metadata: dict[str, Any],
    progress_callback: Callable[[int, int | None], None],
) -> None:
    """Run the embed in ``pool`` and call ``progress_callback`` in this process.

    Updates are delivered in order and only when ``frames_done`` grows, so a
    dropped or duplicated update never moves progress backwards. Every update is
    delivered before this returns, so none can arrive after the job moved on.
    """
    try:
        progress_queue = _get_progress_manager().Queue(maxsize=DEFAULT_STEGO_PROGRESS_QUEUE_SIZE)
    except (OSError, EOFError):
        # The manager process went away; start a fresh one once.
        _reset_progress_manager()
        progress_queue = _get_progress_manager().Queue(maxsize=DEFAULT_STEGO_PROGRESS_QUEUE_SIZE)
    delivered = 0
    callback_error: BaseException | None = None

    def deliver(update: tuple[int, int | None]) -> None:
        nonlocal delivered, callback_error
        frames_done, frames_total = update
        if callback_error is not None or frames_done <= delivered:
            return
        delivered = frames_done
        try:
            progress_callback(frames_done, frames_total)
        except Exception as exc:  # noqa: BLE001 - raised once the child has stopped writing
            callback_error = exc

    channel_open = True

    def drain(timeout: float | None) -> bool:
        nonlocal channel_open
        if not channel_open:
            return False
        try:
            update = progress_queue.get(timeout=timeout) if timeout else progress_queue.get_nowait()
        except queue.Empty:
            return False
        except (OSError, EOFError):
            channel_open = False  # lost the channel: wait for the result only
            return False
        deliver(update)
        return True

    future = pool.submit(
        _embed_metadata_with_progress_channel,
        source_path,
        output_path,
        metadata,
        progress_queue,
    )
    while not future.done():
        if channel_open:
            drain(_PROGRESS_POLL_SECONDS)
        else:
            futures_wait([future])
    while drain(None):
        pass
    final = future.result()
    if final is not None:
        deliver(final)
    if callback_error is not None:
        raise callback_error


@traced("media.embed", attributes={"media.operation": "embed"})
def embed_metadata(
    source_path: Path | str,
    output_path: Path | str,
    metadata: dict[str, Any],
    progress_callback: Callable[[int, int | None], None] | None = None,
    *,
    memory_limit_bytes: int | None = None,
    cpu_limit_seconds: int | None = None,
) -> None:
    """Embed ``metadata`` in the isolated, resource-limited stego pool.

    With ``progress_callback``, frame progress is relayed from the pool child
    through a bounded queue and the callback runs in the calling process.
    """
    pool = _get_stego_pool(
        memory_limit_bytes=memory_limit_bytes,
        cpu_limit_seconds=cpu_limit_seconds,
    )
    try:
        if progress_callback is not None:
            _run_embed_with_progress(
                pool,
                str(source_path),
                str(output_path),
                metadata,
                progress_callback,
            )
            return
        future = pool.submit(
            _embed_metadata_process,
            str(source_path),
            str(output_path),
            metadata,
        )
        future.result()
    except BrokenProcessPool as exc:
        _reset_stego_pool()
        metrics_collector.record_stego_limit_breach("embed")
        raise StegoLimitExceededError("Stego process exceeded resource limits during embedding") from exc
    except MemoryError as exc:
        metrics_collector.record_stego_limit_breach("embed")
        raise StegoLimitExceededError("Stego process exceeded memory limit during embedding") from exc
    except StegoLimitExceededError:
        metrics_collector.record_stego_limit_breach("embed")
        raise


@traced("media.extract", attributes={"media.operation": "extract"})
def extract_metadata(
    source_path: Path | str,
    *,
    memory_limit_bytes: int | None = None,
    cpu_limit_seconds: int | None = None,
) -> dict[str, Any] | None:
    pool = _get_stego_pool(
        memory_limit_bytes=memory_limit_bytes,
        cpu_limit_seconds=cpu_limit_seconds,
    )
    future = pool.submit(
        _extract_metadata_process,
        str(source_path),
    )
    try:
        return future.result()
    except BrokenProcessPool as exc:
        _reset_stego_pool()
        metrics_collector.record_stego_limit_breach("extract")
        raise StegoLimitExceededError("Stego process exceeded resource limits during extraction") from exc
    except MemoryError as exc:
        metrics_collector.record_stego_limit_breach("extract")
        raise StegoLimitExceededError("Stego process exceeded memory limit during extraction") from exc
    except StegoLimitExceededError:
        metrics_collector.record_stego_limit_breach("extract")
        raise


def _bytes_to_bits(data: bytes) -> list[int]:
    return [(byte >> shift) & 1 for byte in data for shift in range(7, -1, -1)]


def _bits_to_bytes(bits: list[int]) -> bytes:
    out = bytearray()
    for index in range(0, len(bits) - 7, 8):
        value = 0
        for bit in bits[index : index + 8]:
            value = (value << 1) | bit
        out.append(value)
    return bytes(out)


def _border_positions(width: int, height: int) -> list[tuple[int, int]]:
    positions: list[tuple[int, int]] = []
    for x in range(0, width, BORDER_BLOCK):
        positions.append((BORDER_STRIDE, x))
    for y in range(BORDER_BLOCK, height, BORDER_BLOCK):
        positions.append((y, width - BORDER_STRIDE - 1))
    for x in range(width - BORDER_BLOCK, -1, -BORDER_BLOCK):
        positions.append((height - BORDER_STRIDE - 1, x))
    for y in range(height - BORDER_BLOCK, BORDER_BLOCK - 1, -BORDER_BLOCK):
        positions.append((y, BORDER_STRIDE))
    return positions


def _border_capacity(width: int, height: int) -> int:
    return len(_border_positions(width, height))


def _embed_border_bits(frame: np.ndarray, bits: list[int], cursor: int) -> int:
    height, width, _ = frame.shape
    for y, x in _border_positions(width, height):
        if cursor >= len(bits):
            break
        bit = bits[cursor]
        color = 238 if bit else 17
        y0 = max(0, y - BORDER_STRIDE)
        y1 = min(height, y + BORDER_STRIDE + 1)
        x0 = max(0, x - BORDER_STRIDE)
        x1 = min(width, x + BORDER_STRIDE + 1)
        frame[y0:y1, x0:x1, :] = color
        cursor += 1
    return cursor


def _embed_lsb_bits(frame: np.ndarray, bits: list[int]) -> None:
    flat = frame.reshape(-1)
    limit = min(len(bits), len(flat))
    if limit == 0:
        return
    bit_values = np.asarray(bits[:limit], dtype=np.uint8)
    flat[:limit] = (flat[:limit] & np.uint8(0xFE)) | bit_values


def _extract_border_bits_from_frame(
    frame: np.ndarray,
    positions: list[tuple[int, int]],
    width: int,
    height: int,
) -> list[int]:
    bits: list[int] = []
    for y, x in positions:
        y0 = max(0, y - BORDER_STRIDE)
        y1 = min(height, y + BORDER_STRIDE + 1)
        x0 = max(0, x - BORDER_STRIDE)
        x1 = min(width, x + BORDER_STRIDE + 1)
        bits.append(1 if int(frame[y0:y1, x0:x1, :].mean()) >= 128 else 0)
    return bits


def _accumulate_lsb_bits(
    frame: np.ndarray,
    lsb_bits: list[int],
    lsb_target_bits: int | None,
) -> tuple[int | None, bool]:
    flat = frame.reshape(-1)
    offset = 0

    if lsb_target_bits is None:
        header_needed = _ENVELOPE_HEADER_BITS - len(lsb_bits)
        take = min(header_needed, flat.size)
        if take > 0:
            lsb_bits.extend((flat[:take] & 1).tolist())
            offset = take
        if len(lsb_bits) < _ENVELOPE_HEADER_BITS:
            return None, False

        header = _bits_to_bytes(lsb_bits[:_ENVELOPE_HEADER_BITS])
        magic = header[:7]
        if magic not in (MAGIC_V1, MAGIC_V2):
            lsb_bits.clear()
            return None, True

        size = struct.unpack(">I", header[7:11])[0]
        if size > MAX_PAYLOAD_BYTES:
            lsb_bits.clear()
            return None, True

        lsb_target_bits = (7 + 4 + 32 + size) * 8

    remaining = lsb_target_bits - len(lsb_bits)
    if remaining > 0 and offset < flat.size:
        take = min(remaining, flat.size - offset)
        lsb_bits.extend((flat[offset : offset + take] & 1).tolist())

    return lsb_target_bits, len(lsb_bits) >= lsb_target_bits


def _extract_from_border(frames: list[np.ndarray], width: int, height: int) -> dict[str, Any] | None:
    positions = _border_positions(width, height)
    bits: list[int] = []
    for frame in frames:
        bits.extend(_extract_border_bits_from_frame(frame, positions, width, height))

    return _unpack_progressive(bits)


def _extract_from_lsb(frames: list[np.ndarray]) -> dict[str, Any] | None:
    bits: list[int] = []
    for frame in frames:
        bits.extend(int(value & 1) for value in frame.reshape(-1))
        value = _unpack_progressive(bits)
        if value is not None:
            return value
    return None


def _unpack_progressive(bits: list[int]) -> dict[str, Any] | None:
    header_bits = (7 + 4 + 32) * 8
    if len(bits) < header_bits:
        return None

    header = _bits_to_bytes(bits[:header_bits])
    magic = header[:7]
    if magic not in (MAGIC_V1, MAGIC_V2):
        return None

    size = struct.unpack(">I", header[7:11])[0]
    if size > MAX_PAYLOAD_BYTES:
        return None

    total_bits = (7 + 4 + 32 + size) * 8
    if len(bits) < total_bits:
        return None

    return unpack_envelope(_bits_to_bytes(bits[:total_bits]))


def _validate_video_dimensions(
    raw_width: Any,
    raw_height: Any,
    *,
    max_pixels: int = MAX_VIDEO_FRAME_PIXELS,
) -> tuple[int, int]:
    """Validate probed video width and height against the frame-buffer pixel budget."""
    if isinstance(raw_width, bool) or isinstance(raw_height, bool):
        raise MetadataError(
            METADATA_INVALID_FIELD,
            "video stream dimensions must be positive integers",
        )
    try:
        width = int(raw_width)
        height = int(raw_height)
    except (TypeError, ValueError):
        raise MetadataError(
            METADATA_INVALID_FIELD,
            "video stream dimensions must be positive integers",
        ) from None

    if width <= 0 or height <= 0:
        raise MetadataError(
            METADATA_INVALID_FIELD,
            "video stream dimensions must be positive",
        )
    if width * height > max_pixels:
        raise MetadataError(
            METADATA_OVERSIZED,
            "video frame dimensions exceed the allowed pixel budget",
        )
    return width, height


def _probe_video(path: Path | str) -> VideoInfo:
    ffprobe = _require("ffprobe")
    try:
        result = subprocess.run(
            [
                ffprobe,
                "-v",
                "error",
                "-probesize",
                "5000000",
                "-analyzeduration",
                "5000000",
                "-select_streams",
                "v:0",
                "-show_entries",
                "stream=width,height,r_frame_rate,nb_frames",
                "-of",
                "json",
                str(path),
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=15,
        )
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        raise RuntimeError("ffprobe failed to parse the video file")
    
    try:
        streams = json.loads(result.stdout).get("streams", [])
    except json.JSONDecodeError:
        raise RuntimeError("ffprobe returned invalid json")
        
    if not streams:
        raise ValueError("uploaded file does not contain a video stream")

    stream = streams[0]
    width, height = _validate_video_dimensions(
        stream.get("width"),
        stream.get("height"),
    )
    frames = stream.get("nb_frames")
    return VideoInfo(
        width=width,
        height=height,
        fps=stream.get("r_frame_rate") or "30/1",
        frame_count=int(frames) if str(frames).isdecimal() else None,
    )


def _start_decode(ffmpeg: str, source_path: Path | str, info: VideoInfo) -> subprocess.Popen[bytes]:
    kwargs: dict[str, Any] = {}
    if os.name != "nt":
        kwargs["start_new_session"] = True
    return subprocess.Popen(
        [
            ffmpeg,
            "-v",
            "error",
            "-i",
            str(source_path),
            "-map",
            "0:v:0",
            "-f",
            "rawvideo",
            "-pix_fmt",
            "rgb24",
            "-",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        **kwargs,
    )


def _start_encode(ffmpeg: str, output_path: Path | str, info: VideoInfo) -> subprocess.Popen[bytes]:
    kwargs: dict[str, Any] = {}
    if os.name != "nt":
        kwargs["start_new_session"] = True
    return subprocess.Popen(
        [
            ffmpeg,
            "-y",
            "-v",
            "error",
            "-f",
            "rawvideo",
            "-pix_fmt",
            "rgb24",
            "-s",
            f"{info.width}x{info.height}",
            "-r",
            info.fps,
            "-i",
            "-",
            "-an",
            "-c:v",
            "libx264",
            "-preset",
            "medium",
            "-crf",
            "16",
            "-pix_fmt",
            "yuv420p",
            str(output_path),
        ],
        stdin=subprocess.PIPE,
        stderr=subprocess.PIPE,
        **kwargs,
    )


def _require(binary: str) -> str:
    found = shutil.which(binary)
    if not found:
        raise RuntimeError(f"{binary} is required for steganography processing")
    return found


def _kill_after_timeout(
    process: subprocess.Popen[bytes],
    timeout_seconds: float,
) -> threading.Timer:
    def kill_process() -> None:
        if process.poll() is not None:
            return
        if os.name != "nt":
            os.killpg(os.getpgid(process.pid), signal.SIGKILL)
        else:
            process.kill()

    timer = threading.Timer(timeout_seconds, kill_process)
    timer.daemon = True
    timer.start()
    return timer


def _close_process(process: subprocess.Popen[bytes]) -> None:
    if process.stdin and not process.stdin.closed:
        process.stdin.close()
    if process.stdout and not process.stdout.closed:
        process.stdout.close()
    if process.stderr and not process.stderr.closed:
        process.stderr.close()
    if process.poll() is None:
        process.kill()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)

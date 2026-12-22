import errno
import hashlib
import json
import logging
import os
import re
import shutil
import stat
from dataclasses import dataclass, field
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

LOGGER = logging.getLogger(__name__)

default_storage_dir = "/tmp/harpocrates_jobs"

RECEIPT_FILENAME = "deletion_receipts.jsonl"
RECEIPT_PHASE_SELECTED = "selected"
RECEIPT_PHASE_COMPLETED = "completed"


def _log_warning(message: str) -> None:
    try:
        import logging

        logging.getLogger(__name__).warning(message)
    except Exception:
        pass


def _get_owner_uid(path: Path) -> int | None:
    try:
        return path.stat().st_uid
    except OSError:
        return None


def get_storage_dir() -> Path:
    storage_dir = Path(os.getenv("HARPOCRATES_STORAGE_DIR", default_storage_dir))

    posix = os.name == "posix"
    if posix:
        storage_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            owner_uid = _get_owner_uid(storage_dir)
            if owner_uid == os.getuid():
                current_mode = stat.S_IMODE(storage_dir.stat().st_mode)
                if current_mode != 0o700:
                    os.chmod(storage_dir, 0o700)
            elif owner_uid is not None:
                _log_warning(
                    "Storage directory is owned by another user; "
                    "unable to tighten permissions."
                )
        except OSError:
            pass
    else:
        storage_dir.mkdir(parents=True, exist_ok=True)

    return storage_dir


def get_job_input_path(job_id: int | str) -> Path:
    return get_storage_dir() / f"job_{job_id}_input"


def get_job_output_path(job_id: int | str) -> Path:
    return get_storage_dir() / f"job_{job_id}_output"


def get_integrity_progress_path(filename: str = "evidence_integrity_progress.json") -> Path:
    if not filename or Path(filename).name != filename or filename in {".", ".."}:
        raise ValueError("filename must be a simple file name without path separators")
    return get_storage_dir() / filename


def _parse_timestamp(val: Any) -> datetime:
    if isinstance(val, datetime):
        return val if val.tzinfo is not None else val.replace(tzinfo=timezone.utc)
    if isinstance(val, (int, float)):
        return datetime.fromtimestamp(val, tz=timezone.utc)
    if isinstance(val, str):
        try:
            dt = datetime.fromisoformat(val.replace("Z", "+00:00"))
            return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
        except Exception:
            pass
    return datetime.now(timezone.utc)


def _canonical_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _receipt_digest(file_name: str) -> str:
    # Only a one-way digest of the file name is stored: no plaintext paths,
    # media contents or key material ever enter the receipt log.
    return hashlib.sha256(file_name.encode("utf-8")).hexdigest()


def _append_receipt(
    target_dir: Path,
    record: dict[str, Any],
) -> None:
    receipt_path = target_dir / RECEIPT_FILENAME
    line = _canonical_json(record) + "\n"
    fd = os.open(receipt_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, line.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)


def record_deletion_selection(
    target_dir: Path,
    selected: list[Path],
    receipt_id: str,
    now: datetime,
) -> dict[str, Any]:
    """Phase one: durably record the approved selection before any unlink."""
    record = {
        "receipt_id": receipt_id,
        "phase": RECEIPT_PHASE_SELECTED,
        "recorded_at": now.isoformat(),
        "selected_digests": sorted(_receipt_digest(p.name) for p in selected),
        "selected_count": len(selected),
    }
    _append_receipt(target_dir, record)
    return record


def record_deletion_completion(
    target_dir: Path,
    selection: dict[str, Any],
    completed: list[Path],
    failed: list[Path],
    now: datetime,
) -> dict[str, Any]:
    """Phase two: record which selected actions actually completed."""
    completed_digests = sorted(_receipt_digest(p.name) for p in completed)
    failed_digests = sorted(_receipt_digest(p.name) for p in failed)
    record = {
        "receipt_id": selection["receipt_id"],
        "phase": RECEIPT_PHASE_COMPLETED,
        "recorded_at": now.isoformat(),
        "selection_sha256": hashlib.sha256(
            _canonical_json(
                {
                    "receipt_id": selection["receipt_id"],
                    "selected_digests": selection["selected_digests"],
                }
            ).encode("utf-8")
        ).hexdigest(),
        "completed_digests": completed_digests,
        "failed_digests": failed_digests,
        "completed_count": len(completed_digests),
        "failed_count": len(failed_digests),
    }
    _append_receipt(target_dir, record)
    return record


def sweep_job_files(
    storage_dir: Path | str | None = None,
    ttl_seconds: int | float | None = None,
    now: datetime | None = None,
) -> int:
    """Sweep and remove expired terminal job files and orphaned files from storage.

    Deletes files for jobs in terminal states older than TTL, and orphaned files
    with no job row older than TTL.
    Never removes files for running or pending jobs, nor for a job whose
    process is still writing after a deadline closed it (``_writer_active``).
    Logs counts only, never file names derived from user input.

    Each sweep writes a two-phase deletion receipt: the approved selection is
    recorded before any unlink, and the completed/failed outcome after. Receipts
    hold only SHA-256 digests of file names and counts, never media or keys.

    Returns the count of deleted files.
    """
    if storage_dir is None:
        target_dir = get_storage_dir()
    else:
        target_dir = Path(storage_dir)

    if not target_dir.exists():
        return 0

    if ttl_seconds is None:
        try:
            from config import load_config

            ttl_seconds = load_config().job_file_ttl_seconds
        except Exception:
            ttl_seconds = 86_400

    if now is None:
        now_dt = datetime.now(timezone.utc)
    elif isinstance(now, datetime):
        now_dt = now if now.tzinfo is not None else now.replace(tzinfo=timezone.utc)
    elif isinstance(now, (int, float)):
        now_dt = datetime.fromtimestamp(now, tz=timezone.utc)
    else:
        now_dt = datetime.now(timezone.utc)

    terminal_states = {"completed", "failed", "cancelled", "abandoned"}

    # Phase one: select without deleting.
    selected: list[Path] = []
    selected_jobs: dict[Path, dict[str, Any]] = {}
    for entry in sorted(target_dir.iterdir()):
        # The receipt log is the audit trail for these sweeps; never purge it.
        if not entry.is_file() or entry.name == RECEIPT_FILENAME:
            continue

        # Extract job_id from filename pattern: job_<id>_input, job_<id>_output, etc.
        job_id: int | str | None = None
        match = re.match(r"^job_([^_]+)(?:_(?:input|output).*)?$", entry.name)
        if match:
            raw_id = match.group(1)
            job_id = int(raw_id) if raw_id.isdigit() else raw_id

        job = None
        if job_id is not None:
            try:
                from db import get_job

                job = get_job(job_id)
            except Exception:
                job = None

        file_stat = entry.stat()
        file_mtime = datetime.fromtimestamp(file_stat.st_mtime, tz=timezone.utc)

        if job is None:
            # Orphaned file with no job row
            file_age = (now_dt - file_mtime).total_seconds()
            if file_age >= ttl_seconds:
                selected.append(entry)
        elif job.get("_writer_active"):
            # The job was closed by a deadline while its process was still
            # running: never remove artifacts that may still be written.
            continue
        else:
            status = job.get("status")
            if status in terminal_states:
                # Determine job completion / terminal timestamp
                ts_val = (
                    job.get("completed_at")
                    or job.get("failed_at")
                    or job.get("cancelled_at")
                    or job.get("finished_at")
                    or job.get("ended_at")
                    or job.get("updated_at")
                    or job.get("created_at")
                )
                if ts_val is not None:
                    job_dt = _parse_timestamp(ts_val)
                else:
                    job_dt = file_mtime

                job_age = (now_dt - job_dt).total_seconds()
                if job_age >= ttl_seconds:
                    selected.append(entry)
                    selected_jobs[entry] = job
            # If status not in terminal_states (e.g., 'running' or 'pending'), do not remove.

    if not selected:
        return 0

    receipt_id = hashlib.sha256(
        f"{now_dt.isoformat()}|{len(selected)}|{os.getpid()}".encode("utf-8")
    ).hexdigest()[:32]

    # Receipt is durable before the first unlink; if it cannot be written, fail closed.
    selection = record_deletion_selection(target_dir, selected, receipt_id, now_dt)

    # Phase two: perform the approved actions and record the outcome.
    completed: list[Path] = []
    failed: list[Path] = []
    for entry in selected:
        try:
            entry.unlink(missing_ok=True)
            completed.append(entry)
            if entry in selected_jobs:
                selected_jobs[entry]["purged"] = True
        except OSError:
            failed.append(entry)

    record_deletion_completion(target_dir, selection, completed, failed, now_dt)

    purged_count = len(completed)
    if purged_count > 0:
        LOGGER.info("Purged %d stale job files", purged_count)

    return purged_count


purge_stale_job_files = sweep_job_files


# Local blob store for encrypted evidence files.
#
# Evidence is written to a configurable directory (``EVIDENCE_STORAGE_PATH``).
# Before any write the destination path is validated by
# :func:`evidence_storage.assert_safe_destination` so that it can never
# alias the metadata database file, encryption-key material, or the
# application's own source tree.
#
# Environment variables
# ---------------------
# EVIDENCE_STORAGE_PATH
#     Absolute path to the directory that receives evidence blobs.
#     Required when local storage is enabled.  The directory is created on
#     first use if it does not already exist.
# EVIDENCE_STORAGE_KEY_FILE
#     Optional path to a file that holds the symmetric encryption key.
#     When set it is added to the protected-paths set so that evidence
#     blobs can never overwrite it.

def _assert_safe_destination(destination: Path, protected_paths: frozenset[Path]) -> None:
    # Imported lazily: evidence_storage imports this module at load time.
    from evidence_storage import assert_safe_destination

    assert_safe_destination(destination, protected_paths)


@dataclass(frozen=True)
class StorageConfig:
    """Runtime configuration for the local blob store."""

    storage_path: Path
    """Root directory for evidence blobs."""

    protected_paths: frozenset[Path]
    """Canonical paths that blob destinations must not alias."""


def load_storage_config() -> StorageConfig | None:
    """Return a :class:`StorageConfig` built from environment variables.

    Returns ``None`` when ``EVIDENCE_STORAGE_PATH`` is not set, which
    disables local blob storage without raising an error.

    Raises
    ------
    RuntimeError
        When ``EVIDENCE_STORAGE_PATH`` is set but resolves to a path
        that conflicts with a protected file or directory.
    """
    raw = os.getenv("EVIDENCE_STORAGE_PATH", "").strip()
    if not raw:
        return None

    storage_path = Path(raw)
    protected = _collect_protected_paths(storage_path)

    # The storage root itself must not alias any protected path.
    resolved_root = storage_path.resolve()
    for protected_path in protected:
        if _paths_alias(resolved_root, protected_path):
            raise RuntimeError(
                f"EVIDENCE_STORAGE_PATH '{storage_path}' conflicts with "
                f"protected path '{protected_path}'"
            )

    return StorageConfig(
        storage_path=storage_path,
        protected_paths=protected,
    )


class BlobStore:
    """Write and retrieve encrypted evidence blobs under a root directory.

    Parameters
    ----------
    config:
        Storage configuration; obtain via :func:`load_storage_config`.
    """

    def __init__(self, config: StorageConfig) -> None:
        self._config = config

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    def write(self, relative_name: str, data: bytes) -> Path:
        """Persist *data* at *relative_name* inside the storage root.

        Parameters
        ----------
        relative_name:
            A simple filename (or a single-level sub-path).  It must not
            contain path traversal sequences.
        data:
            Raw bytes to write; the caller is responsible for encrypting
            the blob before passing it here.

        Returns
        -------
        Path
            The absolute path of the written file.

        Raises
        ------
        ValueError
            When *relative_name* would escape the storage root or alias a
            protected path.
        RuntimeError
            When an I/O error prevents the write.
        """
        destination = self._resolve_destination(relative_name)
        _assert_safe_destination(destination, self._config.protected_paths)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(data)
        return destination

    def read(self, relative_name: str) -> bytes:
        """Return the raw bytes stored at *relative_name*.

        Raises
        ------
        ValueError
            When *relative_name* would escape the storage root or alias a
            protected path.
        FileNotFoundError
            When no blob exists for the given name.
        """
        destination = self._resolve_destination(relative_name)
        _assert_safe_destination(destination, self._config.protected_paths)
        return destination.read_bytes()

    def delete(self, relative_name: str) -> bool:
        """Remove the blob at *relative_name*.

        Returns ``True`` if the file was deleted, ``False`` if it did not
        exist.  Raises :class:`ValueError` on path-safety violations.
        """
        destination = self._resolve_destination(relative_name)
        _assert_safe_destination(destination, self._config.protected_paths)
        try:
            destination.unlink()
            return True
        except FileNotFoundError:
            return False

    def collect_unreferenced(self, referenced_names: set[str]) -> list[Path]:
        """Return paths of blobs not in *referenced_names* (for GC).

        Walks the storage root and any nested sub-directories permitted by
        :meth:`write`, comparing each file's normalized POSIX relative path
        against *referenced_names*. Symlinks (both files and directories) are
        never followed, ensuring collection cannot traverse or report paths
        outside the storage root. The caller decides whether to delete the
        returned paths.
        """
        storage_root = self._config.storage_path.resolve()
        if not storage_root.is_dir():
            return []

        normalized_refs = {
            Path(name.replace("\\", "/")).as_posix()
            for name in referenced_names
            if name
        }

        unreferenced: list[Path] = []
        for current_root, dirnames, filenames in os.walk(storage_root, followlinks=False):
            current_dir = Path(current_root)
            # Never descend into symlinked subdirectories.
            dirnames[:] = sorted(
                d for d in dirnames if not (current_dir / d).is_symlink()
            )
            for filename in sorted(filenames):
                entry = current_dir / filename
                if entry.is_symlink() or not entry.is_file():
                    continue
                resolved = entry.resolve()
                try:
                    rel_posix = resolved.relative_to(storage_root).as_posix()
                except ValueError:
                    continue
                if rel_posix not in normalized_refs:
                    unreferenced.append(resolved)
        return unreferenced

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    def _resolve_destination(self, relative_name: str) -> Path:
        """Resolve *relative_name* relative to the storage root.

        Raises :class:`ValueError` when the resolved path escapes the root.
        """
        if not relative_name or not relative_name.strip():
            raise ValueError("evidence blob name must not be empty")

        # Reject obvious traversal markers before resolving.
        candidate = Path(relative_name)
        if candidate.is_absolute():
            raise ValueError(
                f"evidence blob name must be relative, got: {relative_name!r}"
            )

        storage_root = self._config.storage_path.resolve()
        destination = (storage_root / candidate).resolve()

        # Ensure the destination stays inside the storage root.
        try:
            destination.relative_to(storage_root)
        except ValueError:
            raise ValueError(
                f"evidence blob name '{relative_name}' escapes the storage root"
            )

        return destination


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _collect_protected_paths(storage_path: Path) -> frozenset[Path]:
    """Build the set of canonical paths that destinations must not alias.

    Always protects:

    * The application source directory (the directory containing this
      file, resolved to its real path).
    * The key file named by ``EVIDENCE_STORAGE_KEY_FILE``, if set.
    * The database file named by ``DATABASE_URL`` when it uses the
      ``sqlite:///`` scheme (the PostgreSQL URL used in production does
      not map to a local path).

    Parameters
    ----------
    storage_path:
        The configured storage root; included so callers can pass it
        through ``assert_safe_destination`` for the root-conflict check.
    """
    protected: set[Path] = set()

    # --- application source tree ---
    source_root = Path(__file__).resolve().parent
    protected.add(source_root)

    # --- optional encryption-key file ---
    key_file_raw = os.getenv("EVIDENCE_STORAGE_KEY_FILE", "").strip()
    if key_file_raw:
        protected.add(Path(key_file_raw).resolve())

    # --- SQLite metadata database (if DATABASE_URL points to a file) ---
    db_url = os.getenv("DATABASE_URL", "").strip()
    if db_url.startswith("sqlite:///"):
        db_file_path = db_url[len("sqlite:///"):]
        if db_file_path:
            protected.add(Path(db_file_path).resolve())

    return frozenset(protected)


def _paths_alias(resolved_a: Path, resolved_b: Path) -> bool:
    """Return ``True`` when *a* is equal to or a child of *b*, or vice-versa."""
    if resolved_a == resolved_b:
        return True
    try:
        resolved_a.relative_to(resolved_b)
        return True
    except ValueError:
        pass
    try:
        resolved_b.relative_to(resolved_a)
        return True
    except ValueError:
        pass
    return False


STORAGE_QUOTA_EXHAUSTED = "STORAGE_QUOTA_EXHAUSTED"
EVIDENCE_CORRUPTED = "EVIDENCE_CORRUPTED"
STORAGE_IO_UNAVAILABLE = "STORAGE_IO_UNAVAILABLE"

_WINDOWS_DISK_FULL_WINERRORS = frozenset({39, 112, 1816})


class EvidenceStorageOperationalError(RuntimeError):
    """Privacy-safe operational storage error carrying a stable reason code."""

    reason_code: str = STORAGE_IO_UNAVAILABLE
    retryable: bool = True
    quarantine_eligible: bool = False
    http_status: int = 503

    def __init__(self, message: str | None = None) -> None:
        super().__init__(message or self.reason_code)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": False,
            "reasonCode": self.reason_code,
            "retryable": self.retryable,
            "quarantined": False,
        }


class StorageQuotaExhaustedError(EvidenceStorageOperationalError):
    """Raised when disk free space or configured storage quota is exhausted."""

    reason_code = STORAGE_QUOTA_EXHAUSTED
    retryable = True
    quarantine_eligible = False
    http_status = 507


class EvidenceCorruptionError(EvidenceStorageOperationalError):
    """Raised when ciphertext authentication or canonical digest verification fails."""

    reason_code = EVIDENCE_CORRUPTED
    retryable = False
    quarantine_eligible = True
    http_status = 422


class StorageIOUnavailableError(EvidenceStorageOperationalError):
    """Raised on non-corruption, non-quota storage I/O failures."""

    reason_code = STORAGE_IO_UNAVAILABLE
    retryable = True
    quarantine_eligible = False
    http_status = 503


def is_quota_or_capacity_error(exc: BaseException) -> bool:
    """Return True when *exc* represents disk-full or storage quota exhaustion."""
    if isinstance(exc, StorageQuotaExhaustedError):
        return True
    if not isinstance(exc, OSError):
        return False
    quota_errnos = {errno.ENOSPC}
    edquot = getattr(errno, "EDQUOT", None)
    if edquot is not None:
        quota_errnos.add(edquot)
    if exc.errno in quota_errnos:
        return True
    winerror = getattr(exc, "winerror", None)
    if winerror in _WINDOWS_DISK_FULL_WINERRORS:
        return True
    return False


def classify_storage_exception(exc: BaseException) -> EvidenceStorageOperationalError:
    """Map low-level storage or crypto exceptions into stable operational reason codes."""
    if isinstance(exc, EvidenceStorageOperationalError):
        return exc
    if type(exc).__name__ == "InvalidToken":
        return EvidenceCorruptionError("evidence failed cryptographic authentication")
    if is_quota_or_capacity_error(exc):
        return StorageQuotaExhaustedError("storage capacity or quota exhausted")
    if isinstance(exc, OSError):
        return StorageIOUnavailableError("storage I/O unavailable")
    return StorageIOUnavailableError("unexpected storage operational failure")


def _positive_env_bytes(name: str) -> int | None:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return None
    try:
        parsed = int(raw.strip())
    except ValueError as exc:
        raise RuntimeError(f"{name} must be an integer") from exc
    if parsed <= 0:
        raise RuntimeError(f"{name} must be positive")
    return parsed


def directory_used_bytes(target_dir: Path) -> int:
    if not target_dir.exists():
        return 0
    total = 0
    for root, _dirs, files in os.walk(target_dir):
        for name in files:
            try:
                total += (Path(root) / name).stat().st_size
            except OSError:
                continue
    return total


def check_storage_capacity(
    target_dir: Path | str,
    required_bytes: int,
    *,
    quota_bytes: int | None = None,
    min_free_bytes: int | None = None,
) -> None:
    """Verify configured quota and filesystem free capacity before writing bytes."""
    if required_bytes < 0:
        raise ValueError("required_bytes must be non-negative")
    directory = Path(target_dir)
    directory.mkdir(parents=True, exist_ok=True)

    effective_quota = (
        quota_bytes
        if quota_bytes is not None
        else _positive_env_bytes("HARPOCRATES_STORAGE_QUOTA_BYTES")
    )
    if effective_quota is not None:
        used = directory_used_bytes(directory)
        if used + required_bytes > effective_quota:
            raise StorageQuotaExhaustedError("configured storage byte quota exceeded")

    effective_min_free = (
        min_free_bytes
        if min_free_bytes is not None
        else (_positive_env_bytes("HARPOCRATES_STORAGE_MIN_FREE_BYTES") or 0)
    )
    try:
        usage = shutil.disk_usage(directory)
    except OSError as exc:
        raise classify_storage_exception(exc) from exc
    if usage.free < required_bytes + effective_min_free:
        raise StorageQuotaExhaustedError("insufficient filesystem free capacity")


def atomic_write_blob_bytes(
    target_path: Path | str,
    payload: bytes,
    *,
    quota_bytes: int | None = None,
    min_free_bytes: int | None = None,
) -> int:
    """Write blob bytes atomically while preserving existing files on quota exhaustion."""
    dest = Path(target_path)
    parent = dest.parent
    check_storage_capacity(
        parent,
        len(payload),
        quota_bytes=quota_bytes,
        min_free_bytes=min_free_bytes,
    )
    fd: int | None = None
    tmp_path: str | None = None
    try:
        fd, tmp_path = tempfile.mkstemp(dir=str(parent), prefix=".blob_", suffix=".tmp")
        handle = os.fdopen(fd, "wb")
        fd = None
        with handle:
            handle.write(payload)
            handle.flush()
        if os.name == "posix":
            try:
                os.chmod(tmp_path, 0o600)
            except OSError:
                pass
        os.replace(tmp_path, dest)
        tmp_path = None
        return len(payload)
    except BaseException as exc:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        if isinstance(exc, (OSError, EvidenceStorageOperationalError)):
            raise classify_storage_exception(exc) from exc
        raise

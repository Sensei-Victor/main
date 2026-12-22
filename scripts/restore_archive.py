#!/usr/bin/env python3
"""Validate and safely extract a Harpocrates backup archive."""
from __future__ import annotations
import hashlib, json, os, re, shutil, sys, tarfile
from pathlib import Path, PurePosixPath

class ArchiveValidationError(ValueError):
    """Raised when an archive is unsafe or fails integrity validation."""

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

def _member_path(name: str) -> PurePosixPath:
    if not name or "\x00" in name or "\\" in name:
        raise ArchiveValidationError(f"unsafe archive path: {name!r}")
    # PurePosixPath normalizes repeated separators and dot segments, so inspect
    # the original components before constructing the normalized path.
    raw_parts = name.split("/")
    if raw_parts[-1] == "" and name.endswith("/"):
        raw_parts.pop()
    if any(part in ("", ".", "..") for part in raw_parts):
        raise ArchiveValidationError(f"unsafe archive path: {name!r}")
    path = PurePosixPath(name)
    if path.is_absolute():
        raise ArchiveValidationError(f"unsafe archive path: {name!r}")
    if path.parts and re.match(r"^[A-Za-z]:", path.parts[0]):
        raise ArchiveValidationError(f"drive-qualified archive path: {name!r}")
    return path

def _load_manifest(archive: tarfile.TarFile, member: tarfile.TarInfo) -> dict:
    stream = archive.extractfile(member)
    if stream is None:
        raise ArchiveValidationError("manifest.json is not a regular file")
    try:
        manifest = json.load(stream)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ArchiveValidationError("manifest.json is not valid JSON") from exc
    if not isinstance(manifest, dict) or not isinstance(manifest.get("items"), dict):
        raise ArchiveValidationError("manifest must contain an items object")
    items, integrity = manifest["items"], manifest.get("integrity")
    if not isinstance(integrity, dict):
        raise ArchiveValidationError("manifest integrity metadata is missing")
    if integrity.get("algorithm") != "sha256-256" or integrity.get("count") != len(items):
        raise ArchiveValidationError("manifest integrity metadata is invalid")
    for name, digest in items.items():
        if (not isinstance(name, str) or not name or name in (".", "..")
                or "/" in name or "\\" in name or "\x00" in name):
            raise ArchiveValidationError(f"invalid manifest item name: {name!r}")
        if not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest):
            raise ArchiveValidationError(f"invalid SHA-256 digest for {name!r}")
    return manifest

def validate_and_extract(archive_path: Path, destination: Path) -> Path:
    """Validate the complete tar before writing any member to destination."""
    destination.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive_path, mode="r:gz") as archive:
        members = archive.getmembers()
        if not members:
            raise ArchiveValidationError("backup archive is empty")
        seen, roots, manifests, regular_files = set(), set(), [], []
        for member in members:
            path = _member_path(member.name.rstrip("/") if member.isdir() else member.name)
            normalized = path.as_posix()
            if normalized in seen:
                raise ArchiveValidationError(f"duplicate archive entry: {normalized}")
            seen.add(normalized)
            roots.add(path.parts[0])
            if member.isdir():
                continue
            if not member.isfile():
                raise ArchiveValidationError(f"unsupported archive entry type: {normalized}")
            if len(path.parts) < 2:
                raise ArchiveValidationError("archive files must be inside one backup directory")
            regular_files.append((member, path))
            if normalized.endswith("/manifest.json"):
                manifests.append(member)
        if len(roots) != 1:
            raise ArchiveValidationError("archive must contain exactly one top-level directory")
        root_name = next(iter(roots))
        if len(manifests) != 1 or manifests[0].name.rstrip("/") != f"{root_name}/manifest.json":
            raise ArchiveValidationError("archive must contain exactly one root manifest.json")
        if not any(m.name.rstrip("/") == root_name and m.isdir() for m in members):
            raise ArchiveValidationError("archive root directory entry is missing")
        manifest = _load_manifest(archive, manifests[0])
        by_basename = {}
        for member, path in regular_files:
            if path.as_posix() != f"{root_name}/manifest.json":
                by_basename.setdefault(path.name, []).append(member)
        verified = set()
        for name, expected in manifest["items"].items():
            matches = by_basename.get(name, [])
            if len(matches) != 1:
                raise ArchiveValidationError(f"manifest item {name!r} must match exactly one archived file")
            member = matches[0]
            stream = archive.extractfile(member)
            if stream is None:
                raise ArchiveValidationError(f"cannot read archived file: {name}")
            digest = hashlib.sha256()
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
            if digest.hexdigest() != expected:
                raise ArchiveValidationError(f"SHA-256 mismatch for {name!r}")
            verified.add(member.name)
        if len(verified) != len(manifest["items"]):
            raise ArchiveValidationError("not all manifest items were verified")
        root_path = destination / root_name
        if root_path.exists():
            raise ArchiveValidationError(f"restore destination already exists: {root_path}")
        root_path.mkdir(mode=0o700)
        try:
            for member in members:
                path = _member_path(member.name.rstrip("/") if member.isdir() else member.name)
                relative = path.parts[1:]
                target = root_path.joinpath(*relative) if relative else root_path
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True, mode=0o700)
                    continue
                target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                source = archive.extractfile(member)
                if source is None:
                    raise ArchiveValidationError(f"cannot read archived file: {member.name}")
                fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as output:
                    while True:
                        chunk = source.read(1024 * 1024)
                        if not chunk:
                            break
                        output.write(chunk)
        except Exception:
            shutil.rmtree(root_path, ignore_errors=True)
            raise
    return root_path

def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("Usage: restore_archive.py <archive.tar.gz> <destination>", file=sys.stderr)
        return 2
    try:
        restored = validate_and_extract(Path(argv[1]), Path(argv[2]))
    except (ArchiveValidationError, OSError, tarfile.TarError) as exc:
        print(f"restore archive rejected: {exc}", file=sys.stderr)
        return 1
    print(restored)
    return 0

if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

#!/usr/bin/env python3
"""Unified circuit build, generation, export, and Soroban artifact preparation tool.

Provides a single tested entry point for building Noir circuits, generating
UltraHonk proofs, exporting proof hex artifacts, and preparing Soroban verifier keys.
All actions enforce toolchain versions pinned in ``zk/toolchain.lock.json``.

Subcommands:
    build           Compile circuits, generate verification keys, and optionally prove/verify.
                    Supports single-circuit builds or double-build reproducibility checks across all circuits.
    generate        Generate witness and proof for a specific circuit (e.g. silent_witness or aggregator).
    export          Export proof, public inputs, and verification key as hex JSON for any circuit.
    prepare-soroban Convert bb UltraHonk verification key into Soroban big-endian verifier format.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterator, Sequence, TextIO

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_LOCK = REPO_ROOT / "zk" / "toolchain.lock.json"
DEFAULT_MANIFEST = REPO_ROOT / "zk" / "artifacts.manifest.json"
TOOL_MANIFEST = REPO_ROOT / "zk" / "tools" / "artifact_manifest.py"

DEFAULT_CIRCUITS: tuple[str, ...] = (
    "silent_witness",
    "silent_witness_helper",
    "silent_witness_aggregator",
    "silent_witness_aggregator_helper",
    "revocation_witness",
    "revocation_witness_helper",
    "selective_disclosure",
    "redacted_ancestry",
    "redacted_ancestry_helper",
)

BN254_MODULUS = 21888242871839275222246405745257275088548364400416034343698204186575808495617

EXIT_OK = 0
EXIT_DRIFT = 1
EXIT_USAGE = 2
EXIT_FATAL = 3
# Stable, documented exit codes for machine consumers (see zk/noir/README.md).
# EXIT_MISSING_TOOL: a required external tool (nargo/bb) is absent or unusable.
# EXIT_DIGEST_DRIFT: toolchain version or artifact digest drifted from the lock/manifest.
EXIT_MISSING_TOOL = 4
EXIT_DIGEST_DRIFT_CODE = 5

HERMETIC_ENV = {
    "SOURCE_DATE_EPOCH": "0",
    "TZ": "UTC",
    "LC_ALL": "C",
    "LANG": "C",
    "NARGO_BACKEND_PATH": "",
    "RUST_BACKTRACE": "0",
    "PYTHONHASHSEED": "0",
}


class BuildError(RuntimeError):
    """Fatal build error; carries no private material."""

    def __init__(self, message: str, exit_code: int = EXIT_FATAL) -> None:
        super().__init__(message)
        self.exit_code = exit_code


def signal(event: str, detail: str = "", **fields: Any) -> None:
    """Emit one privacy-safe structured signal on stderr."""
    payload = {"event": event, "detail": detail, **fields} if detail else {"event": event, **fields}
    print(json.dumps(payload, sort_keys=True, separators=(",", ":")), file=sys.stderr)


def get_hermetic_env() -> dict[str, str]:
    env = os.environ.copy()
    env.update(HERMETIC_ENV)
    return env


def apply_umask() -> None:
    if hasattr(os, "umask"):
        try:
            os.umask(0o022)
        except OSError:
            pass


@dataclass(frozen=True)
class ToolchainInfo:
    expected_nargo: str
    expected_bb: str
    actual_nargo: str
    actual_bb: str
    proving_scheme: str
    oracle_hash: str


def load_toolchain_lock(lock_path: Path) -> dict[str, Any]:
    if not lock_path.is_file():
        raise BuildError(f"toolchain lock missing: {lock_path}")
    try:
        return json.loads(lock_path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise BuildError(f"unreadable toolchain lock: {exc}") from exc


def extract_semver(text: str) -> str:
    match = re.search(r"(\d+\.\d+\.\d+(?:-[A-Za-z0-9.]+)?)|(\d+\.\d+\.\d+)", text)
    return match.group(0) if match else ""


def check_toolchain(
    lock_path: Path | None = None,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> ToolchainInfo:
    lock_path = lock_path or DEFAULT_LOCK
    lock = load_toolchain_lock(lock_path)
    toolchain = lock.get("toolchain", {})
    expected_nargo = toolchain.get("nargo", {}).get("version", "")
    expected_bb = toolchain.get("barretenberg", {}).get("version", "")
    proving_scheme = toolchain.get("proving_scheme", "ultra_honk")
    oracle_hash = toolchain.get("oracle_hash", "keccak")

    # Verify nargo
    try:
        proc_nargo = runner(
            ["nargo", "--version"],
            capture_output=True,
            text=True,
            check=False,
            env=get_hermetic_env(),
        )
    except FileNotFoundError as exc:
        raise BuildError(
            "nargo not on PATH; see zk/noir/README.md", exit_code=EXIT_MISSING_TOOL
        ) from exc

    if proc_nargo.returncode != 0:
        raise BuildError(
            "nargo not on PATH; see zk/noir/README.md", exit_code=EXIT_MISSING_TOOL
        )

    actual_nargo = extract_semver((proc_nargo.stdout or "") + (proc_nargo.stderr or ""))
    if actual_nargo != expected_nargo:
        raise BuildError(
            f"nargo version drift: expected {expected_nargo}, found {actual_nargo or 'unknown'}",
            exit_code=EXIT_DIGEST_DRIFT_CODE,
        )

    # Verify bb
    try:
        proc_bb = runner(
            ["bb", "--version"],
            capture_output=True,
            text=True,
            check=False,
            env=get_hermetic_env(),
        )
    except FileNotFoundError as exc:
        raise BuildError(
            "bb not on PATH; see zk/noir/README.md", exit_code=EXIT_MISSING_TOOL
        ) from exc

    if proc_bb.returncode != 0:
        raise BuildError(
            "bb not on PATH; see zk/noir/README.md", exit_code=EXIT_MISSING_TOOL
        )

    actual_bb = extract_semver((proc_bb.stdout or "") + (proc_bb.stderr or ""))
    if actual_bb != expected_bb:
        raise BuildError(
            f"bb version drift: expected {expected_bb}, found {actual_bb or 'unknown'}",
            exit_code=EXIT_DIGEST_DRIFT_CODE,
        )

    signal("toolchain.pinned", detail=f"nargo={actual_nargo} bb={actual_bb}")
    return ToolchainInfo(
        expected_nargo=expected_nargo,
        expected_bb=expected_bb,
        actual_nargo=actual_nargo,
        actual_bb=actual_bb,
        proving_scheme=proving_scheme,
        oracle_hash=oracle_hash,
    )


def run_command(
    cmd: Sequence[str],
    cwd: Path,
    err_msg: str,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> subprocess.CompletedProcess[str]:
    try:
        proc = runner(
            list(cmd),
            cwd=str(cwd),
            capture_output=True,
            text=True,
            check=False,
            env=get_hermetic_env(),
        )
    except FileNotFoundError as exc:
        raise BuildError(f"{err_msg}: command {cmd[0]} not found") from exc

    if proc.returncode != 0:
        err_detail = proc.stderr.strip() or proc.stdout.strip()
        msg = f"{err_msg}: {err_detail}" if err_detail else err_msg
        raise BuildError(msg)
    return proc


def normalize_vk_layout(target_dir: Path) -> None:
    for name in ("vk", "vk_fields.json"):
        dir_path = target_dir / name
        nested_file = dir_path / name
        if dir_path.is_dir() and nested_file.is_file():
            tmp_file = target_dir / f"{name}.tmp"
            nested_file.rename(tmp_file)
            shutil.rmtree(dir_path)
            tmp_file.rename(dir_path)


def compile_circuit(
    circuit: str,
    toolchain: ToolchainInfo,
    repo_root: Path = REPO_ROOT,
    clean: bool = True,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    write_vk_flag: bool | None = None,
    prove: bool = False,
) -> None:
    circuit_dir = repo_root / "zk" / "noir" / circuit
    if not circuit_dir.is_dir():
        signal("circuit.skipped", detail=circuit)
        return

    target_dir = circuit_dir / "target"
    if clean and target_dir.exists():
        shutil.rmtree(target_dir, ignore_errors=True)

    target_dir.mkdir(parents=True, exist_ok=True)

    run_command(["nargo", "check"], circuit_dir, f"nargo check failed for {circuit}", runner=runner)
    run_command(["nargo", "compile"], circuit_dir, f"nargo compile failed for {circuit}", runner=runner)
    signal("circuit.compiled", detail=circuit)

    should_write_vk = write_vk_flag
    if should_write_vk is None:
        should_write_vk = circuit in ("silent_witness", "silent_witness_aggregator")

    bytecode_path = target_dir / f"{circuit}.json"
    if should_write_vk and bytecode_path.is_file():
        run_command(
            [
                "bb",
                "write_vk",
                "--scheme",
                toolchain.proving_scheme,
                "--oracle_hash",
                toolchain.oracle_hash,
                "--bytecode_path",
                f"./target/{circuit}.json",
                "--output_path",
                "./target",
                "--output_format",
                "bytes_and_fields",
            ],
            circuit_dir,
            f"bb write_vk failed for {circuit}",
            runner=runner,
        )
        normalize_vk_layout(target_dir)
        signal("vk.written", detail=circuit)

    if prove:
        run_command(
            ["nargo", "execute", "witness"],
            circuit_dir,
            f"nargo execute witness failed for {circuit}",
            runner=runner,
        )
        run_command(
            [
                "bb",
                "prove",
                "--scheme",
                toolchain.proving_scheme,
                "--oracle_hash",
                toolchain.oracle_hash,
                "--bytecode_path",
                f"./target/{circuit}.json",
                "--witness_path",
                "./target/witness.gz",
                "--output_path",
                "./target",
                "--output_format",
                "bytes_and_fields",
            ],
            circuit_dir,
            f"bb prove failed for {circuit}",
            runner=runner,
        )
        run_command(
            [
                "bb",
                "verify",
                "--scheme",
                toolchain.proving_scheme,
                "--oracle_hash",
                toolchain.oracle_hash,
                "--vk_path",
                "./target/vk",
                "--proof_path",
                "./target/proof",
                "--public_inputs_path",
                "./target/public_inputs",
            ],
            circuit_dir,
            f"bb verify failed for {circuit}",
            runner=runner,
        )
        signal("proof.verified", detail=circuit)


def build_all_circuits(
    label: str,
    toolchain: ToolchainInfo,
    repo_root: Path = REPO_ROOT,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> None:
    signal("build.start", detail=label)
    for circuit in DEFAULT_CIRCUITS:
        compile_circuit(circuit, toolchain, repo_root=repo_root, runner=runner)
    signal("build.done", detail=label)


def run_manifest_tool(
    args: Sequence[str],
    repo_root: Path = REPO_ROOT,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> int:
    cmd = [sys.executable, str(TOOL_MANIFEST), *args]
    proc = runner(
        cmd,
        cwd=str(repo_root),
        check=False,
        env=get_hermetic_env(),
    )
    return proc.returncode


def _stage_build_outputs(repo_root: Path, isolated_dir: Path, lock_path: Path) -> None:
    """Copy declared build artifacts and provenance sources into an isolated output directory."""
    lock = load_toolchain_lock(lock_path)
    isolated_dir.mkdir(parents=True, exist_ok=True)

    for entry in lock.get("artifacts", []):
        rel_path = entry.get("path")
        if not rel_path:
            continue
        src = repo_root / rel_path
        if src.is_file():
            dst = isolated_dir / rel_path
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)

    for pattern in lock.get("provenance_sources", {}).get("globs", []):
        for src in sorted(repo_root.glob(pattern)):
            if src.is_file():
                rel = src.relative_to(repo_root)
                dst = isolated_dir / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)


def run_two_build_comparison(
    *,
    toolchain: ToolchainInfo,
    lock_path: Path,
    manifest_path: Path,
    repo_root: Path = REPO_ROOT,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    report_path: Path | None = None,
    report_format: str = "json",
    allow_metadata_drift: bool = False,
) -> int:
    """Run two clean builds in isolated output directories and compare canonical digests."""
    with tempfile.TemporaryDirectory() as work_dir:
        work = Path(work_dir)
        build_1_dir = work / "build_1"
        build_2_dir = work / "build_2"
        first_manifest = work / "first.json"
        second_manifest = work / "second.json"

        build_all_circuits("first", toolchain, repo_root=repo_root, runner=runner)
        _stage_build_outputs(repo_root, build_1_dir, lock_path)
        status = run_manifest_tool(
            ["--lock", str(lock_path), "write", "--root", str(build_1_dir), "--output", str(first_manifest)],
            repo_root=repo_root,
            runner=runner,
        )
        if status != 0:
            raise BuildError("manifest write failed on first build", exit_code=status)

        build_all_circuits("second", toolchain, repo_root=repo_root, runner=runner)
        _stage_build_outputs(repo_root, build_2_dir, lock_path)
        status = run_manifest_tool(
            ["--lock", str(lock_path), "write", "--root", str(build_2_dir), "--output", str(second_manifest)],
            repo_root=repo_root,
            runner=runner,
        )
        if status != 0:
            raise BuildError("manifest write failed on second build", exit_code=status)

        compare_args = [
            "--lock",
            str(lock_path),
            "compare",
            str(first_manifest),
            str(second_manifest),
            "--first-dir",
            "build_1",
            "--second-dir",
            "build_2",
        ]
        if report_path is not None:
            compare_args.extend(["--report", str(report_path), "--report-format", report_format])
        if allow_metadata_drift:
            compare_args.append("--allow-metadata-drift")

        compare_status = run_manifest_tool(
            compare_args,
            repo_root=repo_root,
            runner=runner,
        )
        if compare_status != 0:
            signal("run.failed", detail="builds are not reproducible")
            return compare_status

        publish_manifest_file(
            second_manifest,
            manifest_path,
            lock_path,
            repo_root=repo_root,
            runner=runner,
        )
        signal("run.ok", detail="reproducible; manifest written")
        return EXIT_OK


@contextmanager
def _staged_manifest_path(manifest_path: Path) -> Iterator[Path]:
    """Yield a staging path on the target's filesystem for atomic replacement."""
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    staging_dir = Path(
        tempfile.mkdtemp(prefix=f".{manifest_path.name}.", dir=str(manifest_path.parent))
    )
    try:
        yield staging_dir / manifest_path.name
    finally:
        shutil.rmtree(staging_dir, ignore_errors=True)


def _display_path(path: Path, repo_root: Path) -> str:
    try:
        return str(path.resolve().relative_to(repo_root.resolve()))
    except ValueError:
        return str(path)


def promote_staged_manifest(
    staged: Path,
    manifest_path: Path,
    lock_path: Path,
    repo_root: Path = REPO_ROOT,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    verify: bool = True,
) -> None:
    """Verify a staged manifest, then atomically publish it over ``manifest_path``.

    Verification re-digests the built tree through the manifest tool, so a
    staged manifest that does not match what was built never replaces the
    previous one. ``os.replace`` is atomic on the same filesystem, so readers
    see either the old manifest or the verified new one.
    """
    if verify:
        status = run_manifest_tool(
            ["--lock", str(lock_path), "verify", "--manifest", str(staged)],
            repo_root=repo_root,
            runner=runner,
        )
        if status != 0:
            raise BuildError(
                "staged manifest failed verification; previous manifest retained",
                exit_code=status,
            )
    os.replace(staged, manifest_path)
    signal("manifest.promoted", path=_display_path(manifest_path, repo_root))


def write_manifest_atomically(
    lock_path: Path,
    manifest_path: Path,
    repo_root: Path = REPO_ROOT,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    verify: bool = True,
) -> None:
    """Write, verify, and atomically publish a fresh artifact manifest."""
    with _staged_manifest_path(manifest_path) as staged:
        status = run_manifest_tool(
            [
                "--lock",
                str(lock_path),
                "write",
                "--root",
                str(repo_root),
                "--output",
                str(staged),
            ],
            repo_root=repo_root,
            runner=runner,
        )
        if status != 0:
            raise BuildError(
                "manifest write failed; previous manifest retained", exit_code=status
            )
        if not staged.is_file():
            raise BuildError("manifest write produced no output; previous manifest retained")
        promote_staged_manifest(
            staged,
            manifest_path,
            lock_path,
            repo_root=repo_root,
            runner=runner,
            verify=verify,
        )


def publish_manifest_file(
    source: Path,
    manifest_path: Path,
    lock_path: Path,
    repo_root: Path = REPO_ROOT,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    verify: bool = True,
) -> None:
    """Verify and atomically publish an already-written manifest file."""
    with _staged_manifest_path(manifest_path) as staged:
        shutil.copyfile(source, staged)
        promote_staged_manifest(
            staged,
            manifest_path,
            lock_path,
            repo_root=repo_root,
            runner=runner,
            verify=verify,
        )


def cmd_build(
    args: argparse.Namespace,
    repo_root: Path = REPO_ROOT,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> int:
    apply_umask()
    lock_path = Path(args.lock) if args.lock else (repo_root / "zk" / "toolchain.lock.json")
    manifest_path = Path(args.manifest) if args.manifest else (repo_root / "zk" / "artifacts.manifest.json")

    # If check-coverage requested
    if args.check_coverage:
        return run_manifest_tool(["--lock", str(lock_path), "check-coverage"], repo_root=repo_root, runner=runner)

    circuit = args.circuit or "all"
    if args.all:
        circuit = "all"

    # For builds, check coverage gate first when building all
    if circuit == "all":
        cov_status = run_manifest_tool(["--lock", str(lock_path), "check-coverage"], repo_root=repo_root, runner=runner)
        if cov_status != 0:
            raise BuildError("circuit coverage check failed; see drift.finding above", exit_code=cov_status)

    toolchain = check_toolchain(lock_path=lock_path, runner=runner)

    if circuit != "all":
        compile_circuit(
            circuit,
            toolchain,
            repo_root=repo_root,
            clean=args.clean,
            runner=runner,
            write_vk_flag=args.vk if args.vk else None,
            prove=args.prove,
        )
        signal("circuit.done", detail=circuit)
        return EXIT_OK

    # Building all circuits under specified mode
    mode = "double"
    if args.single:
        mode = "single"
    elif args.verify:
        mode = "verify"

    if mode == "single":
        build_all_circuits("single", toolchain, repo_root=repo_root, runner=runner)
        write_manifest_atomically(
            lock_path,
            manifest_path,
            repo_root=repo_root,
            runner=runner,
        )
        signal("run.ok", detail="manifest written")
        return EXIT_OK

    if mode == "verify":
        build_all_circuits("verify", toolchain, repo_root=repo_root, runner=runner)
        # Pre-package stale-dependency check (#1215): a source or helper
        # whose digest changed since the manifest was recorded makes the
        # derived artifact stale. The manifest tool's verify command
        # reports this; we surface the same signal here before packaging.
        status = run_manifest_tool(
            ["--lock", str(lock_path), "verify", "--manifest", str(manifest_path)],
            repo_root=repo_root,
            runner=runner,
        )
        return status

    # Double build in isolated output directories
    report_path = Path(args.report) if getattr(args, "report", None) else None
    report_format = getattr(args, "report_format", "json") or "json"
    allow_metadata_drift = bool(getattr(args, "allow_metadata_drift", False))
    return run_two_build_comparison(
        toolchain=toolchain,
        lock_path=lock_path,
        manifest_path=manifest_path,
        repo_root=repo_root,
        runner=runner,
        report_path=report_path,
        report_format=report_format,
        allow_metadata_drift=allow_metadata_drift,
    )


def cmd_sign_release(args: argparse.Namespace, repo_root: Path = REPO_ROOT) -> int:
    """Sign the current artifact manifest with a caller-supplied key."""
    import hashlib as _hashlib
    from artifact_manifest import (
        _load_manifest,
        load_lock,
        sha256_hex,
        sign_manifest,
        serialize_manifest,
    )

    lock_path = Path(args.lock) if args.lock else (repo_root / "zk" / "toolchain.lock.json")
    manifest_path = Path(args.manifest) if args.manifest else (repo_root / "zk" / "artifacts.manifest.json")
    output_path = Path(args.output) if args.output else (repo_root / "zk" / "release.manifest.json")

    key: bytes = b""
    if args.key_file:
        key = Path(args.key_file).read_bytes()
    if not key:
        env_key = os.environ.get("HARPOCRATES_RELEASE_KEY", "").strip()
        if env_key:
            key = env_key.encode("utf-8")
    if not key:
        raise BuildError("signing key required: --key-file or HARPOCRATES_RELEASE_KEY")

    lock = load_lock(lock_path)
    manifest = _load_manifest(manifest_path)

    toolchain = {
        "nargo": lock.toolchain["nargo"]["version"],
        "barretenberg": lock.toolchain["barretenberg"]["version"],
        "proving_scheme": lock.toolchain["proving_scheme"],
        "oracle_hash": lock.toolchain["oracle_hash"],
    }
    source_revision = sha256_hex(
        json.dumps(manifest.get("provenance", {}), sort_keys=True, separators=(",", ":")).encode("utf-8")
    )
    artifacts = {entry["path"]: entry["normalized_sha256"] for entry in manifest["artifacts"]}

    signed = sign_manifest(
        toolchain=toolchain,
        source_revision=source_revision,
        artifacts=artifacts,
        signing_key=key,
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(serialize_manifest(signed), encoding="utf-8")
    print(json.dumps({"signed": str(output_path), "artifacts": len(artifacts)}))
    return EXIT_OK


def cmd_export(args: argparse.Namespace, repo_root: Path = REPO_ROOT) -> int:
    circuit = args.circuit or "silent_witness"
    target_dir = Path(args.target_dir) if args.target_dir else (repo_root / "zk" / "noir" / circuit / "target")

    files = {
        "proof": target_dir / "proof",
        "publicInputs": target_dir / "public_inputs",
        "verificationKey": target_dir / "vk",
    }

    for key, path in files.items():
        if not path.is_file():
            raise BuildError(f"Missing {key} artifact at {path}. Run build first.")

    result = {
        "proof": files["proof"].read_bytes().hex(),
        "publicInputs": files["publicInputs"].read_bytes().hex(),
        "verificationKey": files["verificationKey"].read_bytes().hex(),
    }

    output_str = json.dumps(result, indent=2)
    print(output_str)

    if args.output:
        Path(args.output).write_text(output_str, encoding="utf-8")

    return EXIT_OK


def cmd_prepare_soroban(args: argparse.Namespace, repo_root: Path = REPO_ROOT) -> int:
    circuit = args.circuit or "silent_witness"
    target_dir = Path(args.target_dir) if args.target_dir else (repo_root / "zk" / "noir" / circuit / "target")
    vk_path = target_dir / "vk"
    soroban_vk_path = target_dir / "vk_soroban"

    if not vk_path.is_file():
        raise BuildError(f"Missing VK artifact at {vk_path}. Run build first.")

    vk = vk_path.read_bytes()
    if len(vk) == 1764:
        stripped = bytearray(vk[4:])
        for offset in range(0, 32, 8):
            first = stripped[offset : offset + 4]
            second = stripped[offset + 4 : offset + 8]
            stripped[offset : offset + 4] = second
            stripped[offset + 4 : offset + 8] = first
        soroban_vk_path.write_bytes(bytes(stripped))
    elif len(vk) == 1760:
        soroban_vk_path.write_bytes(vk)
    else:
        raise BuildError(
            f"Unexpected VK length {len(vk)}. Expected 1764 from bb or 1760 for Soroban verifier."
        )

    result = {
        "vk": str(vk_path),
        "vkBytes": len(vk),
        "sorobanVk": str(soroban_vk_path),
        "sorobanVkBytes": len(soroban_vk_path.read_bytes()),
        "proof": str(target_dir / "proof"),
        "publicInputs": str(target_dir / "public_inputs"),
    }

    output_str = json.dumps(result, indent=2)
    print(output_str)

    if args.output:
        Path(args.output).write_text(output_str, encoding="utf-8")

    return EXIT_OK


def _generate_silent_witness(
    video_hash: str,
    credential_secret: str,
    nullifier_secret: str,
    output_dir: str | None,
    toolchain: ToolchainInfo,
    repo_root: Path = REPO_ROOT,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> int:
    if not re.match(r"^[0-9a-fA-F]{64}$", video_hash):
        raise BuildError("video hash must be a 32-byte hex string", exit_code=EXIT_USAGE)

    hi_dec = str(int(video_hash[:32], 16))
    lo_dec = str(int(video_hash[32:], 16))
    helper_source = repo_root / "zk" / "noir" / "silent_witness_helper"
    circuit_source = repo_root / "zk" / "noir" / "silent_witness"

    # TemporaryDirectory creates a private (0700) root. All witness inputs,
    # intermediate artifacts and tool output stay inside this request's tree.
    with tempfile.TemporaryDirectory(prefix="harpocrates-proof-") as work_dir:
        work = Path(work_dir)
        helper_dir = work / "silent_witness_helper"
        circuit_dir = work / "silent_witness"
        shutil.copytree(helper_source, helper_dir)
        shutil.copytree(circuit_source, circuit_dir)

        helper_toml = helper_dir / "Prover.toml"
        circuit_toml = circuit_dir / "Prover.toml"
        helper_toml.write_text(
            f'credential_secret = "{credential_secret}"\n'
            f'nullifier_secret = "{nullifier_secret}"\n'
            f'video_hash_hi = "{hi_dec}"\n'
            f'video_hash_lo = "{lo_dec}"\n',
            encoding="utf-8",
        )
        helper_toml.chmod(0o600)

        proc_helper = run_command(
            ["nargo", "execute", "generated_helper"],
            helper_dir,
            "silent_witness_helper execution failed",
            runner=runner,
        )
        raw_fields = re.findall(r"Field\((-?\d+)\)", proc_helper.stdout + proc_helper.stderr)
        values = [int(value) % BN254_MODULUS for value in raw_fields]
        if len(values) != 2:
            raise BuildError(f"Expected 2 Field values from helper, got {len(values)}")

        credential_root = f"0x{values[0]:064x}"
        nullifier = f"0x{values[1]:064x}"
        circuit_toml.write_text(
            f'credential_secret = "{credential_secret}"\n'
            f'nullifier_secret = "{nullifier_secret}"\n'
            f'video_hash_hi = "{hi_dec}"\n'
            f'video_hash_lo = "{lo_dec}"\n'
            f'credential_root = "{credential_root}"\n'
            f'nullifier = "{nullifier}"\n',
            encoding="utf-8",
        )
        circuit_toml.chmod(0o600)

        run_command(["nargo", "check"], circuit_dir, "nargo check failed", runner=runner)
        run_command(["nargo", "execute", "witness"], circuit_dir, "witness execution failed", runner=runner)
        run_command(
            [
                "bb", "prove", "--scheme", toolchain.proving_scheme,
                "--oracle_hash", toolchain.oracle_hash,
                "--bytecode_path", "./target/silent_witness.json",
                "--witness_path", "./target/witness.gz",
                "--output_path", "./target",
                "--output_format", "bytes_and_fields",
            ],
            circuit_dir,
            "bb prove failed",
            runner=runner,
        )
        run_command(
            [
                "bb", "verify", "--scheme", toolchain.proving_scheme,
                "--oracle_hash", toolchain.oracle_hash,
                "--vk_path", "./target/vk",
                "--proof_path", "./target/proof",
                "--public_inputs_path", "./target/public_inputs",
            ],
            circuit_dir,
            "bb verify failed",
            runner=runner,
        )

        # Only public proof artifacts leave the private workspace.
        out_path = Path(output_dir) if output_dir else (
            circuit_source / "target" / "generated" / video_hash.lower()
        )
        out_path.mkdir(parents=True, exist_ok=True)
        dst_proof = out_path / "proof"
        dst_public_inputs = out_path / "public_inputs"
        shutil.copyfile(circuit_dir / "target" / "proof", dst_proof)
        shutil.copyfile(circuit_dir / "target" / "public_inputs", dst_public_inputs)

        proof_bytes = dst_proof.read_bytes()
        public_inputs_bytes = dst_public_inputs.read_bytes()
        manifest = {
            "videoHash": video_hash.lower(),
            "credentialRoot": credential_root.removeprefix("0x"),
            "nullifier": nullifier.removeprefix("0x"),
            "proof": proof_bytes.hex(),
            "publicInputs": public_inputs_bytes.hex(),
            "proofBytes": len(proof_bytes),
            "publicInputBytes": len(public_inputs_bytes),
            "proofPath": str(dst_proof),
            "publicInputsPath": str(dst_public_inputs),
        }
        print(json.dumps(manifest))
        return EXIT_OK


def _generate_aggregator(
    video_hashes: list[str],
    credential_secret: str,
    nullifier_secret: str,
    output_dir: str | None,
    toolchain: ToolchainInfo,
    repo_root: Path = REPO_ROOT,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> int:
    batch_count = len(video_hashes)
    if batch_count < 1 or batch_count > 8:
        print(json.dumps({
            "protocol": "harpocrates", "version": 1, "type": "error",
            "reasonCode": "oversized",
            "detail": f"batch size must be between 1 and 8 (got {batch_count})",
        }))
        return EXIT_OK

    for index, video_hash in enumerate(video_hashes):
        if not re.match(r"^[0-9a-fA-F]{64}$", video_hash):
            print(json.dumps({
                "protocol": "harpocrates", "version": 1, "type": "error",
                "reasonCode": "malformed",
                "detail": f"video hash {index} must be a 32-byte hex string",
            }))
            return EXIT_OK

    helper_source = repo_root / "zk" / "noir" / "silent_witness_aggregator_helper"
    circuit_source = repo_root / "zk" / "noir" / "silent_witness_aggregator"

    try:
        with tempfile.TemporaryDirectory(prefix="harpocrates-proof-") as work_dir:
            work = Path(work_dir)
            helper_dir = work / "silent_witness_aggregator_helper"
            circuit_dir = work / "silent_witness_aggregator"
            shutil.copytree(helper_source, helper_dir)
            shutil.copytree(circuit_source, circuit_dir)

            helper_content = [
                f'credential_secret = "{credential_secret}"',
                f'nullifier_secret = "{nullifier_secret}"',
            ]
            for index in range(8):
                if index < batch_count:
                    video_hash = video_hashes[index]
                    hi_dec = str(int(video_hash[:32], 16))
                    lo_dec = str(int(video_hash[32:], 16))
                else:
                    hi_dec = lo_dec = "0"
                helper_content.extend([
                    f'video_hash_hi_{index} = "{hi_dec}"',
                    f'video_hash_lo_{index} = "{lo_dec}"',
                ])
            helper_toml = helper_dir / "Prover.toml"
            helper_toml.write_text("\n".join(helper_content) + "\n", encoding="utf-8")
            helper_toml.chmod(0o600)

            proc_helper = run_command(
                ["nargo", "execute", "generated_helper"],
                helper_dir,
                "silent_witness_aggregator_helper execution failed",
                runner=runner,
            )
            raw_fields = re.findall(r"Field\((-?\d+)\)", proc_helper.stdout + proc_helper.stderr)
            values = [int(value) % BN254_MODULUS for value in raw_fields]
            if len(values) != 16:
                print(json.dumps({
                    "protocol": "harpocrates", "version": 1, "type": "error",
                    "reasonCode": "dependency-failure",
                    "detail": f"Expected 16 field values from aggregator helper, got {len(values)}",
                }))
                return EXIT_OK

            pairs = [f"0x{value:064x}" for value in values]
            circuit_content = [
                f'credential_secret = "{credential_secret}"',
                f'nullifier_secret = "{nullifier_secret}"',
            ]
            for index in range(8):
                credential_root = pairs[index * 2]
                nullifier = pairs[index * 2 + 1]
                if index < batch_count:
                    video_hash = video_hashes[index]
                    hi_dec = str(int(video_hash[:32], 16))
                    lo_dec = str(int(video_hash[32:], 16))
                else:
                    hi_dec = lo_dec = "0"
                circuit_content.extend([
                    f'video_hash_hi_{index} = "{hi_dec}"',
                    f'video_hash_lo_{index} = "{lo_dec}"',
                    f'credential_root_{index} = "{credential_root}"',
                    f'nullifier_{index} = "{nullifier}"',
                ])
            circuit_toml = circuit_dir / "Prover.toml"
            circuit_toml.write_text("\n".join(circuit_content) + "\n", encoding="utf-8")
            circuit_toml.chmod(0o600)

            run_command(["nargo", "check"], circuit_dir, "nargo check failed", runner=runner)
            run_command(["nargo", "execute", "witness"], circuit_dir, "witness execution failed", runner=runner)
            run_command(
                [
                    "bb", "prove", "--scheme", toolchain.proving_scheme,
                    "--oracle_hash", toolchain.oracle_hash,
                    "--bytecode_path", "./target/silent_witness_aggregator.json",
                    "--witness_path", "./target/witness.gz",
                    "--output_path", "./target",
                    "--output_format", "bytes_and_fields",
                ],
                circuit_dir,
                "bb prove failed",
                runner=runner,
            )
            run_command(
                [
                    "bb", "verify", "--scheme", toolchain.proving_scheme,
                    "--oracle_hash", toolchain.oracle_hash,
                    "--vk_path", "./target/vk",
                    "--proof_path", "./target/proof",
                    "--public_inputs_path", "./target/public_inputs",
                ],
                circuit_dir,
                "bb verify failed",
                runner=runner,
            )

            batch_id = hashlib.sha256(
                " ".join([*video_hashes, credential_secret, nullifier_secret]).encode("utf-8")
            ).hexdigest()
            out_path = Path(output_dir) if output_dir else (
                circuit_source / "target" / "generated" / f"batch-{batch_id}"
            )
            out_path.mkdir(parents=True, exist_ok=True)
            dst_proof = out_path / "proof"
            dst_public_inputs = out_path / "public_inputs"
            shutil.copyfile(circuit_dir / "target" / "proof", dst_proof)
            shutil.copyfile(circuit_dir / "target" / "public_inputs", dst_public_inputs)

            proof_bytes = dst_proof.read_bytes()
            public_inputs_bytes = dst_public_inputs.read_bytes()
            print(json.dumps({
                "protocol": "harpocrates", "version": 1,
                "type": "aggregated_batch", "batchId": batch_id,
                "batchSize": batch_count, "maxBatchSize": 8,
                "videoHashes": [value.lower() for value in video_hashes],
                "proof": proof_bytes.hex(), "publicInputs": public_inputs_bytes.hex(),
                "proofBytes": len(proof_bytes), "publicInputBytes": len(public_inputs_bytes),
                "proofPath": str(dst_proof), "publicInputsPath": str(dst_public_inputs),
            }))
            return EXIT_OK
    except Exception as exc:
        print(json.dumps({
            "protocol": "harpocrates", "version": 1, "type": "error",
            "reasonCode": "dependency-failure",
            "detail": f"Aggregator script failed unexpectedly: {exc}",
        }))
        return EXIT_OK


def _generate_generic_circuit(
    circuit: str,
    output_dir: str | None,
    toolchain: ToolchainInfo,
    repo_root: Path = REPO_ROOT,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> int:
    circuit_source = repo_root / "zk" / "noir" / circuit
    if not circuit_source.is_dir():
        raise BuildError(f"Circuit directory does not exist: {circuit_source}")

    with tempfile.TemporaryDirectory(prefix="harpocrates-proof-") as work_dir:
        circuit_dir = Path(work_dir) / circuit
        shutil.copytree(circuit_source, circuit_dir)
        run_command(["nargo", "check"], circuit_dir, f"nargo check failed for {circuit}", runner=runner)
        run_command(["nargo", "execute", "witness"], circuit_dir, f"witness execution failed for {circuit}", runner=runner)
        run_command(
            [
                "bb", "prove", "--scheme", toolchain.proving_scheme,
                "--oracle_hash", toolchain.oracle_hash,
                "--bytecode_path", f"./target/{circuit}.json",
                "--witness_path", "./target/witness.gz",
                "--output_path", "./target",
                "--output_format", "bytes_and_fields",
            ],
            circuit_dir,
            f"bb prove failed for {circuit}",
            runner=runner,
        )

        # Keep only public outputs outside the private, automatically-cleaned workspace.
        out_path = Path(output_dir) if output_dir else (
            circuit_source / "target" / "generated"
        )
        out_path.mkdir(parents=True, exist_ok=True)
        dst_proof = out_path / "proof"
        dst_public_inputs = out_path / "public_inputs"
        shutil.copyfile(circuit_dir / "target" / "proof", dst_proof)
        shutil.copyfile(circuit_dir / "target" / "public_inputs", dst_public_inputs)
        proof_bytes = dst_proof.read_bytes()
        public_inputs_bytes = dst_public_inputs.read_bytes()
        print(json.dumps({
            "circuit": circuit, "proof": proof_bytes.hex(),
            "publicInputs": public_inputs_bytes.hex(),
            "proofBytes": len(proof_bytes), "publicInputBytes": len(public_inputs_bytes),
            "proofPath": str(dst_proof), "publicInputsPath": str(dst_public_inputs),
        }))
        return EXIT_OK


def _read_secrets_from_stdin(stdin: TextIO | None = None) -> tuple[str, str]:
    """Read credential_secret and nullifier_secret from a JSON object on stdin.

    Never echoes raw stdin content in error messages to avoid leaking secrets.
    """
    stream = stdin if stdin is not None else sys.stdin
    raw = stream.read()
    if not raw or not raw.strip():
        raise BuildError(
            "expected JSON object with 'credential_secret' and 'nullifier_secret' on stdin",
            exit_code=EXIT_USAGE,
        )
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise BuildError(
            "invalid JSON on stdin for prover secrets",
            exit_code=EXIT_USAGE,
        ) from exc

    if not isinstance(payload, dict):
        raise BuildError(
            "stdin secrets payload must be a JSON object",
            exit_code=EXIT_USAGE,
        )

    credential_secret = payload.get("credential_secret")
    nullifier_secret = payload.get("nullifier_secret")
    if (
        not isinstance(credential_secret, str)
        or not credential_secret.strip()
        or not isinstance(nullifier_secret, str)
        or not nullifier_secret.strip()
    ):
        raise BuildError(
            "stdin secrets JSON must contain non-empty string fields 'credential_secret' and 'nullifier_secret'",
            exit_code=EXIT_USAGE,
        )
    return credential_secret.strip(), nullifier_secret.strip()


def _require_cli_secrets_opt_in(allow_cli_secrets: bool) -> None:
    """Gate CLI-supplied secrets behind --allow-cli-secrets and emit a warning."""
    if not allow_cli_secrets:
        raise BuildError(
            "passing secrets via CLI arguments is disabled by default; "
            "pipe a JSON object on stdin or pass --allow-cli-secrets for local debugging",
            exit_code=EXIT_USAGE,
        )
    signal(
        "secrets.cli_warning",
        detail="prover secrets supplied via CLI arguments are visible in process listings; use stdin JSON outside local debugging",
    )


def cmd_generate(
    args: argparse.Namespace,
    repo_root: Path = REPO_ROOT,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    stdin: TextIO | None = None,
) -> int:
    apply_umask()
    toolchain = check_toolchain(runner=runner)
    circuit = args.circuit

    # Dissect positional args and optional flags
    pos_args: list[str] = list(args.args or [])
    allow_cli_secrets = bool(getattr(args, "allow_cli_secrets", False))
    secrets_stdin = bool(getattr(args, "secrets_stdin", False))

    if circuit == "silent_witness":
        video_hash = args.video_hash or (pos_args[0] if len(pos_args) > 0 else "")
        cli_cred = args.credential_secret or (pos_args[1] if len(pos_args) > 1 else "")
        cli_null = args.nullifier_secret or (pos_args[2] if len(pos_args) > 2 else "")
        output_dir = args.output_dir or (pos_args[3] if len(pos_args) > 3 else None)

        if secrets_stdin and (cli_cred or cli_null):
            raise BuildError(
                "cannot combine --secrets-stdin with CLI secret arguments",
                exit_code=EXIT_USAGE,
            )

        if cli_cred or cli_null:
            _require_cli_secrets_opt_in(allow_cli_secrets)
            credential_secret = cli_cred
            nullifier_secret = cli_null
        else:
            if not video_hash:
                raise BuildError(
                    "usage: generate silent_witness --video-hash <video-hash-hex> [--output-dir <dir>] (secrets via stdin JSON)",
                    exit_code=EXIT_USAGE,
                )
            credential_secret, nullifier_secret = _read_secrets_from_stdin(stdin)

        if not video_hash or not credential_secret or not nullifier_secret:
            raise BuildError(
                "usage: generate silent_witness <video-hash-hex> [--allow-cli-secrets <credential-secret-field> <nullifier-secret-field>] [output-dir]",
                exit_code=EXIT_USAGE,
            )

        return _generate_silent_witness(
            video_hash=video_hash,
            credential_secret=credential_secret,
            nullifier_secret=nullifier_secret,
            output_dir=output_dir,
            toolchain=toolchain,
            repo_root=repo_root,
            runner=runner,
        )

    if circuit == "silent_witness_aggregator":
        video_hashes = list(args.video_hashes or [])
        cli_cred = args.credential_secret or ""
        cli_null = args.nullifier_secret or ""
        output_dir = args.output_dir
        credential_secret = ""
        nullifier_secret = ""

        if secrets_stdin and (cli_cred or cli_null):
            raise BuildError(
                "cannot combine --secrets-stdin with CLI secret arguments",
                exit_code=EXIT_USAGE,
            )

        if secrets_stdin:
            if pos_args and not video_hashes:
                video_hashes = list(pos_args)
            credential_secret, nullifier_secret = _read_secrets_from_stdin(stdin)
        elif cli_cred or cli_null:
            _require_cli_secrets_opt_in(allow_cli_secrets)
            if pos_args and not video_hashes:
                video_hashes = list(pos_args)
            credential_secret = cli_cred
            nullifier_secret = cli_null
        elif pos_args:
            all_hex_hashes = all(bool(re.match(r"^[0-9a-fA-F]{64}$", item)) for item in pos_args)
            if all_hex_hashes:
                video_hashes = list(pos_args)
                credential_secret, nullifier_secret = _read_secrets_from_stdin(stdin)
            elif len(pos_args) >= 3:
                second_last = pos_args[-2]
                last_arg = pos_args[-1]
                if second_last.isdigit() and last_arg.isdigit():
                    _require_cli_secrets_opt_in(allow_cli_secrets)
                    credential_secret = second_last
                    nullifier_secret = last_arg
                    video_hashes = pos_args[:-2]
                elif len(pos_args) >= 4 and second_last.isdigit():
                    _require_cli_secrets_opt_in(allow_cli_secrets)
                    credential_secret = pos_args[-3]
                    nullifier_secret = second_last
                    output_dir = last_arg
                    video_hashes = pos_args[:-3]
                else:
                    err = {
                        "protocol": "harpocrates",
                        "version": 1,
                        "type": "error",
                        "reasonCode": "malformed",
                        "detail": "invalid arguments. Provide field decimal secrets.",
                    }
                    print(json.dumps(err))
                    return EXIT_OK
            else:
                err = {
                    "protocol": "harpocrates",
                    "version": 1,
                    "type": "error",
                    "reasonCode": "malformed",
                    "detail": "usage: generate silent_witness_aggregator --video-hashes <hash0> [<hash1>...] (secrets via stdin JSON)",
                }
                print(json.dumps(err))
                return EXIT_OK
        else:
            credential_secret, nullifier_secret = _read_secrets_from_stdin(stdin)

        if not video_hashes or not credential_secret or not nullifier_secret:
            err = {
                "protocol": "harpocrates",
                "version": 1,
                "type": "error",
                "reasonCode": "malformed",
                "detail": "Missing required arguments for aggregator",
            }
            print(json.dumps(err))
            return EXIT_OK

        return _generate_aggregator(
            video_hashes=video_hashes,
            credential_secret=credential_secret,
            nullifier_secret=nullifier_secret,
            output_dir=output_dir,
            toolchain=toolchain,
            repo_root=repo_root,
            runner=runner,
        )

    # Any other circuit
    return _generate_generic_circuit(
        circuit=circuit,
        output_dir=args.output_dir or (pos_args[0] if pos_args else None),
        toolchain=toolchain,
        repo_root=repo_root,
        runner=runner,
    )


def create_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="build_circuits.py",
        description="Unified driver for Noir circuit building, proof generation, and artifact export.",
    )
    parser.add_argument(
        "--check-toolchain",
        action="store_true",
        help="Check toolchain versions against zk/toolchain.lock.json and exit.",
    )

    subparsers = parser.add_subparsers(dest="subcommand", help="Subcommand to execute")

    # --- build ---
    p_build = subparsers.add_parser("build", help="Build circuit(s)")
    p_build.add_argument("circuit", nargs="?", default="all", help="Circuit name or 'all'")
    p_build.add_argument("--circuit", dest="circuit_opt", default=None, help="Explicit circuit name")
    p_build.add_argument("--all", action="store_true", help="Build all declared circuits")
    p_build.add_argument("--single", action="store_true", help="Build once and write manifest")
    p_build.add_argument("--verify", action="store_true", help="Build once and verify against manifest")
    p_build.add_argument("--check-coverage", action="store_true", help="Coverage gate check only")
    p_build.add_argument("--double", action="store_true", help="Double build and compare (default for all)")
    p_build.add_argument("--prove", action="store_true", help="Execute witness and generate proof")
    p_build.add_argument("--vk", action="store_true", help="Force writing verification key")
    p_build.add_argument("--clean", action="store_true", default=True, help="Clean target before build")
    p_build.add_argument("--manifest", default=None, help="Path to manifest file")
    p_build.add_argument("--lock", default=None, help="Path to toolchain lock file")
    p_build.add_argument(
        "--report",
        default=None,
        help="Write two-build reproducibility comparison report to this path",
    )
    p_build.add_argument(
        "--report-format",
        choices=("json", "markdown"),
        default="json",
        help="Format for --report output (default: json)",
    )
    p_build.add_argument(
        "--allow-metadata-drift",
        action="store_true",
        help="Allow nondeterministic metadata-only drift when canonical digests match",
    )

    # --- generate ---
    p_gen = subparsers.add_parser("generate", help="Generate proof and public inputs for a circuit")
    p_gen.add_argument("circuit", help="Circuit name to generate proof for")
    p_gen.add_argument("args", nargs="*", help="Positional arguments for generation")
    p_gen.add_argument("--video-hash", default=None, help="Video hash (32-byte hex string)")
    p_gen.add_argument("--video-hashes", nargs="+", default=None, help="List of video hashes")
    p_gen.add_argument("--credential-secret", default=None, help="Credential secret field decimal (requires --allow-cli-secrets)")
    p_gen.add_argument("--nullifier-secret", default=None, help="Nullifier secret field decimal (requires --allow-cli-secrets)")
    p_gen.add_argument(
        "--secrets-stdin",
        action="store_true",
        help="Read credential_secret and nullifier_secret as a JSON object from standard input",
    )
    p_gen.add_argument(
        "--allow-cli-secrets",
        action="store_true",
        help="Allow passing secrets via CLI arguments for local debugging (emits a warning)",
    )
    p_gen.add_argument("--output-dir", default=None, help="Output directory for generated artifacts")
    p_gen.add_argument("--verifier-scope", default="0", help="Verifier scope (optional)")
    p_gen.add_argument("--epoch", type=int, default=0, help="Epoch (optional)")

    # --- sign-release ---
    p_sign = subparsers.add_parser(
        "sign-release",
        help="Emit a signed release manifest binding toolchain, source revision, and artifact digests",
    )
    p_sign.add_argument("--lock", default=None)
    p_sign.add_argument("--manifest", default=None, help="artifact manifest to sign")
    p_sign.add_argument("--output", default=None, help="signed release manifest path")
    p_sign.add_argument(
        "--key-file",
        default=None,
        help="path to raw signing key bytes (or env HARPOCRATES_RELEASE_KEY)",
    )

    # --- export ---
    p_exp = subparsers.add_parser("export", help="Export proof, public inputs, and VK as hex JSON")
    p_exp.add_argument("circuit", nargs="?", default="silent_witness", help="Circuit name")
    p_exp.add_argument("--circuit", dest="circuit_opt", default=None, help="Explicit circuit name")
    p_exp.add_argument("--target-dir", default=None, help="Circuit target directory")
    p_exp.add_argument("--output", default=None, help="Output JSON file path")

    # --- prepare-soroban ---
    p_soroban = subparsers.add_parser("prepare-soroban", help="Prepare VK artifact for Soroban verifier")
    p_soroban.add_argument("circuit", nargs="?", default="silent_witness", help="Circuit name")
    p_soroban.add_argument("--circuit", dest="circuit_opt", default=None, help="Explicit circuit name")
    p_soroban.add_argument("--target-dir", default=None, help="Circuit target directory")
    p_soroban.add_argument("--output", default=None, help="Output JSON file path")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = create_parser()
    args = parser.parse_args(argv)

    if args.check_toolchain:
        try:
            check_toolchain()
            return EXIT_OK
        except BuildError as exc:
            signal("build.error", detail=str(exc))
            return exc.exit_code

    if not args.subcommand:
        parser.print_help()
        return EXIT_USAGE

    try:
        # Reconcile explicit circuit flags
        if hasattr(args, "circuit_opt") and args.circuit_opt:
            args.circuit = args.circuit_opt

        if args.subcommand == "build":
            return cmd_build(args)
        if args.subcommand == "export":
            return cmd_export(args)
        if args.subcommand == "prepare-soroban":
            return cmd_prepare_soroban(args)
        if args.subcommand == "generate":
            return cmd_generate(args)
        if args.subcommand == "sign-release":
            return cmd_sign_release(args)

        parser.print_help()
        return EXIT_USAGE
    except BuildError as exc:
        signal("build.error", detail=str(exc))
        return exc.exit_code


if __name__ == "__main__":
    sys.exit(main())

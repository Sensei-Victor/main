from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_ROOT / "zk" / "noir" / "scripts" / "generate-silent-witness-wsl.ps1"
SAMPLE_VIDEO_HASH = "a" * 64


def _powershell_bin() -> str | None:
    if sys.platform != "win32":
        return None
    return shutil.which("powershell") or shutil.which("pwsh")


def _run_wrapper(
    tmp_path: Path,
    extra_args: list[str],
) -> tuple[subprocess.CompletedProcess[str], Path]:
    ps_bin = _powershell_bin()
    if ps_bin is None:
        pytest.skip("Windows PowerShell is required to execute the WSL wrapper script")

    capture_file = tmp_path / "wsl_invocation.txt"
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()

    # Fake wsl.cmd that records all arguments passed to wsl and exits 0.
    wsl_shim = fake_bin / "wsl.cmd"
    wsl_shim.write_text(
        "@echo off\r\n"
        f"echo %* > \"{capture_file}\"\r\n"
        "exit /b 0\r\n",
        encoding="utf-8",
    )

    env = os.environ.copy()
    env["PATH"] = f"{fake_bin}{os.pathsep}{env.get('PATH', '')}"

    cmd = [
        ps_bin,
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        str(SCRIPT_PATH),
        "-VideoHash",
        SAMPLE_VIDEO_HASH,
        "-CredentialSecret",
        "123456",
        "-NullifierSecret",
        "789012",
        *extra_args,
    ]
    proc = subprocess.run(
        cmd,
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    return proc, capture_file


def test_script_has_no_hardcoded_home_paths() -> None:
    content = SCRIPT_PATH.read_text(encoding="utf-8")
    assert "/home/enliven" not in content
    assert re.search(r"/home/[A-Za-z0-9._-]+", content) is None
    assert "$HOME/.nargo/bin" in content
    assert "$HOME/.bb" in content
    assert "NARGO_BIN" in content
    assert "BB_BIN" in content
    assert "zk/toolchain.lock.json" in content
    assert "--verifier-scope" in content
    assert "--epoch" in content


def test_forwards_explicit_verifier_scope_and_epoch(tmp_path: Path) -> None:
    proc, capture_file = _run_wrapper(
        tmp_path,
        ["-VerifierScope", "42", "-Epoch", "7"],
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    recorded = capture_file.read_text(encoding="utf-8")

    assert "bash -lc" in recorded
    assert "python3 zk/tools/build_circuits.py generate silent_witness" in recorded
    assert f"'{SAMPLE_VIDEO_HASH}' '123456' '789012'" in recorded
    assert "--verifier-scope '42'" in recorded
    assert "--epoch '7'" in recorded
    assert "/home/enliven" not in recorded
    assert "$HOME/.nargo/bin" in recorded
    assert "$HOME/.bb" in recorded


def test_forwards_default_scope_and_epoch(tmp_path: Path) -> None:
    proc, capture_file = _run_wrapper(tmp_path, [])
    assert proc.returncode == 0, proc.stderr or proc.stdout
    recorded = capture_file.read_text(encoding="utf-8")

    assert "--verifier-scope '0'" in recorded
    assert "--epoch '0'" in recorded


def test_forwards_output_dir_as_wsl_path(tmp_path: Path) -> None:
    out_dir = tmp_path / "proof_out"
    proc, capture_file = _run_wrapper(
        tmp_path,
        ["-OutputDir", str(out_dir), "-VerifierScope", "9", "-Epoch", "3"],
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    recorded = capture_file.read_text(encoding="utf-8")

    assert "--output-dir '/mnt/" in recorded
    assert "--verifier-scope '9'" in recorded
    assert "--epoch '3'" in recorded


@pytest.mark.parametrize("bad_scope", ["abc", "-1", "0; id"])
def test_rejects_invalid_verifier_scope(tmp_path: Path, bad_scope: str) -> None:
    proc, capture_file = _run_wrapper(tmp_path, ["-VerifierScope", bad_scope])
    assert proc.returncode != 0
    assert not capture_file.exists()


def test_rejects_negative_epoch(tmp_path: Path) -> None:
    proc, capture_file = _run_wrapper(tmp_path, ["-Epoch", "-1"])
    assert proc.returncode != 0
    assert not capture_file.exists()

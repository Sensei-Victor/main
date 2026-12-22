"""Unit tests for the unified circuit build driver (zk/tools/build_circuits.py).

Covers:
- Argument parsing for subcommands build, generate, export, prepare-soroban
- Toolchain lock reading and verification with mocked subprocess calls
- Toolchain mismatch handling (nargo version drift, bb version drift, missing binaries)
- VK transformation for Soroban verifier (1764 -> 1760 bytes endian swap, 1760 passthrough, invalid lengths)
- Artifact hex export for proof, public inputs, and verification key
- Circuit compilation and prove workflows with mocked runner
- Stable exit codes: user errors (missing tools, digest drift) are distinct from
  compilation failures, and machine-readable error output does not leak env values
"""

from __future__ import annotations

import io
import json
import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

import build_circuits as bc

REPO_ROOT = Path(__file__).resolve().parents[2]
LOCK_PATH = REPO_ROOT / "zk" / "toolchain.lock.json"


@pytest.fixture()
def sample_lock(tmp_path: Path) -> Path:
    lock_data = {
        "format": "harpocrates.zk-toolchain-lock",
        "version": 1,
        "toolchain": {
            "nargo": {"version": "1.0.0-beta.9"},
            "barretenberg": {"version": "0.87.0"},
            "proving_scheme": "ultra_honk",
            "oracle_hash": "keccak",
        },
        "environment": {
            "SOURCE_DATE_EPOCH": "0",
            "TZ": "UTC",
        },
    }
    lock_file = tmp_path / "toolchain.lock.json"
    lock_file.write_text(json.dumps(lock_data), encoding="utf-8")
    return lock_file


# ==============================================================================
# Argument Parsing Tests
# ==============================================================================


class TestArgumentParsing:
    def test_build_defaults(self):
        parser = bc.create_parser()
        args = parser.parse_args(["build"])
        assert args.subcommand == "build"
        assert args.circuit == "all"
        assert not args.single
        assert not args.verify
        assert not args.check_coverage
        assert not args.prove

    def test_build_specific_circuit_and_flags(self):
        parser = bc.create_parser()
        args = parser.parse_args(["build", "silent_witness", "--prove", "--vk"])
        assert args.subcommand == "build"
        assert args.circuit == "silent_witness"
        assert args.prove
        assert args.vk

    def test_build_modes(self):
        parser = bc.create_parser()
        args_single = parser.parse_args(["build", "all", "--single"])
        assert args_single.single
        args_verify = parser.parse_args(["build", "--verify"])
        assert args_verify.verify
        args_cov = parser.parse_args(["build", "--check-coverage"])
        assert args_cov.check_coverage

    def test_generate_silent_witness_positional(self):
        parser = bc.create_parser()
        args = parser.parse_args([
            "generate",
            "silent_witness",
            "00" * 32,
            "12345",
            "67890",
            "/tmp/output",
        ])
        assert args.subcommand == "generate"
        assert args.circuit == "silent_witness"
        assert args.args == ["00" * 32, "12345", "67890", "/tmp/output"]

    def test_generate_flags(self):
        parser = bc.create_parser()
        args = parser.parse_args([
            "generate",
            "silent_witness",
            "--video-hash",
            "aa" * 32,
            "--credential-secret",
            "999",
            "--nullifier-secret",
            "888",
            "--output-dir",
            "/custom/dir",
        ])
        assert args.circuit == "silent_witness"
        assert args.video_hash == "aa" * 32
        assert args.credential_secret == "999"
        assert args.nullifier_secret == "888"
        assert args.output_dir == "/custom/dir"

    def test_generate_aggregator(self):
        parser = bc.create_parser()
        args = parser.parse_args([
            "generate",
            "silent_witness_aggregator",
            "--video-hashes",
            "11" * 32,
            "22" * 32,
            "--credential-secret",
            "100",
            "--nullifier-secret",
            "200",
        ])
        assert args.circuit == "silent_witness_aggregator"
        assert args.video_hashes == ["11" * 32, "22" * 32]

    def test_export_args(self):
        parser = bc.create_parser()
        args = parser.parse_args(["export", "silent_witness_aggregator", "--output", "out.json"])
        assert args.subcommand == "export"
        assert args.circuit == "silent_witness_aggregator"
        assert args.output == "out.json"

    def test_prepare_soroban_args(self):
        parser = bc.create_parser()
        args = parser.parse_args(["prepare-soroban", "silent_witness", "--target-dir", "custom/target"])
        assert args.subcommand == "prepare-soroban"
        assert args.circuit == "silent_witness"
        assert args.target_dir == "custom/target"


# ==============================================================================
# Toolchain Verification Tests
# ==============================================================================


class TestToolchainChecks:
    def test_toolchain_match_success(self, sample_lock: Path):
        def fake_runner(cmd, **kwargs):
            if cmd[0] == "nargo":
                return subprocess.CompletedProcess(cmd, 0, stdout="nargo version = 1.0.0-beta.9\n", stderr="")
            if cmd[0] == "bb":
                return subprocess.CompletedProcess(cmd, 0, stdout="0.87.0\n", stderr="")
            raise AssertionError(f"unexpected command {cmd}")

        info = bc.check_toolchain(lock_path=sample_lock, runner=fake_runner)
        assert info.actual_nargo == "1.0.0-beta.9"
        assert info.actual_bb == "0.87.0"
        assert info.proving_scheme == "ultra_honk"
        assert info.oracle_hash == "keccak"

    def test_toolchain_nargo_version_drift(self, sample_lock: Path):
        def fake_runner(cmd, **kwargs):
            if cmd[0] == "nargo":
                return subprocess.CompletedProcess(cmd, 0, stdout="nargo version = 0.31.0\n", stderr="")
            if cmd[0] == "bb":
                return subprocess.CompletedProcess(cmd, 0, stdout="0.87.0\n", stderr="")
            return subprocess.CompletedProcess(cmd, 0)

        with pytest.raises(bc.BuildError, match=r"nargo version drift: expected 1\.0\.0-beta\.9, found 0\.31\.0"):
            bc.check_toolchain(lock_path=sample_lock, runner=fake_runner)

    def test_toolchain_bb_version_drift(self, sample_lock: Path):
        def fake_runner(cmd, **kwargs):
            if cmd[0] == "nargo":
                return subprocess.CompletedProcess(cmd, 0, stdout="nargo version = 1.0.0-beta.9\n", stderr="")
            if cmd[0] == "bb":
                return subprocess.CompletedProcess(cmd, 0, stdout="0.86.0\n", stderr="")
            return subprocess.CompletedProcess(cmd, 0)

        with pytest.raises(bc.BuildError, match=r"bb version drift: expected 0\.87\.0, found 0\.86\.0"):
            bc.check_toolchain(lock_path=sample_lock, runner=fake_runner)

    def test_toolchain_nargo_not_found(self, sample_lock: Path):
        def fake_runner(cmd, **kwargs):
            if cmd[0] == "nargo":
                raise FileNotFoundError("nargo not found")
            return subprocess.CompletedProcess(cmd, 0)

        with pytest.raises(bc.BuildError, match=r"nargo not on PATH"):
            bc.check_toolchain(lock_path=sample_lock, runner=fake_runner)

    def test_toolchain_bb_not_found(self, sample_lock: Path):
        def fake_runner(cmd, **kwargs):
            if cmd[0] == "nargo":
                return subprocess.CompletedProcess(cmd, 0, stdout="nargo version = 1.0.0-beta.9\n")
            if cmd[0] == "bb":
                raise FileNotFoundError("bb not found")
            return subprocess.CompletedProcess(cmd, 0)

        with pytest.raises(bc.BuildError, match=r"bb not on PATH"):
            bc.check_toolchain(lock_path=sample_lock, runner=fake_runner)


# ==============================================================================
# Exit Code Classification Tests
# ==============================================================================


class TestExitCodeClassification:
    """User errors (missing tools, digest drift) must map to distinct, stable
    exit codes that differ from compilation failures."""

    def test_missing_tool_maps_to_user_error_code(self, sample_lock: Path):
        def fake_runner(cmd, **kwargs):
            raise FileNotFoundError("not found")

        with pytest.raises(bc.BuildError) as excinfo:
            bc.check_toolchain(lock_path=sample_lock, runner=fake_runner)
        assert excinfo.value.exit_code == bc.EXIT_MISSING_TOOL
        assert excinfo.value.exit_code != bc.EXIT_FATAL

    def test_version_drift_maps_to_drift_exit_code(self, sample_lock: Path):
        def fake_runner(cmd, **kwargs):
            if cmd[0] == "nargo":
                return subprocess.CompletedProcess(cmd, 0, stdout="nargo version = 0.31.0\n", stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout="0.87.0\n", stderr="")

        with pytest.raises(bc.BuildError) as excinfo:
            bc.check_toolchain(lock_path=sample_lock, runner=fake_runner)
        assert excinfo.value.exit_code == bc.EXIT_DIGEST_DRIFT_CODE
        assert excinfo.value.exit_code not in (bc.EXIT_OK, bc.EXIT_FATAL)

    def test_exit_codes_are_distinct_and_stable(self):
        codes = {bc.EXIT_OK, bc.EXIT_FATAL, bc.EXIT_MISSING_TOOL, bc.EXIT_DIGEST_DRIFT_CODE}
        assert len(codes) == 4
        assert bc.EXIT_OK == 0


# ==============================================================================
# Export Tests
# ==============================================================================


# ==============================================================================
# Export Tests
# ==============================================================================


class TestExport:
    def test_export_success(self, tmp_path: Path):
        target_dir = tmp_path / "target"
        target_dir.mkdir()
        (target_dir / "proof").write_bytes(b"\x01\x02\x03")
        (target_dir / "public_inputs").write_bytes(b"\xaa\xbb")
        (target_dir / "vk").write_bytes(b"\xcc\xdd")

        out_file = tmp_path / "exported.json"
        args = bc.create_parser().parse_args([
            "export",
            "dummy_circuit",
            "--target-dir",
            str(target_dir),
            "--output",
            str(out_file),
        ])

        rc = bc.cmd_export(args)
        assert rc == bc.EXIT_OK

        saved = json.loads(out_file.read_text(encoding="utf-8"))
        assert saved["proof"] == "010203"
        assert saved["publicInputs"] == "aabb"
        assert saved["verificationKey"] == "ccdd"

    def test_export_missing_file_fails(self, tmp_path: Path):
        target_dir = tmp_path / "target"
        target_dir.mkdir()
        (target_dir / "proof").write_bytes(b"\x01")
        # missing public_inputs and vk

        args = bc.create_parser().parse_args([
            "export",
            "dummy",
            "--target-dir",
            str(target_dir),
        ])
        with pytest.raises(bc.BuildError, match=r"Missing publicInputs artifact"):
            bc.cmd_export(args)


# ==============================================================================
# Prepare Soroban Tests
# ==============================================================================


class TestPrepareSoroban:
    def test_prepare_soroban_1764_bytes(self, tmp_path: Path):
        target_dir = tmp_path / "target"
        target_dir.mkdir()

        # 4-byte header + 32 header bytes (4 x 8-byte pairs) + 1728 payload bytes = 1764 bytes
        header_prefix = b"\x00\x00\x00\x00"
        header_32 = bytearray()
        for i in range(4):
            # first 4 bytes A, second 4 bytes B
            first = bytes([i * 2] * 4)
            second = bytes([i * 2 + 1] * 4)
            header_32.extend(first + second)

        payload = bytes([0xFF] * 1728)
        vk_data = header_prefix + bytes(header_32) + payload
        assert len(vk_data) == 1764

        (target_dir / "vk").write_bytes(vk_data)
        (target_dir / "proof").write_bytes(b"dummy_proof")
        (target_dir / "public_inputs").write_bytes(b"dummy_pi")

        args = bc.create_parser().parse_args([
            "prepare-soroban",
            "silent_witness",
            "--target-dir",
            str(target_dir),
        ])

        rc = bc.cmd_prepare_soroban(args)
        assert rc == bc.EXIT_OK

        soroban_vk = (target_dir / "vk_soroban").read_bytes()
        assert len(soroban_vk) == 1760

        # Verify the 4-byte halves were swapped in the first 32 bytes
        for i in range(4):
            expected_first = bytes([i * 2 + 1] * 4)
            expected_second = bytes([i * 2] * 4)
            assert soroban_vk[i * 8 : i * 8 + 4] == expected_first
            assert soroban_vk[i * 8 + 4 : i * 8 + 8] == expected_second

        # Remainder unchanged
        assert soroban_vk[32:] == payload

    def test_prepare_soroban_1760_bytes_passthrough(self, tmp_path: Path):
        target_dir = tmp_path / "target"
        target_dir.mkdir()
        vk_data = bytes([0x42] * 1760)
        (target_dir / "vk").write_bytes(vk_data)
        (target_dir / "proof").write_bytes(b"")
        (target_dir / "public_inputs").write_bytes(b"")

        args = bc.create_parser().parse_args([
            "prepare-soroban",
            "silent_witness",
            "--target-dir",
            str(target_dir),
        ])
        rc = bc.cmd_prepare_soroban(args)
        assert rc == bc.EXIT_OK
        assert (target_dir / "vk_soroban").read_bytes() == vk_data

    def test_prepare_soroban_invalid_length(self, tmp_path: Path):
        target_dir = tmp_path / "target"
        target_dir.mkdir()
        (target_dir / "vk").write_bytes(b"too_short")

        args = bc.create_parser().parse_args([
            "prepare-soroban",
            "silent_witness",
            "--target-dir",
            str(target_dir),
        ])
        with pytest.raises(bc.BuildError, match=r"Unexpected VK length 9"):
            bc.cmd_prepare_soroban(args)


# ==============================================================================
# Circuit Build Subprocess Workflow Tests
# ==============================================================================


class TestBuildWorkflows:
    def test_compile_circuit_runs_expected_subprocesses(self, tmp_path: Path):
        commands_run = []

        def fake_runner(cmd, **kwargs):
            commands_run.append(cmd)
            # Create dummy target artifacts on nargo compile
            if "compile" in cmd:
                target = tmp_path / "zk" / "noir" / "silent_witness" / "target"
                target.mkdir(parents=True, exist_ok=True)
                (target / "silent_witness.json").write_text("{}", encoding="utf-8")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        toolchain = bc.ToolchainInfo(
            expected_nargo="1.0.0-beta.9",
            expected_bb="0.87.0",
            actual_nargo="1.0.0-beta.9",
            actual_bb="0.87.0",
            proving_scheme="ultra_honk",
            oracle_hash="keccak",
        )

        circuit_dir = tmp_path / "zk" / "noir" / "silent_witness"
        circuit_dir.mkdir(parents=True, exist_ok=True)

        bc.compile_circuit(
            "silent_witness",
            toolchain,
            repo_root=tmp_path,
            clean=True,
            runner=fake_runner,
            write_vk_flag=True,
            prove=True,
        )

        cmd_names = [c[0] for c in commands_run]
        assert cmd_names == ["nargo", "nargo", "bb", "nargo", "bb", "bb"]
        assert commands_run[0] == ["nargo", "check"]
        assert commands_run[1] == ["nargo", "compile"]
        assert commands_run[2][:2] == ["bb", "write_vk"]
        assert commands_run[3] == ["nargo", "execute", "witness"]
        assert commands_run[4][:2] == ["bb", "prove"]
        assert commands_run[5][:2] == ["bb", "verify"]


# ==============================================================================
# Atomic manifest promotion (#1220)
# ==============================================================================


class FakeManifestRunner:
    """Dispatch fake subprocesses for the build driver's manifest workflow."""

    def __init__(
        self,
        *,
        write_output: bool = True,
        verify_status: int = 0,
        fail_nargo_check: bool = False,
    ) -> None:
        self.write_output = write_output
        self.verify_status = verify_status
        self.fail_nargo_check = fail_nargo_check
        self.calls: list[list[str]] = []

    def __call__(self, cmd, **kwargs):
        cmd = list(cmd)
        self.calls.append(cmd)
        if cmd[0] == "nargo":
            if "--version" in cmd:
                return subprocess.CompletedProcess(
                    cmd, 0, stdout="nargo version = 1.0.0-beta.9\n", stderr=""
                )
            if self.fail_nargo_check and "check" in cmd:
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="boom")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        if cmd[0] == "bb":
            if "--version" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout="0.87.0\n", stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        if cmd[0] == sys.executable:
            if "check-coverage" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            if "write" in cmd:
                if self.write_output:
                    output = Path(cmd[cmd.index("--output") + 1])
                    output.write_text(
                        '{"format":"harpocrates.zk-artifact-manifest","version":1}\n',
                        encoding="utf-8",
                    )
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            if "verify" in cmd:
                return subprocess.CompletedProcess(
                    cmd, self.verify_status, stdout="", stderr=""
                )
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    def manifest_calls(self, action: str) -> list[list[str]]:
        return [c for c in self.calls if c[0] == sys.executable and action in c]

    def arg(self, cmd: list[str], flag: str) -> str:
        return cmd[cmd.index(flag) + 1]


def _single_build_args(tmp_path: Path, manifest_path: Path):
    lock_path = tmp_path / "zk" / "toolchain.lock.json"
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    lock_path.write_text(
        json.dumps(
            {
                "format": "harpocrates.zk-toolchain-lock",
                "version": 1,
                "toolchain": {
                    "nargo": {"version": "1.0.0-beta.9"},
                    "barretenberg": {"version": "0.87.0"},
                    "proving_scheme": "ultra_honk",
                    "oracle_hash": "keccak",
                },
                "environment": {"SOURCE_DATE_EPOCH": "0", "TZ": "UTC"},
            }
        ),
        encoding="utf-8",
    )
    return bc.create_parser().parse_args(
        [
            "build",
            "all",
            "--single",
            "--manifest",
            str(manifest_path),
            "--lock",
            str(lock_path),
        ]
    )


class TestManifestPromotion:
    def test_single_build_verifies_staged_manifest_before_promotion(
        self, tmp_path: Path
    ):
        manifest_path = tmp_path / "zk" / "artifacts.manifest.json"
        manifest_path.parent.mkdir(parents=True)
        manifest_path.write_text("previous\n", encoding="utf-8")
        args = _single_build_args(tmp_path, manifest_path)
        runner = FakeManifestRunner()

        rc = bc.cmd_build(args, repo_root=tmp_path, runner=runner)

        assert rc == bc.EXIT_OK
        write_calls = runner.manifest_calls("write")
        verify_calls = runner.manifest_calls("verify")
        assert len(write_calls) == 1
        assert len(verify_calls) == 1
        staged = Path(runner.arg(write_calls[0], "--output"))
        # Staged on the target's filesystem (a sibling directory) so the final
        # rename is atomic, but never at the published path itself.
        assert staged.parent.parent == manifest_path.parent
        assert staged != manifest_path
        assert runner.arg(verify_calls[0], "--manifest") == str(staged)
        assert not staged.exists()
        assert json.loads(manifest_path.read_text(encoding="utf-8"))["version"] == 1
        assert list(manifest_path.parent.glob(f".{manifest_path.name}.*")) == []

    def test_failed_verification_retains_previous_manifest(self, tmp_path: Path):
        manifest_path = tmp_path / "zk" / "artifacts.manifest.json"
        manifest_path.parent.mkdir(parents=True)
        manifest_path.write_text("previous\n", encoding="utf-8")
        args = _single_build_args(tmp_path, manifest_path)
        runner = FakeManifestRunner(verify_status=bc.EXIT_DRIFT)

        with pytest.raises(bc.BuildError, match="previous manifest retained"):
            bc.cmd_build(args, repo_root=tmp_path, runner=runner)

        assert manifest_path.read_text(encoding="utf-8") == "previous\n"
        assert list(manifest_path.parent.glob(f".{manifest_path.name}.*")) == []

    def test_missing_staged_output_retains_previous_manifest(self, tmp_path: Path):
        manifest_path = tmp_path / "zk" / "artifacts.manifest.json"
        manifest_path.parent.mkdir(parents=True)
        manifest_path.write_text("previous\n", encoding="utf-8")
        args = _single_build_args(tmp_path, manifest_path)
        runner = FakeManifestRunner(write_output=False)

        with pytest.raises(bc.BuildError, match="produced no output"):
            bc.cmd_build(args, repo_root=tmp_path, runner=runner)

        assert manifest_path.read_text(encoding="utf-8") == "previous\n"

    def test_failed_build_retains_previous_manifest(self, tmp_path: Path):
        manifest_path = tmp_path / "zk" / "artifacts.manifest.json"
        manifest_path.parent.mkdir(parents=True)
        manifest_path.write_text("previous\n", encoding="utf-8")
        (tmp_path / "zk" / "noir" / "silent_witness").mkdir(parents=True)
        args = _single_build_args(tmp_path, manifest_path)
        runner = FakeManifestRunner(fail_nargo_check=True)

        with pytest.raises(bc.BuildError, match="nargo check failed"):
            bc.cmd_build(args, repo_root=tmp_path, runner=runner)

        assert manifest_path.read_text(encoding="utf-8") == "previous\n"
        assert runner.manifest_calls("write") == []

    def test_publish_manifest_file_is_atomic(self, tmp_path: Path):
        manifest_path = tmp_path / "zk" / "artifacts.manifest.json"
        manifest_path.parent.mkdir(parents=True)
        manifest_path.write_text("previous\n", encoding="utf-8")
        source = tmp_path / "second.json"
        source.write_text("new\n", encoding="utf-8")
        lock_path = tmp_path / "lock.json"
        lock_path.write_text("{}", encoding="utf-8")
        runner = FakeManifestRunner()

        bc.publish_manifest_file(
            source,
            manifest_path,
            lock_path,
            repo_root=tmp_path,
            runner=runner,
        )

        assert manifest_path.read_text(encoding="utf-8") == "new\n"
        assert source.read_text(encoding="utf-8") == "new\n"
        assert len(runner.manifest_calls("verify")) == 1


# ==============================================================================
# Stdin Prover Secrets Tests
# ==============================================================================


class TestStdinProverSecrets:
    def _make_generate_runner(self, tmp_path: Path, circuit: str):
        def fake_runner(cmd, **kwargs):
            if cmd[0] == "nargo" and "--version" in cmd:
                return subprocess.CompletedProcess(
                    cmd, 0, stdout="nargo version = 1.0.0-beta.9\n", stderr=""
                )
            if cmd[0] == "bb" and "--version" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout="0.87.0\n", stderr="")
            if cmd[:3] == ["nargo", "execute", "generated_helper"]:
                if circuit == "silent_witness":
                    return subprocess.CompletedProcess(
                        cmd, 0, stdout="Field(11) Field(22)\n", stderr=""
                    )
                fields = " ".join(f"Field({i + 1})" for i in range(16))
                return subprocess.CompletedProcess(cmd, 0, stdout=fields + "\n", stderr="")
            if cmd[:2] == ["bb", "prove"]:
                target = Path(kwargs["cwd"]) / "target"
                target.mkdir(parents=True, exist_ok=True)
                (target / "proof").write_bytes(b"\xde\xad\xbe\xef")
                (target / "public_inputs").write_bytes(b"\xca\xfe")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        return fake_runner

    def _setup_circuit_dirs(self, tmp_path: Path, circuit: str) -> None:
        (tmp_path / "zk" / "noir" / f"{circuit}_helper").mkdir(parents=True, exist_ok=True)
        (tmp_path / "zk" / "noir" / circuit / "target").mkdir(parents=True, exist_ok=True)

    def test_silent_witness_reads_secrets_from_stdin(self, tmp_path: Path, capsys):
        self._setup_circuit_dirs(tmp_path, "silent_witness")
        runner = self._make_generate_runner(tmp_path, "silent_witness")
        args = bc.create_parser().parse_args([
            "generate",
            "silent_witness",
            "--video-hash",
            "aa" * 32,
            "--secrets-stdin",
        ])
        stdin = io.StringIO(json.dumps({"credential_secret": "12345", "nullifier_secret": "67890"}))
        rc = bc.cmd_generate(args, repo_root=tmp_path, runner=runner, stdin=stdin)
        assert rc == bc.EXIT_OK
        out = json.loads(capsys.readouterr().out.strip())
        assert out["videoHash"] == "aa" * 32
        assert out["proof"] == "deadbeef"

    def test_aggregator_reads_secrets_from_stdin(self, tmp_path: Path, capsys):
        self._setup_circuit_dirs(tmp_path, "silent_witness_aggregator")
        runner = self._make_generate_runner(tmp_path, "silent_witness_aggregator")
        args = bc.create_parser().parse_args([
            "generate",
            "silent_witness_aggregator",
            "--secrets-stdin",
            "--video-hashes",
            "11" * 32,
            "22" * 32,
        ])
        stdin = io.StringIO(json.dumps({"credential_secret": "12345", "nullifier_secret": "67890"}))
        rc = bc.cmd_generate(args, repo_root=tmp_path, runner=runner, stdin=stdin)
        assert rc == bc.EXIT_OK
        out = json.loads(capsys.readouterr().out.strip())
        assert out["type"] == "aggregated_batch"
        assert out["batchSize"] == 2
        assert out["proof"] == "deadbeef"

    def test_cli_secrets_rejected_without_explicit_flag(self, tmp_path: Path):
        self._setup_circuit_dirs(tmp_path, "silent_witness")
        runner = self._make_generate_runner(tmp_path, "silent_witness")
        args = bc.create_parser().parse_args([
            "generate",
            "silent_witness",
            "--video-hash",
            "aa" * 32,
            "--credential-secret",
            "12345",
            "--nullifier-secret",
            "67890",
        ])
        with pytest.raises(bc.BuildError, match="--allow-cli-secrets") as excinfo:
            bc.cmd_generate(args, repo_root=tmp_path, runner=runner)
        assert excinfo.value.exit_code == bc.EXIT_USAGE

    def test_cli_secrets_allowed_with_flag_emits_warning_without_leaking_secrets(
        self, tmp_path: Path, capsys
    ):
        self._setup_circuit_dirs(tmp_path, "silent_witness")
        runner = self._make_generate_runner(tmp_path, "silent_witness")
        args = bc.create_parser().parse_args([
            "generate",
            "silent_witness",
            "--video-hash",
            "aa" * 32,
            "--allow-cli-secrets",
            "--credential-secret",
            "987654321",
            "--nullifier-secret",
            "123456789",
        ])
        rc = bc.cmd_generate(args, repo_root=tmp_path, runner=runner)
        assert rc == bc.EXIT_OK
        captured = capsys.readouterr()
        assert "secrets.cli_warning" in captured.err
        assert "987654321" not in captured.err
        assert "123456789" not in captured.err

    @pytest.mark.parametrize(
        "payload,expected_match",
        [
            ("", "expected JSON object"),
            ("{not-json-secret-99999", "invalid JSON on stdin"),
            ('["123", "456"]', "must be a JSON object"),
            ('{"credential_secret": "123"}', "non-empty string fields"),
            ('{"credential_secret": "", "nullifier_secret": "456"}', "non-empty string fields"),
        ],
    )
    def test_stdin_secrets_failure_cases_do_not_leak_input(self, payload: str, expected_match: str):
        with pytest.raises(bc.BuildError, match=expected_match) as excinfo:
            bc._read_secrets_from_stdin(io.StringIO(payload))
        assert excinfo.value.exit_code == bc.EXIT_USAGE
        assert "99999" not in str(excinfo.value)

    def test_rejects_mixing_secrets_stdin_and_cli_flags(self, tmp_path: Path):
        self._setup_circuit_dirs(tmp_path, "silent_witness")
        runner = self._make_generate_runner(tmp_path, "silent_witness")
        args = bc.create_parser().parse_args([
            "generate",
            "silent_witness",
            "--video-hash",
            "aa" * 32,
            "--secrets-stdin",
            "--credential-secret",
            "12345",
        ])
        with pytest.raises(bc.BuildError, match="cannot combine --secrets-stdin"):
            bc.cmd_generate(args, repo_root=tmp_path, runner=runner, stdin=io.StringIO("{}"))

    def test_backend_adapter_passes_secrets_via_stdin_not_argv(self, monkeypatch):
        backend_dir = str(REPO_ROOT / "backend")
        if backend_dir not in sys.path:
            sys.path.insert(0, backend_dir)
        import noir as backend_noir

        captured_calls = []

        def fake_run(cmd, **kwargs):
            captured_calls.append((cmd, kwargs))
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=json.dumps({"type": "aggregated_batch", "batchSize": 1}) + "\n",
                stderr="",
            )

        monkeypatch.setattr(backend_noir.subprocess, "run", fake_run)
        result = backend_noir.generate_aggregated_proof(
            video_hashes=["aa" * 32],
            credential_secret="111222333",
            nullifier_secret="444555666",
        )
        assert result["type"] == "aggregated_batch"
        assert len(captured_calls) == 1
        cmd, kwargs = captured_calls[0]
        assert "--secrets-stdin" in cmd
        assert "--video-hashes" in cmd
        assert "111222333" not in cmd
        assert "444555666" not in cmd
        stdin_payload = json.loads(kwargs["input"])
        assert stdin_payload == {
            "credential_secret": "111222333",
            "nullifier_secret": "444555666",
        }

# ==============================================================================
# Per-request proof workspace isolation and cleanup (#1771)
# ==============================================================================


def _proof_toolchain() -> bc.ToolchainInfo:
    return bc.ToolchainInfo(
        expected_nargo="1.0.0-beta.9",
        expected_bb="0.87.0",
        actual_nargo="1.0.0-beta.9",
        actual_bb="0.87.0",
        proving_scheme="ultra_honk",
        oracle_hash="keccak",
    )


def _proof_runner(workdirs: list[str], helper_fields: int = 2, fail_on: str | None = None):
    def fake_runner(cmd, **kwargs):
        cwd = Path(kwargs["cwd"])
        workdirs.append(str(cwd))
        if fail_on and fail_on in cmd:
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="synthetic failure")
        if cmd[:3] == ["nargo", "execute", "generated_helper"]:
            fields = "".join(f"Field({index + 1})\\n" for index in range(helper_fields))
            return subprocess.CompletedProcess(cmd, 0, stdout=fields, stderr="")
        if cmd[:3] == ["nargo", "execute", "witness"]:
            target = cwd / "target"
            target.mkdir(parents=True, exist_ok=True)
            (target / "witness.gz").write_bytes(b"private witness")
        if cmd[:2] == ["bb", "prove"]:
            target = cwd / "target"
            target.mkdir(parents=True, exist_ok=True)
            (target / "proof").write_bytes(b"public proof")
            (target / "public_inputs").write_bytes(b"public inputs")
            (target / "vk").write_bytes(b"verification key")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
    return fake_runner


def _make_circuit_sources(root: Path, *names: str) -> None:
    for name in names:
        circuit = root / "zk" / "noir" / name
        circuit.mkdir(parents=True, exist_ok=True)
        (circuit / "Nargo.toml").write_text("[package]\\nname = \"" + name + "\"\\n", encoding="utf-8")


class TestPrivateProofWorkspaces:
    def test_silent_witness_uses_private_workspace_and_cleans_up(self, tmp_path: Path):
        _make_circuit_sources(tmp_path, "silent_witness_helper", "silent_witness")
        original_helper = tmp_path / "zk/noir/silent_witness_helper"
        original_circuit = tmp_path / "zk/noir/silent_witness"
        output = tmp_path / "proof-output"
        workdirs: list[str] = []

        result = bc._generate_silent_witness(
            "ab" * 32, "12345", "67890", str(output), _proof_toolchain(),
            repo_root=tmp_path, runner=_proof_runner(workdirs),
        )

        assert result == bc.EXIT_OK
        assert (output / "proof").read_bytes() == b"public proof"
        assert (output / "public_inputs").read_bytes() == b"public inputs"
        assert not (original_helper / "Prover.toml").exists()
        assert not (original_circuit / "Prover.toml").exists()
        assert workdirs and all(str(tmp_path) not in path for path in workdirs)
        assert all(not Path(path).exists() for path in workdirs)

    def test_silent_witness_failure_still_removes_private_workspace(self, tmp_path: Path):
        _make_circuit_sources(tmp_path, "silent_witness_helper", "silent_witness")
        workdirs: list[str] = []
        with pytest.raises(bc.BuildError, match="execution failed"):
            bc._generate_silent_witness(
                "cd" * 32, "12345", "67890", str(tmp_path / "output"),
                _proof_toolchain(), repo_root=tmp_path,
                runner=_proof_runner(workdirs, fail_on="generated_helper"),
            )
        assert workdirs
        assert all(not Path(path).exists() for path in workdirs)
        assert not (tmp_path / "zk/noir/silent_witness_helper/Prover.toml").exists()
        assert not (tmp_path / "zk/noir/silent_witness/Prover.toml").exists()

    def test_aggregator_uses_private_workspace_and_cleans_up(self, tmp_path: Path, capsys):
        _make_circuit_sources(
            tmp_path, "silent_witness_aggregator_helper", "silent_witness_aggregator"
        )
        output = tmp_path / "aggregate-output"
        workdirs: list[str] = []
        result = bc._generate_aggregator(
            ["ef" * 32, "01" * 32], "12345", "67890", str(output),
            _proof_toolchain(), repo_root=tmp_path,
            runner=_proof_runner(workdirs, helper_fields=16),
        )
        assert result == bc.EXIT_OK
        payload = json.loads(capsys.readouterr().out)
        assert payload["type"] == "aggregated_batch"
        assert (output / "proof").read_bytes() == b"public proof"
        assert not (tmp_path / "zk/noir/silent_witness_aggregator_helper/Prover.toml").exists()
        assert not (tmp_path / "zk/noir/silent_witness_aggregator/Prover.toml").exists()
        assert workdirs and all(not Path(path).exists() for path in workdirs)

    def test_generic_circuit_uses_private_workspace_and_cleans_up(self, tmp_path: Path):
        _make_circuit_sources(tmp_path, "sample_circuit")
        output = tmp_path / "generic-output"
        workdirs: list[str] = []
        result = bc._generate_generic_circuit(
            "sample_circuit", str(output), _proof_toolchain(),
            repo_root=tmp_path, runner=_proof_runner(workdirs),
        )
        assert result == bc.EXIT_OK
        assert (output / "proof").read_bytes() == b"public proof"
        assert workdirs and all(not Path(path).exists() for path in workdirs)
        assert not (tmp_path / "zk/noir/sample_circuit/Prover.toml").exists()

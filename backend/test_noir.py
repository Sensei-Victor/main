"""Noir prover wrapper tests with an injected fake subprocess runner (#1693).

No real toolchain is invoked: every test passes ``runner=`` and uses
synthetic decimal secrets.
"""

import json
import subprocess

import pytest

import noir
from verifier_inputs import MAX_AGGREGATION_SIZE

CREDENTIAL = "12345"
NULLIFIER = "67890"
VIDEO_HASH = "00000000000000000000000000000001" + "000000000000000000000000000000ff"


class FakeRunner:
    def __init__(self, returncode=0, stdout="", stderr="", exc=None):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr
        self.exc = exc
        self.calls = []

    def __call__(self, cmd, **kwargs):
        self.calls.append((cmd, kwargs))
        if self.exc is not None:
            raise self.exc
        return subprocess.CompletedProcess(cmd, self.returncode, self.stdout, self.stderr)


@pytest.fixture(autouse=True)
def _no_input_validation(monkeypatch):
    monkeypatch.setattr(noir, "validate_prover_inputs", None)


def test_silent_witness_parses_json_line_among_logs():
    runner = FakeRunner(stdout='compiling...\n{"proof": "abc", "publicInputs": ["1"]}\ndone\n')
    result = noir.generate_silent_witness(VIDEO_HASH, CREDENTIAL, NULLIFIER, runner=runner)
    assert result == {"proof": "abc", "publicInputs": ["1"]}
    cmd, kwargs = runner.calls[0]
    assert VIDEO_HASH in cmd
    assert kwargs["timeout"] == noir.DEFAULT_NOIR_PROOF_TIMEOUT_SECONDS
    assert kwargs["check"] is False


def test_silent_witness_splits_hash_into_decimal_halves(monkeypatch):
    seen = {}
    monkeypatch.setattr(noir, "validate_prover_inputs", lambda inputs, **_: seen.update(inputs))
    noir.generate_silent_witness(VIDEO_HASH, CREDENTIAL, NULLIFIER, runner=FakeRunner(stdout="{}"))
    assert seen["video_hash_hi"] == "1"
    assert seen["video_hash_lo"] == "255"
    assert seen["credential_secret"] == CREDENTIAL


def test_silent_witness_rejects_invalid_inputs_before_running(monkeypatch):
    def reject(_inputs, **_):
        raise ValueError("bad field")

    monkeypatch.setattr(noir, "validate_prover_inputs", reject)
    runner = FakeRunner(stdout="{}")
    with pytest.raises(ValueError, match="Invalid prover inputs"):
        noir.generate_silent_witness(VIDEO_HASH, CREDENTIAL, NULLIFIER, runner=runner)
    assert runner.calls == []


def test_silent_witness_non_zero_exit_reports_stderr():
    with pytest.raises(RuntimeError, match="nargo failed"):
        noir.generate_silent_witness(
            VIDEO_HASH, CREDENTIAL, NULLIFIER, runner=FakeRunner(returncode=1, stderr="nargo failed\n")
        )


def test_silent_witness_non_zero_exit_without_output_uses_default_message():
    with pytest.raises(RuntimeError, match="Noir proof generation failed"):
        noir.generate_silent_witness(VIDEO_HASH, CREDENTIAL, NULLIFIER, runner=FakeRunner(returncode=2))


def test_silent_witness_missing_json_raises():
    with pytest.raises(RuntimeError, match="did not return JSON"):
        noir.generate_silent_witness(VIDEO_HASH, CREDENTIAL, NULLIFIER, runner=FakeRunner(stdout="no json here\n"))


def test_silent_witness_timeout_is_forwarded_and_propagates():
    runner = FakeRunner(exc=subprocess.TimeoutExpired(cmd="powershell", timeout=3))
    with pytest.raises(subprocess.TimeoutExpired):
        noir.generate_silent_witness(VIDEO_HASH, CREDENTIAL, NULLIFIER, timeout_seconds=3, runner=runner)
    assert runner.calls[0][1]["timeout"] == 3


@pytest.mark.parametrize("count", [0, MAX_AGGREGATION_SIZE + 1])
def test_aggregation_rejects_out_of_bounds_batch_without_running(count):
    runner = FakeRunner(stdout="{}")
    with pytest.raises(ValueError, match="Batch size must be between"):
        noir.generate_aggregated_proof([VIDEO_HASH] * count, CREDENTIAL, NULLIFIER, runner=runner)
    assert runner.calls == []


@pytest.mark.parametrize("count", [1, MAX_AGGREGATION_SIZE])
def test_aggregation_accepts_bounds_and_sends_secrets_on_stdin(count):
    runner = FakeRunner(stdout='{"aggregated": true}\n')
    result = noir.generate_aggregated_proof([VIDEO_HASH] * count, CREDENTIAL, NULLIFIER, runner=runner)
    assert result == {"aggregated": True}
    cmd, kwargs = runner.calls[0]
    assert CREDENTIAL not in cmd and NULLIFIER not in cmd
    assert json.loads(kwargs["input"]) == {"credential_secret": CREDENTIAL, "nullifier_secret": NULLIFIER}
    assert cmd.count(VIDEO_HASH) == count


def test_aggregation_non_zero_exit_and_missing_json():
    with pytest.raises(RuntimeError, match="Aggregated proof generation failed"):
        noir.generate_aggregated_proof([VIDEO_HASH], CREDENTIAL, NULLIFIER, runner=FakeRunner(returncode=1))
    with pytest.raises(RuntimeError, match="did not return JSON"):
        noir.generate_aggregated_proof([VIDEO_HASH], CREDENTIAL, NULLIFIER, runner=FakeRunner(stdout="log only"))


def test_aggregation_timeout_propagates():
    runner = FakeRunner(exc=subprocess.TimeoutExpired(cmd="bash", timeout=1))
    with pytest.raises(subprocess.TimeoutExpired):
        noir.generate_aggregated_proof([VIDEO_HASH], CREDENTIAL, NULLIFIER, timeout_seconds=1, runner=runner)

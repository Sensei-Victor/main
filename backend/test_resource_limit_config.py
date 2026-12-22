"""Tests for startup validation of stego and Noir resource environment variables."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

import app as app_module
import config as config_module
import noir as noir_module


RESOURCE_ENV_SPECS = [
    (
        "STEGO_MEMORY_LIMIT_BYTES",
        "stego_memory_limit_bytes",
        config_module.STEGO_MEMORY_LIMIT_BYTES_DEFAULT,
        config_module.STEGO_MEMORY_LIMIT_BYTES_MIN,
        config_module.STEGO_MEMORY_LIMIT_BYTES_MAX,
    ),
    (
        "STEGO_CPU_LIMIT_SECONDS",
        "stego_cpu_limit_seconds",
        config_module.STEGO_CPU_LIMIT_SECONDS_DEFAULT,
        config_module.STEGO_CPU_LIMIT_SECONDS_MIN,
        config_module.STEGO_CPU_LIMIT_SECONDS_MAX,
    ),
    (
        "STEGO_POOL_MAX_WORKERS",
        "stego_pool_max_workers",
        config_module.STEGO_POOL_MAX_WORKERS_DEFAULT,
        config_module.STEGO_POOL_MAX_WORKERS_MIN,
        config_module.STEGO_POOL_MAX_WORKERS_MAX,
    ),
    (
        "NOIR_PROOF_TIMEOUT_SECONDS",
        "noir_proof_timeout_seconds",
        config_module.NOIR_PROOF_TIMEOUT_SECONDS_DEFAULT,
        config_module.NOIR_PROOF_TIMEOUT_SECONDS_MIN,
        config_module.NOIR_PROOF_TIMEOUT_SECONDS_MAX,
    ),
]


def _clear_resource_envs(monkeypatch: pytest.MonkeyPatch) -> None:
    for env_name, *_ in RESOURCE_ENV_SPECS:
        monkeypatch.delenv(env_name, raising=False)


def test_resource_limit_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_resource_envs(monkeypatch)
    cfg = config_module.load_config()
    for _, attr, default, _, _ in RESOURCE_ENV_SPECS:
        assert getattr(cfg, attr) == default


@pytest.mark.parametrize("env_name,attr,_default,min_val,max_val", RESOURCE_ENV_SPECS)
def test_resource_limit_accepts_min_and_max_boundaries(
    monkeypatch: pytest.MonkeyPatch,
    env_name: str,
    attr: str,
    _default: int,
    min_val: int,
    max_val: int,
) -> None:
    _clear_resource_envs(monkeypatch)

    monkeypatch.setenv(env_name, str(min_val))
    assert getattr(config_module.load_config(), attr) == min_val

    monkeypatch.setenv(env_name, str(max_val))
    assert getattr(config_module.load_config(), attr) == max_val


@pytest.mark.parametrize("env_name,_attr,_default,min_val,max_val", RESOURCE_ENV_SPECS)
def test_resource_limit_rejects_out_of_range_without_leaking_value(
    monkeypatch: pytest.MonkeyPatch,
    env_name: str,
    _attr: str,
    _default: int,
    min_val: int,
    max_val: int,
) -> None:
    _clear_resource_envs(monkeypatch)

    # Verify boundary out-of-range values fail naming the variable.
    for bad_value in (str(min_val - 1), "0", str(max_val + 1)):
        monkeypatch.setenv(env_name, bad_value)
        with pytest.raises(RuntimeError) as exc_info:
            config_module.load_config()
        assert env_name in str(exc_info.value)

    # Verify distinct out-of-range values are never echoed in the error message.
    for distinct_bad_value in ("-987654321", str(max_val + 98765)):
        monkeypatch.setenv(env_name, distinct_bad_value)
        with pytest.raises(RuntimeError) as exc_info:
            config_module.load_config()
        message = str(exc_info.value)
        assert env_name in message
        assert distinct_bad_value not in message


@pytest.mark.parametrize("env_name,_attr,_default,_min_val,_max_val", RESOURCE_ENV_SPECS)
def test_resource_limit_rejects_malformed_without_leaking_value(
    monkeypatch: pytest.MonkeyPatch,
    env_name: str,
    _attr: str,
    _default: int,
    _min_val: int,
    _max_val: int,
) -> None:
    _clear_resource_envs(monkeypatch)

    for bad_value in ("secret-malformed-token", "12.34", "true"):
        monkeypatch.setenv(env_name, bad_value)
        with pytest.raises(RuntimeError) as exc_info:
            config_module.load_config()
        message = str(exc_info.value)
        assert env_name in message
        assert bad_value not in message


def test_stego_import_does_not_parse_env_vars() -> None:
    env = os.environ.copy()
    env["STEGO_MEMORY_LIMIT_BYTES"] = "not-an-int"
    env["STEGO_CPU_LIMIT_SECONDS"] = "-5"
    env["STEGO_POOL_MAX_WORKERS"] = "zero"

    completed = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import stego, config; "
                "assert stego.DEFAULT_STEGO_MEMORY_LIMIT_BYTES == config.STEGO_MEMORY_LIMIT_BYTES_DEFAULT; "
                "assert stego.DEFAULT_STEGO_CPU_LIMIT_SECONDS == config.STEGO_CPU_LIMIT_SECONDS_DEFAULT; "
                "assert stego.DEFAULT_STEGO_POOL_MAX_WORKERS == config.STEGO_POOL_MAX_WORKERS_DEFAULT"
            ),
        ],
        cwd=Path(__file__).resolve().parent,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr


def test_noir_uses_configured_timeout_not_call_time_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NOIR_PROOF_TIMEOUT_SECONDS", "not-an-int")
    noir_module.configure_noir_timeout(245)

    completed = MagicMock(returncode=0, stdout='{"proof": "00"}\n', stderr="")
    try:
        with patch.object(noir_module, "validate_prover_inputs", None):
            with patch.object(subprocess, "run", return_value=completed) as mock_run:
                result = noir_module.generate_silent_witness("a" * 64, "1", "2")
                assert result == {"proof": "00"}
                assert mock_run.call_args.kwargs["timeout"] == 245

            with patch.object(subprocess, "run", return_value=completed) as mock_run:
                result = noir_module.generate_aggregated_proof(["a" * 64], "1", "2")
                assert result == {"proof": "00"}
                assert mock_run.call_args.kwargs["timeout"] == 245
    finally:
        noir_module.configure_noir_timeout(config_module.NOIR_PROOF_TIMEOUT_SECONDS_DEFAULT)


def test_create_app_fails_startup_on_invalid_resource_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_resource_envs(monkeypatch)
    monkeypatch.setenv("STEGO_CPU_LIMIT_SECONDS", "-42")
    with pytest.raises(RuntimeError) as exc_info:
        app_module.create_app()
    message = str(exc_info.value)
    assert "STEGO_CPU_LIMIT_SECONDS" in message
    assert "-42" not in message

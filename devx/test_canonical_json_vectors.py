from __future__ import annotations

import hashlib
import json
from pathlib import Path

VECTORS_PATH = (
    Path(__file__).resolve().parent
    / "fixtures"
    / "canonical-json"
    / "vectors.json"
)


def _load_fixture() -> dict:
    return json.loads(VECTORS_PATH.read_text(encoding="utf-8"))


def test_fixture_publishes_inputs_canonical_strings_and_digests() -> None:
    fixture = _load_fixture()
    assert fixture["fixtureVersion"] == 1
    assert fixture["encoding"]["separators"] == [",", ":"]
    assert fixture["encoding"]["asciiEscaping"] is True
    assert fixture["encoding"]["nonFinite"] == "rejected"
    assert fixture["vectors"]

    names = [vector["name"] for vector in fixture["vectors"]]
    assert len(names) == len(set(names))

    for vector in fixture["vectors"]:
        canonical = vector["canonical"]
        digest = vector["sha256"]
        assert isinstance(vector["input"], dict)
        assert hashlib.sha256(canonical.encode("utf-8")).hexdigest() == digest
        reparsed = json.loads(canonical)
        assert (
            json.dumps(
                reparsed, sort_keys=True, separators=(",", ":"), ensure_ascii=True
            )
            == canonical
        )


def test_fixture_covers_nested_unicode_and_folded_digests() -> None:
    fixture = _load_fixture()
    inputs = [vector["input"] for vector in fixture["vectors"]]
    canonicals = [vector["canonical"] for vector in fixture["vectors"]]

    assert any(
        any(isinstance(value, (dict, list)) for value in payload.values())
        for payload in inputs
    )
    assert any("\\u" in canonical for canonical in canonicals)
    assert any(
        isinstance(payload.get("sourceHash"), str)
        and payload["sourceHash"].upper() == payload["sourceHash"]
        for payload in inputs
    )


def test_fixture_covers_rejected_non_finite_values() -> None:
    fixture = _load_fixture()
    cases = fixture["rejectedNonFinite"]
    assert cases
    names = [case["name"] for case in cases]
    assert len(names) == len(set(names))
    for case in cases:
        assert case["value"] in {"NaN", "Infinity", "-Infinity"}
        cursor = case["input"]
        for key in case["path"][:-1]:
            cursor = cursor[key]
        last = case["path"][-1]
        if isinstance(cursor, list):
            assert isinstance(last, int)
            assert 0 <= last < len(cursor)
        else:
            assert last in cursor

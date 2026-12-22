import copy
import hashlib
import json
from pathlib import Path

import pytest

from envelope import _canonical_json, canonical_metadata_hash
from metadata_errors import METADATA_INVALID_FIELD, MetadataError

VECTORS_PATH = (
    Path(__file__).resolve().parent.parent
    / "devx"
    / "fixtures"
    / "canonical-json"
    / "vectors.json"
)
FIXTURE = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
NON_FINITE_VALUES = {
    "NaN": float("nan"),
    "Infinity": float("inf"),
    "-Infinity": float("-inf"),
}


def _set_path(payload: dict, path: list, value: object) -> dict:
    root = copy.deepcopy(payload)
    cursor = root
    for key in path[:-1]:
        cursor = cursor[key]
    cursor[path[-1]] = value
    return root


@pytest.mark.parametrize(
    "vector", FIXTURE["vectors"], ids=lambda vector: vector["name"]
)
def test_backend_matches_shared_canonical_json_vectors(vector: dict):
    canonical = _canonical_json(vector["input"]).decode("utf-8")

    assert canonical == vector["canonical"]
    assert hashlib.sha256(canonical.encode("utf-8")).hexdigest() == vector["sha256"]
    assert canonical_metadata_hash(vector["input"]) == vector["sha256"]


@pytest.mark.parametrize(
    "case", FIXTURE["rejectedNonFinite"], ids=lambda case: case["name"]
)
def test_backend_rejects_non_finite_shared_vectors(case: dict):
    metadata = _set_path(
        case["input"], case["path"], NON_FINITE_VALUES[case["value"]]
    )

    with pytest.raises(MetadataError) as excinfo:
        canonical_metadata_hash(metadata)

    assert excinfo.value.code == METADATA_INVALID_FIELD
    assert "non-finite" in excinfo.value.message

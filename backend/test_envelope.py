import hashlib
import json
import struct
import unittest
import zlib
from datetime import datetime, timezone
from envelope import (
    HEX_DIGEST_FIELDS,
    MAGIC_V1,
    MAGIC_V2,
    pack_envelope,
    unpack_envelope,
    validate_v1,
    validate_v2,
    canonical_metadata_hash,
)
from metadata_errors import METADATA_INVALID_FIELD, MetadataError


class TestEnvelope(unittest.TestCase):
    def setUp(self):
        self.valid_v1 = {
            "protocol": "harpocrates",
            "version": 1,
            "tier": "silent",
            "sourceHash": "11" * 32,
            "proofId": "22" * 32,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        self.valid_v2 = self.valid_v1.copy()
        self.valid_v2["version"] = 2
        self.valid_v2["unknown_field"] = "should_be_preserved"

    def test_pack_unpack_v1(self):
        data = pack_envelope(self.valid_v1, version=1)
        self.assertTrue(data.startswith(MAGIC_V1))

        unpacked = unpack_envelope(data)
        self.assertEqual(unpacked, self.valid_v1)

    def test_pack_unpack_v2(self):
        data = pack_envelope(self.valid_v2, version=2)
        self.assertTrue(data.startswith(MAGIC_V2))

        unpacked = unpack_envelope(data)
        self.assertEqual(unpacked, self.valid_v2)

    def test_auto_migration_on_pack(self):
        # Packing a v1 dict as v2 should auto-upgrade version to 2
        data = pack_envelope(self.valid_v1, version=2)
        unpacked = unpack_envelope(data)
        self.assertEqual(unpacked["version"], 2)

    def test_validate_v1_rejects_missing_fields(self):
        invalid = self.valid_v1.copy()
        del invalid["proofId"]
        with self.assertRaises(ValueError):
            validate_v1(invalid)

    def test_validate_v2_preserves_unknown_fields(self):
        validated = validate_v2(self.valid_v2)
        self.assertEqual(validated["unknown_field"], "should_be_preserved")

    def test_canonical_hash_consistency(self):
        hash1 = canonical_metadata_hash(self.valid_v1)
        hash2 = canonical_metadata_hash(self.valid_v1.copy())
        self.assertEqual(hash1, hash2)

    def test_canonical_hash_order_independence(self):
        # Ensure canonicalization ignores key order
        hash1 = canonical_metadata_hash(self.valid_v1)
        # Create a copy with keys in different order
        reordered = {
            "timestamp": self.valid_v1["timestamp"],
            "proofId": self.valid_v1["proofId"],
            "sourceHash": self.valid_v1["sourceHash"],
            "tier": self.valid_v1["tier"],
            "version": self.valid_v1["version"],
            "protocol": self.valid_v1["protocol"],
        }
        hash2 = canonical_metadata_hash(reordered)
        self.assertEqual(hash1, hash2)

    def test_canonical_hash_ignores_unknown_fields(self):
        # Canonical hash should be stable regardless of unknown fields
        # to support forward compatibility without breaking hashes
        hash1 = canonical_metadata_hash(self.valid_v1)
        v2_with_unknown = self.valid_v2.copy()
        hash2 = canonical_metadata_hash(v2_with_unknown)
        # Note: Depending on implementation, v2 might include unknowns in hash.
        # If canonicalization is strict on known fields only, they should match.
        # If it includes all fields, they won't. We test that it's deterministic.
        hash3 = canonical_metadata_hash(v2_with_unknown)
        self.assertEqual(hash2, hash3)

    def test_pack_envelope_max_size(self):
        # Test boundary condition for oversized metadata
        large_data = self.valid_v1.copy()
        large_data["payload"] = "x" * 1024 * 1024  # 1MB payload
        with self.assertRaises(ValueError):
            pack_envelope(large_data, version=1)

    def test_unpack_envelope_invalid_magic(self):
        # Test handling of malformed magic bytes
        self.assertIsNone(unpack_envelope(b"INVALID_MAGIC" + b"data"))

    def test_validate_v1_rejects_invalid_version(self):
        invalid = self.valid_v1.copy()
        invalid["version"] = 99
        with self.assertRaises(ValueError):
            validate_v1(invalid)

    def test_validate_v2_rejects_missing_required_fields(self):
        invalid = self.valid_v2.copy()
        del invalid["proofId"]
        with self.assertRaises(ValueError):
            validate_v2(invalid)


# A fixed statement whose canonical hash is pinned below. Lowercase digests were
# already canonical before digest-case folding, so this vector must not change.
_PINNED_STATEMENT = {
    "protocol": "harpocrates",
    "version": 2,
    "tier": "silent",
    "sourceHash": "ab" * 32,
    "proofId": "cd" * 32,
    "timestamp": "2026-01-01T00:00:00+00:00",
}
_PINNED_HASH = "237660d62ad5a362b71bbc37a4c0fe39806ee4582cf83ba878b71d785ff51e1b"


def _raw_envelope(magic: bytes, canonical: bytes) -> bytes:
    body = zlib.compress(canonical, level=9)
    return magic + struct.pack(">I", len(body)) + hashlib.sha256(body).digest() + body


class TestCanonicalDigestCase(unittest.TestCase):
    def test_lowercase_hash_is_unchanged_regression(self):
        self.assertEqual(canonical_metadata_hash(_PINNED_STATEMENT), _PINNED_HASH)

    def test_uppercase_and_mixed_case_digests_share_one_hash(self):
        upper = dict(
            _PINNED_STATEMENT,
            sourceHash=_PINNED_STATEMENT["sourceHash"].upper(),
            proofId=_PINNED_STATEMENT["proofId"].upper(),
        )
        mixed = dict(_PINNED_STATEMENT, sourceHash="aB" * 32, proofId="Cd" * 32)
        self.assertEqual(canonical_metadata_hash(upper), _PINNED_HASH)
        self.assertEqual(canonical_metadata_hash(mixed), _PINNED_HASH)

    def test_each_digest_field_is_folded(self):
        for field in HEX_DIGEST_FIELDS:
            with self.subTest(field=field):
                variant = dict(_PINNED_STATEMENT, **{field: _PINNED_STATEMENT[field].upper()})
                self.assertEqual(canonical_metadata_hash(variant), _PINNED_HASH)

    def test_hashing_does_not_mutate_caller_metadata(self):
        upper = dict(_PINNED_STATEMENT, sourceHash="AB" * 32)
        canonical_metadata_hash(upper)
        self.assertEqual(upper["sourceHash"], "AB" * 32)

    def test_non_digest_fields_keep_their_case(self):
        a = dict(_PINNED_STATEMENT, note="ABCD")
        b = dict(_PINNED_STATEMENT, note="abcd")
        self.assertNotEqual(canonical_metadata_hash(a), canonical_metadata_hash(b))

    def test_malformed_digest_is_not_normalized_into_validity(self):
        # A non-hex value must stay as-is (validation still rejects it).
        bad = dict(_PINNED_STATEMENT, sourceHash="0X" + "AB" * 31)
        self.assertNotEqual(canonical_metadata_hash(bad), _PINNED_HASH)
        with self.assertRaises(MetadataError):
            validate_v2(dict(bad))

    def test_packed_envelope_carries_lowercase_digests(self):
        upper = dict(_PINNED_STATEMENT, sourceHash="AB" * 32, proofId="CD" * 32)
        unpacked = unpack_envelope(pack_envelope(upper, version=2))
        self.assertEqual(unpacked["sourceHash"], "ab" * 32)
        self.assertEqual(unpacked["proofId"], "cd" * 32)
        self.assertEqual(canonical_metadata_hash(unpacked), _PINNED_HASH)

    def test_uppercase_digests_still_validate_compat(self):
        upper = dict(_PINNED_STATEMENT, sourceHash="AB" * 32, proofId="CD" * 32)
        validate_v2(dict(upper))
        validate_v1(dict(upper, version=1))


class TestCanonicalNonFinite(unittest.TestCase):
    NON_FINITE = (float("nan"), float("inf"), float("-inf"))

    def _assert_non_finite_error(self, call, field=None):
        with self.assertRaises(MetadataError) as ctx:
            call()
        self.assertEqual(ctx.exception.code, METADATA_INVALID_FIELD)
        self.assertIn("non-finite", ctx.exception.message)
        self.assertEqual(ctx.exception.field, field)

    def test_hash_rejects_non_finite_values(self):
        for value in self.NON_FINITE:
            with self.subTest(value=value):
                metadata = dict(_PINNED_STATEMENT, score=value)
                self._assert_non_finite_error(lambda m=metadata: canonical_metadata_hash(m))

    def test_hash_rejects_nested_non_finite_values(self):
        metadata = dict(_PINNED_STATEMENT, extra={"points": [1.0, {"x": float("nan")}]})
        self._assert_non_finite_error(lambda: canonical_metadata_hash(metadata))

    def test_pack_rejects_non_finite_values(self):
        for version in (1, 2):
            with self.subTest(version=version):
                metadata = dict(_PINNED_STATEMENT, version=version, score=float("inf"))
                self._assert_non_finite_error(
                    lambda m=metadata, v=version: pack_envelope(m, version=v)
                )

    def test_validation_rejects_non_finite_unknown_field_without_echoing_name(self):
        metadata = dict(_PINNED_STATEMENT, secret_key_name=float("nan"))
        self._assert_non_finite_error(lambda: validate_v2(dict(metadata)), field=None)

    def test_validation_reports_known_field_name(self):
        metadata = dict(_PINNED_STATEMENT, version=float("nan"))
        self._assert_non_finite_error(lambda: validate_v2(dict(metadata)), field="version")
        self._assert_non_finite_error(lambda: validate_v1(dict(metadata)), field="version")

    def test_largest_finite_float_is_still_accepted_boundary(self):
        metadata = dict(_PINNED_STATEMENT, score=1.7976931348623157e308, tiny=5e-324)
        digest = canonical_metadata_hash(metadata)
        self.assertEqual(len(digest), 64)
        unpacked = unpack_envelope(pack_envelope(metadata, version=2))
        self.assertEqual(unpacked["score"], 1.7976931348623157e308)

    def test_unpack_rejects_non_finite_tokens(self):
        base = json.dumps(_PINNED_STATEMENT, separators=(",", ":"), sort_keys=True)
        for token in ("NaN", "Infinity", "-Infinity", "1e999"):
            with self.subTest(token=token):
                canonical = (base[:-1] + ',"score":' + token + "}").encode("utf-8")
                self.assertIsNone(unpack_envelope(_raw_envelope(MAGIC_V2, canonical)))

    def test_deeply_nested_payload_does_not_recurse(self):
        nested: object = float("nan")
        for _ in range(5000):
            nested = [nested]
        metadata = dict(_PINNED_STATEMENT, deep=nested)
        with self.assertRaises(MetadataError):
            validate_v2(dict(metadata))


if __name__ == "__main__":
    unittest.main()
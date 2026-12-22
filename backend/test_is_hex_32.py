import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))

import app as app_module
import envelope
from app import create_app, is_hex_32


class IsHex32ValidationTests(unittest.TestCase):
    def test_app_shares_helper_with_envelope(self):
        self.assertIs(app_module.is_hex_32, envelope.is_hex_32)
        self.assertIs(envelope._is_hex_32, envelope.is_hex_32)

    def test_accepts_valid_64_char_hex(self):
        self.assertTrue(is_hex_32("a" * 64))
        self.assertTrue(is_hex_32("A" * 64))
        self.assertTrue(is_hex_32("0123456789abcdefABCDEF" + "0" * 42))

    def test_rejects_0x_prefix(self):
        self.assertFalse(is_hex_32("0x" + "a" * 62))
        self.assertFalse(is_hex_32("0X" + "a" * 62))
        self.assertFalse(is_hex_32("0x" + "a" * 64))

    def test_rejects_underscores(self):
        self.assertFalse(is_hex_32("a" * 31 + "_" + "a" * 32))
        self.assertFalse(is_hex_32("_" + "a" * 63))
        self.assertFalse(is_hex_32("a" * 63 + "_"))

    def test_rejects_whitespace(self):
        self.assertFalse(is_hex_32(" " + "a" * 63))
        self.assertFalse(is_hex_32("a" * 63 + " "))
        self.assertFalse(is_hex_32("\t" + "a" * 63))
        self.assertFalse(is_hex_32("a" * 63 + "\n"))
        self.assertFalse(is_hex_32(" " + "a" * 62 + " "))

    def test_rejects_signs_non_hex_wrong_length_and_non_strings(self):
        self.assertFalse(is_hex_32("+" + "a" * 63))
        self.assertFalse(is_hex_32("-" + "a" * 63))
        self.assertFalse(is_hex_32("g" * 64))
        self.assertFalse(is_hex_32("a" * 63))
        self.assertFalse(is_hex_32("a" * 65))
        self.assertFalse(is_hex_32(None))
        self.assertFalse(is_hex_32(123))
        self.assertFalse(is_hex_32(b"a" * 64))


class RouteHexNormalizationTests(unittest.TestCase):
    def setUp(self):
        self._env_patch = patch.dict(
            os.environ,
            {
                "DATABASE_URL": "",
                "RATELIMIT_ENABLED": "false",
                "REGISTER_API_KEY": "",
                "REGISTER_SCOPED_KEYS": "",
            },
            clear=False,
        )
        self._env_patch.start()
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

    def tearDown(self):
        self._env_patch.stop()

    def test_routes_reject_malformed_64_char_digests(self):
        malformed_digests = [
            "0x" + "a" * 62,
            "a" * 31 + "_" + "a" * 32,
            " " + "a" * 63,
            "a" * 63 + " ",
        ]
        for bad in malformed_digests:
            with self.subTest(bad=bad):
                resp = self.client.get(f"/api/proofs/by-video/{bad}")
                self.assertEqual(resp.status_code, 400)

                resp = self.client.get(f"/api/lineage/{bad}")
                self.assertEqual(resp.status_code, 400)

                resp = self.client.get(f"/api/proofs/history/{bad}")
                self.assertEqual(resp.status_code, 400)

                resp = self.client.post(
                    "/api/proofs/register",
                    json={
                        "videoHash": bad,
                        "metadataHash": "b" * 64,
                        "proofId": "c" * 64,
                        "tier": "silent",
                    },
                )
                self.assertEqual(resp.status_code, 400)

    def test_by_video_normalizes_uppercase_digest_to_lowercase(self):
        upper = "AB" * 32
        with patch.object(app_module, "find_proof_events_by_video", return_value=([], None)) as mock_find:
            resp = self.client.get(f"/api/proofs/by-video/{upper}")
            self.assertEqual(resp.status_code, 200)
            mock_find.assert_called_once_with(upper.lower(), 25, cursor_id=None)

    def test_lineage_by_output_digest_normalizes_to_lowercase(self):
        upper = "CD" * 32
        with patch.object(app_module, "find_lineage_by_output_digest", return_value={"output_digest": upper.lower()}) as mock_find:
            resp = self.client.get(f"/api/lineage/{upper}")
            self.assertEqual(resp.status_code, 200)
            mock_find.assert_called_once_with(upper.lower())

    def test_proof_history_normalizes_to_lowercase(self):
        upper = "EF" * 32
        with patch.object(app_module, "list_proof_history_events", return_value=[]) as mock_list:
            resp = self.client.get(f"/api/proofs/history/{upper}")
            self.assertEqual(resp.status_code, 200)
            mock_list.assert_called_once_with(upper.lower(), 50, 0)

    def test_post_proof_history_normalizes_uppercase_proof_id_to_lowercase(self):
        upper_proof = "EF" * 32
        with patch.object(app_module, "insert_proof_history_event", return_value={"id": 1}) as mock_insert:
            resp = self.client.post(
                "/api/proofs/history",
                json={
                    "proofId": upper_proof,
                    "action": "register",
                    "reasonCode": 0,
                },
            )
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(mock_insert.call_args.kwargs["proof_id"], upper_proof.lower())


if __name__ == "__main__":
    unittest.main()

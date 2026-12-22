"""Origin normalization: default ports and scheme allow-list (#1702)."""

import unittest

from http_security import is_origin_allowed, normalize_origin


class NormalizeOriginDefaultPortTest(unittest.TestCase):
    def test_default_ports_are_dropped(self) -> None:
        self.assertEqual(normalize_origin("https://app.example.com:443"), "https://app.example.com")
        self.assertEqual(normalize_origin("http://app.example.com:80"), "http://app.example.com")

    def test_non_default_ports_are_kept(self) -> None:
        self.assertEqual(normalize_origin("https://app.example.com:8443"), "https://app.example.com:8443")
        self.assertEqual(normalize_origin("http://app.example.com:443"), "http://app.example.com:443")
        self.assertEqual(normalize_origin("https://app.example.com:80"), "https://app.example.com:80")

    def test_only_http_and_https_schemes_are_accepted(self) -> None:
        for origin in ("ftp://app.example.com", "ws://app.example.com", "file://app.example.com", "javascript://x"):
            self.assertIsNone(normalize_origin(origin), origin)

    def test_path_and_malformed_port_still_rejected(self) -> None:
        for origin in ("https://app.example.com/evil", "https://app.example.com:", "https://:443", "https://app:99999"):
            self.assertIsNone(normalize_origin(origin), origin)

    def test_default_port_variant_matches_allow_list(self) -> None:
        allowed = ["https://app.example.com"]
        self.assertTrue(is_origin_allowed("https://app.example.com:443", allowed))
        self.assertTrue(is_origin_allowed("HTTPS://App.Example.com", allowed))
        self.assertFalse(is_origin_allowed("https://app.example.com:8443", allowed))
        self.assertFalse(is_origin_allowed("http://app.example.com", allowed))

    def test_allow_list_entry_with_default_port_matches_bare_origin(self) -> None:
        self.assertTrue(is_origin_allowed("https://app.example.com", ["https://app.example.com:443"]))


if __name__ == "__main__":
    unittest.main()

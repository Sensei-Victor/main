# harpocrates:ignore-file
import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from devx.secret_scanner import (
    MAX_FILE_SIZE,
    UNSCANNED_OVERSIZED_MESSAGE,
    UNSCANNED_OVERSIZED_RULE,
    compute_line_hash,
    find_secrets,
    is_secret_allowlisted,
    load_baseline,
    main,
    rule_matches,
    save_baseline,
    scan_file,
)

class TestSecretScanner(unittest.TestCase):
    def test_safe_file(self):
        with tempfile.NamedTemporaryFile("w", delete=False, suffix=".txt") as f:
            f.write("Just some safe text.")
            path = Path(f.name)
        self.addCleanup(path.unlink)
        errors = scan_file(path)
        self.assertEqual(len(errors), 0)
        
    def test_stellar_secret_key(self):
        with tempfile.NamedTemporaryFile("w", delete=False, suffix=".txt") as f:
            f.write("S" + "A"*55)
            path = Path(f.name)
        self.addCleanup(path.unlink)
        errors = scan_file(path)
        self.assertIn("secrets violation: private key detected", errors)

    def test_rsa_private_key(self):
        with tempfile.NamedTemporaryFile("w", delete=False, suffix=".txt") as f:
            f.write("-----BEGIN RSA PRIVATE KEY-----\nMIICXAIBAAKBgQC...\n-----END RSA PRIVATE KEY-----")
            path = Path(f.name)
        self.addCleanup(path.unlink)
        errors = scan_file(path)
        self.assertIn("secrets violation: private key detected", errors)

    def test_media_file(self):
        with tempfile.NamedTemporaryFile("w", suffix=".mp4", delete=False) as f:
            f.write("fake video content")
            path = Path(f.name)
        self.addCleanup(path.unlink)
        errors = scan_file(path)
        self.assertIn("unsupported input: real media files are prohibited", errors)

    def test_witness_file(self):
        with tempfile.NamedTemporaryFile("w", suffix=".tr", delete=False) as f:
            f.write("fake witness content")
            path = Path(f.name)
        self.addCleanup(path.unlink)
        errors = scan_file(path)
        self.assertIn("unsupported input: witness values are prohibited", errors)

    def test_allowlisted_test_fixtures(self):
        # Allowlisted test fixtures with dummy RSA key should not produce errors
        self.assertTrue(is_secret_allowlisted(Path("devx/test_c2pa_parser.py")))
        self.assertTrue(is_secret_allowlisted(Path("devx/test_validate_c2pa_fixture.py")))
        self.assertTrue(is_secret_allowlisted(Path("devx/tests/test_retain_proof_artifacts.py")))
        self.assertTrue(is_secret_allowlisted(Path("backend/test_redaction_adversarial.py")))
        self.assertTrue(is_secret_allowlisted(Path("backend/test_trace_fields.py")))
        self.assertTrue(is_secret_allowlisted(Path("devx/fixtures/c2pa/manifest.json")))
        self.assertFalse(is_secret_allowlisted(Path("backend/routes.py")))

    def test_allowlisted_fixture_scan(self):
        tmp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(tmp_dir.cleanup)
        devx_dir = Path(tmp_dir.name) / "devx"
        devx_dir.mkdir(parents=True, exist_ok=True)
        fixture_path = devx_dir / "test_c2pa_parser.py"
        fixture_path.write_text('dummy = "-----BEGIN RSA PRIVATE KEY-----"', encoding="utf-8")
        
        errors = scan_file(fixture_path, repo_root=Path(tmp_dir.name))
        self.assertEqual(len(errors), 0)

    def _sparse_file(self, root, name, size):
        path = Path(root) / name
        with open(path, "wb") as f:
            f.truncate(size)
        return path

    def test_oversized_file(self):
        tmp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(tmp_dir.cleanup)
        root = Path(tmp_dir.name)
        big = self._sparse_file(root, "big.txt", MAX_FILE_SIZE + 1)

        findings = find_secrets(big, repo_root=root)
        self.assertEqual(
            findings,
            [{"path": "big.txt", "rule": UNSCANNED_OVERSIZED_RULE, "line_hash": ""}],
        )
        self.assertIn(UNSCANNED_OVERSIZED_MESSAGE, scan_file(big, repo_root=root))

    def test_file_at_size_cap_is_scanned(self):
        tmp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(tmp_dir.cleanup)
        root = Path(tmp_dir.name)
        at_cap = self._sparse_file(root, "at_cap.txt", MAX_FILE_SIZE)

        self.assertEqual(find_secrets(at_cap, repo_root=root), [])
        self.assertEqual(scan_file(at_cap, repo_root=root), [])

    def test_oversized_finding_is_not_baselineable(self):
        self.assertFalse(rule_matches(UNSCANNED_OVERSIZED_RULE, UNSCANNED_OVERSIZED_RULE))

        tmp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(tmp_dir.cleanup)
        root = Path(tmp_dir.name)
        big = self._sparse_file(root, "big.txt", MAX_FILE_SIZE + 1)
        baseline = [{"path": "big.txt", "rule": UNSCANNED_OVERSIZED_RULE, "line_hash": ""}]

        errors = scan_file(big, repo_root=root, baseline=baseline)
        self.assertIn(UNSCANNED_OVERSIZED_MESSAGE, errors)

    def test_update_baseline_reports_oversized_and_does_not_baseline_it(self):
        tmp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(tmp_dir.cleanup)
        root = Path(tmp_dir.name)
        self._sparse_file(root, "big.txt", MAX_FILE_SIZE + 1)
        secret_file = root / "test_fixture.py"
        secret_file.write_text(
            'TEST_KEY = "-----BEGIN RSA PRIVATE KEY-----"\n', encoding="utf-8"
        )

        baseline_file = root / "custom_baseline.json"
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = main(
                ["--baseline", str(baseline_file), "--update-baseline"], repo_root=root
            )

        self.assertEqual(code, 1)
        self.assertIn("[big.txt]", err.getvalue())
        self.assertIn("unscanned", err.getvalue())

        entries = json.loads(baseline_file.read_text(encoding="utf-8"))
        self.assertEqual([entry["rule"] for entry in entries], ["private_key"])

        # The oversized file still fails a normal scan with that baseline.
        scan_err = io.StringIO()
        with contextlib.redirect_stderr(scan_err):
            scan_code = main(["--baseline", str(baseline_file)], repo_root=root)
        self.assertEqual(scan_code, 1)
        self.assertIn("[big.txt]", scan_err.getvalue())

    def test_baseline_match(self):
        with tempfile.NamedTemporaryFile("w", delete=False, suffix=".py") as f:
            line = 'DUMMY_KEY = "-----BEGIN RSA PRIVATE KEY-----"\n'
            f.write(line)
            path = Path(f.name)
        self.addCleanup(path.unlink)

        line_hash = compute_line_hash(line)
        baseline = [
            {"path": path.name, "rule": "private_key", "line_hash": line_hash}
        ]
        errors = scan_file(path, baseline=baseline)
        self.assertEqual(len(errors), 0)

    def test_legacy_rule_alias_only_suppresses_private_keys(self):
        with tempfile.NamedTemporaryFile("w", delete=False, suffix=".py") as f:
            line = "S" + "A" * 55 + "\n"
            f.write(line)
            path = Path(f.name)
        self.addCleanup(path.unlink)

        line_hash = compute_line_hash(line)
        baseline = [
            {
                "path": path.name,
                "rule": "secrets violation: private key detected",
                "line_hash": line_hash,
            }
        ]
        errors = scan_file(path, baseline=baseline)
        self.assertIn("secrets violation: private key detected", errors)

        with tempfile.NamedTemporaryFile("w", delete=False, suffix=".py") as f:
            key_line = 'DUMMY_KEY = "-----BEGIN RSA PRIVATE KEY-----"\n'
            f.write(key_line)
            key_path = Path(f.name)
        self.addCleanup(key_path.unlink)

        key_baseline = [
            {
                "path": key_path.name,
                "rule": "secrets violation: private key detected",
                "line_hash": compute_line_hash(key_line),
            }
        ]
        self.assertEqual(scan_file(key_path, baseline=key_baseline), [])

    def test_baseline_new_finding(self):
        with tempfile.NamedTemporaryFile("w", delete=False, suffix=".py") as f:
            line = 'DUMMY_KEY = "-----BEGIN RSA PRIVATE KEY-----"\n'
            f.write(line)
            path = Path(f.name)
        self.addCleanup(path.unlink)

        # Baseline with different hash should not match new finding
        baseline = [
            {"path": path.name, "rule": "private_key", "line_hash": "different_hash"}
        ]
        errors = scan_file(path, baseline=baseline)
        self.assertIn("secrets violation: private key detected", errors)

    def test_baseline_stale_entry(self):
        tmp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(tmp_dir.cleanup)
        root = Path(tmp_dir.name)
        safe_file = root / "clean_test.py"
        safe_file.write_text('msg = "nothing secret here"\n', encoding="utf-8")

        baseline_file = root / "secret_baseline.json"
        stale_entries = [
            {"path": "clean_test.py", "rule": "private_key", "line_hash": "stale_hash_value"}
        ]
        baseline_file.write_text(json.dumps(stale_entries), encoding="utf-8")

        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = main(["--baseline", str(baseline_file)], repo_root=root)

        self.assertEqual(code, 0)
        self.assertIn("Warning: Stale baseline entry", err.getvalue())
        self.assertIn("clean_test.py", err.getvalue())

    def test_update_baseline(self):
        tmp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(tmp_dir.cleanup)
        root = Path(tmp_dir.name)
        test_file = root / "test_fixture.py"
        test_line = 'TEST_KEY = "-----BEGIN RSA PRIVATE KEY-----"\n'
        test_file.write_text(test_line, encoding="utf-8")

        baseline_file = root / "custom_baseline.json"
        code = main(["--baseline", str(baseline_file), "--update-baseline"], repo_root=root)
        self.assertEqual(code, 0)
        self.assertTrue(baseline_file.exists())

        raw_content = baseline_file.read_text(encoding="utf-8")
        # Ensure raw secret is NEVER in the baseline file
        self.assertNotIn("BEGIN RSA PRIVATE KEY", raw_content)

        entries = json.loads(raw_content)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["path"], "test_fixture.py")
        self.assertEqual(entries[0]["rule"], "private_key")
        self.assertEqual(entries[0]["line_hash"], compute_line_hash(test_line))

        # Subsequent scan using this baseline succeeds without errors
        scan_code = main(["--baseline", str(baseline_file)], repo_root=root)
        self.assertEqual(scan_code, 0)

if __name__ == "__main__":
    unittest.main()

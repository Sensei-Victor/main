"""Tests for duplicate top-level definition checks (#1785)."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_duplicate_definitions as cdd


def _write(root: Path, relative: str, content: str) -> Path:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _names(definitions: list[cdd.Definition]) -> list[str]:
    return [definition.name for definition in definitions]


class PythonParsingTest(unittest.TestCase):
    def test_detects_duplicate_top_level_functions(self) -> None:
        source = "def load(x):\n    return x\n\n\ndef load(x):\n    return x + 1\n"
        definitions = cdd.parse_python_definitions(source)
        self.assertEqual(
            [(item.name, item.line) for item in definitions],
            [("load", 1), ("load", 5)],
        )
        findings = cdd._duplicates_from_definitions("app.py", "python", definitions)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].name, "load")
        self.assertEqual(findings[0].lines, (1, 5))

    def test_detects_duplicate_async_functions(self) -> None:
        source = "async def fetch():\n    pass\n\nasync def fetch():\n    pass\n"
        findings = cdd._duplicates_from_definitions(
            "app.py", "python", cdd.parse_python_definitions(source)
        )
        self.assertEqual([(f.name, f.lines) for f in findings], [("fetch", (1, 4))])

    def test_overload_signatures_are_excluded(self) -> None:
        source = (
            "from typing import overload\n\n"
            "@overload\n"
            "def parse(value: int) -> int: ...\n\n"
            "@overload\n"
            "def parse(value: str) -> str: ...\n\n"
            "def parse(value):\n"
            "    return value\n"
        )
        self.assertEqual(_names(cdd.parse_python_definitions(source)), ["parse"])

    def test_overload_alias_and_module_attribute_are_excluded(self) -> None:
        source = (
            "import typing as t\n"
            "from typing_extensions import overload as ov\n\n"
            "@t.overload\n"
            "def parse(value: int) -> int: ...\n\n"
            "@ov\n"
            "def parse(value: str) -> str: ...\n\n"
            "def parse(value):\n"
            "    return value\n"
        )
        self.assertEqual(_names(cdd.parse_python_definitions(source)), ["parse"])

    def test_nested_functions_and_class_methods_are_ignored(self) -> None:
        source = (
            "def outer():\n"
            "    def helper():\n"
            "        return 1\n\n"
            "    def helper():\n"
            "        return 2\n\n"
            "    return helper\n\n"
            "class Worker:\n"
            "    def run(self):\n"
            "        return 1\n\n"
            "    def run(self):\n"
            "        return 2\n"
        )
        definitions = cdd.parse_python_definitions(source)
        self.assertEqual(_names(definitions), ["outer"])

    def test_syntax_error_is_reported_as_parse_error(self) -> None:
        with self.assertRaisesRegex(cdd.SourceParseError, "cannot parse Python"):
            cdd.parse_python_definitions("def broken(:\n")


class TypeScriptParsingTest(unittest.TestCase):
    def test_detects_duplicate_top_level_functions(self) -> None:
        source = (
            "export async function load(path: string): Promise<string> {\n"
            "  return path\n"
            "}\n\n"
            "function load(path: string) {\n"
            "  return path\n"
            "}\n"
        )
        definitions = cdd.parse_typescript_definitions(source)
        self.assertEqual(
            [(item.name, item.line) for item in definitions],
            [("load", 1), ("load", 5)],
        )
        findings = cdd._duplicates_from_definitions(
            "load.ts", "typescript", definitions
        )
        self.assertEqual([(f.name, f.lines) for f in findings], [("load", (1, 5))])

    def test_overload_signatures_are_excluded(self) -> None:
        source = (
            "export function parse(value: string): string;\n"
            "export function parse(value: number): number;\n"
            "export function parse(value: string | number) {\n"
            "  return value;\n"
            "}\n"
        )
        self.assertEqual(_names(cdd.parse_typescript_definitions(source)), ["parse"])

    def test_declare_function_without_body_is_excluded(self) -> None:
        source = "declare function externalApi(): void;\n"
        self.assertEqual(cdd.parse_typescript_definitions(source), [])

    def test_object_return_types_do_not_hide_function_bodies(self) -> None:
        source = (
            "function build(): { ready: boolean } {\n"
            "  return { ready: true }\n"
            "}\n\n"
            "function build() {\n"
            "  return { ready: false }\n"
            "}\n"
        )
        definitions = cdd.parse_typescript_definitions(source)
        self.assertEqual(
            [(item.name, item.line) for item in definitions],
            [("build", 1), ("build", 5)],
        )

    def test_overload_with_object_return_type_is_excluded(self) -> None:
        source = (
            "function make(value: string): { value: string };\n"
            "function make(value: string) {\n"
            "  return { value };\n"
            "}\n"
        )
        self.assertEqual(_names(cdd.parse_typescript_definitions(source)), ["make"])

    def test_nested_functions_methods_and_function_expressions_are_ignored(
        self,
    ) -> None:
        source = (
            "function outer() {\n"
            "  function inner() { return 1 }\n"
            "  function inner() { return 2 }\n"
            "  return inner\n"
            "}\n\n"
            "class Worker {\n"
            "  run() { return 1 }\n"
            "  run() { return 2 }\n"
            "  method() {\n"
            "    function helper() { return 3 }\n"
            "    function helper() { return 4 }\n"
            "    return helper\n"
            "  }\n"
            "}\n\n"
            "const handler = function duplicated() { return 1 }\n"
            "const other = function duplicated() { return 2 }\n"
            "const object = {\n"
            "  same() { return 1 },\n"
            "  same() { return 2 },\n"
            "}\n"
        )
        definitions = cdd.parse_typescript_definitions(source)
        self.assertEqual(_names(definitions), ["outer"])

    def test_comments_strings_templates_and_regex_are_ignored(self) -> None:
        source = (
            "// function ghost() {}\n"
            "/* function ghost() {} */\n"
            "const a = 'function ghost() {}'\n"
            'const b = "function ghost() {}"\n'
            "const c = `function ghost() {}`\n"
            "const d = /function ghost\\(\\) \\{\\}/\n"
            "export function real() { return a + b + c + d }\n"
        )
        self.assertEqual(_names(cdd.parse_typescript_definitions(source)), ["real"])

    def test_generic_and_generator_declarations_are_counted(self) -> None:
        source = (
            "export function* sequence<T>(items: T[]): Generator<T> {\n"
            "  yield items[0]\n"
            "}\n"
            "function* sequence<T>(items: T[]): Generator<T> {\n"
            "  yield items[0]\n"
            "}\n"
        )
        findings = cdd._duplicates_from_definitions(
            "seq.ts", "typescript", cdd.parse_typescript_definitions(source)
        )
        self.assertEqual([(f.name, f.count) for f in findings], [("sequence", 2)])


class BaselineTest(unittest.TestCase):
    def test_baseline_suppresses_reviewed_duplicate(self) -> None:
        finding = cdd.Finding("a.py", "python", "load", (1, 5))
        entries = [
            {
                "path": "a.py",
                "language": "python",
                "name": "load",
                "count": 2,
                "reason": "reviewed",
            }
        ]
        report = cdd.build_report(1, [finding], entries)
        self.assertEqual(report["status"], "pass")
        self.assertEqual(report["findings"], [])
        self.assertEqual(len(report["suppressed"]), 1)
        self.assertEqual(report["suppressed"][0]["reason"], "reviewed")

    def test_new_duplicate_above_baseline_count_fails(self) -> None:
        finding = cdd.Finding("a.py", "python", "load", (1, 5, 9))
        entries = [{"path": "a.py", "language": "python", "name": "load", "count": 2}]
        report = cdd.build_report(1, [finding], entries)
        self.assertEqual(report["status"], "fail")
        self.assertEqual(report["findings"][0]["count"], 3)
        self.assertEqual(report["findings"][0]["baseline_count"], 2)
        self.assertEqual(report["suppressed"], [])

    def test_unlisted_duplicate_fails_without_baseline(self) -> None:
        finding = cdd.Finding("b.ts", "typescript", "load", (2, 8))
        report = cdd.build_report(1, [finding])
        self.assertEqual(report["status"], "fail")
        self.assertEqual(report["findings"][0]["name"], "load")
        self.assertNotIn("baseline_count", report["findings"][0])

    def test_stale_baseline_entry_is_reported_without_failing(self) -> None:
        finding = cdd.Finding("a.py", "python", "load", (1, 5))
        entries = [
            {"path": "a.py", "language": "python", "name": "load", "count": 3},
            {"path": "gone.py", "language": "python", "name": "old", "count": 2},
        ]
        report = cdd.build_report(1, [finding], entries)
        self.assertEqual(report["status"], "pass")
        stale_names = {item["name"] for item in report["baseline"]["stale"]}
        self.assertEqual(stale_names, {"load", "old"})
        self.assertEqual(report["suppressed"][0]["count"], 2)

    def test_load_baseline_rejects_malformed_entries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            baseline = Path(tmp) / "baseline.json"
            baseline.write_text(
                json.dumps(
                    {
                        "format": cdd.BASELINE_FORMAT,
                        "schema_version": 1,
                        "entries": [
                            {
                                "path": "a.py",
                                "language": "python",
                                "name": "load",
                                "count": 1,
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(cdd.DuplicateCheckError, "count"):
                cdd.load_baseline(baseline)

    def test_load_baseline_rejects_duplicate_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            baseline = Path(tmp) / "baseline.json"
            entry = {"path": "a.py", "language": "python", "name": "load", "count": 2}
            baseline.write_text(
                json.dumps(
                    {
                        "format": cdd.BASELINE_FORMAT,
                        "schema_version": 1,
                        "entries": [entry, entry],
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(cdd.DuplicateCheckError, "duplicate baseline"):
                cdd.load_baseline(baseline)


class CommandLineTest(unittest.TestCase):
    def _run(self, argv: list[str]) -> tuple[int, dict, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cdd.main(argv)
        return code, json.loads(out.getvalue()), err.getvalue()

    def test_fails_on_new_duplicate_and_reports_lines(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root,
                "src/app.py",
                "def run():\n    return 1\n\ndef run():\n    return 2\n",
            )
            code, report, err = self._run(["--root", str(root)])
        self.assertEqual(code, cdd.EXIT_DUPLICATE)
        self.assertEqual(report["status"], "fail")
        self.assertEqual(report["findings"][0]["lines"], [1, 4])
        self.assertIn("src/app.py", err)
        self.assertIn("run", err)

    def test_passes_with_reviewed_baseline_and_no_baseline_overrides(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root,
                "web/client.ts",
                "export function load() { return 1 }\n"
                "export function load() { return 2 }\n",
            )
            baseline = root / cdd.DEFAULT_BASELINE
            baseline.parent.mkdir(parents=True, exist_ok=True)
            baseline.write_text(
                json.dumps(
                    {
                        "format": cdd.BASELINE_FORMAT,
                        "schema_version": 1,
                        "entries": [
                            {
                                "path": "web/client.ts",
                                "language": "typescript",
                                "name": "load",
                                "count": 2,
                                "reason": "reviewed",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            code, report, _ = self._run(["--root", str(root)])
            self.assertEqual(code, cdd.EXIT_OK)
            self.assertEqual(report["status"], "pass")
            self.assertEqual(len(report["suppressed"]), 1)

            code, report, _ = self._run(["--root", str(root), "--no-baseline"])
            self.assertEqual(code, cdd.EXIT_DUPLICATE)
            self.assertEqual(report["status"], "fail")

    def test_explicit_missing_baseline_exits_usage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root, "app.py", "def run():\n    pass\n")
            missing = root / "missing.json"
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                code = cdd.main(["--root", str(root), "--baseline", str(missing)])
        self.assertEqual(code, cdd.EXIT_USAGE)

    def test_writes_report_to_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root, "app.py", "def one():\n    pass\n")
            output = root / "report.json"
            code, _, _ = self._run(["--root", str(root), "--output", str(output)])
            self.assertEqual(code, cdd.EXIT_OK)
            saved = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual(saved["format"], cdd.FORMAT)
        self.assertEqual(saved["schema_version"], 1)

    def test_unparseable_file_is_warned_and_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root, "broken.py", "def broken(:\n")
            _write(root, "ok.py", "def fine():\n    pass\n")
            code, report, err = self._run(["--root", str(root)])
        self.assertEqual(code, cdd.EXIT_OK)
        self.assertEqual(report["status"], "pass")
        self.assertEqual(len(report["parse_errors"]), 1)
        self.assertIn("broken.py", err)


if __name__ == "__main__":
    unittest.main()

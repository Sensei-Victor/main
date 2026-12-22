#!/usr/bin/env python3
"""Detect duplicate top-level Python and TypeScript function definitions.

Two definitions of the same function at module scope silently shadow the
earlier implementation: Python keeps the last binding, and TypeScript either
picks the last overload body or rejects the file.  This gate reports duplicate
top-level function definitions per file for both languages.

Details
-------
Python
  Parsed with :mod:`ast`, so only direct children of the module body count.
  Nested functions and class methods are ignored.  Definitions decorated with
  ``@overload`` (including aliases imported from ``typing`` or
  ``typing_extensions``) are overload signatures and are excluded.

TypeScript
  Scanned at brace depth zero, ignoring comments, strings, template literals,
  and regular expression literals.  Nested functions, class methods, object
  methods, and function expressions are ignored.  Overload signatures and
  ambient declarations without a body are excluded; a body-less declaration
  is recognized by ``;`` or the end of the return type instead of ``{``.

Baseline
--------
Existing duplicates can be recorded in a reviewed JSON baseline (default:
``devx/duplicate_definition_baseline.json``).  An entry pins
``(path, language, name)`` to the reviewed occurrence ``count``.  Findings at
or below the pinned count are suppressed and reported separately, while any
extra occurrence (or an unlisted duplicate) fails the check.  Baseline entries
whose duplicate has disappeared are reported as stale without failing.

Exit codes
----------
  0  no unbaselined duplicate definitions
  1  duplicate definitions found (report written to stdout)
  2  an input or baseline could not be read or parsed
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import sys
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FORMAT = "harpocrates.duplicate-top-level-definitions"
SCHEMA_VERSION = 1
BASELINE_FORMAT = "harpocrates.duplicate-top-level-definitions-baseline"
BASELINE_SCHEMA_VERSION = 1
DEFAULT_BASELINE = Path("devx") / "duplicate_definition_baseline.json"
EXIT_OK = 0
EXIT_DUPLICATE = 1
EXIT_USAGE = 2
MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_BASELINE_BYTES = 2 * 1024 * 1024

PYTHON_SUFFIXES = {".py"}
TYPESCRIPT_SUFFIXES = {".ts", ".tsx", ".mts", ".cts"}

SKIP_DIRECTORIES = {
    ".git",
    ".hg",
    ".svn",
    ".next",
    ".pytest_cache",
    ".ruff_cache",
    ".venv",
    "__pycache__",
    "artifacts",
    "build",
    "cache",
    "coverage",
    "dist",
    "node_modules",
    "out",
    "target",
    "venv",
}


class DuplicateCheckError(RuntimeError):
    """Raised when a source file or baseline cannot be read."""


class SourceParseError(DuplicateCheckError):
    """Raised when a source file cannot be parsed by its language parser."""


@dataclass(frozen=True)
class Definition:
    name: str
    line: int


@dataclass(frozen=True)
class Finding:
    path: str
    language: str
    name: str
    lines: tuple[int, ...]

    @property
    def count(self) -> int:
        return len(self.lines)

    def to_dict(self) -> dict[str, object]:
        return {
            "path": self.path,
            "language": self.language,
            "name": self.name,
            "count": self.count,
            "lines": list(self.lines),
        }


# ---------------------------------------------------------------------------
# Python definitions


def _python_overload_aliases(tree: ast.Module) -> tuple[set[str], set[str]]:
    """Return local names and module aliases that refer to ``overload``."""
    direct_names: set[str] = set()
    module_aliases: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and node.module in {
            "typing",
            "typing_extensions",
        }:
            for alias in node.names:
                if alias.name == "overload":
                    direct_names.add(alias.asname or alias.name)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name in {"typing", "typing_extensions"}:
                    module_aliases.add(alias.asname or alias.name.split(".", 1)[0])
    return direct_names, module_aliases


def _is_python_overload_decorator(
    decorator: ast.expr,
    direct_names: set[str],
    module_aliases: set[str],
) -> bool:
    if isinstance(decorator, ast.Call):
        return _is_python_overload_decorator(
            decorator.func, direct_names, module_aliases
        )
    if isinstance(decorator, ast.Name):
        return decorator.id in direct_names or decorator.id == "overload"
    if isinstance(decorator, ast.Attribute):
        if decorator.attr != "overload":
            return False
        if isinstance(decorator.value, ast.Name):
            return decorator.value.id in module_aliases or decorator.value.id in {
                "typing",
                "typing_extensions",
            }
        return True
    return False


def parse_python_definitions(source: bytes | str) -> list[Definition]:
    """Return top-level Python function definitions, excluding overloads."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError) as exc:
        raise SourceParseError(f"cannot parse Python source: {exc}") from exc
    direct_overloads, module_aliases = _python_overload_aliases(tree)
    definitions: list[Definition] = []
    for node in tree.body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if any(
            _is_python_overload_decorator(decorator, direct_overloads, module_aliases)
            for decorator in node.decorator_list
        ):
            continue
        definitions.append(Definition(name=node.name, line=node.lineno))
    return definitions


# ---------------------------------------------------------------------------
# TypeScript definitions


@dataclass(frozen=True)
class _Token:
    value: str
    line: int


_TS_IDENTIFIER_START = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_$"
_TS_IDENTIFIER_PART = _TS_IDENTIFIER_START + "0123456789"
_TS_REGEX_PRECEDING_KEYWORDS = {
    "await",
    "case",
    "delete",
    "do",
    "else",
    "in",
    "instanceof",
    "new",
    "of",
    "return",
    "throw",
    "typeof",
    "void",
    "yield",
}
_TS_REGEX_PRECEDING_PUNCT = set("([{,;:=!?&|+-*%^~<>")
_TS_MULTI_CHAR_PUNCT = (
    "...",
    "===",
    "!==",
    ">>>",
    "=>",
    "==",
    "!=",
    "<=",
    ">=",
    "&&",
    "||",
    "??",
    "?.",
    "**",
    "++",
    "--",
    "<<",
    ">>",
)
_TS_DECLARATION_MODIFIERS = {"export", "default", "declare", "async", "abstract"}
_TS_NON_DECLARATION_PRECEDERS = {
    "=",
    "(",
    "[",
    "{",
    ",",
    ".",
    "?",
    ":",
    "=>",
    "+",
    "-",
    "*",
    "/",
    "%",
    "&&",
    "||",
    "??",
    "!",
    "~",
    "&",
    "|",
    "^",
    "<",
    ">",
    "<=",
    ">=",
    "==",
    "!=",
    "===",
    "!==",
    "return",
    "yield",
    "await",
    "throw",
    "case",
    "typeof",
    "void",
    "delete",
    "new",
    "in",
    "instanceof",
}
_TS_TYPE_LITERAL_PRECEDERS = {
    ":",
    "|",
    "&",
    "<",
    ",",
    "(",
    "[",
    "=>",
    "?",
    "extends",
    "keyof",
    "typeof",
    "readonly",
    "infer",
    "asserts",
    "is",
    "new",
    "+",
    "-",
}
_TS_STATEMENT_STARTERS = {
    "export",
    "declare",
    "async",
    "function",
    "const",
    "let",
    "var",
    "class",
    "interface",
    "type",
    "enum",
    "namespace",
    "import",
}


def _is_ts_identifier_start(char: str) -> bool:
    return char in _TS_IDENTIFIER_START or (ord(char) > 127 and char.isalpha())


def _is_ts_identifier_part(char: str) -> bool:
    return char in _TS_IDENTIFIER_PART or (ord(char) > 127 and char.isalnum())


def _skip_quoted(text: str, index: int, quote: str) -> tuple[int, int]:
    """Skip a quoted string/template and return (next_index, newlines)."""
    length = len(text)
    newlines = 0
    index += 1
    while index < length:
        char = text[index]
        if char == "\\":
            if index + 1 < length and text[index + 1] == "\n":
                newlines += 1
            index += 2
            continue
        if char == "\n":
            newlines += 1
        if char == quote:
            return index + 1, newlines
        index += 1
    return index, newlines


def _skip_regex_literal(text: str, index: int) -> int:
    length = len(text)
    index += 1
    in_class = False
    while index < length:
        char = text[index]
        if char == "\\":
            index += 2
            continue
        if char == "\n":
            break
        if char == "[":
            in_class = True
        elif char == "]":
            in_class = False
        elif char == "/" and not in_class:
            index += 1
            while index < length and _is_ts_identifier_part(text[index]):
                index += 1
            return index
        index += 1
    return index


def tokenize_typescript(source: str) -> list[_Token]:
    """Tokenize enough TypeScript to find top-level function declarations."""
    tokens: list[_Token] = []
    length = len(source)
    index = 0
    line = 1
    previous: _Token | None = None

    def can_start_regex() -> bool:
        if previous is None:
            return True
        if previous.value in _TS_REGEX_PRECEDING_KEYWORDS:
            return True
        return previous.value in _TS_REGEX_PRECEDING_PUNCT

    while index < length:
        char = source[index]
        if char == "\n":
            line += 1
            index += 1
            continue
        if char in " \t\r\f\v":
            index += 1
            continue
        if char == "/" and index + 1 < length:
            next_char = source[index + 1]
            if next_char == "/":
                index += 2
                while index < length and source[index] != "\n":
                    index += 1
                continue
            if next_char == "*":
                index += 2
                while index + 1 < length and not (
                    source[index] == "*" and source[index + 1] == "/"
                ):
                    if source[index] == "\n":
                        line += 1
                    index += 1
                index = min(length, index + 2)
                continue
            if can_start_regex():
                index = _skip_regex_literal(source, index)
                previous = _Token("<regex>", line)
                tokens.append(previous)
                continue

        if char in {"'", '"'}:
            token_line = line
            index, newlines = _skip_quoted(source, index, char)
            line += newlines
            previous = _Token("<string>", token_line)
            tokens.append(previous)
            continue
        if char == "`":
            token_line = line
            index, newlines = _skip_quoted(source, index, char)
            line += newlines
            previous = _Token("<template>", token_line)
            tokens.append(previous)
            continue

        if _is_ts_identifier_start(char):
            start = index
            index += 1
            while index < length and _is_ts_identifier_part(source[index]):
                index += 1
            previous = _Token(source[start:index], line)
            tokens.append(previous)
            continue

        if char.isdigit() or (
            char == "." and index + 1 < length and source[index + 1].isdigit()
        ):
            index += 1
            while index < length and (source[index].isalnum() or source[index] in "._"):
                index += 1
            previous = _Token("<number>", line)
            tokens.append(previous)
            continue

        matched = None
        for multi in _TS_MULTI_CHAR_PUNCT:
            if source.startswith(multi, index):
                matched = multi
                break
        if matched is not None:
            index += len(matched)
            previous = _Token(matched, line)
            tokens.append(previous)
            continue

        index += 1
        previous = _Token(char, line)
        tokens.append(previous)

    return tokens


def _is_ts_declaration_context(tokens: list[_Token], index: int) -> bool:
    previous_index = index - 1
    while (
        previous_index >= 0
        and tokens[previous_index].value in _TS_DECLARATION_MODIFIERS
    ):
        previous_index -= 1
    if previous_index < 0:
        return True
    previous = tokens[previous_index]
    if previous.value in {";", "}"}:
        return True
    if previous.value in _TS_NON_DECLARATION_PRECEDERS:
        return False
    if previous.value in _TS_MULTI_CHAR_PUNCT or previous.value in "()[]{}.,:;":
        return False
    return previous.line < tokens[index].line


def _skip_balanced_braces(tokens: list[_Token], index: int) -> int:
    depth = 0
    for cursor in range(index, len(tokens)):
        if tokens[cursor].value == "{":
            depth += 1
        elif tokens[cursor].value == "}":
            depth -= 1
            if depth == 0:
                return cursor
    return len(tokens) - 1


def _ts_function_has_body(tokens: list[_Token], index: int) -> bool:
    if index >= len(tokens):
        return False
    value = tokens[index].value
    if value == ";":
        return False
    if value == "{":
        return True
    if value != ":":
        return False

    cursor = index + 1
    previous_value = ":"
    paren_depth = 0
    bracket_depth = 0
    while cursor < len(tokens):
        token = tokens[cursor]
        value = token.value
        if value == "(":
            paren_depth += 1
        elif value == ")":
            paren_depth = max(0, paren_depth - 1)
        elif value == "[":
            bracket_depth += 1
        elif value == "]":
            bracket_depth = max(0, bracket_depth - 1)

        if paren_depth == 0 and bracket_depth == 0:
            if value == ";":
                return False
            if value == "{":
                if previous_value in _TS_TYPE_LITERAL_PRECEDERS:
                    cursor = _skip_balanced_braces(tokens, cursor)
                    previous_value = "}"
                    cursor += 1
                    continue
                return True
            if (
                cursor > index + 1
                and token.line > tokens[cursor - 1].line
                and value in _TS_STATEMENT_STARTERS
            ):
                return False
        previous_value = value
        cursor += 1
    return False


def _skip_type_parameters(tokens: list[_Token], index: int) -> int:
    depth = 0
    probe = index
    while probe < len(tokens):
        value = tokens[probe].value
        if value == "<":
            depth += 1
        elif value == ">":
            depth -= 1
            if depth == 0:
                return probe + 1
        elif value == ">>":
            depth -= 2
            if depth <= 0:
                return probe + 1
        probe += 1
    return probe


def _find_matching_paren(tokens: list[_Token], index: int) -> int:
    depth = 0
    probe = index
    while probe < len(tokens):
        value = tokens[probe].value
        if value == "(":
            depth += 1
        elif value == ")":
            depth -= 1
            if depth == 0:
                return probe
        probe += 1
    return len(tokens)


def parse_typescript_definitions(source: str) -> list[Definition]:
    """Return top-level TypeScript function bodies, excluding overload signatures."""
    tokens = tokenize_typescript(source)
    definitions: list[Definition] = []
    brace_depth = 0
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token.value == "{":
            brace_depth += 1
            index += 1
            continue
        if token.value == "}":
            brace_depth = max(0, brace_depth - 1)
            index += 1
            continue
        if (
            token.value == "function"
            and brace_depth == 0
            and _is_ts_declaration_context(tokens, index)
        ):
            name_index = index + 1
            if name_index < len(tokens) and tokens[name_index].value == "*":
                name_index += 1
            if name_index < len(tokens) and _is_ts_identifier_start(
                tokens[name_index].value[0]
            ):
                token_after_name = name_index + 1
                if (
                    token_after_name < len(tokens)
                    and tokens[token_after_name].value == "<"
                ):
                    token_after_name = _skip_type_parameters(tokens, token_after_name)
                if (
                    token_after_name < len(tokens)
                    and tokens[token_after_name].value == "("
                ):
                    close_paren = _find_matching_paren(tokens, token_after_name)
                    if _ts_function_has_body(tokens, close_paren + 1):
                        definitions.append(
                            Definition(
                                name=tokens[name_index].value,
                                line=tokens[name_index].line,
                            )
                        )
        index += 1
    return definitions


# ---------------------------------------------------------------------------
# Repository scanning, baseline handling, and reporting


def _language_for_path(path: Path) -> str | None:
    suffix = path.suffix.lower()
    if suffix in PYTHON_SUFFIXES:
        return "python"
    if suffix in TYPESCRIPT_SUFFIXES:
        return "typescript"
    return None


def collect_source_files(root: Path) -> list[Path]:
    """Return deterministic source files under ``root`` without build trees."""
    files: list[Path] = []
    for directory, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(name for name in dirnames if name not in SKIP_DIRECTORIES)
        for filename in sorted(filenames):
            path = Path(directory) / filename
            if _language_for_path(path) is not None:
                files.append(path)
    files.sort(key=lambda item: item.relative_to(root).as_posix())
    return files


def _parse_file(path: Path, language: str, root: Path) -> list[Definition]:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            raise DuplicateCheckError(
                f"{path.relative_to(root).as_posix()} exceeds {MAX_FILE_BYTES} bytes"
            )
        raw = path.read_bytes()
    except OSError as exc:
        raise DuplicateCheckError(f"cannot read {path}: {exc}") from exc
    if language == "python":
        return parse_python_definitions(raw)
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise SourceParseError(
            f"{path.relative_to(root).as_posix()} is not valid UTF-8: {exc}"
        ) from exc
    return parse_typescript_definitions(text)


def _duplicates_from_definitions(
    path: str, language: str, definitions: Iterable[Definition]
) -> list[Finding]:
    grouped: dict[str, list[int]] = {}
    for definition in definitions:
        grouped.setdefault(definition.name, []).append(definition.line)
    findings = [
        Finding(
            path=path,
            language=language,
            name=name,
            lines=tuple(sorted(lines)),
        )
        for name, lines in grouped.items()
        if len(lines) > 1
    ]
    findings.sort(key=lambda item: (item.name, item.lines))
    return findings


def find_duplicates(
    root: Path,
) -> tuple[int, list[Finding], list[dict[str, str]]]:
    """Scan ``root`` and return (file count, duplicate findings, parse errors)."""
    root = root.resolve()
    files = collect_source_files(root)
    findings: list[Finding] = []
    parse_errors: list[dict[str, str]] = []
    for path in files:
        language = _language_for_path(path)
        assert language is not None
        relative = path.relative_to(root).as_posix()
        try:
            definitions = _parse_file(path, language, root)
        except SourceParseError as exc:
            message = str(exc)
            if not message.startswith(relative):
                message = f"{relative}: {message}"
            parse_errors.append({"path": relative, "error": message})
            continue
        findings.extend(_duplicates_from_definitions(relative, language, definitions))
    findings.sort(key=lambda item: (item.path, item.language, item.name))
    parse_errors.sort(key=lambda item: item["path"])
    return len(files), findings, parse_errors


def load_baseline(path: Path) -> list[dict[str, object]]:
    try:
        if path.stat().st_size > MAX_BASELINE_BYTES:
            raise DuplicateCheckError(
                f"baseline exceeds {MAX_BASELINE_BYTES} bytes: {path}"
            )
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise DuplicateCheckError(f"cannot read baseline: {exc}") from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise DuplicateCheckError(f"malformed baseline JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise DuplicateCheckError("baseline must be a JSON object")
    if data.get("format") != BASELINE_FORMAT:
        raise DuplicateCheckError(f"baseline format must be {BASELINE_FORMAT!r}")
    if data.get("schema_version") != BASELINE_SCHEMA_VERSION:
        raise DuplicateCheckError(
            f"unsupported baseline schema_version: {data.get('schema_version')!r}"
        )
    entries = data.get("entries")
    if not isinstance(entries, list):
        raise DuplicateCheckError("baseline entries must be a list")
    validated: list[dict[str, object]] = []
    seen: set[tuple[str, str, str]] = set()
    for position, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise DuplicateCheckError(f"baseline entry {position} must be an object")
        path_value = entry.get("path")
        language = entry.get("language")
        name = entry.get("name")
        count = entry.get("count")
        if not isinstance(path_value, str) or not path_value:
            raise DuplicateCheckError(
                f"baseline entry {position} path must be a non-empty string"
            )
        if language not in {"python", "typescript"}:
            raise DuplicateCheckError(
                f"baseline entry {position} language must be python or typescript"
            )
        if not isinstance(name, str) or not name:
            raise DuplicateCheckError(
                f"baseline entry {position} name must be a non-empty string"
            )
        if not isinstance(count, int) or isinstance(count, bool) or count < 2:
            raise DuplicateCheckError(
                f"baseline entry {position} count must be an integer >= 2"
            )
        key = (path_value, language, name)
        if key in seen:
            raise DuplicateCheckError(
                f"duplicate baseline entry for {path_value}:{name}"
            )
        seen.add(key)
        validated.append(entry)
    return validated


def apply_baseline(
    findings: Iterable[Finding],
    baseline_entries: Iterable[dict[str, object]],
) -> tuple[
    list[tuple[Finding, int | None]],
    list[dict[str, object]],
    list[dict[str, object]],
]:
    """Split findings into new, suppressed, and stale baseline entries.

    New findings are paired with the baseline count that was exceeded, if any.
    """
    entries_by_key: dict[tuple[str, str, str], dict[str, object]] = {
        (str(entry["path"]), str(entry["language"]), str(entry["name"])): entry
        for entry in baseline_entries
    }
    finding_list = list(findings)
    finding_by_key = {
        (finding.path, finding.language, finding.name): finding
        for finding in finding_list
    }
    new_findings: list[tuple[Finding, int | None]] = []
    suppressed: list[dict[str, object]] = []
    for finding in finding_list:
        key = (finding.path, finding.language, finding.name)
        entry = entries_by_key.get(key)
        if entry is not None and finding.count <= int(entry["count"]):
            item = finding.to_dict()
            item["reason"] = entry.get("reason", "")
            suppressed.append(item)
            continue
        baseline_count = int(entry["count"]) if entry is not None else None
        new_findings.append((finding, baseline_count))

    stale: list[dict[str, object]] = []
    for key, entry in sorted(entries_by_key.items()):
        finding = finding_by_key.get(key)
        if finding is not None and finding.count >= int(entry["count"]):
            continue
        stale_item: dict[str, object] = {
            "path": str(entry["path"]),
            "language": str(entry["language"]),
            "name": str(entry["name"]),
            "count": int(entry["count"]),
        }
        if finding is not None:
            stale_item["actual_count"] = finding.count
        stale.append(stale_item)

    new_findings.sort(key=lambda pair: (pair[0].path, pair[0].language, pair[0].name))
    suppressed.sort(
        key=lambda item: (
            str(item["path"]),
            str(item["language"]),
            str(item["name"]),
        )
    )
    stale.sort(
        key=lambda item: (
            str(item["path"]),
            str(item["language"]),
            str(item["name"]),
        )
    )
    return new_findings, suppressed, stale


def build_report(
    checked_files: int,
    findings: Iterable[Finding],
    baseline_entries: Iterable[dict[str, object]] = (),
    parse_errors: Iterable[dict[str, str]] = (),
) -> dict[str, object]:
    entries = list(baseline_entries)
    new_findings, suppressed, stale = apply_baseline(findings, entries)
    reported_findings: list[dict[str, object]] = []
    for finding, baseline_count in new_findings:
        item = finding.to_dict()
        if baseline_count is not None:
            item["baseline_count"] = baseline_count
        reported_findings.append(item)
    return {
        "format": FORMAT,
        "schema_version": SCHEMA_VERSION,
        "checked_files": checked_files,
        "status": "fail" if reported_findings else "pass",
        "findings": reported_findings,
        "suppressed": suppressed,
        "parse_errors": list(parse_errors),
        "baseline": {
            "entries": len(entries),
            "stale": stale,
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Detect duplicate top-level Python and TypeScript function definitions"
        )
    )
    parser.add_argument("--root", type=Path, default=ROOT, help="repository root")
    parser.add_argument(
        "--baseline",
        type=Path,
        default=None,
        help=(
            f"reviewed baseline JSON (default: <root>/{DEFAULT_BASELINE.as_posix()})"
        ),
    )
    parser.add_argument(
        "--no-baseline",
        action="store_true",
        help="ignore any baseline and report every duplicate",
    )
    parser.add_argument(
        "--output", type=Path, default=None, help="write the report here"
    )
    args = parser.parse_args(argv)

    root = args.root.resolve()
    try:
        checked_files, findings, parse_errors = find_duplicates(root)
        baseline_entries: list[dict[str, object]] = []
        if not args.no_baseline:
            if args.baseline is not None:
                baseline_path = args.baseline.resolve()
                if not baseline_path.exists():
                    raise DuplicateCheckError(
                        f"baseline does not exist: {baseline_path}"
                    )
                baseline_entries = load_baseline(baseline_path)
            else:
                baseline_path = root / DEFAULT_BASELINE
                if baseline_path.exists():
                    baseline_entries = load_baseline(baseline_path)
    except DuplicateCheckError as exc:
        print(f"duplicate-definition check failed: {exc}", file=sys.stderr)
        return EXIT_USAGE

    report = build_report(checked_files, findings, baseline_entries, parse_errors)
    encoded = json.dumps(report, sort_keys=True, indent=2) + "\n"
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(encoded, encoding="utf-8")
    print(encoded, end="")

    for finding in report["findings"]:
        assert isinstance(finding, dict)
        lines = ", ".join(str(line) for line in finding["lines"])
        print(
            f"duplicate definition: {finding['path']} "
            f"{finding['language']} {finding['name']} "
            f"({finding['count']} definitions at lines {lines})",
            file=sys.stderr,
        )
    for parse_error in parse_errors:
        print(
            f"warning: skipped unparseable source: {parse_error['error']}",
            file=sys.stderr,
        )
    if report["findings"]:
        return EXIT_DUPLICATE
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())

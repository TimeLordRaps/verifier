#!/usr/bin/env python3
"""Terminology: Verifier Standard (VSTD).

Enforce newcomer-readable acronym expansion across Verifier Standard (VSTD) prose."""

from __future__ import annotations

import functools
import os
from pathlib import Path
import re
import sys


ROOT = Path(__file__).resolve().parents[1]
GLOSSARY = ROOT / "docs" / "ACRONYMS.md"
GLOSSARY_ROW = re.compile(r"^\| `([^`]+)` \| ([^|]+?) \|", re.MULTILINE)
SOURCE_SUFFIXES = {".py", ".rs", ".sh"}
DOCUMENT_SUFFIXES = {".cff", ".html", ".md", ".svg"}
IGNORED_PARTS = {".git", ".pytest_cache", ".venv", "build", "dist", "__pycache__"}


def load_expansions() -> dict[str, str]:
    """Read the one canonical acronym key used by prose and the checker."""

    text = GLOSSARY.read_text(encoding="utf-8")
    expansions = {term: expansion.strip() for term, expansion in GLOSSARY_ROW.findall(text)}
    if not expansions or "VSTD" not in expansions:
        raise ValueError("docs/ACRONYMS.md has no parseable VSTD expansion table")
    return expansions


def _is_schema(path: Path) -> bool:
    relative = path.relative_to(ROOT).as_posix()
    return (
        relative.startswith("receipts/schema/") and path.suffix == ".json"
    ) or relative.endswith(".schema.json")


def _is_issue_form(path: Path) -> bool:
    relative = path.relative_to(ROOT).as_posix()
    return relative.startswith(".github/ISSUE_TEMPLATE/") and path.suffix in {".yml", ".yaml"}


def public_reader_files() -> list[Path]:
    """Return standalone prose and source surfaces, excluding generated dependency data."""

    files: list[Path] = []
    for directory, subdirectories, names in os.walk(ROOT):
        subdirectories[:] = [name for name in subdirectories if name not in IGNORED_PARTS]
        for name in names:
            path = Path(directory) / name
            if name in IGNORED_PARTS or not path.is_file() or path == GLOSSARY:
                continue
            if (
                path.suffix.lower() in SOURCE_SUFFIXES | DOCUMENT_SUFFIXES
                or _is_schema(path)
                or _is_issue_form(path)
                or path.name == ".zenodo.json"
            ):
                files.append(path)
    return sorted(files)


_RUNTIME = "src/verifier/runtime"
_GENERATED_PAYLOADS = {
    f"{_RUNTIME}/fixture_recovery_inputs.py": frozenset({"_FIXTURE_LEDGER_INVERSE"}),
    f"{_RUNTIME}/self_polish_native_cases.py": frozenset({"_PAYLOAD_B85", "_LEDGER_B85"}),
    f"{_RUNTIME}/self_polish_native_sim_case_patch.py": frozenset({"_PAYLOAD_B85"}),
    f"{_RUNTIME}/self_polish_native_tier3_cases.py": frozenset(
        {"_PAYLOAD_B85", "_PREPARED_CURRENT_PAYLOAD_B85"},
    ),
    **{
        f"{_RUNTIME}/self_polish_native_tier{tier}_cases.py": frozenset({"_PAYLOAD_B85"})
        for tier in (4, 5, 6, 7, 8, 9)
    },
}


def _generated_payload_spans(
    text: str, names: frozenset[str],
) -> list[tuple[int, int, int, int]]:
    """Return the literal-token spans of allowed generated assignments.

    A name must be registered for this source path and bind a single
    top-level bytes constant that decodes as Base85. Only its string
    tokens are returned; comments between literals remain visible.
    Parse or tokenize errors yield no spans.
    """

    import ast
    import base64
    import io
    import tokenize

    try:
        tree = ast.parse(text)
    except SyntaxError:
        return []
    lines = text.split("\n")

    def char_col(lineno: int, byte_col: int) -> int:
        return len(lines[lineno - 1].encode("utf-8")[:byte_col].decode("utf-8"))

    values: list[tuple[int, int, int, int]] = []
    for node in tree.body:
        if not isinstance(node, ast.Assign) or len(node.targets) != 1:
            continue
        target = node.targets[0]
        if not isinstance(target, ast.Name) or target.id not in names:
            continue
        value = node.value
        if not (isinstance(value, ast.Constant) and isinstance(value.value, bytes)):
            continue
        try:
            base64.b85decode(value.value)
        except ValueError:
            continue
        values.append((
            value.lineno,
            char_col(value.lineno, value.col_offset),
            value.end_lineno,
            char_col(value.end_lineno, value.end_col_offset),
        ))
    if not values:
        return []
    spans: list[tuple[int, int, int, int]] = []
    try:
        tokens = tokenize.generate_tokens(io.StringIO(text).readline)
        for token in tokens:
            if token.type != tokenize.STRING:
                continue
            (start_line, start_col), (end_line, end_col) = token.start, token.end
            for value_line, value_col, value_end_line, value_end_col in values:
                if (
                    (start_line > value_line or (start_line == value_line and start_col >= value_col))
                    and (end_line < value_end_line or (end_line == value_end_line and end_col <= value_end_col))
                ):
                    spans.append((start_line, start_col, end_line, end_col))
                    break
    except (tokenize.TokenError, IndentationError, SyntaxError):
        return []
    return spans


def _public_reader_text(path: Path) -> str:
    """Return readable source while excluding generated binary-data literals.

    Payload token spans are blanked character-for-character (newlines kept),
    so every remaining character keeps its original line and column.
    """
    text = path.read_text(encoding="utf-8")
    if path.suffix != ".py":
        return text
    try:
        relative = path.relative_to(ROOT).as_posix()
    except ValueError:
        return text
    names = _GENERATED_PAYLOADS.get(relative)
    if not names:
        return text
    spans = _generated_payload_spans(text, names)
    if not spans:
        return text
    lines = text.split("\n")
    for lineno, col, end_lineno, end_col in spans:
        for number in range(lineno, end_lineno + 1):
            line = lines[number - 1]
            start = col if number == lineno else 0
            stop = end_col if number == end_lineno else len(line)
            lines[number - 1] = line[:start] + " " * (stop - start) + line[stop:]
    return "\n".join(lines)


@functools.lru_cache(maxsize=None)
def _term_pattern(term: str) -> re.Pattern[str]:
    return re.compile(
        rf"(?<![A-Za-z0-9_-]){re.escape(term)}s?(?![A-Za-z0-9_-])"
    )


@functools.lru_cache(maxsize=None)
def _definition_pattern(expansion: str, term: str) -> re.Pattern[str]:
    """Match a definition even when Markdown wraps it across physical lines, contains backticks, or uses plurals."""

    words = re.split(r"\s+", expansion.strip())
    word_patterns = [rf"`?{re.escape(word)}(?:s|es)?`?" for word in words]
    expanded = r"[\s`]+".join(word_patterns)
    return re.compile(rf"{expanded}[\s`]*\([\s`]*{re.escape(term)}s?[\s`]*\)`?")


def _required_terms(text: str, expansions: dict[str, str]) -> set[str]:
    candidate_terms = {
        term for term in expansions if term in text and _term_pattern(term).search(text) is not None
    }
    # To prevent false positives where an acronym only appears inside
    # another acronym's definition (e.g. within compound definitions),
    # mask out valid definition spans of candidate terms.
    masked = text
    for term in candidate_terms:
        masked = _definition_pattern(expansions[term], term).sub(
            lambda m: " " * len(m.group(0)), masked
        )
    return {
        term
        for term in candidate_terms
        if _term_pattern(term).search(masked) is not None
        or _definition_pattern(expansions[term], term).search(text) is not None
    }


def validate_repo() -> list[str]:
    """Return every missing or late first-use expansion."""

    expansions = load_expansions()
    errors: list[str] = []
    for path in public_reader_files():
        text = _public_reader_text(path)
        for term in sorted(_required_terms(text, expansions)):
            definition = f"{expansions[term]} ({term})"
            definition_match = _definition_pattern(expansions[term], term).search(text)
            definition_at = -1 if definition_match is None else definition_match.start()
            first = _term_pattern(term).search(text)
            if definition_at < 0:
                errors.append(
                    f"{path.relative_to(ROOT).as_posix()}: {term} is not expanded as "
                    f"{definition!r}"
                )
            elif first is not None and definition_at > first.start():
                line = text.count("\n", 0, first.start()) + 1
                errors.append(
                    f"{path.relative_to(ROOT).as_posix()}:{line}: {term} appears before "
                    "its expansion"
                )
    return errors


def main() -> int:
    errors = validate_repo()
    if errors:
        for error in errors:
            print(f"[ACRONYM FAIL] {error}", file=sys.stderr)
        return 1
    print("[ACRONYM OK] registered terms are expanded at first use")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

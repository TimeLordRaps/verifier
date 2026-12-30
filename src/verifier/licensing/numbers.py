"""Number provenance: every number in a repository, and where each one comes from.

Agent update (Claude, 2026-12-28), not yet read by Tyler.

Tyler's rule (2026-12-28): every number written in the repository needs provenance,
common formulas and constants included; there are no exemptions. So this check does
not try to guess which numbers were copied. It lists every number it can read, and a
number is resolved only by a declaration in ``vstd-provenance.json`` that names its
origin:

- ``external``: a citation, the place in it, the source's licence (decided by the same
  licence policy as everything else) and either a verbatim quote that contains the
  values or a local copy of the source checked by SHA-256;
- ``derived``: the declarations it is computed from, how, and a command that replays it;
- ``author``: a named person (never an agent) and why they chose it.

A declaration is bound to the values it covers and their place: when a covered number
changes, the declaration no longer matches and the numbers are unsourced again. A
declared origin is a claim. The report keeps "checked against a local copy of the
source" apart from "quoted" and "declared", and it cannot prove an author's statement
true. Anything this check cannot read (a binary file, a file it cannot tokenise) is
reported as uncovered, never skipped.
"""
from __future__ import annotations

import fnmatch
import hashlib
import io
import json
import re
import tokenize
from dataclasses import dataclass, field
from pathlib import Path

DECLARATIONS_FILE = "vstd-provenance.json"
SCHEMA = "vstd-number-provenance-1"
PY_SUFFIXES = {".py", ".pyi"}
JS_SUFFIXES = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts"}
MAX_FILE = 16 * 1024 * 1024
SAMPLE = 40

# A number in text: a run of digits, with decimals, thousands groups or an exponent, that is
# not part of a word or a name ("x11", "sha256" and hex digests are names, not numbers).
# A dotted run such as a version 1.5.0 or an ISO date 2026-12-28 is one number.
_TEXT_NUMBER = re.compile(
    r"(?<![\w.])(?:\d{4}-\d{2}-\d{2}|\d[\d_,]*(?:\.\d[\d_]*)*(?:[eE][-+]?\d+)?|\.\d+(?:[eE][-+]?\d+)?)(?![\w])")
_JS_NUMBER = re.compile(
    r"0[xX][\da-fA-F_]+n?|0[bB][01_]+n?|0[oO][0-7_]+n?|(?:\d[\d_]*\.?[\d_]*|\.\d[\d_]*)(?:[eE][-+]?\d[\d_]*)?n?")
_JS_IDENT = re.compile(r"[A-Za-z_$\u00c0-\uffff][\w$\u00c0-\uffff]*")
_JS_REGEX_AFTER = set("(,=:[!&|?{};+-*%<>~^") | {"", "return", "typeof", "case", "do", "else", "in", "of",
                                                 "new", "delete", "void", "throw", "yield", "await"}
_AGENT = re.compile(r"claude|gpt|chatgpt|gemini|copilot|codex|llama|mistral|grok|anthropic|openai|"
                    r"\bassistant\b|\bagent\b|\bbot\b|\bllm\b", re.IGNORECASE)


@dataclass(frozen=True)
class Number:
    path: str
    line: int
    text: str
    kind: str  # code, string, comment or text
    context: str
    mechanical: str | None = None  # the rule that would record its origin from syntax, if any


@dataclass
class Inventory:
    numbers: list[Number] = field(default_factory=list)
    uncovered: list[dict] = field(default_factory=list)
    files_read: int = 0
    lines: dict[str, list[str]] = field(default_factory=dict)


def _norm_value(text: str) -> str:
    """The value as compared with a quote or a source: separators and a trailing n dropped."""
    t = text.replace("_", "").rstrip("nN")
    if "," in t and re.fullmatch(r"\d{1,3}(?:,\d{3})+(?:\.\d+)?", t):
        t = t.replace(",", "")
    return t.lower()


# An escape sequence in a string literal (a backslash with octal digits, x and hex digits, u and
# hex digits, and so on) writes a character, not a number, so its digits are masked before the
# string is read; raw strings keep theirs (agent fix, Claude, 2026-12-28).
_ESCAPE = re.compile(r"\\(?:[0-7]{1,3}|x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}|u\{[0-9A-Fa-f]+\}|N\{[^}]*\}|.)")


def _mask_escapes(segment: str) -> str:
    return _ESCAPE.sub(lambda m: " " * len(m.group(0)), segment)


def _text_numbers(path: str, lineno: int, segment: str, kind: str, line: str) -> list[Number]:
    out = []
    for m in _TEXT_NUMBER.finditer(segment):
        value = m.group(0).rstrip(",")
        if value:
            out.append(Number(path, lineno, value, kind, line.strip()[:160]))
    return out


def _python_numbers(path: str, text: str) -> list[Number]:
    lines = text.splitlines()
    out: list[Number] = []
    tokens = list(tokenize.generate_tokens(io.StringIO(text).readline))
    fstring_start = getattr(tokenize, "FSTRING_START", None)
    fstring_middle = getattr(tokenize, "FSTRING_MIDDLE", None)
    fstring_end = getattr(tokenize, "FSTRING_END", None)
    tstring_start = getattr(tokenize, "TSTRING_START", None)
    tstring_middle = getattr(tokenize, "TSTRING_MIDDLE", None)
    tstring_end = getattr(tokenize, "TSTRING_END", None)
    stack: list[str] = []
    string_prefixes: list[str] = []
    prev = ""
    for index, tok in enumerate(tokens):
        kind = tok.type
        row = tok.start[0]
        line = lines[row - 1] if 0 < row <= len(lines) else ""
        if kind == tokenize.OP and tok.string in "([{":
            stack.append(prev + tok.string)
        elif kind == tokenize.OP and tok.string in ")]}" and stack:
            stack.pop()
        if kind in (fstring_start, tstring_start) and kind is not None:
            string_prefixes.append(re.match(r"[A-Za-z]*", tok.string).group().lower())
        elif kind in (fstring_end, tstring_end) and kind is not None and string_prefixes:
            string_prefixes.pop()
        elif kind == tokenize.NUMBER:
            mech = None
            if tok.string in ("0", "1"):
                mech = "MECH-1:zero-or-one-in-code"
            elif re.fullmatch(r"\d", tok.string) and stack and (
                    stack[-1].endswith("[") or stack[-1] in ("range(", "enumerate(")):
                mech = "MECH-2:small-integer-in-index-or-range"
            out.append(Number(path, row, tok.string, "code", line.strip()[:160], mech))
        elif kind == tokenize.STRING or (kind is not None and kind in (fstring_middle, tstring_middle)):
            prefix = (re.match(r"[A-Za-z]*", tok.string).group().lower()
                      if kind == tokenize.STRING else (string_prefixes[-1] if string_prefixes else ""))
            body = tok.string if "r" in prefix else _mask_escapes(tok.string)
            for offset, piece in enumerate(body.split("\n")):
                lno = row + offset
                out.extend(_text_numbers(path, lno, piece, "string",
                                         lines[lno - 1] if 0 < lno <= len(lines) else piece))
        elif kind == tokenize.COMMENT:
            out.extend(_text_numbers(path, row, tok.string, "comment", line))
        if kind not in (tokenize.NL, tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT, tokenize.COMMENT):
            prev = tok.string if kind == tokenize.NAME else ""
    return out


def _js_numbers(path: str, text: str) -> list[Number]:
    """A small JavaScript/TypeScript lexer: comments, strings, template literals, regular
    expressions and numeric literals. It raises ValueError on input it cannot follow."""
    out: list[Number] = []
    lines = text.splitlines()
    i, n, row = 0, len(text), 1
    last = ""  # last significant token, to tell a regular expression from a division
    templates: list[int] = []  # brace depth at each open ${ in a template literal
    depth = 0

    def line_of(r):
        return lines[r - 1] if 0 < r <= len(lines) else ""

    def take_string(start, quote):
        nonlocal row
        j = start + 1
        while j < n:
            c = text[j]
            if c == "\\":
                j += 2
                continue
            if c == quote:
                return j + 1
            if c == "\n":
                raise ValueError(f"line {row}: unterminated string")
            j += 1
        raise ValueError(f"line {row}: unterminated string")

    def template_chunk(start):
        """From just after ` or }, read to the closing ` or to ${; return (end, opened_expression)."""
        nonlocal row
        j, seg_start, seg_row = start, start, row
        while j < n:
            c = text[j]
            if c == "\\":
                j += 2
                continue
            if c == "`" or (c == "$" and text.startswith("${", j)):
                for k, piece in enumerate(_mask_escapes(text[seg_start:j]).split("\n")):
                    out.extend(_text_numbers(path, seg_row + k, piece, "string", line_of(seg_row + k)))
                row += text.count("\n", seg_start, j)
                return (j + 1, False) if c == "`" else (j + 2, True)
            j += 1
        raise ValueError(f"line {seg_row}: unterminated template literal")

    while i < n:
        c = text[i]
        if c == "\n":
            row += 1
            i += 1
            continue
        if c.isspace():
            i += 1
            continue
        if text.startswith("//", i) or (text.startswith("#!", i) and i == 0):
            j = text.find("\n", i)
            j = n if j < 0 else j
            out.extend(_text_numbers(path, row, text[i:j], "comment", line_of(row)))
            i = j
            continue
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            if j < 0:
                raise ValueError(f"line {row}: unterminated comment")
            for k, piece in enumerate(text[i:j].split("\n")):
                out.extend(_text_numbers(path, row + k, piece, "comment", line_of(row + k)))
            row += text.count("\n", i, j)
            i = j + 2
            continue
        if c in "'\"":
            j = take_string(i, c)
            out.extend(_text_numbers(path, row, _mask_escapes(text[i + 1:j - 1]), "string", line_of(row)))
            i, last = j, "str"
            continue
        if c == "`":
            i, opened = template_chunk(i + 1)
            if opened:
                templates.append(depth)
                depth += 1
                last = "("
            else:
                last = "str"
            continue
        if c == "/" and last in _JS_REGEX_AFTER:
            j, in_class = i + 1, False
            while j < n and (text[j] != "/" or in_class):
                if text[j] == "\\":
                    j += 1
                elif text[j] == "[":
                    in_class = True
                elif text[j] == "]":
                    in_class = False
                elif text[j] == "\n":
                    raise ValueError(f"line {row}: unterminated regular expression")
                j += 1
            j += 1
            while j < n and text[j].isalpha():
                j += 1
            out.extend(_text_numbers(path, row, text[i:j], "string", line_of(row)))
            i, last = j, "re"
            continue
        if c.isdigit() or (c == "." and i + 1 < n and text[i + 1].isdigit()):
            m = _JS_NUMBER.match(text, i)
            value = m.group(0)
            mech = "MECH-1:zero-or-one-in-code" if value in ("0", "1") else None
            out.append(Number(path, row, value, "code", line_of(row).strip()[:160], mech))
            i, last = m.end(), "num"
            continue
        m = _JS_IDENT.match(text, i)
        if m:
            i, last = m.end(), m.group(0)
            continue
        if text.startswith("++", i) or text.startswith("--", i):
            i, last = i + 2, ")"  # x++ / 2 divides; a regular expression cannot follow ++ or --
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if templates and depth == templates[-1]:
                templates.pop()
                i, opened = template_chunk(i + 1)
                if opened:
                    templates.append(depth)
                    depth += 1
                    last = "("
                else:
                    last = "str"
                continue
        last = c if c not in ")]}" else ")"
        i += 1
    return out


def _reader_mechanism() -> str:
    """Digest of this module's source: a cached inventory is reused only by the same reader."""
    global _MECHANISM
    if _MECHANISM is None:
        _MECHANISM = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()[:32]
    return _MECHANISM


_MECHANISM: str | None = None


def _read_file_numbers(rel: str, raw: bytes) -> tuple[list[Number], str | None, str | None]:
    """Numbers in one file's bytes, or the reason they cannot be read. Pure in (rel's suffix, raw)."""
    if b"\0" in raw[:8192]:
        return [], "binary file: numbers inside it are not read", None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return [], "not UTF-8 text", None
    suffix = Path(rel).suffix.lower()
    try:
        if suffix in PY_SUFFIXES:
            found = _python_numbers(rel, text)
        elif suffix in JS_SUFFIXES:
            found = _js_numbers(rel, text)
        else:
            found = [num for lno, line in enumerate(text.splitlines(), 1)
                     for num in _text_numbers(rel, lno, line, "text", line)]
    except (tokenize.TokenError, IndentationError, SyntaxError, ValueError) as exc:
        return [], f"could not be tokenised: {str(exc)[:120]}", None
    return found, None, text


def _cached_file_numbers(rel: str, raw: bytes, store) -> tuple[list[Number], str | None, str | None]:
    if store is None:
        return _read_file_numbers(rel, raw)
    digest = hashlib.sha256(raw).hexdigest()
    suffix = Path(rel).suffix.lower()
    mech = _reader_mechanism()
    kept = store.get_numbers(mech, digest, suffix)
    if kept is not None:
        reason = kept.get("uncovered")
        text = None if reason else raw.decode("utf-8")
        found = [Number(rel, row[0], row[1], row[2], row[3], row[4]) for row in kept.get("numbers", [])]
        return found, reason, text
    found, reason, text = _read_file_numbers(rel, raw)
    try:
        store.put_numbers(mech, digest, suffix, {
            "sha256": digest, "uncovered": reason,
            "numbers": [[n.line, n.text, n.kind, n.context, n.mechanical] for n in found]})
    except (OSError, ValueError):
        pass
    return found, reason, text


def inventory(root: Path, files: list[str], store=None) -> Inventory:
    inv = Inventory()
    for rel in sorted(set(files)):
        path = root / rel
        try:
            if path.is_symlink() or not path.is_file():
                continue
            if path.stat().st_size > MAX_FILE:
                inv.uncovered.append({"path": rel, "reason": "over 16 MiB, not read"})
                continue
            raw = path.read_bytes()
        except OSError as exc:
            inv.uncovered.append({"path": rel, "reason": f"unreadable ({type(exc).__name__})"})
            continue
        found, reason, text = _cached_file_numbers(rel, raw, store)
        if reason is not None:
            inv.uncovered.append({"path": rel, "reason": reason})
            continue
        inv.files_read += 1
        inv.numbers.extend(found)
        inv.lines[rel] = text.splitlines()
    return inv


# --- where a number sits ----------------------------------------------------------------
# A heuristic by path and first lines, shown so a person can see where the open numbers are.
# It changes no result: a lock file's or a generated file's numbers resolve only as a
# declared derivation (generator, inputs, replay), never by their place.
_LOCK_NAMES = {"uv.lock", "poetry.lock", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "Cargo.lock",
               "go.sum", "Gemfile.lock", "composer.lock", "Pipfile.lock", "bun.lock", "deno.lock"}
_GENERATED_DIRS = {"generated", "dist", "build", "offline", "receipts", "results", "_build", "site"}
_GENERATED_MARK = re.compile(r"@generated|do not edit|auto-?generated|this file (?:is|was) generated|"
                             r"generated by\b", re.IGNORECASE)
_DATA_SUFFIXES = {".json", ".jsonl", ".csv", ".tsv", ".xml", ".svg", ".geojson", ".ndjson"}
_DOC_SUFFIXES = {".md", ".rst", ".txt", ".tex", ".html", ".htm", ".log", ".bib", ".cff"}
_CODE_SUFFIXES = PY_SUFFIXES | JS_SUFFIXES | {".rs", ".go", ".c", ".h", ".cc", ".cpp", ".hpp", ".java", ".kt",
                                              ".rb", ".sh", ".bash", ".r", ".jl", ".m", ".pl", ".php", ".sql",
                                              ".css", ".scss", ".lean", ".swift", ".cs"}


def place(rel: str, head: list[str]) -> str:
    p = Path(rel)
    name, parts, suffix = p.name, set(p.parts[:-1]), p.suffix.lower()
    if name in _LOCK_NAMES:
        return "lock"
    if parts & _GENERATED_DIRS or any(_GENERATED_MARK.search(line) for line in head[:5]):
        return "generated"
    if ("tests" in parts or "test" in parts or name.startswith("test_") or
            re.search(r"[._-](?:test|spec)\.[A-Za-z]+$|_test\.py$", name)):
        return "test"
    if suffix in _DATA_SUFFIXES:
        return "data"
    if suffix in _DOC_SUFFIXES:
        return "docs"
    if suffix in _CODE_SUFFIXES:
        return "hand-written code"
    return "config and other"


# --- declarations -------------------------------------------------------------------------

def _symbol_span(lines: list[str], symbol: str) -> tuple[int, int] | None:
    """Lines of a top-level Python assignment, function or class named ``symbol``."""
    import ast
    try:
        tree = ast.parse("\n".join(lines))
    except SyntaxError:
        return None
    for node in tree.body:
        names = []
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names = [node.name]
        elif isinstance(node, ast.Assign):
            names = [t.id for t in node.targets if isinstance(t, ast.Name)]
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names = [node.target.id]
        if symbol in names:
            start = min([node.lineno] + [d.lineno for d in getattr(node, "decorator_list", [])])
            return start, node.end_lineno
    return None


def _selected(decl: dict, inv: Inventory, by_path: dict[str, list[Number]]) -> tuple[list[Number], str | None]:
    select = decl.get("select") or {}
    if "glob" in select:
        paths = sorted(p for p in by_path if fnmatch.fnmatch(p, select["glob"]))
        if not paths:
            return [], "the glob matches no file with numbers"
        chosen = [num for p in paths for num in by_path[p]]
    elif "path" in select:
        nums = by_path.get(select["path"])
        if nums is None:
            return [], "the file is missing or holds no numbers"
        span = None
        if "symbol" in select:
            span = _symbol_span(inv.lines.get(select["path"], []), select["symbol"])
            if span is None:
                return [], f"symbol {select['symbol']!r} not found"
        elif "lines" in select:
            span = tuple(select["lines"])
        chosen = [num for num in nums if span is None or span[0] <= num.line <= span[1]]
    else:
        return [], "a selection needs glob or path"
    if "values" in select:
        wanted = {_norm_value(str(v)) for v in select["values"]}
        chosen = [num for num in chosen if _norm_value(num.text) in wanted]
    return chosen, None if chosen else "the selection holds no numbers"


def binding_digest(numbers: list[Number], inv: Inventory) -> str:
    """Binds a declaration to its values and their place: each number with its file and the
    text of its line. Changing a covered number, or its line, changes the digest."""
    h = hashlib.sha256()
    for num in numbers:
        line = inv.lines.get(num.path, [])
        text = line[num.line - 1].strip() if 0 < num.line <= len(line) else ""
        h.update(f"{num.path}\0{num.text}\0{text}\n".encode())
    return "sha256:" + h.hexdigest()


def _squash(text: str) -> str:
    return " ".join(text.split()).lower()


def _quote_values(quote: str) -> set[str]:
    return {_norm_value(m.group(0).rstrip(",")) for m in _TEXT_NUMBER.finditer(quote)}


def _looks_measured(numbers: list[Number]) -> str | None:
    values = [_norm_value(n.text) for n in numbers if n.kind == "code" or n.kind == "text"]
    digits = [len(re.sub(r"[^0-9]", "", v.split("e")[0]).strip("0")) for v in values]
    if any(d >= 4 for d in digits) and any("." in v for v in values):
        return "a value with four or more significant digits"
    def is_round(v: str) -> bool:
        whole, _, frac = v.partition(".")
        return "e" not in v and len(frac.rstrip("0")) <= 1
    unround = [v for v in values if not is_round(v)]
    if len(unround) >= 5:
        return f"{len(unround)} values that are not round numbers, shaped like a fitted table"
    return None


def evaluate(decl: dict, numbers: list[Number], inv: Inventory, results: dict, *, outbound: str | None,
             policy_name: str, root: Path) -> dict:
    from verifier.licensing import decide_material  # the shared licence decision
    origin = decl.get("origin") or {}
    kind = origin.get("kind")
    base = {"id": decl.get("id"), "origin_kind": kind, "declared_by": decl.get("declared_by"),
            "covers": len(numbers)}
    who = (decl.get("declared_by") or "").strip()
    if not who:
        return {**base, "status": "UNKNOWN", "rule": "DECLARATION_HAS_NO_NAMED_PERSON"}
    if _AGENT.search(who):
        return {**base, "status": "UNKNOWN", "rule": "DECLARED_BY_AN_AGENT"}
    current = binding_digest(numbers, inv)
    if (decl.get("binding") or {}).get("digest") != current:
        return {**base, "status": "UNKNOWN", "rule": "DECLARATION_DOES_NOT_MATCH_CURRENT_VALUES",
                "current_digest": current}
    if kind == "external":
        if not (origin.get("citation") and origin.get("locator")):
            return {**base, "status": "UNKNOWN", "rule": "EXTERNAL_ORIGIN_NEEDS_CITATION_AND_LOCATOR"}
        licence = origin.get("licence")
        licence_text = None
        if origin.get("licence_file"):
            p = (root / origin["licence_file"]) if not Path(origin["licence_file"]).is_absolute() else Path(
                origin["licence_file"])
            licence_text = p.read_bytes() if p.is_file() else None
        decided = decide_material(licence_text, outbound=outbound, policy_name=policy_name, declared=licence)
        values = {_norm_value(n.text) for n in numbers}
        checked = None
        if origin.get("source_file"):
            p = Path(origin["source_file"])
            p = p if p.is_absolute() else root / p
            if not p.is_file():
                checked = ("UNKNOWN", "SOURCE_FILE_NOT_PRESENT")
            elif "sha256:" + hashlib.sha256(p.read_bytes()).hexdigest() != origin.get("source_sha256"):
                checked = ("UNKNOWN", "SOURCE_FILE_DIGEST_DIFFERS")
            elif not origin.get("quote"):
                checked = ("UNKNOWN", "SOURCE_FILE_NEEDS_THE_QUOTED_PASSAGE")
            elif _squash(origin["quote"]) not in _squash(p.read_bytes().decode("utf-8", "replace")):
                checked = ("UNKNOWN", "QUOTE_NOT_FOUND_IN_SOURCE_FILE")
            else:
                # The values must sit in the quoted passage, not anywhere in the source: digits
                # matched anywhere in a large file confirm nothing.
                missing = values - _quote_values(origin["quote"])
                checked = (("PASS", "CHECKED_AGAINST_LOCAL_SOURCE") if not missing else
                           ("UNKNOWN", "QUOTE_DOES_NOT_CONTAIN:" + ",".join(sorted(missing)[:10])))
        elif origin.get("quote"):
            missing = values - _quote_values(origin["quote"])
            checked = (("PASS", "QUOTED_SOURCE_CONTAINS_VALUES") if not missing else
                       ("UNKNOWN", "QUOTE_DOES_NOT_CONTAIN:" + ",".join(sorted(missing)[:10])))
        else:
            checked = ("UNKNOWN", "SOURCE_NOT_QUOTED_OR_READ")
        status = "FAIL" if decided["status"] == "FAIL" else "UNKNOWN" if "UNKNOWN" in (
            decided["status"], checked[0]) else "PASS"
        level = "checked" if checked[1] == "CHECKED_AGAINST_LOCAL_SOURCE" else "quoted"
        return {**base, "status": status, "rule": checked[1], "licence": decided,
                "level": level if status == "PASS" else None}
    if kind == "author":
        if not (origin.get("who") and origin.get("why")):
            return {**base, "status": "UNKNOWN", "rule": "AUTHOR_ORIGIN_NEEDS_WHO_AND_WHY"}
        if _AGENT.search(origin["who"]):
            return {**base, "status": "UNKNOWN", "rule": "AUTHOR_IS_AN_AGENT"}
        measured = _looks_measured(numbers)
        if measured:
            return {**base, "status": "UNKNOWN", "rule": "AUTHOR_CHOICE_LOOKS_MEASURED", "why": measured}
        return {**base, "status": "PASS", "rule": "AUTHOR_DECLARED", "level": "declared",
                "note": "an author's statement; this check cannot prove it true"}
    if kind == "derived":
        inputs = origin.get("from") or []
        if not inputs or not origin.get("computation") or not origin.get("replay"):
            return {**base, "status": "UNKNOWN", "rule": "DERIVED_ORIGIN_NEEDS_INPUTS_COMPUTATION_AND_REPLAY"}
        bad = [i for i in inputs if results.get(i, {}).get("status") != "PASS"]
        if bad:
            return {**base, "status": "UNKNOWN", "rule": "DERIVED_FROM_UNRESOLVED:" + ",".join(bad)}
        return {**base, "status": "PASS", "rule": "DERIVED_DECLARED", "level": "declared",
                "note": "the replay command was not run by this check"}
    return {**base, "status": "UNKNOWN", "rule": "ORIGIN_KIND_NOT_EXTERNAL_DERIVED_OR_AUTHOR"}


def assess_numbers(root: Path, files: list[str], *, outbound: str | None, policy_name: str,
                   mechanical: bool = False, detail: bool = False, store=None) -> dict:
    inv = inventory(root, files, store)
    by_path: dict[str, list[Number]] = {}
    for num in inv.numbers:
        by_path.setdefault(num.path, []).append(num)
    decl_path = root / DECLARATIONS_FILE
    declarations, decl_error = [], None
    if decl_path.is_file():
        try:
            doc = json.loads(decl_path.read_text(encoding="utf-8"))
            if doc.get("schema") != SCHEMA:
                decl_error = f"{DECLARATIONS_FILE} schema is not {SCHEMA}"
            else:
                declarations = list(doc.get("declarations") or [])
        except ValueError as exc:
            decl_error = f"{DECLARATIONS_FILE} is not valid JSON ({exc})"
    covered: dict[tuple, str] = {}
    results: dict[str, dict] = {}
    order = sorted(declarations, key=lambda d: (d.get("origin") or {}).get("kind") == "derived")
    for decl in order:
        chosen, problem = _selected(decl, inv, by_path)
        if problem:
            results[str(decl.get("id"))] = {"id": decl.get("id"), "status": "UNKNOWN",
                                            "rule": "SELECTION_EMPTY", "detail": problem}
            continue
        res = evaluate(decl, chosen, inv, results, outbound=outbound, policy_name=policy_name, root=root)
        results[str(decl.get("id"))] = res
        for num in chosen:
            covered.setdefault(id(num), str(decl.get("id")))
    counts = {"total": len(inv.numbers), "checked": 0, "quoted": 0, "declared": 0, "mechanical": 0,
              "unsourced": 0, "declaration_open": 0, "licence_fail": 0}
    per_file: dict[str, dict] = {}
    sample: list[dict] = []
    for num in inv.numbers:
        decl_id = covered.get(id(num))
        res = results.get(decl_id) if decl_id else None
        if res and res["status"] == "PASS":
            bucket = res.get("level", "declared")
        elif res and res["status"] == "FAIL":
            bucket = "licence_fail"
        elif res:
            bucket = "declaration_open"
        elif mechanical and num.mechanical:
            bucket = "mechanical"
        else:
            bucket = "unsourced"
        counts[bucket] += 1
        f = per_file.get(num.path)
        if f is None:
            f = per_file[num.path] = {"total": 0, "unsourced": 0,
                                      "place": place(num.path, inv.lines.get(num.path, []))}
        f["total"] += 1
        if bucket in ("unsourced", "declaration_open", "licence_fail"):
            f["unsourced"] += 1
            if detail or len(sample) < SAMPLE:
                sample.append({"path": num.path, "line": num.line, "value": num.text, "kind": num.kind,
                               "context": num.context})
    counts["uncovered_files"] = len(inv.uncovered)
    by_place: dict[str, dict] = {}
    for f in per_file.values():
        b = by_place.setdefault(f["place"], {"files": 0, "total": 0, "unsourced": 0})
        b["files"] += 1
        b["total"] += f["total"]
        b["unsourced"] += f["unsourced"]
    counts["mechanical_rule_would_record"] = sum(1 for n in inv.numbers if n.mechanical)
    open_ = counts["unsourced"] + counts["declaration_open"] + counts["uncovered_files"]
    status = "FAIL" if counts["licence_fail"] else "UNKNOWN" if open_ or decl_error else "PASS"
    return {
        "status": status,
        "rule": "EVERY_NUMBER_NEEDS_PROVENANCE",
        "counts": counts,
        "by_place": by_place,
        "by_kind": {k: sum(1 for n in inv.numbers if n.kind == k) for k in ("code", "string", "comment", "text")},
        "files_read": inv.files_read,
        "uncovered": inv.uncovered,
        "declarations_file": DECLARATIONS_FILE if decl_path.is_file() else None,
        "declarations_error": decl_error,
        "declarations": list(results.values()),
        "files": [{"path": path, **f} for path, f in sorted(per_file.items(), key=lambda kv: (-kv[1]["unsourced"], kv[0]))],
        "unsourced_sample" if not detail else "unsourced": sample,
        "mechanical_rule": "on" if mechanical else "off",
    }

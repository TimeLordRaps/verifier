"""Identify a licence text against bundled reference texts.

Agent update (Claude, 2026-12-28), not yet read by Tyler.

A text is identified only when it is, word for word after normalisation, one
reference licence: nearly all of its own word triples belong to that reference
(``CANDIDATE_COVERAGE``, the test that guards against added terms) and most of
the reference's triples appear in it (``REFERENCE_COVERAGE``; a copy may leave
out a part such as the Apache licence's appendix on how to apply it), once
copyright lines are set aside. A text
with added terms (a non-commercial clause, a field-of-use restriction) leaves
too many of its own triples unexplained and stays unidentified. Unidentified is
UNKNOWN downstream, never compatible.

The reference texts are ScanCode LicenseDB data (CC-BY-4.0); see
``reference_texts.py`` (the reference document, kept as a module so the
installed package carries it) and NOTICE.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from functools import lru_cache

REFERENCE_COVERAGE = 0.85
CANDIDATE_COVERAGE = 0.95
# A copyright notice line: "Copyright (c) ...", "Copyright 2019 ...", "© ...", "(c) 2019 ...", or a line
# naming copyright with a year. Not a line of licence text that starts with the word (such as
# "COPYRIGHT HOLDERS BE LIABLE"), which stays part of the text.
_COPYRIGHT = re.compile(r"^\s*(?:copyright\s*(?:\(c\)|©|\d{4}|by\b|\[yyyy\]|\{yyyy\}|<year>)|\(c\)\s*\d|©|copyright\b.*\b(?:19|20)\d\d\b|"
                        r"all rights reserved\.?\s*$)", re.IGNORECASE)
_WORD = re.compile(r"[a-z0-9]+")


def text_digest(text: str | bytes) -> str:
    raw = text.encode("utf-8") if isinstance(text, str) else text
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _words(text: str) -> list[str]:
    # A copyright line is set aside only when it carries no word that could be a term, so
    # "Copyright 2020 Foo. Not for commercial use." stays in the text and is judged.
    kept = [line for line in text.splitlines()
            if not (_COPYRIGHT.match(line) and not set(_WORD.findall(line.lower())) & _TERM_WORDS)]
    return _WORD.findall(" ".join(kept).lower().replace("licence", "license"))


def _triples(words: list[str]) -> set[tuple[str, str, str]]:
    return {tuple(words[i:i + 3]) for i in range(len(words) - 2)}


@dataclass(frozen=True)
class Reference:
    scancode_key: str
    spdx: str | None
    name: str
    category: str
    triples: frozenset


def _document_text() -> str:
    """The bundled reference document, refused unless its bytes match the recorded digest."""
    from verifier.licensing import reference_texts

    text = reference_texts.JSON_TEXT
    if text_digest(text) != reference_texts.JSON_SHA256:
        raise ValueError("the bundled licence reference texts do not match their recorded digest")
    return text


def _rows() -> list[dict]:
    """The bundled texts, plus the Apache-2.0 notice taken from that licence's own appendix: a
    file that carries only the notice says it is under Apache-2.0 and points to the full text."""
    rows = list(json.loads(_document_text())["licences"])
    apache = next((r for r in rows if r["scancode_key"] == "apache-2.0"), None)
    if apache:
        text = apache["text"]
        start, end = text.find("Licensed under the Apache License"), text.find("limitations under the License.")
        if 0 <= start < end:
            rows.append({"scancode_key": "apache-2.0-notice", "spdx": "Apache-2.0",
                         "name": "Apache License 2.0 notice", "category": "Permissive",
                         "text": text[start:end + len("limitations under the License.")]})
    return rows


@lru_cache(maxsize=1)
def references() -> tuple[Reference, ...]:
    return tuple(Reference(row["scancode_key"], row.get("spdx"), row["name"], row["category"],
                           frozenset(_triples(_words(row["text"])))) for row in _rows())


def dataset_provenance() -> dict:
    text = _document_text()
    doc = json.loads(text)
    return {key: doc[key] for key in ("dataset", "dataset_licence", "attribution", "transform")} | {
        "file_digest": text_digest(text)}


@dataclass(frozen=True)
class Identification:
    spdx: str | None
    scancode_key: str | None
    reference_coverage: float
    candidate_coverage: float
    rule: str
    parts: tuple = ()
    added_words: str | None = None

    def to_dict(self) -> dict:
        out = {"spdx": self.spdx, "scancode_key": self.scancode_key,
               "reference_coverage": round(self.reference_coverage, 4),
               "candidate_coverage": round(self.candidate_coverage, 4), "rule": self.rule}
        if self.parts:
            out["parts"] = list(self.parts)
        if self.added_words:
            out["added_words"] = self.added_words
        return out


# Word-level differences a copy may have from its reference and still be that licence:
# a short substitution (a name in place of "the copyright holder"), a short title before
# the text, and parts of the reference left out at its start or end. Anything added beyond
# that is an added term until a person says otherwise, so the text stays unidentified.
MAX_SUBSTITUTION_REFERENCE = 8
MAX_SUBSTITUTION_WORDS = 10
MAX_MIDDLE_OMISSION = 2
# A copy may leave out the reference's closing part (the Apache appendix on how to apply
# the licence, the GPL's "How to Apply These Terms"), up to this share of its words.
MAX_TAIL_OMISSION = 0.15
_OMITTABLE = frozenset({"the", "a", "an"})  # leaving out any other word can take a right away
MIN_SECOND_LICENCE_WORDS = 40
# A short line before a licence that says what it covers ("The url parser is based on Joyent's
# code:"), allowed only with no word that can carry a term (agent decision, 2026-12-28).
MAX_PREAMBLE_WORDS = 12
# List markers ("1.", "(a)", "ii.") that some copies number their clauses with.
_MARKERS = frozenset([str(n) for n in range(1, 21)] + list("abcdefghij") +
                     "i ii iii iv v vi vii viii ix x".split())
# Known wording variants, each checked by hand against the licence's meaning (a project
# choice, recorded here so it can be read and challenged): the inserted words add or keep an
# obligation and restrict nothing. Keyed by reference, matched as an exact inserted phrase.
KNOWN_VARIANTS = {
    # "(including the next paragraph)": keep the warranty disclaimer with the notice too.
    "mit": ("including the next paragraph",),
}
# Words a copy may leave out, by reference: ISC's "and/or distribute" is also published as
# "and distribute" (the same grant).
KNOWN_OMISSIONS = {"isc": ("or",)}
# A substitution is allowed only where the reference names its holder, and only by words
# that cannot carry a term.
_HOLDER_WORDS = frozenset("the copyright holder holders owner owners author authors regents university of "
                          "california berkeley organization contributors its x consortium project name names "
                          "his her their licensor company year fullname inc and".split())
_TERM_WORDS = frozenset("not no non never neither nor only except excluding without prohibited forbidden deny "
                        "denied commercial noncommercial military government restricted restriction restrict "
                        "must shall may revoke revocable terminate terminated unless provided permission "
                        "permitted license licensed licence".split())
_DATE_WORDS = frozenset([str(n) for n in range(1, 32)] + [str(y) for y in range(1980, 2031)] +
                       "january february march april may june july august september october november "
                       "december".split())
_TITLE_WORDS = frozenset("license the clause version new revised simplified modified software public freebsd "
                         "general lesser gnu or later only and terms".split())


@lru_cache(maxsize=1)
def _reference_words() -> dict[str, list[str]]:
    return {row["scancode_key"]: _words(row["text"]) for row in _rows()}


def _ranked(words: list[str]) -> list[tuple[Reference, float, float, int]]:
    own = _triples(words)
    rows = []
    for ref in references():
        hit = len(own & ref.triples)
        rows.append((ref, hit / len(ref.triples) if ref.triples else 0.0, hit / len(own) if own else 0.0, hit))
    return sorted(rows, key=lambda r: (r[1] >= REFERENCE_COVERAGE, r[3], r[1]), reverse=True)


def _name_words(ref: Reference) -> set[str]:
    return set(_WORD.findall((ref.name + " " + (ref.spdx or "") + " " + ref.scancode_key).lower()))


def _title_ok(tokens: list[str], ref: Reference) -> bool:
    allowed = _TITLE_WORDS | _name_words(ref)
    return 0 < len(tokens) <= 8 and all(t in allowed for t in tokens)


def _align(words: list[str], ref: Reference, depth: int):
    """Match ``words`` to ``ref``; return (parts, problem) where problem is None when it is that licence."""
    import difflib
    ref_words = _reference_words()[ref.scancode_key]
    ops = difflib.SequenceMatcher(None, ref_words, words, autojunk=False).get_opcodes()
    parts: list[str | None] = [ref.spdx]
    for index, (tag, i1, i2, j1, j2) in enumerate(ops):
        at_end = index in (0, len(ops) - 1)
        if tag == "equal":
            continue
        if (tag == "replace" and i2 - i1 <= MAX_SUBSTITUTION_REFERENCE and j2 - j1 <= MAX_SUBSTITUTION_WORDS
                and set(ref_words[i1:i2]) <= _HOLDER_WORDS and not set(words[j1:j2]) & _TERM_WORDS):
            continue  # a name in place of "the copyright holder" and the like
        if tag == "replace" and ref_words[i1:i2] == ["http"] and words[j1:j2] == ["https"]:
            continue
        in_tail = i1 >= len(ref_words) * (1 - MAX_TAIL_OMISSION)
        if tag == "delete" and " ".join(ref_words[i1:i2]) in KNOWN_OMISSIONS.get(ref.scancode_key, ()):
            continue
        if (tag == "replace" and in_tail and j2 - j1 <= MAX_SUBSTITUTION_WORDS
                and not set(words[j1:j2]) & _TERM_WORDS):
            continue  # a changed address or wording in the closing part, such as a moved web page
        if (tag == "delete" and not at_end and not in_tail
                and (i2 - i1 > MAX_MIDDLE_OMISSION or not set(ref_words[i1:i2]) <= _OMITTABLE)):
            return parts, f"words of {ref.scancode_key} are missing: {' '.join(ref_words[i1:i2][:30])}"
        if tag == "replace" and not at_end:
            return parts, (f"words of {ref.scancode_key} are changed: {' '.join(ref_words[i1:i2][:15])} -> "
                           f"{' '.join(words[j1:j2][:15])}")
        if tag in ("delete", "replace") and i1 == 0 and i2 > 0 and not set(ref_words[i1:i2]) <= (
                _TITLE_WORDS | _name_words(ref)):
            return parts, f"the start of {ref.scancode_key} is missing: {' '.join(ref_words[:min(i2, 30)])}"
        if tag in ("delete", "replace") and i2 == len(ref_words) and i1 < len(ref_words) * (1 - MAX_TAIL_OMISSION):
            return parts, f"the end of {ref.scancode_key} is missing from: {' '.join(ref_words[i1:i1 + 30])}"
        if tag == "delete":
            continue
        inserted = words[j1:j2]
        if j1 == 0 and _title_ok(inserted, ref):
            continue
        if j1 == 0 and len(inserted) <= MAX_PREAMBLE_WORDS and not set(inserted) & _TERM_WORDS:
            continue  # a short lead-in naming what the licence covers, such as "parse() is based on X's code"
        if len(inserted) <= 2 and all(t in _MARKERS for t in inserted):
            continue
        if len(inserted) <= 4 and all(t in _DATE_WORDS for t in inserted):
            continue  # a version date, such as "29 June 2007"
        if " ".join(inserted) in KNOWN_VARIANTS.get(ref.scancode_key, ()):
            continue
        if len(inserted) >= MIN_SECOND_LICENCE_WORDS and depth < 3:
            found = _identify_words(inserted, depth + 1)
            if found.rule.startswith("IDENTIFIED") or found.rule == "REFERENCE_HAS_NO_SPDX_ID":
                parts.extend(found.parts)
                continue
        return parts, " ".join(inserted[:30]) + (" ..." if len(inserted) > 30 else "")
    return parts, None


def _identify_words(words: list[str], depth: int = 0) -> Identification:
    own = _triples(words)
    if len(own) < 20:
        return Identification(None, None, 0.0, 0.0, "TEXT_TOO_SHORT_TO_IDENTIFY")
    ranked = _ranked(words)
    problem = None
    for ref, ref_cov, cand_cov, _hit in ranked[:2]:
        if ref_cov < REFERENCE_COVERAGE:
            break
        parts, this_problem = _align(words, ref, depth)
        problem = problem or this_problem
        if this_problem is None:
            unique = tuple(sorted(set(parts), key=lambda x: (x is None, x or "")))
            if None in unique:
                return Identification(None, ref.scancode_key, ref_cov, cand_cov, "REFERENCE_HAS_NO_SPDX_ID",
                                      unique)
            rule = ("IDENTIFIED_SEVERAL_LICENCES" if len(parts) > 1 else "IDENTIFIED_LICENCE_NOTICE"
                    if ref.scancode_key.endswith("-notice") else "IDENTIFIED_FULL_TEXT")
            return Identification(" AND ".join(unique), ref.scancode_key, ref_cov, cand_cov, rule, unique)
    ref, ref_cov, cand_cov, _hit = ranked[0]
    rule = "TEXT_HAS_TERMS_BEYOND_CLOSEST_LICENCE" if ref_cov >= REFERENCE_COVERAGE else "TEXT_NOT_A_KNOWN_LICENCE"
    return Identification(None, ref.scancode_key, ref_cov, cand_cov, rule, (), problem)


@lru_cache(maxsize=512)
def _identify_cached(text: str) -> Identification:
    return _identify_words(_words(text))


def identify(text: str) -> Identification:
    """The licence or licences this text is, or an unidentified result with the closest scores."""
    return _identify_cached(text)

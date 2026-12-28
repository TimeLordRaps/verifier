"""Licence compatibility rules, relative to the assessed repository's own licence.

Agent update (Claude, 2026-12-28), not yet read by Tyler.

Version 1 decides only for a repository whose own licence is Apache-2.0. For any
other outbound licence every result is UNKNOWN with rule ``OUTBOUND_NOT_COVERED``.

Two named policies, both stated in every report:

* ``asf-third-party-2026`` encodes the Apache Software Foundation's third-party
  licence policy (https://www.apache.org/legal/resolved.html, read 2026-12-28,
  page SHA-256 2d9c8fe34487e4ecb611744df1c6408f73dfafcf382f2382b6bd9769c4308878;
  site content Apache-2.0). Category A and its public-domain treatment are PASS,
  Category X is FAIL, and Category B is UNKNOWN because its conditions (a
  prominent label, binary-only inclusion) cannot be checked from a repository.
  The ASF places CC-BY content in the binary-only condition.
* ``apache-compatible-1`` (the default) is this project's own reading: the same
  as the ASF policy, except that CC-BY-3.0, CC-BY-4.0 and ODC-By-1.0 are PASS
  with an attribution obligation, because those licences grant commercial use and
  adaptation on condition of attribution. This is a stated choice of this
  project, not the ASF's position.

A licence that is in neither list, a missing licence, an unread or unidentified
text, and any ``WITH`` exception are UNKNOWN. Nothing is compatible by default.
This is not legal advice.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

DEFAULT_POLICY = "apache-compatible-1"
POLICIES = ("apache-compatible-1", "asf-third-party-2026")

CATEGORY_A = frozenset({
    "Apache-2.0", "Apache-1.1", "MIT", "MIT-0", "BSD-2-Clause", "BSD-3-Clause", "0BSD", "ISC", "Zlib",
    "BSL-1.0", "Python-2.0", "PSF-2.0", "Unicode-DFS-2016", "BlueOak-1.0.0", "HPND", "UPL-1.0",
    "WTFPL", "MS-PL", "ZPL-2.0", "ZPL-2.1", "PostgreSQL", "NCSA", "X11", "ICU", "AFL-3.0",
})
PUBLIC_DOMAIN = frozenset({"CC0-1.0", "CC-PDM-1.0", "Unlicense", "PDDL-1.0"})
CATEGORY_B = frozenset({
    "CDDL-1.0", "CDDL-1.1", "CPL-1.0", "EPL-1.0", "EPL-2.0", "IPL-1.0", "MPL-1.0", "MPL-1.1", "MPL-2.0",
    "SPL-1.0", "OSL-3.0", "OFL-1.1", "Ruby", "CC-BY-2.5", "CC-BY-3.0", "CC-BY-4.0",
    "CC-BY-SA-2.5", "CC-BY-SA-3.0", "CC-BY-SA-4.0",
})
CATEGORY_X = frozenset({
    "GPL-1.0-only", "GPL-1.0-or-later", "GPL-2.0-only", "GPL-2.0-or-later", "GPL-3.0-only",
    "GPL-3.0-or-later", "AGPL-3.0-only", "AGPL-3.0-or-later", "LGPL-2.0-only", "LGPL-2.0-or-later",
    "LGPL-2.1-only", "LGPL-2.1-or-later", "LGPL-3.0-only", "LGPL-3.0-or-later", "BSD-4-Clause",
    "SSPL-1.0", "BUSL-1.1", "QPL-1.0", "Sleepycat", "JSON", "APSL-2.0", "CPOL-1.02",
    "CC-BY-NC-1.0", "CC-BY-NC-2.0", "CC-BY-NC-2.5", "CC-BY-NC-3.0", "CC-BY-NC-4.0",
    "CC-BY-NC-SA-2.0", "CC-BY-NC-SA-2.5", "CC-BY-NC-SA-3.0", "CC-BY-NC-SA-4.0",
    "CC-BY-NC-ND-2.0", "CC-BY-NC-ND-2.5", "CC-BY-NC-ND-3.0", "CC-BY-NC-ND-4.0",
    # No-derivatives licences prevent modification; the ASF lists licences that
    # prevent modification as not includable in source form.
    "CC-BY-ND-2.0", "CC-BY-ND-2.5", "CC-BY-ND-3.0", "CC-BY-ND-4.0",
})
ATTRIBUTION_OPEN = frozenset({"CC-BY-3.0", "CC-BY-4.0", "ODC-By-1.0"})
_ALIASES = {"GPL-2.0": "GPL-2.0-only", "GPL-3.0": "GPL-3.0-only", "LGPL-2.1": "LGPL-2.1-only",
            "LGPL-3.0": "LGPL-3.0-only", "AGPL-3.0": "AGPL-3.0-only", "GPL-2.0+": "GPL-2.0-or-later",
            "GPL-3.0+": "GPL-3.0-or-later", "LGPL-2.1+": "LGPL-2.1-or-later"}


@dataclass(frozen=True)
class Decision:
    status: str          # PASS, FAIL or UNKNOWN
    rule: str
    obligations: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {"status": self.status, "rule": self.rule, "obligations": list(self.obligations)}


def normalise(identifier: str) -> str:
    return _ALIASES.get(identifier.strip(), identifier.strip())


SUPPORTED_OUTBOUND = ("Apache-2.0",)


def decide_one(spdx: str | None, outbound: str | None, policy: str = DEFAULT_POLICY) -> Decision:
    if policy not in POLICIES:
        raise ValueError(f"unknown policy {policy!r}; use one of {', '.join(POLICIES)}")
    if outbound not in SUPPORTED_OUTBOUND:
        return Decision("UNKNOWN", "OUTBOUND_NOT_COVERED")
    if not spdx:
        return Decision("UNKNOWN", "LICENCE_NOT_ESTABLISHED")
    lic = normalise(spdx)
    if lic in CATEGORY_A:
        return Decision("PASS", f"{policy}:ASF-CATEGORY-A", ("keep the licence text and any notice",))
    if lic in PUBLIC_DOMAIN:
        return Decision("PASS", f"{policy}:ASF-PUBLIC-DOMAIN", ("give attribution",))
    if lic in CATEGORY_X:
        return Decision("FAIL", f"{policy}:ASF-CATEGORY-X")
    if policy == "apache-compatible-1" and lic in ATTRIBUTION_OPEN:
        return Decision("PASS", "apache-compatible-1:ATTRIBUTION-ONLY",
                        ("give attribution as the licence requires", "keep the licence notice"))
    if lic in CATEGORY_B:
        return Decision("UNKNOWN", f"{policy}:ASF-CATEGORY-B-CONDITIONS-NOT-CHECKABLE",
                        ("label prominently", "include in binary form only (ASF policy)"))
    return Decision("UNKNOWN", f"{policy}:LICENCE_NOT_IN_POLICY")


_TOKEN = re.compile(r"\(|\)|[A-Za-z0-9.+\-:]+")


def parse_expression(expression: str):
    """SPDX expression to a nested tuple ('AND'|'OR', [...]) or a str; raises ValueError."""
    tokens = _TOKEN.findall(expression)
    if " ".join(tokens).replace(" ", "") != re.sub(r"\s+", "", expression):
        raise ValueError("unparseable licence expression")
    pos = 0

    def primary():
        nonlocal pos
        if pos >= len(tokens):
            raise ValueError("unparseable licence expression")
        tok = tokens[pos]
        if tok == "(":
            pos += 1
            node = disjunction()
            if pos >= len(tokens) or tokens[pos] != ")":
                raise ValueError("unbalanced parentheses")
            pos += 1
            return node
        if tok.upper() in {"AND", "OR", "WITH", ")"}:
            raise ValueError("unparseable licence expression")
        pos += 1
        if pos < len(tokens) and tokens[pos].upper() == "WITH":
            pos += 2
            return ("WITH", [tok, tokens[pos - 1]])
        return tok

    def conjunction():
        nonlocal pos
        parts = [primary()]
        while pos < len(tokens) and tokens[pos].upper() == "AND":
            pos += 1
            parts.append(primary())
        return parts[0] if len(parts) == 1 else ("AND", parts)

    def disjunction():
        nonlocal pos
        parts = [conjunction()]
        while pos < len(tokens) and tokens[pos].upper() == "OR":
            pos += 1
            parts.append(conjunction())
        return parts[0] if len(parts) == 1 else ("OR", parts)

    node = disjunction()
    if pos != len(tokens):
        raise ValueError("unparseable licence expression")
    return node


_RANK = {"PASS": 2, "UNKNOWN": 1, "FAIL": 0}


def decide_expression(expression: str | None, outbound: str | None, policy: str = DEFAULT_POLICY) -> Decision:
    """AND takes the worst part, OR the best choice; an unparseable expression is UNKNOWN."""
    if not expression:
        return decide_one(None, outbound, policy)
    try:
        node = parse_expression(expression)
    except ValueError:
        return Decision("UNKNOWN", "LICENCE_EXPRESSION_UNPARSEABLE")

    def walk(n) -> Decision:
        if isinstance(n, str):
            return decide_one(n, outbound, policy)
        op, parts = n
        if op == "WITH":
            return Decision("UNKNOWN", "LICENCE_EXCEPTION_NOT_IN_POLICY")
        decided = [walk(p) for p in parts]
        pick = (min if op == "AND" else max)(decided, key=lambda d: _RANK[d.status])
        obligations = tuple(dict.fromkeys(o for d in decided for o in d.obligations)) if op == "AND" \
            else pick.obligations
        return Decision(pick.status, f"{op}:" + "+".join(d.rule for d in decided), obligations)

    return walk(node)

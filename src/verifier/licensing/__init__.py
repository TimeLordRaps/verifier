"""Licence compatibility check for a repository and its dependencies (``vstd licensing``).

Agent update (Claude, 2026-12-28), not yet read by Tyler.

One shared check: the command and the DATA origin-rights obligation (DATA-3.5)
call :func:`decide_material` for each source, so they cannot drift apart.

Every result is PASS, FAIL or UNKNOWN, relative to the repository's own licence,
with its evidence: what was assessed, where its licence was read, the SHA-256 of
that text, how the text was identified and the rule that decided. A licence that
is missing, unread, unidentified or only claimed by registry metadata is UNKNOWN,
never compatible. An override names who made it and why, and the original
result stays in the report. This is not legal advice.
"""
from __future__ import annotations

import datetime as _dt
import json
import re
from pathlib import Path

from verifier.licensing import fetch, identify, policy, sources

SCHEMA = "verifier-licensing-report-1"
LIMITS = (
    "Not legal advice: an automated reading of licence texts against a stated policy.",
    "Version 1 decides only for a repository whose own licence is Apache-2.0; other outbound licences are UNKNOWN.",
    "Dependencies are read from uv.lock, poetry.lock, requirements files with == pins and package-lock.json "
    "(versions 2 and 3). Other ecosystems and unpinned declarations are UNKNOWN.",
    "Copied code or prose with no licence file, SPDX line or statement in a document is not detected by the "
    "licence part. Numbers are covered separately: every number the check can read needs a declared origin "
    "(Tyler's rule, no exemptions), so an unsourced number is UNKNOWN whether or not it was copied.",
    "A declared origin is a claim. The check confirms that a quote or a local copy of the source contains "
    "the values and that the declaration still matches them; it cannot prove that a quote is genuine or that "
    "an author's statement is true.",
    "Numbers inside binary files, and in files the check cannot tokenise, are not read; such files are listed "
    "as uncovered, and the number result cannot PASS while any remain.",
    "Phrases in the repository's documents (licence UNKNOWN, not cleared, non-commercial, no derivatives, "
    "cited as facts) are reported as leads for a person to review; they are not read as permission.",
    "Files outside the tracked source (ignored, untracked, downloaded at run time) are not read.",
    "A licence text is identified only when it matches one bundled reference text almost word for word; "
    "any added terms leave it unidentified (UNKNOWN).",
)
_CLASSIFIERS = {
    "License :: OSI Approved :: MIT License": "MIT",
    "License :: OSI Approved :: Apache Software License": "Apache-2.0",
    "License :: OSI Approved :: BSD License": None,  # names no clause count
    "License :: OSI Approved :: ISC License (ISCL)": "ISC",
    "License :: OSI Approved :: Mozilla Public License 2.0 (MPL 2.0)": "MPL-2.0",
    "License :: OSI Approved :: Python Software Foundation License": "PSF-2.0",
    "License :: OSI Approved :: GNU General Public License v3 (GPLv3)": "GPL-3.0-only",
    "License :: OSI Approved :: GNU General Public License v2 (GPLv2)": "GPL-2.0-only",
    "License :: OSI Approved :: GNU Lesser General Public License v3 (LGPLv3)": "LGPL-3.0-only",
    "License :: OSI Approved :: The Unlicense (Unlicense)": "Unlicense",
    "License :: CC0 1.0 Universal (CC0 1.0) Public Domain Dedication": "CC0-1.0",
}


def _status(results: list[dict]) -> str:
    statuses = {r["status"] for r in results}
    return "FAIL" if "FAIL" in statuses else "UNKNOWN" if "UNKNOWN" in statuses or not results else "PASS"


def decide_material(text: bytes | str | None, *, outbound: str | None, policy_name: str,
                    declared: str | None = None) -> dict:
    """The shared decision for one source: its licence text (preferred) or a declared SPDX expression."""
    evidence: dict = {"declared": declared}
    if text is not None:
        raw = text.encode("utf-8") if isinstance(text, str) else text
        evidence["text_sha256"] = identify.text_digest(raw)
        try:
            found = identify.identify(raw.decode("utf-8"))
        except UnicodeDecodeError:
            return {"status": "UNKNOWN", "rule": "LICENCE_TEXT_NOT_UTF8", "evidence": evidence}
        evidence["identification"] = found.to_dict()
        if found.spdx is None:
            return {"status": "UNKNOWN", "rule": found.rule, "evidence": evidence}
        decision = policy.decide_expression(found.spdx, outbound, policy_name)
        if declared and policy.normalise(declared) != found.spdx:
            evidence["disagreement"] = f"declared {declared!r} but the text is {found.spdx}"
        return {"status": decision.status, "rule": decision.rule, "licence": found.spdx,
                "obligations": list(decision.obligations), "evidence": evidence}
    if declared:
        decision = policy.decide_expression(declared, outbound, policy_name)
        return {"status": decision.status, "rule": decision.rule, "licence": declared,
                "obligations": list(decision.obligations), "evidence": evidence}
    return {"status": "UNKNOWN", "rule": "LICENCE_NOT_ESTABLISHED", "evidence": evidence}


def _registry_spdx(claim: dict) -> str | None:
    if claim.get("license_expression"):
        return claim["license_expression"]
    mapped = {_CLASSIFIERS.get(c) for c in claim.get("classifiers", [])} - {None}
    if len(mapped) == 1:
        return next(iter(mapped))
    lic = (claim.get("license") or "").strip()
    return lic if lic and "\n" not in lic and len(lic) < 40 else None


def _package_result(kind: str, name: str, version: str | None, art: fetch.Artifact | None, error: str | None,
                    *, outbound: str | None, policy_name: str, declared_in: str) -> dict:
    base = {"subject": f"{kind}:{name}@{version}", "relation": "dependency", "declared_in": declared_in}
    if art is None:
        return {**base, "status": "UNKNOWN", "rule": "LICENCE_TEXT_NOT_READ", "evidence": {"error": error}}
    claim = _registry_spdx(art.registry_claim) if kind == "pypi" else art.registry_claim.get("license")
    attribution = {k: identify.text_digest(v) for k, v in art.licence_texts.items()
                   if _ATTRIBUTION_FILE.match(k.rsplit("/", 1)[-1])}
    texts = {k: v for k, v in art.licence_texts.items() if k not in attribution}
    evidence = {"artifact": art.filename, "artifact_url": art.url, "artifact_sha256": art.sha256,
                "registry_claim": art.registry_claim, "attribution_files": attribution}
    if not texts:
        decided = policy.decide_expression(claim, outbound, policy_name) if claim else None
        return {**base, "status": "UNKNOWN", "rule": "REGISTRY_CLAIM_ONLY" if claim else "NO_LICENCE_FILE_IN_ARTIFACT",
                "evidence": {**evidence, "claim_would_decide": decided.to_dict() if decided else None}}
    parts = []
    for member, raw in sorted(texts.items()):
        parts.append({"file": member, **decide_material(raw, outbound=outbound, policy_name=policy_name)})
    pointer = _dual_pointer(texts, parts)
    if pointer is not None:
        member, alternatives = pointer
        expression = " OR ".join(f"({p['licence']})" if " " in p["licence"] else p["licence"] for p in alternatives)
        decided = policy.decide_expression(expression, outbound, policy_name)
        for part in parts:
            if part["file"] == member:
                part.update(status=decided.status, rule="DUAL_LICENCE_POINTER", licence=expression,
                            obligations=list(decided.obligations))
        parts = [p for p in parts if p not in alternatives or p["file"] == member]
    licences = sorted({p.get("licence") for p in parts if p.get("licence")})
    status = _status(parts)
    rule = "ALL_LICENCE_FILES:" + ",".join(p["rule"] for p in parts)
    if status == "FAIL" and any(p["status"] == "UNKNOWN" for p in parts):
        # An incompatible licence text ships beside a file this check could not read, which may
        # say what that licence covers. Not established as incompatible, nor as compatible.
        status, rule = "UNKNOWN", "INCOMPATIBLE_TEXT_SHIPPED_SCOPE_UNKNOWN:" + rule
    result = {**base, "status": status, "rule": rule,
              "licence": " AND ".join(licences) or None, "parts": parts, "evidence": evidence}
    if claim and licences:
        try:
            claimed = policy.parse_expression(claim)
            claimed_ids = {policy.normalise(x) for x in _flatten(claimed)}
        except ValueError:
            claimed_ids = {claim}
        if claimed_ids != set(licences) and not set(licences) <= claimed_ids:
            result["disagreement"] = f"registry says {claim!r}; the shipped licence text is {' AND '.join(licences)}"
    return result


_ATTRIBUTION_FILE = re.compile(r"^(?:authors|contributors|credits|notice|thanks)(?:[-_.][\w.-]*)?$", re.IGNORECASE)
_POINTER = re.compile(r"under the terms of either of the licen[cs]es found in ([\w.-]+) or ([\w.-]+)", re.IGNORECASE)


def _dual_pointer(texts: dict[str, bytes], parts: list[dict]):
    """A short file that says the package is under either of two named licence files, both identified."""
    for member, raw in texts.items():
        words = raw.decode("utf-8", "replace")
        m = _POINTER.search(" ".join(words.replace("*", "").split()))
        if not m or len(words.split()) > 80:
            continue
        folder = member.rsplit("/", 1)[0] + "/" if "/" in member else ""
        wanted = {folder + m.group(1).rstrip("."), folder + m.group(2).rstrip(".")}
        alternatives = [p for p in parts if p["file"] in wanted and p.get("licence")
                        and p["rule"] != "DUAL_LICENCE_POINTER" and p["evidence"].get("identification")]
        if len(alternatives) == 2:
            return member, alternatives
    return None


def _flatten(node):
    if isinstance(node, str):
        yield node
    else:
        for part in node[1]:
            yield from _flatten(part)


def assess(root: str | Path, *, offline: bool = False, policy_name: str = policy.DEFAULT_POLICY,
           overrides: list[dict] | None = None, include_dev: bool = True, numbers: bool = True,
           mechanical_origins: bool = False, numbers_detail: bool = False, store=None,
           files: list[str] | None = None) -> dict:
    """``store``: a ``verifier.licensing.store.Store``. With it, packages read once are kept, and an
    offline run reads them from the store (checked by digest) instead of leaving them UNKNOWN."""
    root = Path(root).resolve(strict=True)
    found, how = sources.scan(root, files)
    results: list[dict] = []
    root_files = [f for f in found.licence_files if "/" not in f and not f.lower().startswith("notice")]
    outbound, outbound_evidence = None, []
    for rel in root_files:
        try:
            raw = (root / rel).read_bytes()
        except OSError as exc:
            outbound_evidence.append({"file": rel, "status": "UNKNOWN", "rule": "LICENCE_FILE_NOT_READ",
                                      "error": f"{type(exc).__name__}: {exc}"})
            results.append({"subject": f"file:{rel}", "relation": "licence file in repository",
                            "status": "UNKNOWN", "rule": "LICENCE_FILE_NOT_READ",
                            "evidence": {"error": f"{type(exc).__name__}: {exc}"}})
            continue
        decided = identify.identify(raw.decode("utf-8", "replace"))
        outbound_evidence.append({"file": rel, "text_sha256": identify.text_digest(raw), **decided.to_dict()})
    ids = {e["spdx"] for e in outbound_evidence if e.get("spdx")}
    if len(ids) == 1:
        outbound = next(iter(ids))
    for rel in found.licence_files:
        if rel in root_files:
            continue
        try:
            raw = (root / rel).read_bytes()
        except OSError as exc:
            results.append({"subject": f"file:{rel}", "relation": "licence file in repository",
                            "status": "UNKNOWN", "rule": "LICENCE_FILE_NOT_READ",
                            "evidence": {"error": f"{type(exc).__name__}: {exc}"}})
            continue
        if Path(rel).name.lower().startswith("notice"):
            results.append({"subject": f"file:{rel}", "relation": "notice in repository", "status": "PASS",
                            "rule": "NOTICE_RECORDED", "evidence": {
                                "text_sha256": identify.text_digest(raw)},
                            "obligations": ["keep this notice with the material it covers"]})
            continue
        results.append({"subject": f"file:{rel}", "relation": "licence file in repository",
                        **decide_material(raw, outbound=outbound, policy_name=policy_name)})
    for line in found.spdx_lines:
        decided = policy.decide_expression(line["expression"], outbound, policy_name)
        results.append({"subject": f"file:{line['path']}", "relation": "SPDX line in repository",
                        "status": decided.status, "rule": decided.rule, "licence": line["expression"],
                        "obligations": list(decided.obligations),
                        "evidence": {"line": line["line"], "declared": line["expression"]}})
    for lead in found.leads:
        results.append({"subject": f"file:{lead['path']}:{lead['line']}", "relation": "statement in a document",
                        "status": "UNKNOWN", "rule": "DOCUMENT_SAYS_LICENCE_NOT_CLEARED_OR_RESTRICTED",
                        "evidence": {"phrase": lead["phrase"], "text": lead["text"]}})
    for row in found.unresolved:
        results.append({"subject": f"{row['ecosystem']}:{row['declared']}", "relation": "dependency",
                        "declared_in": row["declared_in"], "status": "UNKNOWN", "rule": "DEPENDENCY_NOT_RESOLVED",
                        "evidence": {"reason": row["reason"]}})
    for pkg in found.python:
        art, error = None, "offline: not downloaded"
        if not offline or store is not None:
            try:
                art, error = fetch.pypi_artifact(pkg["name"], pkg["version"], pkg["lock_hashes"],
                                                 store=store, offline=offline), None
            except (fetch.FetchError, ValueError, KeyError, OSError) as exc:
                art, error = None, str(exc)
        results.append(_package_result("pypi", pkg["name"], pkg["version"], art, error, outbound=outbound,
                                       policy_name=policy_name, declared_in=pkg["declared_in"]))
    for pkg in found.npm:
        if pkg["dev"] and not include_dev:
            continue
        art, error = None, "offline: not downloaded"
        if not offline or store is not None:
            try:
                art, error = fetch.npm_artifact(pkg["name"], pkg["version"], pkg["resolved"], pkg["integrity"],
                                                store=store, offline=offline), None
            except (fetch.FetchError, ValueError, KeyError, OSError) as exc:
                art, error = None, str(exc)
        results.append(_package_result("npm", pkg["name"], pkg["version"], art, error, outbound=outbound,
                                       policy_name=policy_name, declared_in=pkg["declared_in"]))
    applied = []
    for override in overrides or []:
        if not (isinstance(override, dict) and override.get("subject") and override.get("decided_by")
                and override.get("reason") and override.get("status") in {"PASS", "FAIL", "UNKNOWN"}):
            raise ValueError("an override needs subject, status, decided_by and reason")
        hits = [r for r in results if r["subject"] == override["subject"]]
        for r in hits:
            r["override"] = {"status": override["status"], "decided_by": override["decided_by"],
                             "reason": override["reason"], "original_status": r["status"]}
            r["status"] = override["status"]
        applied.append({**override, "matched": len(hits)})
    if outbound is None:
        results.insert(0, {"subject": "repository licence", "relation": "outbound", "status": "UNKNOWN",
                           "rule": "REPOSITORY_LICENCE_NOT_ESTABLISHED", "evidence": {"files": outbound_evidence}})
    else:
        supported = outbound in policy.SUPPORTED_OUTBOUND
        results.insert(0, {"subject": "repository licence", "relation": "outbound", "licence": outbound,
                           "status": "PASS" if supported else "UNKNOWN",
                           "rule": "REPOSITORY_LICENCE_IDENTIFIED" if supported else "OUTBOUND_NOT_COVERED",
                           "evidence": {"files": outbound_evidence}})
    dependency_status = _status(results)
    number_report = None
    if numbers:
        from verifier.licensing import numbers as _numbers
        if files is None:
            files, _how = sources.tracked_files(root)
        number_report = _numbers.assess_numbers(root, files, outbound=outbound, policy_name=policy_name,
                                                mechanical=mechanical_origins, detail=numbers_detail,
                                                store=store)
    statuses = {dependency_status, number_report["status"] if number_report else "UNKNOWN"}
    overall = "FAIL" if "FAIL" in statuses else "UNKNOWN" if "UNKNOWN" in statuses else "PASS"
    return {
        "schema_version": SCHEMA,
        "status": overall,
        "licences_status": dependency_status,
        "numbers_status": number_report["status"] if number_report else "NOT_RUN",
        "numbers": number_report,
        "repository": {"outbound_licence": outbound, "licence_files": outbound_evidence, "file_listing": how},
        "policy": policy_name,
        "counts": {s: sum(r["status"] == s for r in results) for s in ("PASS", "FAIL", "UNKNOWN")},
        "results": results,
        "not_read": found.not_read,
        "overrides": applied,
        "reference_texts": identify.dataset_provenance() | {"count": len(identify.references())},
        "offline": offline,
        "assessed_at": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
        "limits": list(LIMITS),
    }


def render(report: dict) -> str:
    repo = report["repository"]
    lines = [f"vstd licensing: {report['status']}  (policy {report['policy']}; repository licence "
             f"{repo['outbound_licence'] or 'not established'})",
             f"Licences: {report['licences_status']}  PASS {report['counts']['PASS']}  FAIL {report['counts']['FAIL']}  "
             f"UNKNOWN {report['counts']['UNKNOWN']}"]
    nums = report.get("numbers")
    if nums:
        c = nums["counts"]
        lines.append(f"Numbers: {nums['status']}  {c['total']} numbers; checked {c['checked']}, quoted {c['quoted']}, "
                     f"declared {c['declared']}, recorded by syntax rule {c['mechanical']}, unsourced {c['unsourced']}, "
                     f"declaration open {c['declaration_open']}, licence FAIL {c['licence_fail']}; "
                     f"{c['uncovered_files']} file(s) not readable for numbers")
    lines.append("")
    if repo["outbound_licence"] is None:
        for f in repo["licence_files"]:
            lines.append(f"  {f['file']}: {f['rule']}" + (f" ({f['added_words']})" if f.get("added_words") else ""))
        lines.append("")
    leads: dict[str, list[dict]] = {}
    for status in ("FAIL", "UNKNOWN"):
        for r in report["results"]:
            if r["status"] != status:
                continue
            if r["rule"] == "DOCUMENT_SAYS_LICENCE_NOT_CLEARED_OR_RESTRICTED" and not r.get("override"):
                leads.setdefault(r["subject"].rsplit(":", 1)[0], []).append(r)
                continue
            extra = f" [override by {r['override']['decided_by']}]" if r.get("override") else ""
            why = r.get("disagreement") or ""
            for part in r.get("parts", []):
                added = (part.get("evidence", {}).get("identification") or {}).get("added_words")
                if part["status"] != "PASS" and added and not why:
                    why = f"{part['file'].rsplit('/', 1)[-1]}: {added}"
            lines.append(f"{status:7} {r['subject']}  {r['rule'][:70]}{extra}" + (f"\n          {why[:160]}" if why else ""))
    for path, rows in sorted(leads.items()):
        phrases = sorted({r["evidence"]["phrase"] for r in rows})
        lines.append(f"UNKNOWN {path}  {len(rows)} lead(s) for a person to read: " + ", ".join(phrases)[:120])
    if nums:
        for d in nums["declarations"]:
            if d["status"] != "PASS":
                lines.append(f"{d['status']:7} numbers declaration {d.get('id')}  {d['rule']}")
        lines.append("Unsourced numbers by where they sit (by path, a heuristic): " + ", ".join(
            f"{k} {v['unsourced']}" for k, v in sorted(nums["by_place"].items(), key=lambda kv: -kv[1]["unsourced"])))
        worst = [(f["path"], f) for f in nums["files"] if f["unsourced"]][:15]
        if worst:
            lines.append("Most unsourced numbers:")
            lines += [f"  {f['unsourced']:7}  {path}" for path, f in worst]
        for u in nums["uncovered"][:10]:
            lines.append(f"UNKNOWN numbers not read: {u['path']}  ({u['reason']})")
        if len(nums["uncovered"]) > 10:
            lines.append(f"UNKNOWN numbers not read in {len(nums['uncovered']) - 10} more file(s); see --json")
    not_read = report.get("not_read") or []
    for entry in not_read[:10]:
        lines.append(f"UNKNOWN not read: {entry['path']}  ({entry['reason']})")
    if len(not_read) > 10:
        lines.append(f"UNKNOWN not read in {len(not_read) - 10} more file(s); see --json")
    lines += ["", "Limits:"] + [f"- {x}" for x in report["limits"]]
    return "\n".join(lines) + "\n"


def main(argv: list[str]) -> int:
    import argparse
    parser = argparse.ArgumentParser(prog="vstd licensing",
                                     description="Check a repository's licences and its dependencies' licences.")
    parser.add_argument("path", nargs="?", default=".")
    parser.add_argument("--offline", action="store_true",
                        help="do not download packages: read them from the local store, and leave those not in it "
                             "UNKNOWN")
    parser.add_argument("--store", help="local store folder (default: $VSTD_LICENSING_STORE, else "
                                        "~/.cache/vstd/licensing)")
    parser.add_argument("--no-store", action="store_true",
                        help="keep nothing locally and read nothing from the store")
    parser.add_argument("--policy", choices=policy.POLICIES, default=policy.DEFAULT_POLICY)
    parser.add_argument("--overrides", help="JSON list of {subject, status, decided_by, reason}")
    parser.add_argument("--json", action="store_true", help="print the full JSON report")
    parser.add_argument("--no-numbers", action="store_true", help="skip the number provenance check")
    parser.add_argument("--mechanical-origins", action="store_true",
                        help="record the origin of 0 and 1 in code, and small integers in an index or range, from "
                             "syntax (off by default; such numbers are still listed and counted)")
    parser.add_argument("--numbers-detail", action="store_true", help="list every unsourced number in --json")
    parser.add_argument("--max-archive-mib", type=int, default=fetch.MAX_ARCHIVE // (1024 * 1024),
                        help="largest package archive to download and read (default %(default)s)")
    args = parser.parse_args(argv)
    overrides = json.loads(Path(args.overrides).read_text(encoding="utf-8")) if args.overrides else None
    fetch.MAX_ARCHIVE = args.max_archive_mib * 1024 * 1024
    from verifier.licensing.store import Store
    kept = None if args.no_store else Store(args.store)
    report = assess(args.path, offline=args.offline, policy_name=args.policy, overrides=overrides,
                    numbers=not args.no_numbers, mechanical_origins=args.mechanical_origins,
                    numbers_detail=args.numbers_detail, store=kept)
    print(json.dumps(report, indent=1, sort_keys=True) if args.json else render(report), end="" if not args.json else "\n")
    return {"PASS": 0, "FAIL": 1, "UNKNOWN": 2}[report["status"]]

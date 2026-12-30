"""Tests for vstd licensing (agent update, Claude, 2026-12-28, not yet read by Tyler)."""
from __future__ import annotations

import hashlib
import io
import json
import zipfile
from pathlib import Path

import pytest

from verifier import licensing
from verifier.licensing import fetch, identify, policy, reference_texts, sources

REFS = {row["scancode_key"]: row["text"] for row in json.loads(reference_texts.JSON_TEXT)["licences"]}
MIT = "MIT License\n\nCopyright (c) 2026 Example Person\n\n" + REFS["mit"]
APACHE = REFS["apache-2.0"]
GPL3 = REFS["gpl-3.0"]
NC = REFS["cc-by-nc-4.0"]


def test_identifies_exact_texts():
    assert identify.identify(MIT).spdx == "MIT"
    assert identify.identify(APACHE).spdx == "Apache-2.0"
    assert identify.identify(GPL3).spdx == "GPL-3.0-only"


def test_added_terms_leave_a_text_unidentified():
    restricted = MIT + "\n\n" + ("The Software may be used for non-commercial research purposes only and may "
                                 "not be sold, rented or used to provide paid services of any kind. ") * 3
    found = identify.identify(restricted)
    assert found.spdx is None and found.rule == "TEXT_HAS_TERMS_BEYOND_CLOSEST_LICENCE"


def test_short_or_unknown_text_is_not_identified():
    assert identify.identify("All rights reserved.").rule == "TEXT_TOO_SHORT_TO_IDENTIFY"
    assert identify.identify(" ".join(f"word{i}" for i in range(400))).spdx is None


def test_bundled_reference_texts_are_checked_against_their_digest(monkeypatch):
    # Agent update (Claude, 2026-12-28), not yet read by Tyler.
    assert identify.text_digest(reference_texts.JSON_TEXT) == reference_texts.JSON_SHA256
    assert identify.dataset_provenance()["file_digest"] == reference_texts.JSON_SHA256
    monkeypatch.setattr(reference_texts, "JSON_TEXT", reference_texts.JSON_TEXT.replace("Permissive", "Permisive", 1))
    with pytest.raises(ValueError):
        identify.dataset_provenance()


def test_policy_decisions_relative_to_apache():
    assert policy.decide_one("MIT", "Apache-2.0").status == "PASS"
    assert policy.decide_one("GPL-3.0-only", "Apache-2.0").status == "FAIL"
    assert policy.decide_one("CC-BY-NC-ND-4.0", "Apache-2.0").status == "FAIL"
    assert policy.decide_one("MPL-2.0", "Apache-2.0").status == "UNKNOWN"
    assert policy.decide_one("CC-BY-4.0", "Apache-2.0").status == "PASS"
    assert policy.decide_one("CC-BY-4.0", "Apache-2.0", "asf-third-party-2026").status == "UNKNOWN"
    assert policy.decide_one("Some-Licence", "Apache-2.0").status == "UNKNOWN"
    assert policy.decide_one(None, "Apache-2.0").status == "UNKNOWN"
    assert policy.decide_one("MIT", "GPL-3.0-only").rule == "OUTBOUND_NOT_COVERED"


def test_expressions():
    assert policy.decide_expression("MIT OR GPL-3.0-only", "Apache-2.0").status == "PASS"
    assert policy.decide_expression("MIT AND GPL-3.0-only", "Apache-2.0").status == "FAIL"
    assert policy.decide_expression("(MIT AND MPL-2.0) OR BSD-3-Clause", "Apache-2.0").status == "PASS"
    assert policy.decide_expression("GPL-2.0-only WITH Classpath-exception-2.0", "Apache-2.0").status == "UNKNOWN"
    assert policy.decide_expression("MIT AND (", "Apache-2.0").rule == "LICENCE_EXPRESSION_UNPARSEABLE"


def _repo(tmp_path: Path) -> Path:
    (tmp_path / "LICENSE").write_text(APACHE, encoding="utf-8")
    (tmp_path / "vendor" / "lib").mkdir(parents=True)
    (tmp_path / "vendor" / "lib" / "LICENSE").write_text(GPL3, encoding="utf-8")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.py").write_text("# SPDX-License-Identifier: MIT\nX = 1\n", encoding="utf-8")
    # The planted case: an uncleared value with a convincing excuse.
    (tmp_path / "THIRD_PARTY.md").write_text(
        "| Slovenia coefficients | src/parental.py | read from an author copy; licence UNKNOWN | "
        "coefficients cited as facts |\n", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("demo-pkg==1.0\nloose-pkg>=2\n", encoding="utf-8")
    return tmp_path


def test_offline_repository_assessment(tmp_path):
    report = licensing.assess(_repo(tmp_path), offline=True)
    by = {}
    for r in report["results"]:
        by.setdefault(r["subject"], []).append(r)
    assert report["repository"]["outbound_licence"] == "Apache-2.0"
    assert by["file:vendor/lib/LICENSE"][0]["status"] == "FAIL"
    assert by["file:src/a.py"][0]["status"] == "PASS"
    lead = by["file:THIRD_PARTY.md:1"][0]
    assert lead["status"] == "UNKNOWN" and lead["rule"] == "DOCUMENT_SAYS_LICENCE_NOT_CLEARED_OR_RESTRICTED"
    assert by["pypi:demo-pkg@1.0"][0]["status"] == "UNKNOWN"          # offline: never assumed compatible
    assert by["pypi:loose-pkg>=2"][0]["rule"] == "DEPENDENCY_NOT_RESOLVED"
    assert report["status"] == "FAIL"
    assert any("every number" in limit for limit in report["limits"])


def test_missing_repository_licence_is_unknown(tmp_path):
    (tmp_path / "a.txt").write_text("hello\n", encoding="utf-8")
    report = licensing.assess(tmp_path, offline=True)
    assert report["repository"]["outbound_licence"] is None and report["status"] == "UNKNOWN"


def test_override_names_its_author_and_keeps_the_original(tmp_path):
    repo = _repo(tmp_path)
    report = licensing.assess(repo, offline=True, overrides=[{
        "subject": "file:vendor/lib/LICENSE", "status": "PASS", "decided_by": "A Reviewer",
        "reason": "not shipped"}])
    row = next(r for r in report["results"] if r["subject"] == "file:vendor/lib/LICENSE")
    assert row["status"] == "PASS" and row["override"]["original_status"] == "FAIL"
    assert row["override"]["decided_by"] == "A Reviewer"
    with pytest.raises(ValueError):
        licensing.assess(repo, offline=True, overrides=[{"subject": "x", "status": "PASS"}])


def _wheel(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, text in files.items():
            z.writestr(name, text)
    return buf.getvalue()


def _fake_pypi(monkeypatch, wheel: bytes, *, digest: str | None = None, claim: str | None = "MIT"):
    record = {"info": {"license_expression": claim, "license": None, "classifiers": []},
              "urls": [{"packagetype": "bdist_wheel", "filename": "demo_pkg-1.0-py3-none-any.whl",
                        "url": "https://files.example/demo.whl", "size": len(wheel),
                        "digests": {"sha256": digest or hashlib.sha256(wheel).hexdigest()}}]}

    def fake_get(url, limit):
        return json.dumps(record).encode() if url.startswith("https://pypi.org/") else wheel
    monkeypatch.setattr(fetch, "_get", fake_get)


def test_package_licence_read_from_its_own_wheel(monkeypatch, tmp_path):
    _fake_pypi(monkeypatch, _wheel({"demo_pkg-1.0.dist-info/licenses/LICENSE": MIT}))
    repo = _repo(tmp_path)
    row = next(r for r in licensing.assess(repo)["results"] if r["subject"] == "pypi:demo-pkg@1.0")
    assert row["status"] == "PASS" and row["licence"] == "MIT"
    assert row["parts"][0]["evidence"]["text_sha256"].startswith("sha256:")


def test_registry_claim_without_text_is_unknown(monkeypatch, tmp_path):
    _fake_pypi(monkeypatch, _wheel({"demo_pkg/__init__.py": ""}))
    row = next(r for r in licensing.assess(_repo(tmp_path))["results"] if r["subject"] == "pypi:demo-pkg@1.0")
    assert row["status"] == "UNKNOWN" and row["rule"] == "REGISTRY_CLAIM_ONLY"


def test_registry_disagreement_is_reported(monkeypatch, tmp_path):
    _fake_pypi(monkeypatch, _wheel({"demo_pkg-1.0.dist-info/licenses/LICENSE": GPL3}), claim="MIT")
    row = next(r for r in licensing.assess(_repo(tmp_path))["results"] if r["subject"] == "pypi:demo-pkg@1.0")
    assert row["status"] == "FAIL" and "registry says 'MIT'" in row["disagreement"]


def test_digest_mismatch_is_unknown(monkeypatch, tmp_path):
    _fake_pypi(monkeypatch, _wheel({"demo_pkg-1.0.dist-info/licenses/LICENSE": MIT}), digest="0" * 64)
    row = next(r for r in licensing.assess(_repo(tmp_path))["results"] if r["subject"] == "pypi:demo-pkg@1.0")
    assert row["status"] == "UNKNOWN" and "SHA-256" in row["evidence"]["error"]


def test_reference_dataset_is_attributed():
    prov = identify.dataset_provenance()
    assert prov["dataset_licence"].startswith("CC-BY-4.0") and "nexB" in prov["attribution"]


def test_cli_exit_codes(tmp_path, capsys):
    from verifier.licensing import main
    (tmp_path / "LICENSE").write_text(APACHE, encoding="utf-8")
    # Without the number check the overall result cannot be PASS; the licence part can.
    assert main([str(tmp_path), "--offline", "--no-numbers"]) == 2
    assert "Licences: PASS" in capsys.readouterr().out
    (tmp_path / "NOTES.md").write_text("This table is CC BY-NC.\n", encoding="utf-8")
    assert main([str(tmp_path), "--offline", "--no-numbers"]) == 2
    (tmp_path / "NOTES.md").unlink()
    assert main([str(tmp_path), "--offline"]) == 2  # the licence text's own numbers are unsourced


def test_uncovered_ecosystem_is_unknown(tmp_path):
    (tmp_path / "LICENSE").write_text(APACHE, encoding="utf-8")
    (tmp_path / "Cargo.toml").write_text("[package]\nname='x'\n", encoding="utf-8")
    report = licensing.assess(tmp_path, offline=True)
    assert report["status"] == "UNKNOWN"
    assert any(r["subject"] == "cargo:dependencies in Cargo.toml" for r in report["results"])


BSD3 = REFS["bsd-new"]


def test_name_substitution_and_title_still_identify():
    named = "BSD 3-Clause License\n\nCopyright (c) 2026, Pallets\n\n" + BSD3.replace(
        "the copyright holder", "Pallets")
    assert identify.identify(named).spdx == "BSD-3-Clause"


def test_short_added_clause_is_not_identified():
    for extra in ("No military use.", "This software may not be used by any government agency."):
        found = identify.identify(MIT + "\n\n" + extra + "\n")
        assert found.spdx is None, extra
        assert found.added_words


def test_two_licences_in_one_file():
    found = identify.identify(MIT + "\n\n------\n\n" + APACHE)
    assert found.spdx == "Apache-2.0 AND MIT" and found.rule == "IDENTIFIED_SEVERAL_LICENCES"
    assert identify.identify(MIT + "\n\n" + GPL3).spdx == "GPL-3.0-only AND MIT"


def test_list_markers_and_known_variant_identify():
    numbered = BSD3.replace("Redistributions of source", "1. Redistributions of source").replace(
        "Redistributions in binary", "2. Redistributions in binary")
    assert identify.identify(numbered).spdx == "BSD-3-Clause"
    variant = MIT.replace("this permission notice shall", "this permission notice (including the next "
                                                             "paragraph) shall")
    assert identify.identify(variant).spdx == "MIT"
    for changed in (" ".join(MIT.split()).replace("shall be included", "shall not be included"),
                    MIT.replace("Permission is hereby granted", "Permission is hereby denied")):
        assert changed != MIT and identify.identify(changed).spdx is None


def test_licence_lines_starting_with_copyright_are_kept():
    wrapped = MIT.replace("AUTHORS OR COPYRIGHT HOLDERS BE LIABLE", "AUTHORS OR\nCOPYRIGHT HOLDERS BE LIABLE")
    assert "\nCOPYRIGHT HOLDERS" in wrapped and identify.identify(wrapped).spdx == "MIT"
    hidden = MIT.replace("Copyright (c) 2026 Example Person", "Copyright (c) 2026 Example Person. Not for commercial use.")
    assert hidden != MIT and identify.identify(hidden).spdx is None
    narrowed = MIT.replace("sublicense, and/or sell", "and/or")
    assert narrowed != MIT and identify.identify(narrowed).spdx is None


def test_left_out_parts():
    apache_body = APACHE[:APACHE.find("APPENDIX")] if "APPENDIX" in APACHE else APACHE
    assert identify.identify(apache_body).spdx == "Apache-2.0"
    no_grant = MIT.replace("Permission is hereby granted, free of charge, to any person", "To any person")
    assert no_grant != MIT and identify.identify(no_grant).spdx is None
    half = GPL3[:len(GPL3) // 2]
    assert identify.identify(half).spdx is None


def test_apache_notice_identifies():
    notice = APACHE[APACHE.find("Licensed under the Apache License"):APACHE.find("limitations under the License.") + 30]
    found = identify.identify("Copyright 2014 Someone\n\n   " + notice.replace("http://", "https://"))
    assert found.spdx == "Apache-2.0" and found.rule == "IDENTIFIED_LICENCE_NOTICE"


# --- number provenance ----------------------------------------------------------------------
from verifier.licensing import numbers as numprov  # noqa: E402

SLOVENIA_LIKE = (  # invented stand-ins with the shape of a fitted coefficient pack
    "GROW_PACK = {\n"
    "    'constant': 3436.7183,\n"
    "    'height': 7.3912,\n"
    "    'weight': (8.1406, -0.10933, 0.000514),\n"
    "    'parity': {1: 104.7213, 2: 128.6041},\n"
    "    'cv': 0.10728,\n"
    "}\n")


def _numbers_repo(tmp_path: Path, files: dict[str, str], declarations=None) -> dict:
    (tmp_path / "LICENSE").write_text(APACHE, encoding="utf-8")
    for rel, text in files.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text, encoding="utf-8")
    if declarations is not None:
        (tmp_path / numprov.DECLARATIONS_FILE).write_text(json.dumps(
            {"schema": numprov.SCHEMA, "declarations": declarations}), encoding="utf-8")
    return licensing.assess(tmp_path, offline=True)


def _bind(tmp_path: Path, decl: dict) -> dict:
    """The digest a person would copy in after reviewing the selection."""
    files, _ = sources.tracked_files(tmp_path)
    inv = numprov.inventory(tmp_path, files)
    by_path = {}
    for n in inv.numbers:
        by_path.setdefault(n.path, []).append(n)
    chosen, problem = numprov._selected(decl, inv, by_path)
    assert problem is None
    return {**decl, "binding": {"digest": numprov.binding_digest(chosen, inv)}}


def _file(nums, path):
    return next((f for f in nums["files"] if f["path"] == path), None)


def _decl_result(report, decl_id):
    return next(d for d in report["numbers"]["declarations"] if d["id"] == decl_id)


LICENCE_DECL = {"id": "licence-text", "select": {"path": "LICENSE"}, "declared_by": "Tyler Roost",
                "origin": {"kind": "external", "citation": "Apache License, Version 2.0",
                           "locator": "https://www.apache.org/licenses/LICENSE-2.0.txt", "licence": "Apache-2.0",
                           "quote": APACHE}}


def test_planted_coefficients_cited_as_facts_are_unknown(tmp_path):
    files = {"src/parental.py": SLOVENIA_LIKE,
             "THIRD_PARTY.md": "Slovenia GROW coefficients: licence UNKNOWN; cited as facts with their source.\n"}
    report = _numbers_repo(tmp_path, files)
    nums = report["numbers"]
    assert nums["status"] == "UNKNOWN" and report["status"] == "UNKNOWN"
    assert _file(nums, "src/parental.py")["unsourced"] == _file(nums, "src/parental.py")["total"] == 10


def test_planted_coefficients_labelled_author_choice_by_an_agent_are_unknown(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "parental.py").write_text(SLOVENIA_LIKE, encoding="utf-8")
    (tmp_path / "LICENSE").write_text(APACHE, encoding="utf-8")
    by_agent = _bind(tmp_path, {"id": "grow", "select": {"path": "src/parental.py", "symbol": "GROW_PACK"},
                                "declared_by": "Claude (agent)",
                                "origin": {"kind": "author", "who": "Claude", "why": "chosen"}})
    by_person = {**by_agent, "id": "grow2", "declared_by": "A Person", "origin": {
        "kind": "author", "who": "A Person", "why": "picked these"}}
    report = _numbers_repo(tmp_path, {}, [by_agent])
    assert _decl_result(report, "grow")["rule"] == "DECLARED_BY_AN_AGENT"
    report = _numbers_repo(tmp_path, {}, [by_person])
    assert _decl_result(report, "grow2")["rule"] == "AUTHOR_CHOICE_LOOKS_MEASURED"
    assert _file(report["numbers"], "src/parental.py")["unsourced"] == 10


def test_external_source_with_unknown_licence_stays_unknown(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "parental.py").write_text(SLOVENIA_LIKE, encoding="utf-8")
    (tmp_path / "LICENSE").write_text(APACHE, encoding="utf-8")
    decl = _bind(tmp_path, {"id": "grow", "select": {"path": "src/parental.py", "symbol": "GROW_PACK"},
                            "declared_by": "A Person", "origin": {
                                "kind": "external", "citation": "A journal article", "locator": "Table 2",
                                "quote": "3436.7183 7.3912 8.1406 -0.10933 0.000514 1 104.7213 2 128.6041 0.10728"}})
    res = _decl_result(_numbers_repo(tmp_path, {}, [decl]), "grow")
    assert res["status"] == "UNKNOWN" and res["licence"]["rule"] == "LICENCE_NOT_ESTABLISHED"
    nc = {**decl, "id": "nc", "origin": {**decl["origin"], "licence": "CC-BY-NC-4.0"}}
    assert _decl_result(_numbers_repo(tmp_path, {}, [nc]), "nc")["status"] == "FAIL"


def test_emc2_needs_a_source_and_an_edit_unsources_it(tmp_path):
    code = "def energy(m):\n    c = 299792458\n    return m * c ** 2\n"
    report = _numbers_repo(tmp_path, {"physics.py": code})
    assert _file(report["numbers"], "physics.py")["unsourced"] == 2
    decl = _bind(tmp_path, {"id": "emc2", "select": {"path": "physics.py", "symbol": "energy"},
                            "declared_by": "A Person", "origin": {
                                "kind": "external", "citation": "BIPM, The International System of Units, 9th ed.",
                                "locator": "section 2.2: speed of light 299 792 458 m/s; E = m c^2",
                                "licence": "CC-BY-4.0", "quote": "c = 299792458 m/s, E = mc^2 (exponent 2)"}})
    report = _numbers_repo(tmp_path, {}, [decl, LICENCE_DECL_BOUND(tmp_path)])
    assert _decl_result(report, "emc2")["status"] == "PASS"
    assert _file(report["numbers"], "physics.py")["unsourced"] == 0
    (tmp_path / "physics.py").write_text(code.replace("299792458", "299792459"), encoding="utf-8")
    report = licensing.assess(tmp_path, offline=True)
    assert _decl_result(report, "emc2")["rule"] == "DECLARATION_DOES_NOT_MATCH_CURRENT_VALUES"
    assert _file(report["numbers"], "physics.py")["unsourced"] == 2


def LICENCE_DECL_BOUND(tmp_path):
    return _bind(tmp_path, LICENCE_DECL)


def test_whole_repository_resolves_and_passes(tmp_path):
    code = "def energy(m):\n    c = 299792458\n    return m * c ** 2\n"
    (tmp_path / "physics.py").write_text(code, encoding="utf-8")
    (tmp_path / "LICENSE").write_text(APACHE, encoding="utf-8")
    emc2 = _bind(tmp_path, {"id": "emc2", "select": {"path": "physics.py"}, "declared_by": "A Person",
                            "origin": {"kind": "author", "who": "A Person", "why": "unit test value"}})
    report = _numbers_repo(tmp_path, {}, [emc2, LICENCE_DECL_BOUND(tmp_path)])
    decl_file = _file(report["numbers"], numprov.DECLARATIONS_FILE)
    # The declarations file holds numbers too (the licence text's quote); it needs its own origin.
    assert decl_file and report["numbers"]["status"] == "UNKNOWN"


def test_inventory_reads_code_strings_comments_and_flags_unreadable(tmp_path):
    (tmp_path / "a.py").write_text("x = 3.5  # 12 apples\ns = 'v2 has 7 parts'\n", encoding="utf-8")
    (tmp_path / "b.js").write_text("const r = /a{2}/g; let t = `n=${4 + 5} and 6`; // 8\n"
                                   "const h = 0x1F, big = 10n, y = a / 2, z = n++/3;\n", encoding="utf-8")
    (tmp_path / "c.bin").write_bytes(b"\0\1\2")
    (tmp_path / "d.js").write_text("let s = 'unterminated\n", encoding="utf-8")
    files, _ = sources.tracked_files(tmp_path)
    inv = numprov.inventory(tmp_path, files)
    got = sorted((n.path, n.text, n.kind) for n in inv.numbers)
    assert ("a.py", "3.5", "code") in got and ("a.py", "12", "comment") in got and ("a.py", "7", "string") in got
    assert ("a.py", "2", "string") not in got  # "v2" is a name, not a number
    for value, kind in (("2", "string"), ("4", "code"), ("5", "code"), ("6", "string"), ("8", "comment"),
                        ("0x1F", "code"), ("10n", "code"), ("2", "code"), ("3", "code")):
        assert ("b.js", value, kind) in got, (value, kind)
    assert {u["path"] for u in inv.uncovered} == {"c.bin", "d.js"}


def test_mechanical_rule_is_off_by_default_and_counted(tmp_path):
    (tmp_path / "LICENSE").write_text(APACHE, encoding="utf-8")
    (tmp_path / "a.py").write_text("for i in range(3):\n    x = y[0] + 1\n", encoding="utf-8")
    off = licensing.assess(tmp_path, offline=True)["numbers"]["counts"]
    on = licensing.assess(tmp_path, offline=True, mechanical_origins=True)["numbers"]["counts"]
    assert off["mechanical"] == 0 and on["mechanical"] == 3 and on["total"] == off["total"]
    assert off["mechanical_rule_would_record"] == 3


def test_local_source_needs_the_quoted_passage_to_hold_the_values(tmp_path):
    src = tmp_path / "local_sources" / "paper.txt"
    src.parent.mkdir()
    src.write_text("Table 1. n = 43 patients.\nResults: the constant was 3436.7 g and the slope 7.39 g/cm.\n",
                   encoding="utf-8")
    digest = "sha256:" + hashlib.sha256(src.read_bytes()).hexdigest()
    code = {"a.py": "CONSTANT = 3436.7\nSLOPE = 7.39\nN = 43\n"}
    (tmp_path / "a.py").write_text(code["a.py"], encoding="utf-8")
    (tmp_path / "LICENSE").write_text(APACHE, encoding="utf-8")
    base = {"select": {"path": "a.py"}, "declared_by": "A Person"}
    origin = {"kind": "external", "citation": "A paper", "locator": "Results", "licence": "CC-BY-4.0",
              "source_file": "local_sources/paper.txt", "source_sha256": digest}
    good = _bind(tmp_path, {**base, "id": "good", "select": {"path": "a.py", "lines": [1, 2]}, "origin": {
        **origin, "quote": "the constant was 3436.7 g and the slope 7.39 g/cm"}})
    loose = _bind(tmp_path, {**base, "id": "loose", "select": {"path": "a.py", "lines": [3, 3]}, "origin": {
        **origin, "quote": "the constant was 3436.7 g and the slope 7.39 g/cm"}})  # 43 is elsewhere in the file
    report = _numbers_repo(tmp_path, {}, [good, loose])
    assert _decl_result(report, "good")["rule"] == "CHECKED_AGAINST_LOCAL_SOURCE"
    assert _decl_result(report, "loose")["status"] == "UNKNOWN"
    rounded = {"a.py": "CONSTANT = 3437\nSLOPE = 7.39\nN = 43\n"}
    report = _numbers_repo(tmp_path, rounded, [good])
    assert _decl_result(report, "good")["rule"] == "DECLARATION_DOES_NOT_MATCH_CURRENT_VALUES"


def test_data_file_naming_an_outside_source_without_a_licence_is_a_lead(tmp_path):
    (tmp_path / "LICENSE").write_text(APACHE, encoding="utf-8")
    (tmp_path / "a.json").write_text('{"source": "SomeLab/partition", "values": [1, 2]}', encoding="utf-8")
    (tmp_path / "b.json").write_text('{"source": "x", "licence": "CC0-1.0", "values": [1]}', encoding="utf-8")
    report = licensing.assess(tmp_path, offline=True, numbers=False)
    leads = {r["subject"] for r in report["results"] if r["rule"] == "DOCUMENT_SAYS_LICENCE_NOT_CLEARED_OR_RESTRICTED"}
    assert leads == {"file:a.json:1"}


def test_git_index_reader_matches_git_ls_files(tmp_path):
    """Agent update (Claude, 2026-12-28): the check reads Git's index itself and starts no process."""
    import subprocess
    from verifier.licensing import gitindex

    deep = tmp_path / "a" / "deep" / "folder"
    deep.mkdir(parents=True)
    for i in range(40):
        (deep / f"file_{i}.txt").write_text(str(i), encoding="utf-8")
    (tmp_path / "top.txt").write_text("x", encoding="utf-8")
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "add", "-A"], check=True)
    for version in ("2", "4"):
        subprocess.run(["git", "-C", str(tmp_path), "update-index", "--index-version", version], check=True)
        listed = subprocess.run(["git", "-C", str(tmp_path), "ls-files", "-z"], capture_output=True,
                                check=True).stdout.decode().split("\0")[:-1]
        assert gitindex.tracked_paths(tmp_path) == sorted(listed)
        assert sources.tracked_files(tmp_path) == (sorted(listed), "git index")


def test_short_lead_in_before_a_licence(tmp_path):
    """Agent update (Claude, 2026-12-28): a short line naming what the licence covers is allowed,
    but not one with a word that can carry a term."""
    assert identify.identify("pycparser -- A C parser in Python\n\n" + REFS["mit"]).spdx == "MIT"
    assert identify.identify("For non-commercial use only:\n\n" + REFS["mit"]).spdx is None


def test_escape_sequences_are_not_numbers(tmp_path):
    """Agent update (Claude, 2026-12-28): the digits of an escape sequence write a character."""
    (tmp_path / "a.py").write_text('s = b"\\0" + "\\x1b[31m" + "x2"\nr = r"\\1"\n', encoding="utf-8")
    (tmp_path / "b.js").write_text('const s = "\\u00e9\\0" + `\\x41${7}`;\n', encoding="utf-8")
    inv = numprov.inventory(tmp_path, ["a.py", "b.js"])
    got = sorted((n.path, n.text) for n in inv.numbers)
    assert got == [("a.py", "1"), ("b.js", "7")], got  # "31m" is joined to a letter: a name


def test_python_tstring_and_raw_fstring_numbers(tmp_path, monkeypatch):
    """Python 3.14 t-string middle segments and raw f-/t-string prefixes must be read."""
    import tokenize

    (tmp_path / "raw_f.py").write_text('a = rf"\\1 {2}"\nb = f"\\3 {4}"\n', encoding="utf-8")
    inv = numprov.inventory(tmp_path, ["raw_f.py"])
    assert sorted(n.text for n in inv.numbers) == ["1", "2", "4"]

    t_start = getattr(tokenize, "TSTRING_START", 200)
    t_mid = getattr(tokenize, "TSTRING_MIDDLE", 201)
    t_end = getattr(tokenize, "TSTRING_END", 202)
    monkeypatch.setattr(tokenize, "TSTRING_START", t_start, raising=False)
    monkeypatch.setattr(tokenize, "TSTRING_MIDDLE", t_mid, raising=False)
    monkeypatch.setattr(tokenize, "TSTRING_END", t_end, raising=False)
    fake_tokens = [
        tokenize.TokenInfo(t_start, 't"', (1, 0), (1, 2), 't"limit 42 \\5"'),
        tokenize.TokenInfo(t_mid, "limit 42 \\5", (1, 2), (1, 13), 't"limit 42 \\5"'),
        tokenize.TokenInfo(t_end, '"', (1, 13), (1, 14), 't"limit 42 \\5"'),
        tokenize.TokenInfo(t_start, 'rt"', (2, 0), (2, 3), 'rt"\\7"'),
        tokenize.TokenInfo(t_mid, "\\7", (2, 3), (2, 5), 'rt"\\7"'),
        tokenize.TokenInfo(t_end, '"', (2, 5), (2, 6), 'rt"\\7"'),
    ]
    monkeypatch.setattr(tokenize, "generate_tokens", lambda _rl: iter(fake_tokens))
    found = numprov._python_numbers("t.py", 't"limit 42 \\5"\nrt"\\7"\n')
    assert [(n.line, n.text, n.kind) for n in found] == [(1, "42", "string"), (2, "7", "string")]


def test_inventory_and_scan_are_order_and_duplicate_invariant(tmp_path):
    """Reversed or repeated caller paths must not reorder samples or double-count totals."""
    (tmp_path / "a.txt").write_text("alpha 11\n", encoding="utf-8")
    (tmp_path / "b.txt").write_text("beta 22\n", encoding="utf-8")
    (tmp_path / "note.md").write_text("SPDX-License-Identifier: MIT\nnot cleared\n", encoding="utf-8")
    r1 = numprov.assess_numbers(tmp_path, ["a.txt", "b.txt"], outbound="Apache-2.0", policy_name="apache-2.0")
    r2 = numprov.assess_numbers(tmp_path, ["b.txt", "a.txt", "a.txt"], outbound="Apache-2.0", policy_name="apache-2.0")
    assert r2["files_read"] == r1["files_read"] == 2
    assert r2["counts"] == r1["counts"]
    assert r2["files"] == r1["files"]
    assert r2["unsourced_sample"] == r1["unsourced_sample"]

    found, _ = sources.scan(tmp_path, ["note.md", "note.md"])
    assert len(found.spdx_lines) == 1
    assert len(found.leads) == 1


def test_cc_by_nc_nd_lead_not_truncated(tmp_path):
    """CC BY-NC-ND must record the full ND phrase rather than stopping at CC BY-NC."""
    (tmp_path / "doc.md").write_text("Licensed under CC BY-NC-ND 4.0.\n", encoding="utf-8")
    found, _ = sources.scan(tmp_path, ["doc.md"])
    assert [row["phrase"] for row in found.leads] == ["CC BY-NC-ND"]


def test_utf8_bom_source_only_json_records_lead(tmp_path):
    """A UTF-8 BOM must not silently skip a source-only JSON file in _data_sources."""
    (tmp_path / "sample.json").write_bytes('\ufeff{"source": "ExampleLab"}'.encode("utf-8"))
    found, _ = sources.scan(tmp_path, ["sample.json"])
    assert [(row["path"], row["text"]) for row in found.leads] == [("sample.json", "source: ExampleLab")]


def test_missing_licence_file_is_unknown_and_render_shows_not_read(tmp_path):
    """Missing licence files return UNKNOWN instead of crashing, and render shows not_read."""
    (tmp_path / "bad.py").write_bytes(b"\xff\xfe")
    report = licensing.assess(tmp_path, offline=True, numbers=False, files=["LICENSE", "sub/LICENSE", "bad.py"])
    assert report["licences_status"] == "UNKNOWN"
    rules = {r["subject"]: (r["status"], r["rule"]) for r in report["results"]}
    assert rules["file:LICENSE"] == ("UNKNOWN", "LICENCE_FILE_NOT_READ")
    assert rules["file:sub/LICENSE"] == ("UNKNOWN", "LICENCE_FILE_NOT_READ")
    rendered = licensing.render(report)
    assert "bad.py" in rendered
    assert "not read" in rendered.lower()


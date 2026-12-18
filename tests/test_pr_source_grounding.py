"""Source-grounded pull request (PR) coverage, independent omission controls."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess

import pytest

from scripts import check_pr_description as gate

ROOT = Path(__file__).resolve().parents[1]
assert Path(gate.__file__).resolve() == ROOT / "scripts/check_pr_description.py"


def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args], text=True, timeout=20).strip()


@pytest.fixture
def repo(tmp_path):
    git(tmp_path, "init")
    git(tmp_path, "config", "user.name", "Fixture")
    git(tmp_path, "config", "user.email", "fixture" + "@" + "example.invalid")
    git(tmp_path, "config", "commit.gpgsign", "false")
    source = tmp_path / "src/verifier"
    source.mkdir(parents=True)
    (source / "feature.py").write_text("def existing():\n    return 1\n", encoding="utf-8")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-m", "baseline")
    base = git(tmp_path, "rev-parse", "HEAD")
    (source / "feature.py").write_text("def existing():\n    return 2\n\ndef admission():\n    return False\n", encoding="utf-8")
    return tmp_path, base


def body_for(inventory):
    rows = [{**row, "summary": "Reject admission until independent evidence is supplied.",
             "limits": "This record does not establish external authorization."}
            for row in inventory["files"]]
    return "```vstd-source-features\n" + json.dumps({**inventory, "files": rows}) + "\n```"


def check(repo, body):
    root, base = repo
    findings = []
    gate.check_source_grounding(body, findings, root=root, base=base)
    return findings


def test_repository_manifest_uses_locator_document_shape():
    document, sources = gate.read_source_feature_manifest(ROOT)
    assert set(document) == {"base", "files"}
    assert tuple(sources) == ("docs/PR_SOURCE_FEATURES.json", "docs/PR_SOURCE_FEATURES.part-02.json")
    assert gate.pack_source_feature_manifest(document) == {
        path: text.encode("utf-8") for path, text in sources.items()
    }


def test_changed_function_cannot_hide_behind_domain_names(repo):
    assert check(repo, "ACTOR OWNER IDENTITY ROLE COLLECTIVE HUMAN: all described")


def test_exact_bound_coverage_passes(repo):
    inventory = gate.source_feature_inventory(repo[0], repo[1])
    assert inventory["files"][0]["symbols"] == ["admission", "existing"]
    assert check(repo, body_for(inventory)) == []


def manifest_body(repo, inventory, *, sharded=False):
    root, _ = repo
    rows = [{**row, "summary": "Bind the changed feature behavior to retained inputs.",
             "limits": "This file alone does not establish external authorization."}
            for row in inventory["files"]]
    document = {"base": inventory["base"], "files": rows}
    path = root / "docs/PR_SOURCE_FEATURES.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    if sharded:
        packed = gate.pack_source_feature_manifest(document)
        for name, data in packed.items():
            (root / name).write_bytes(data)
        raw = packed[gate.SOURCE_FEATURE_MANIFEST]
    else:
        raw = json.dumps(document, sort_keys=True, separators=(",", ":")).encode()
        path.write_bytes(raw)
    block = {"base": inventory["base"], "target": inventory["target"],
             "manifest": {"path": "docs/PR_SOURCE_FEATURES.json",
                          "sha256": hashlib.sha256(raw).hexdigest()}}
    return "```vstd-source-features\n" + json.dumps(block) + "\n```"


def test_committed_manifest_mode_keeps_complete_source_coverage(repo):
    inventory = gate.source_feature_inventory(repo[0], repo[1])
    body = manifest_body(repo, inventory)
    assert check(repo, body) == []
    manifest = repo[0] / "docs/PR_SOURCE_FEATURES.json"
    manifest.write_text(manifest.read_text(encoding="utf-8").replace(
        "Bind the changed feature behavior", "Forged summary"), encoding="utf-8")
    assert check(repo, body)


def test_sharded_manifest_binds_complete_working_and_committed_source(repo):
    root, base = repo
    (root / "src/verifier/other.py").write_text("VALUE = 3\n", encoding="utf-8")
    inventory = gate.source_feature_inventory(root, base)
    working_body = manifest_body(repo, inventory, sharded=True)
    assert check(repo, working_body) == []
    git(root, "add", ".")
    git(root, "commit", "-m", "bound source coverage")
    head = git(root, "rev-parse", "HEAD")
    assert head != base
    commit_body = working_body.replace(inventory["target"], head)
    findings = []
    gate.check_source_grounding(commit_body, findings, root=root, base=base, target=head)
    assert findings == []
    path = root / gate._SOURCE_FEATURE_CONTINUATION
    path.unlink()
    assert check(repo, working_body)
    gate.check_source_grounding(commit_body, findings, root=root, base=base, target=head)
    assert findings == []


@pytest.mark.parametrize("field,value", [
    ("file_count", 1),
    ("document_sha256", "0" * 64),
    ("continuation.file_count", 2),
    ("continuation.path", "docs/alternate.json"),
])
def test_sharded_manifest_rejects_updated_root_with_invalid_binding(repo, field, value):
    root, base = repo
    (root / "src/verifier/other.py").write_text("VALUE = 3\n", encoding="utf-8")
    inventory = gate.source_feature_inventory(root, base)
    manifest_body(repo, inventory, sharded=True)
    path = root / gate.SOURCE_FEATURE_MANIFEST
    document = json.loads(path.read_bytes())
    if field.startswith("continuation."):
        document["continuation"][field.split(".", 1)[1]] = value
    else:
        document[field] = value
    raw = gate._source_feature_document_bytes(document)
    path.write_bytes(raw)
    with pytest.raises(ValueError, match="source coverage manifest"):
        gate.read_source_feature_manifest(root, expected_sha256=hashlib.sha256(raw).hexdigest())


def test_sharded_manifest_rejects_reordering_with_fresh_digests(repo):
    root, base = repo
    (root / "src/verifier/other.py").write_text("VALUE = 3\n", encoding="utf-8")
    inventory = gate.source_feature_inventory(root, base)
    manifest_body(repo, inventory, sharded=True)
    main_path = root / gate.SOURCE_FEATURE_MANIFEST
    part_path = root / gate._SOURCE_FEATURE_CONTINUATION
    main = json.loads(main_path.read_bytes())
    part = json.loads(part_path.read_bytes())
    main["files"], part["files"] = part["files"], main["files"]
    new_part = gate._source_feature_document_bytes(part)
    main["continuation"]["sha256"] = hashlib.sha256(new_part).hexdigest()
    complete = {"base": main["base"], "files": main["files"] + part["files"]}
    main["document_sha256"] = hashlib.sha256(gate._source_feature_document_bytes(complete)).hexdigest()
    new_main = gate._source_feature_document_bytes(main)
    main_path.write_bytes(new_main)
    part_path.write_bytes(new_part)
    with pytest.raises(ValueError, match="unordered"):
        gate.read_source_feature_manifest(root, expected_sha256=hashlib.sha256(new_main).hexdigest())


def test_manifest_rows_still_reject_source_omission(repo):
    inventory = gate.source_feature_inventory(repo[0], repo[1])
    body = manifest_body(repo, inventory)
    manifest = repo[0] / "docs/PR_SOURCE_FEATURES.json"
    data = json.loads(manifest.read_text(encoding="utf-8"))
    data["files"] = []
    raw = json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
    manifest.write_bytes(raw)
    block = json.loads(body.split("\n", 1)[1].rsplit("\n", 1)[0])
    block["manifest"]["sha256"] = hashlib.sha256(raw).hexdigest()
    assert any("missing, stale or extraneous" in finding for finding in check(
        repo, "```vstd-source-features\n" + json.dumps(block) + "\n```"))


def test_manifest_and_inline_rows_cover_the_same_inventory_without_duplicates(repo):
    inventory = gate.source_feature_inventory(repo[0], repo[1])
    body = manifest_body(repo, inventory)
    manifest = repo[0] / "docs/PR_SOURCE_FEATURES.json"
    document = json.loads(manifest.read_text(encoding="utf-8"))
    selected = document["files"].pop()
    raw = json.dumps(document, sort_keys=True, separators=(",", ":")).encode()
    manifest.write_bytes(raw)
    block = json.loads(body.split("\n", 1)[1].rsplit("\n", 1)[0])
    block["manifest"]["sha256"] = hashlib.sha256(raw).hexdigest()
    block["supplemental_files"] = [selected]
    render = lambda: "```vstd-source-features\n" + json.dumps(block) + "\n```"
    assert check(repo, render()) == []
    block["supplemental_files"].append(selected)
    assert check(repo, render())
    block["supplemental_files"] = []
    assert check(repo, render())
    block["supplemental_files"] = [{**selected, "sha256": "0" * 64}]
    assert check(repo, render())


def test_manifest_commit_mode_ignores_later_uncommitted_edits(repo):
    root, base = repo
    inventory = gate.source_feature_inventory(root, base)
    body = manifest_body(repo, inventory)
    git(root, "add", ".")
    git(root, "commit", "-m", "candidate with source manifest")
    target = git(root, "rev-parse", "HEAD")
    body = body.replace(inventory["target"], target)
    findings = []
    gate.check_source_grounding(body, findings, root=root, base=base, target=target)
    assert findings == []
    (root / "docs/PR_SOURCE_FEATURES.json").write_text("{}", encoding="utf-8")
    (root / "src/verifier/feature.py").write_text("def changed(): return True\n", encoding="utf-8")
    findings = []
    gate.check_source_grounding(body, findings, root=root, base=base, target=target)
    assert findings == []
    assert check(repo, body)


@pytest.mark.parametrize("mutation", ["missing_file", "missing_symbol", "stale_digest", "empty_summary", "duplicate_file", "wrong_base", "wrong_target", "extra_file"])
def test_coverage_mutations_are_rejected(repo, mutation):
    inventory = gate.source_feature_inventory(repo[0], repo[1])
    data = json.loads(body_for(inventory).split("\n", 1)[1].rsplit("\n", 1)[0])
    if mutation == "missing_file": data["files"] = []
    elif mutation == "missing_symbol": data["files"][0]["symbols"].remove("admission")
    elif mutation == "stale_digest": data["files"][0]["sha256"] = "0" * 64
    elif mutation == "empty_summary": data["files"][0]["summary"] = ""
    elif mutation == "duplicate_file": data["files"].append(data["files"][0])
    elif mutation == "wrong_base": data["base"] = "0" * 40
    elif mutation == "wrong_target": data["target"] = "0" * 40
    elif mutation == "extra_file": data["files"].append({**data["files"][0], "path": "src/verifier/imaginary.py"})
    assert check(repo, "```vstd-source-features\n" + json.dumps(data) + "\n```")


def test_untracked_source_and_declared_domains_are_inventoried(repo):
    root, base = repo
    (root / "src/verifier/new.py").write_text("class Role:\n    def admit(self):\n        return False\n")
    (root / "src/verifier/contract.json").write_text('{"domain":"HUMAN"}')
    paths = {r["path"]: r for r in gate.source_feature_inventory(root, base)["files"]}
    assert paths["src/verifier/new.py"]["symbols"] == ["Role", "Role.admit"]
    assert "src/verifier/contract.json" in paths


def test_deleted_source_requires_explicit_coverage(repo):
    root, base = repo
    (root / "src/verifier/feature.py").unlink()
    inventory = gate.source_feature_inventory(root, base)
    assert inventory["files"] == [{"path": "src/verifier/feature.py", "sha256": None, "symbols": ["existing"]}]
    assert check(repo, body_for(inventory)) == []


def test_commit_mode_excludes_later_uncommitted_source(repo):
    root, base = repo
    git(root, "add", ".")
    git(root, "commit", "-m", "candidate")
    target = git(root, "rev-parse", "HEAD")
    frozen = gate.source_feature_inventory(root, base, target)
    (root / "src/verifier/later.py").write_text("def later(): return True\n")
    assert gate.source_feature_inventory(root, base, target) == frozen
    assert len(gate.source_feature_inventory(root, base)["files"]) == 2


def test_duplicate_json_keys_and_multiple_blocks_fail(repo):
    inventory = gate.source_feature_inventory(repo[0], repo[1])
    body = body_for(inventory)
    assert check(repo, body + "\n" + body)
    assert check(repo, body.replace('"base":', '"base":"forged", "base":', 1))


def test_stacked_pull_request_covers_both_review_bases(repo):
    root, main_base = repo
    git(root, "add", ".")
    git(root, "commit", "-m", "release parent")
    release_base = git(root, "rev-parse", "HEAD")
    (root / "src/verifier/feature.py").write_text(
        "def existing():\n    return 3\n\ndef admission():\n    return False\n",
        encoding="utf-8",
    )
    main_block = body_for(gate.source_feature_inventory(root, main_base))
    release_block = body_for(gate.source_feature_inventory(root, release_base))
    body = main_block + "\n" + release_block

    for base in (main_base, release_base):
        findings = []
        gate.check_source_grounding(body, findings, root=root, base=base)
        assert findings == []

    stale = release_block.replace('"sha256": "', '"sha256": "0', 1)
    findings = []
    gate.check_source_grounding(main_block + "\n" + stale, findings, root=root, base=main_base)
    assert findings


def test_unimplemented_accountability_domain_cannot_be_omitted(tmp_path, monkeypatch):
    source = tmp_path / "verifier/core"
    source.mkdir(parents=True)
    (source / "profile_obligations.py").write_text(
        'rows = [_domain_rows("ACTOR", 1, ()), _domain_rows("HUMAN", 1, ())]\n')
    monkeypatch.setattr(gate, "SOURCE", tmp_path)
    findings = []
    gate.check_declared_domains("ACTOR adapter is present", findings)
    assert any("HUMAN" in finding for finding in findings)
    findings = []
    gate.check_declared_domains("ACTOR implemented; HUMAN declared, coverage unknown", findings)
    assert findings == []


def test_release_tooling_cannot_escape_source_coverage(repo):
    root, base = repo
    for name, content in [("scripts/publish.py", "def release(): return False\n"),
                          (".github/workflows/release.yml", "name: guarded release\n"),
                          ("pyproject.toml", "[project]\nname='fixture'\n")]:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    paths = {row["path"] for row in gate.source_feature_inventory(root, base)["files"]}
    assert {"scripts/publish.py", ".github/workflows/release.yml", "pyproject.toml"} <= paths

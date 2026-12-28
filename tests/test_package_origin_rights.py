"""The Tier 3 origin-rights polish step (licences and number provenance).

Agent update (Claude, 2026-12-28), not yet read by Tyler.
"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

from verifier.licensing import numbers as numprov
from verifier.licensing.store import Store
from verifier.runtime import package_origin_rights as step

from test_licensing import APACHE, LICENCE_DECL, _bind


def _repo(tmp_path: Path, declarations: list[dict] | None) -> Path:
    tmp_path.mkdir(parents=True)
    (tmp_path / "LICENSE").write_text(APACHE, encoding="utf-8")
    (tmp_path / "a.py").write_text("SCALE = 7\n", encoding="utf-8")
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "add", "-A"], check=True)
    if declarations is not None:
        bound = [_bind(tmp_path, d) for d in declarations]
        # The declarations file holds numbers too (quotes copied from sources), so it needs a
        # declaration of its own. Placeholder digest first, then the real one: only the digest
        # string changes, and it is a name, not a number, so the bound lines do not move.
        own = {"id": "record", "select": {"path": numprov.DECLARATIONS_FILE}, "declared_by": "A Person",
               "origin": {"kind": "derived", "from": [d["id"] for d in declarations],
                          "computation": "copied from the sources the other declarations cite",
                          "replay": "vstd licensing re-checks each quote against its source"},
               "binding": {"digest": "sha256:" + "a" * 64}}
        path = tmp_path / numprov.DECLARATIONS_FILE

        def write(entries):
            path.write_text(json.dumps({"schema": numprov.SCHEMA, "declarations": entries}, indent=1),
                            encoding="utf-8")

        write(bound + [own])
        subprocess.run(["git", "-C", str(tmp_path), "add", "-A"], check=True)
        write(bound + [_bind(tmp_path, own)])
    subprocess.run(["git", "-C", str(tmp_path), "add", "-A"], check=True)
    return tmp_path


AUTHOR = {"id": "scale", "select": {"path": "a.py"}, "declared_by": "A Person",
          "origin": {"kind": "author", "who": "A Person", "why": "a display scale, not a measurement"}}


def test_every_origin_known_passes(tmp_path):
    root = _repo(tmp_path / "r", [LICENCE_DECL, AUTHOR])
    record = step.assess(root, store=Store(tmp_path / "store"))
    assert record["status"] == "PASS", record
    assert record["blockers"] == [] and record["licences_status"] == "PASS"
    assert record["numbers_status"] == "PASS" and record["tier"] == 3


def test_one_unsourced_number_blocks(tmp_path):
    root = _repo(tmp_path / "r", [LICENCE_DECL])
    record = step.assess(root, store=Store(tmp_path / "store"))
    assert record["status"] == "UNKNOWN"
    assert record["blockers"] == [step.BLOCKER_NUMBERS]
    assert record["number_counts"]["unsourced"] == 1  # a.py's 7; the record's own numbers are declared


def test_agent_author_does_not_count(tmp_path):
    by_agent = {**AUTHOR, "declared_by": "Claude (agent)", "origin": {**AUTHOR["origin"], "who": "Claude"}}
    root = _repo(tmp_path / "r", [LICENCE_DECL, by_agent])
    record = step.assess(root, store=Store(tmp_path / "store"))
    assert record["status"] != "PASS" and step.BLOCKER_NUMBERS in record["blockers"]


def test_same_verdict_from_the_cache(tmp_path):
    root = _repo(tmp_path / "r", [LICENCE_DECL])
    kept = Store(tmp_path / "store")
    first = step.assess(root, store=kept)
    second = step.assess(root, store=kept)
    assert first == second
    assert any((tmp_path / "store" / "numbers").rglob("*.json"))


def test_reuse_binding_moves_with_the_store(tmp_path):
    kept = Store(tmp_path / "store")
    assert step.reuse_binding(2, kept) is None
    before = step.reuse_binding(3, kept)
    kept.put_archive(b"an archive")
    assert step.reuse_binding(3, kept) != before

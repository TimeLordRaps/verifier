"""Specialized Verifier Standard (VSTD) checks must reach actual package code."""
from __future__ import annotations

import json
import re
from copy import deepcopy
from pathlib import Path
import shutil
from types import SimpleNamespace
from typing import Any, Callable

import pytest

from test_package_kind_requirements import prepare, save
from test_package_polish import declared_package
from test_manifest_gate import selected_root
from verifier.runtime import package_polish as package
from verifier.runtime.manifest_gate import assess_object_gate, obligation_catalog
from verifier.runtime import local_ledger_execution as execution
from verifier.runtime.local_ledger_worker import source_pins
from verifier.runtime.package_instance_evidence import InstanceEvidence


def ledger_subject(root: Path, retained: dict) -> dict:
    document = prepare(root, retained)
    document["namespace"].pop("consequence_graph")
    (root / "subject.py").write_text("__vstd_kinds__ = ['LEDGER', 'TRANSACTION']\nraise RuntimeError('never run subject')\n", encoding="utf-8")
    save(root, document)
    return document


def test_specialized_ledger_and_transaction_routes_have_reasons_and_exact_names() -> None:
    catalog = obligation_catalog()
    selected = [row for row in catalog if row["object_kind"] in {"LEDGER", "TRANSACTION"}]
    assert {(row["object_kind"], row["tier"]) for row in selected} == {
        (kind, tier) for kind in ("LEDGER", "TRANSACTION") for tier in (1, 2, 3)}
    assert all(row["reason"].strip() and row["exact_claim"].strip() for row in selected)


def test_ledger_accounting_route_names_every_admission_surface() -> None:
    route = next(row for row in execution.catalog() if row["coordinate"] == "LEDGER-2.1")
    text = (route["reason"] + " " + route["exact_claim"]).lower()
    for required in ("unit", "balance", "round", "source", "sink"):
        assert required in text


def test_generic_label_does_not_hide_specialized_requirements(declared_package: tuple) -> None:
    root, retained, _ = declared_package
    ledger_subject(root, retained)
    report = package.assess_package_polish(3, root)
    rows = [row for row in report["obligation_instances"] if row["object_id"] == "external"
            and row["object_kind"] in {"LEDGER", "TRANSACTION"}]
    assert len(rows) == 20
    assert any(row["coordinate"] == "TRANSACTION-1.5" for row in rows)
    assert any(row["coordinate"] == "TRANSACTION-2.5" for row in rows)
    assert all(row["status"] == "UNKNOWN" for row in rows)
    assert all(row["kind_requirement"]["necessity"] == "NECESSARY" for row in rows)
    assert not report["polished"]


def test_unselected_execution_is_unknown_and_never_launches_subject(selected_root: Path) -> None:
    retained = json.loads((selected_root / "objects.vstd").read_bytes())
    ledger_subject(selected_root, retained)
    result = assess_object_gate("external", "LEDGER-1.1-local-record-identity", selected_root)
    assert result["status"] == "UNKNOWN", result["findings"]
    assert result["instance"]["checker_status"] == "NOT_RUN"
    assert result["instance"]["object_kind"] == "LEDGER"


def select_execution(root: Path, retained: dict) -> dict:
    document = ledger_subject(root, retained)
    installed = Path(execution.__file__).parents[1]
    for relative in source_pins():
        target = root / "src/verifier" / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(installed / relative, target)
    row = next(row for row in document["namespace"]["objects"] if row["object_id"] == "external")
    row.update(kind="LEDGER", specializations=["TRANSACTION"])
    row["surfaces"].append("file:" + execution.IMPLEMENTATION)
    document["namespace"]["execution_checks"] = [{"object_id": "external", "mechanism": execution.ADAPTER,
        "reason": "This object's owned source implements the local invocation ledger; exercise its exact installed bytes without touching operator state.",
        "evidence": [{"path": execution.IMPLEMENTATION,
                      "sha256": package.binding.bytes_digest((root / execution.IMPLEMENTATION).read_bytes())}]}]
    save(root, document)
    return document


def test_real_selected_execution_has_package_and_focused_gates(declared_package: tuple, monkeypatch: pytest.MonkeyPatch) -> None:
    root, retained, _ = declared_package
    document = select_execution(root, retained)
    calls = []
    execute = execution._execute

    def counted(*args: Any, **kwargs: Any) -> dict:
        calls.append(1)
        return execute(*args, **kwargs)

    monkeypatch.setattr(execution, "_execute", counted)
    report = package.assess_package_polish(3, root)
    selected = [row for row in report["obligation_instances"] if row["object_id"] == "external"
                and row["object_kind"] in {"LEDGER", "TRANSACTION"}]
    ledger_coordinates = {route["coordinate"] for route in execution.catalog()}
    own = [row for row in selected if row["coordinate"] in ledger_coordinates]
    other = [row for row in selected if row["coordinate"] not in ledger_coordinates]
    assert len(own) == 12 and all(row["status"] == "PASS" for row in own), own
    assert any(row["coordinate"] == "TRANSACTION-1.5" for row in other)
    assert any(row["coordinate"] == "TRANSACTION-2.5" for row in other)
    assert len(other) == 8 and all(row["status"] == "UNKNOWN" and row["selected_package_check"] is None for row in other)
    assert calls == [1], "One source-bound execution serves all predicates without repeated launches."
    assert all(row["selected_package_check"]["replay"]["request"]["collection_digest"]
               == report["package_graph"]["collection_digest"] for row in own)
    assert all(not row["native_specimen_is_instance_evidence"] for row in selected)
    assert all(row["status"] == "UNKNOWN" for row in report["refinement_coverage"])
    assert report["status"] == "UNKNOWN", report["findings"]
    assert not report["polished"]
    gate = assess_object_gate("external", "LEDGER-1.1-local-record-identity", root)
    assert gate["status"] == "PASS", gate["findings"]
    assert calls == [1, 1], "A new assessment must execute afresh."
    assert gate["instance"]["selected_package_check"]["replay"]["request"]["nonce"] != selected[0]["selected_package_check"]["replay"]["request"]["nonce"]


@pytest.mark.parametrize("fault", ["stale-source", "unowned-source", "empty-reason", "worker-unavailable", "stale-response"])
def test_execution_never_borrows_a_pass_when_binding_is_unavailable(selected_root: Path, monkeypatch: pytest.MonkeyPatch, fault: str) -> None:
    retained = json.loads((selected_root / "objects.vstd").read_bytes())
    document = select_execution(selected_root, retained)
    expected = "UNKNOWN"
    if fault == "stale-source":
        with (selected_root / execution.IMPLEMENTATION).open("ab") as stream:
            stream.write(b"\n# Current repository bytes differ from the selected implementation.\n")
        expected = "FAIL"
    elif fault == "unowned-source":
        next(row for row in document["namespace"]["objects"] if row["object_id"] == "external")["surfaces"].remove("file:" + execution.IMPLEMENTATION)
    elif fault == "empty-reason":
        document["namespace"]["execution_checks"][0]["reason"] = " "
    else:
        original = execution.subprocess.run

        def changed(command: list, *args: Any, **kwargs: Any) -> Any:
            result = original(command, *args, **kwargs)
            if str(command[-1]).endswith("local_ledger_worker.py"):
                if fault == "worker-unavailable":
                    result.returncode = 2
                else:
                    value = json.loads(result.stdout)
                    value["request"]["nonce"] = "stale"
                    result.stdout = package.binding.canonical_bytes(value)
            return result

        monkeypatch.setattr(execution.subprocess, "run", changed)
        if fault == "stale-response":
            expected = "FAIL"
    save(selected_root, document)
    result = assess_object_gate("external", "LEDGER-1.1-local-record-identity", selected_root)
    assert result["status"] == expected, result["findings"]
    assert result["instance"]["selected_package_check"]["status"] == expected
    reasons = {"stale-source": "PACKAGE_INSTANCE_EVIDENCE_DIGEST_DIFFERS",
        "unowned-source": "PACKAGE_EXECUTION_OWNED_IMPLEMENTATION_UNAVAILABLE",
        "empty-reason": "PACKAGE_EXECUTION_SOURCE_REASON_UNAVAILABLE",
        "worker-unavailable": "PACKAGE_EXECUTION_WORKER_UNAVAILABLE",
        "stale-response": "PACKAGE_EXECUTION_REQUEST_BINDING_DIFFERS"}
    assert result["instance"]["selected_package_check"]["reason"] == reasons[fault]


def test_status_words_do_not_replace_persisted_effects(selected_root: Path) -> None:
    retained = json.loads((selected_root / "objects.vstd").read_bytes())
    document = select_execution(selected_root, retained)
    objects = package.package_manifest.validate_bridge(document)
    item = next(item for item in objects if item.object_id == "external")
    snapshot = InstanceEvidence(selected_root, objects, document["namespace"])
    actual = execution._execute(snapshot, item, document["namespace"]["execution_checks"][0])["observations"]
    mutations = {
        "LEDGER-1.1": lambda value: value["records"]["first_rows"].clear(),
        "LEDGER-2.1": lambda value: value["records"]["duplicate_rows"].append(deepcopy(value["records"]["first_rows"][0])),
        "LEDGER-3.1": lambda value: value["faults"]["after"]["after_recovery"].clear(),
        "TRANSACTION-1.1": lambda value: value["preconditions"]["rows"].append({"unauthorized": True}),
        "TRANSACTION-2.1": lambda value: value["faults"]["after"]["before_recovery"].clear(),
        "TRANSACTION-3.1": lambda value: value["epochs"]["rows"].clear(),
    }
    for coordinate, mutate in mutations.items():
        assert execution.check_observations(coordinate, actual)
        altered = deepcopy(actual)
        mutate(altered)
        assert not execution.check_observations(coordinate, altered)


@pytest.fixture(scope="module")
def ledger_identity_observations(tmp_path_factory: pytest.TempPathFactory) -> dict:
    from verifier.runtime.local_ledger_worker import observe
    return observe(tmp_path_factory.mktemp("ledger-identity-replay"))


@pytest.mark.parametrize(("field", "value"), [
    ("schema_version", "wrong-schema"),
    ("replay_status", "REJECTED"),
    ("polished", True),
    ("receipt_digest", "sha256:" + "0" * 64),
    ("proposal_digest", "sha256:" + "0" * 64),
    ("status", "FAIL"),
    ("extra", "unexpected"),
])
def test_ledger_identity_replay_must_match_exact_committed_receipt(
    ledger_identity_observations: dict, field: str, value: Any
) -> None:
    assert execution.check_observations("LEDGER-1.1", ledger_identity_observations)
    changed = deepcopy(ledger_identity_observations)
    changed["records"]["replay"][field] = value
    assert not execution.check_observations("LEDGER-1.1", changed)


def test_ledger_identity_unavailable_replay_is_unknown(ledger_identity_observations: dict) -> None:
    changed = deepcopy(ledger_identity_observations)
    changed["records"]["replay"] = {
        "schema_version": "verifier-polish-local-invocation-replay-1",
        "status": "UNKNOWN", "replay_status": "REJECTED", "polished": False,
        "reason": "LEDGER_REPLAY_UNAVAILABLE",
    }
    with pytest.raises(OSError, match="PACKAGE_EXECUTION_LEDGER_REPLAY_UNAVAILABLE"):
        execution.check_observations("LEDGER-1.1", changed)
    changed["records"]["first_rows"].clear()
    assert not execution.check_observations("LEDGER-1.1", changed)


def _bounded_parent_diagnostics(result: dict, parent: dict) -> dict:
    reason = result.get("reason")
    if type(reason) is not str or re.fullmatch(r"[A-Z][A-Z0-9_]{0,127}", reason) is None:
        reason = "UNCLASSIFIED"
    stderr = parent.get("stderr") or {}
    return {"actual_status": result["status"], "reason": reason,
            "parent_outcome": parent.get("outcome"),
            "exception_type": parent.get("exception_type"),
            "returncode": parent.get("returncode"),
            "streams_complete": parent.get("streams_complete"),
            "stderr_bytes": stderr.get("bytes"), "stderr_sha256": stderr.get("sha256")}


@pytest.mark.parametrize(("reason", "expected"), [
    ("PACKAGE_EXECUTION_WORKER_UNAVAILABLE", "PACKAGE_EXECUTION_WORKER_UNAVAILABLE"),
    ("PACKAGE_X " + "E:" + r"\private\file.py", "UNCLASSIFIED"),
    ("A" * 129, "UNCLASSIFIED"),
    (None, "UNCLASSIFIED"),
], ids=["known-code", "path-redacted", "overlong", "missing"])
def test_parent_diagnostics_bound_reason_without_raw_streams(reason: Any, expected: str) -> None:
    parent = {"stderr": {"bytes": 12, "sha256": "sha256:" + "1" * 64,
                          "retained_base64": "private-data"}}
    diagnostic = _bounded_parent_diagnostics({"status": "UNKNOWN", "reason": reason}, parent)
    assert diagnostic["reason"] == expected
    assert "private" not in repr(diagnostic)


def _inject_ledger_replay_result(result: Any, mode: str) -> Any:
    """Alter a successful test response only when its target field exists."""
    from dataclasses import replace
    from verifier.core.receipt import StrictJsonError, strict_json_loads
    from verifier.runtime import package_execution

    if (mode == "valid"
            or result.status != package_execution.owned_process.STATUS_EXITED
            or result.cleanup != package_execution.owned_process.CLEANUP_CONFIRMED
            or result.returncode != 0 or not result.streams_complete
            or type(result.stdout) is not bytes):
        return result
    try:
        payload = strict_json_loads(result.stdout.decode("utf-8"))
        observations = payload.get("observations") if type(payload) is dict else None
        records = observations.get("records") if type(observations) is dict else None
        replay = records.get("replay") if type(records) is dict else None
        if type(replay) is not dict:
            return result
    except (UnicodeDecodeError, json.JSONDecodeError, StrictJsonError, TypeError, ValueError, RecursionError):
        return result
    if mode == "contradictory":
        replay.update(replay_status="REJECTED", receipt_digest="sha256:" + "0" * 64)
    else:
        records["replay"] = {
            "schema_version": "verifier-polish-local-invocation-replay-1",
            "status": "UNKNOWN", "replay_status": "REJECTED", "polished": False,
            "reason": "LEDGER_REPLAY_UNAVAILABLE",
        }
    try:
        encoded = package.binding.canonical_bytes(payload)
    except (TypeError, ValueError, UnicodeError, RecursionError):
        return result
    return replace(result, stdout=encoded)


@pytest.mark.parametrize("case", ["nonzero", "incomplete", "invalid-json", "invalid-utf8", "duplicate-keys", "nonfinite", "deep-json", "missing-replay"])
def test_ledger_transport_injection_preserves_unsuccessful_child_result(case: str) -> None:
    from verifier.core import owned_process
    stdout = {"invalid-json": b"{", "invalid-utf8": b"\xff", "duplicate-keys": b'{"x":1,"x":2}',
              "nonfinite": b'{"x":NaN}', "deep-json": b"[" * 20000 + b"]" * 20000,
              "missing-replay": b'{}'}.get(case, b'{}')
    result = owned_process.OwnedProcessResult(
        status=owned_process.STATUS_EXITED, cleanup=owned_process.CLEANUP_CONFIRMED,
        returncode=1 if case == "nonzero" else 0, stdout=stdout, stderr=b"",
        stdout_overflowed=case == "incomplete", stderr_overflowed=False,
    )
    assert _inject_ledger_replay_result(result, "contradictory") is result


@pytest.mark.parametrize(("mode", "status"), [("contradictory", "PASS"), ("unavailable", "UNKNOWN")])
def test_ledger_transport_injection_changes_only_target_on_valid_result(mode: str, status: str) -> None:
    from verifier.core import owned_process
    raw = b'{"observations":{"records":{"replay":{"status":"PASS"}}},"marker":1}'
    original = owned_process.OwnedProcessResult(
        status=owned_process.STATUS_EXITED, cleanup=owned_process.CLEANUP_CONFIRMED,
        returncode=0, stdout=raw, stderr=b"", stdout_overflowed=False, stderr_overflowed=False,
    )
    changed = _inject_ledger_replay_result(original, mode)
    assert changed is not original and original.stdout == raw
    payload = json.loads(changed.stdout)
    assert payload["marker"] == 1 and payload["observations"]["records"]["replay"]["status"] == status


@pytest.mark.parametrize(("mode", "expected"), [
    ("valid", "PASS"), ("contradictory", "FAIL"), ("unavailable", "UNKNOWN"),
])
def test_ledger_identity_replay_verdict_through_real_parent_transport(
    monkeypatch: pytest.MonkeyPatch, mode: str, expected: str
) -> None:
    from hashlib import sha256
    from verifier.core.namespace import NamespaceObject
    from verifier.runtime import package_execution

    root = Path(execution.__file__).resolve().parents[3]
    item = NamespaceObject.create("vstd-invocation-ledger", "OBJECT", {})
    path = execution.IMPLEMENTATION
    digest = "sha256:" + sha256((root / path).read_bytes()).hexdigest()
    selection = {"object_id": item.object_id, "mechanism": execution.ADAPTER,
                 "reason": "Synthetic source-bound transport regression probe.",
                 "evidence": [{"path": path, "sha256": digest}]}

    def read(reference: dict) -> bytes:
        data = (root / reference["path"]).read_bytes()
        if "sha256:" + sha256(data).hexdigest() != reference["sha256"]:
            raise ValueError("PACKAGE_INSTANCE_EVIDENCE_DIGEST_DIFFERS")
        return data

    snapshot = SimpleNamespace(
        root=root, rows={item.object_id: {"surfaces": ["file:" + path]}},
        collection_digest="sha256:" + "a" * 64, read=read,
        execution_checks={(item.object_id, execution.ADAPTER): selection},
        executions={}, execution_failures={}, execution_transports={},
    )
    original = package_execution._run_package_worker

    def injected(command: list, parameters: dict, directory: Path) -> Any:
        result = original(command, parameters, directory)
        return _inject_ledger_replay_result(result, mode)

    monkeypatch.setattr(package_execution, "_run_package_worker", injected)
    route = next(row for row in execution.catalog() if row["coordinate"] == "LEDGER-1.1")
    result = package_execution.evaluate_selected(snapshot, item, route)
    parent = snapshot.execution_transports[(item.object_id, execution.ADAPTER)]
    diagnostics = _bounded_parent_diagnostics(result, parent)
    assert parent["outcome"] == "ACCEPTED", diagnostics
    assert result["status"] == expected, diagnostics


@pytest.mark.parametrize(
    "path,replacement",
    [
        (("records", "first", "commit_sequence"), 7),
        (("records", "first", "proposal_digest"), "sha256:" + "0" * 64),
        (("records", "second", "commit_sequence"), 1),
        (("records", "second", "invocation_id"), "a"),
    ],
)
def test_accounting_invariant_route_binds_receipts_to_exact_record_units(
    tmp_path: Path, path: tuple[str, ...], replacement: Any
) -> None:
    """LEDGER-0.2 cannot pass from row counts while its receipts disagree."""
    from verifier.runtime.local_ledger_worker import observe

    observed = observe(tmp_path)
    changed = deepcopy(observed)
    row: Any = changed
    for part in path[:-1]:
        row = row[part]
    row[path[-1]] = replacement
    assert not execution.check_observations("LEDGER-2.1", changed)


def test_unavailable_worker_is_attempted_once_for_all_checks(monkeypatch: pytest.MonkeyPatch) -> None:
    from verifier.core.namespace import NamespaceObject
    item = NamespaceObject.create("local", "OBJECT", {}, {})
    selection = {"object_id": "local", "mechanism": execution.ADAPTER, "reason": "Selected test mechanism.", "evidence": []}
    snapshot = SimpleNamespace(
        collection_digest="sha256:" + "c" * 64,
        execution_checks={("local", execution.ADAPTER): selection},
        executions={},
        execution_failures={},
        execution_transports={},
    )
    calls = []

    def unavailable(*args: Any, **kwargs: Any) -> dict:
        calls.append(1)
        raise OSError("PACKAGE_EXECUTION_WORKER_UNAVAILABLE")

    monkeypatch.setattr(execution, "_execute", unavailable)
    results = [execution.evaluate(snapshot, item, route) for route in execution.catalog()]
    assert calls == [1]
    assert all(row["status"] == "UNKNOWN" and not row["applicability_established"] for row in results)


@pytest.mark.parametrize("mutation", [
    lambda rows: rows[0].update(command="arbitrary-command"),
    lambda rows: rows[0].update(mechanism="unregistered-worker"),
    lambda rows: rows[0].update(object_id="missing"),
    lambda rows: rows.append(deepcopy(rows[0])),
    lambda rows: rows[0]["evidence"][0].update(path="../outside.py"),
])
def test_execution_selection_is_closed_and_never_accepts_a_command(mutation: Callable) -> None:
    bindings = [{"object_id": "local", "mechanism": execution.ADAPTER, "reason": "Bounded source selection.",
                 "evidence": [{"path": "local.py", "sha256": "sha256:" + "a" * 64}]}]
    mutation(bindings)
    with pytest.raises(ValueError, match="PACKAGE_"):
        execution.validate_bindings(bindings, [{"object_id": "local"}])


@pytest.mark.parametrize("adapter", ["ledger", "manifest"])
@pytest.mark.parametrize("fault", ["none", "empty-reason", "unowned-source", "stale-source"])
def test_admission_checks_execution_bindings_without_executing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        adapter: str, fault: str) -> None:
    from test_namespace_admission import repository, completed_manifest
    from verifier.runtime.namespace_admission import assess
    from verifier.runtime import local_ledger_execution, manifest_write_execution
    execution = {"ledger": local_ledger_execution, "manifest": manifest_write_execution}[adapter]
    root = repository(tmp_path, "def calculate(): pass\n")
    source = root / execution.IMPLEMENTATION
    source.parent.mkdir(parents=True)
    source.write_text("def calculate(): pass\n", encoding="utf-8")
    document = completed_manifest(root, "")
    owner = next(row for row in document["objects"] if "file:" + execution.IMPLEMENTATION in row["surfaces"])
    selection = {"object_id": owner["object_id"], "mechanism": execution.ADAPTER,
        "reason": "Bind this source for a later explicit execution; admission does not validate its behavior.",
        "evidence": [{"path": execution.IMPLEMENTATION, "sha256": package.binding.bytes_digest(source.read_bytes())}]}
    document["execution_checks"] = [selection]
    if fault == "empty-reason":
        selection["reason"] = " "
    elif fault == "unowned-source":
        selection["object_id"] = next(row["object_id"] for row in document["objects"] if "file:accounts.py" in row["surfaces"])
    elif fault == "stale-source":
        selection["evidence"][0]["sha256"] = "sha256:" + "0" * 64
    save(root, document)

    def forbidden(*args: Any, **kwargs: Any) -> dict:
        raise AssertionError("Admission must not launch a fresh execution.")

    monkeypatch.setattr(execution, "_execute", forbidden)
    report = assess(root)
    binding = report["execution_bindings"][0]
    assert binding["status"] == {"none": "PASS", "empty-reason": "UNKNOWN", "unowned-source": "UNKNOWN", "stale-source": "FAIL"}[fault]
    assert binding["semantic_fulfillment"] == "NOT_ESTABLISHED"
    assert report["independent_reconciliation"]["status"] == "PASS"
    assert any(row["code"] == "PACKAGE_EXECUTION_SOURCE_UNRESOLVED" for row in report["findings"]) == (fault != "none")


@pytest.mark.parametrize("entry", ["focused", "polish"])
def test_commissioned_registered_ledger_gate(entry: str, request: pytest.FixtureRequest,
                                           monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    from verifier.core.artifact_delegation import LIFECYCLE_SCHEMA, PARENT_SCHEMA
    from verifier.runtime import manifest_gate, package_execution as dispatcher
    from verifier.runtime.package_instance_evidence import load_host_worker_authority

    from verifier.runtime.package_instance_evidence import InstanceEvidence

    original_init = InstanceEvidence.__init__
    caller_selections = []

    def capture_commission(self, *args, **kwargs):
        original_init(self, *args, **kwargs)
        if self.worker_exchange_authority is not None:
            caller_selections.append(self.host_worker_authority)
            assert self.host_worker_authority.exchange is self.worker_exchange_authority

    monkeypatch.setattr(InstanceEvidence, "__init__", capture_commission)
    if entry == "focused":
        root = request.getfixturevalue("selected_root")
        retained = json.loads((root / "objects.vstd").read_bytes())
    else:
        root, retained, _ = request.getfixturevalue("declared_package")
        monkeypatch.setattr(package.self_polish_statics, "_package_source_binding", lambda root: {"status": "PASS"})
    doc = select_execution(root, retained)
    if entry == "polish":
        from verifier.runtime import package_manifest_refresh
        refresh = package_manifest_refresh.ensure_current_manifest(root)
        manifest_digest = package.binding.bytes_digest((root / "objects.vstd").read_bytes())
        refresh.update(status="NOT_APPLICABLE", before_digest=manifest_digest,
                       after_digest=manifest_digest, source_census_digest=None)
        monkeypatch.setattr(package_manifest_refresh, "ensure_current_manifest", lambda *_a, **_kw: refresh)
    coordinate = package.self_polish_estate._git_coordinate(root)
    manifest, _, objects = package.package_manifest.select(
        doc, repository=coordinate["repository"], revision=coordinate["revision"])
    verifier = package._verifier_selection(manifest, objects)
    item = next(obj for obj in objects if obj.object_id == "external")
    graph = package.namespace.composition_digest(objects)
    digest = package.binding.bytes_digest
    grant = {
        "subject_digest": digest(Path(execution.__file__).with_name(execution.WORKER).read_bytes()),
        "operation": "worker.reply." + execution.ADAPTER,
        "target_digest": dispatcher.worker_reply_target(item, graph, digest(Path(dispatcher.__file__).read_bytes())),
    }
    parent = {"schema_version": PARENT_SCHEMA, "grants": [grant]}
    parent_digest = package.binding.value_digest(parent)
    lifecycle = {"schema_version": LIFECYCLE_SCHEMA, "parent_digest": parent_digest, "valid_from": 0,
                 "valid_until": 2**53 - 1, "revoked_grant_digests": []}
    selector = {"schema_version": "verifier-worker-authority-selection-1",
                "verifier_id": verifier.object_id, "verifier_digest": verifier.digest,
                "collection_digest": graph, "parent": parent, "lifecycle": lifecycle}
    path = root.parent / "operator-authority.json"
    path.write_bytes(json.dumps(selector).encode())
    pin = digest(path.read_bytes())
    args = SimpleNamespace(object="external", obligation="LEDGER-1.1-local-record-identity",
                           source_root=root, worker_authority=path, worker_authority_digest=pin, json=True)
    if entry == "focused":
        code = manifest_gate.handle_manifest_gate(args)
    else:
        code = package.self_polish_tiers.handle_self_polish_tier_argv([
            "3", "--source-root", str(root), "--worker-authority", str(path),
            "--worker-authority-digest", pin, "--json"])
    gate = json.loads(capsys.readouterr().out)
    if entry == "focused":
        assert code == 0, (gate["instance"]["selected_package_check"]["reason"], gate["execution_observations"])
    else:
        assert code == 2 and gate["status"] == "UNKNOWN", gate["blockers"]
        rows = [row for row in gate["obligation_instances"] if row["object_id"] == "external"
                and row["coordinate"] in {r["coordinate"] for r in execution.catalog()}]
        assert len(rows) == 12 and all(row["status"] == "PASS" for row in rows), (rows[0]["selected_package_check"]["reason"], gate["execution_observations"])
    assert caller_selections
    assert all(selection.exchange.expected_parent_digest == parent_digest for selection in caller_selections)
    traces = gate["execution_observations"][0]["delegated_authority"]
    for checkpoint in ("dispatch", "acceptance"):
        assert traces[checkpoint]["status"] == "PASS"
        assert traces[checkpoint]["parent_digest"] == parent_digest
        assert traces[checkpoint]["grant_digest"] == package.binding.value_digest(grant)

    if entry == "polish":
        return
    authority = load_host_worker_authority(path, pin)
    lifecycle["revoked_grant_digests"] = [package.binding.value_digest(grant)]
    path.write_bytes(json.dumps(selector).encode())
    with pytest.raises((OSError, ValueError)):
        authority.exchange.read_current_lifecycle()
    args.worker_authority_digest = digest(path.read_bytes())
    code = manifest_gate.handle_manifest_gate(args)
    gate = json.loads(capsys.readouterr().out)
    assert code == 1 and gate["status"] == "FAIL", gate["findings"]


def _historical_ledger_transition_root(tmp_path, monkeypatch):
    """Select the five-source transition that predates the commissioned history append."""
    from dataclasses import replace
    from verifier.runtime import package_manifest_migration as migration

    root = Path(__file__).resolve().parents[1]
    owner = "vstd-invocation-ledger"
    module = migration.package_namespace_review
    current = module._REVIEWS[owner]
    history = "src/verifier/runtime/local_ledger_history.py"
    expected_files = {
        "src/verifier/runtime/polish_invocation_ledger.py": "sha256:f5a93c6ac52b62a2290d369149057328310494257063449930a79f39a57f9a6b",
        "src/verifier/runtime/local_ledger_controls.py": "sha256:524553a446e556f9ce97bd4911fa480304d72799013082a76fd6f68172907f98",
        "src/verifier/runtime/local_ledger_control_checks.py": "sha256:d78330f346cb80ca09dadc60806cd41e3c3f943968bc0eff18c40822d0d5d7db",
        "src/verifier/runtime/local_ledger_execution.py": "sha256:73eba23799dc6ceb8d865c5c65ee578223a78a4d0a4eb50d3b0861fd4d3b9ff3",
        "src/verifier/runtime/local_ledger_worker.py": "sha256:acc77fa227ba4f4f5c0a50bbb3cde936907f53a3890356aece472b8e87802045",
    }
    assert set(current.owned_paths) == set(expected_files) | {history}
    historical = replace(
        current, owned_paths=tuple(path for path in current.owned_paths if path != history),
        role_paths={kind: tuple(path for path in paths if path != history)
                    for kind, paths in current.role_paths.items()},
    )
    worker = "src/verifier/runtime/local_ledger_worker.py"
    append_call = (
        b'        if request["object_id"] == "vstd-invocation-ledger":\n'
        b'            from verifier.runtime import local_ledger_history\n'
        b'            committed = local_ledger_history.append_in_worker(Path.cwd(), request)\n'
        b'            if committed is not None:\n'
        b'                observations["host_commissioned_append"] = committed\n'
    )
    for path, expected in expected_files.items():
        raw = (root / path).read_bytes()
        if path == worker and migration.bytes_digest(raw) != expected:
            assert migration.bytes_digest(raw) == "sha256:64a3f39ea4ce6eb7f5379712992e53c66f85e6fe76a5d79dbd18ee6de2fa56a1"
            assert raw.count(append_call) == 1
            raw = raw.replace(append_call, b"")
        assert migration.bytes_digest(raw) == expected
        target = tmp_path / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)

    # Dependency anchors remain outside the five owned source files.
    for operand in historical.dependency_operands.values():
        for path in operand.anchors:
            if path not in expected_files:
                target = tmp_path / path
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(root / path, target)

    monkeypatch.setitem(module._REVIEWS, owner, historical)
    primary = migration._produce_reviewed_primary(tmp_path, {}, expected_files, owner, "LEDGER", historical.owned_paths)
    assert migration.value_digest(primary) == migration._REVIEWED_PRIMARY_TRANSITIONS[owner][2]
    return tmp_path


def test_reviewed_ledger_execution_refresh_binds_only_the_selected_source(tmp_path, monkeypatch) -> None:
    from verifier.runtime import package_manifest_migration as migration

    root = _historical_ledger_transition_root(tmp_path, monkeypatch)
    owner = "vstd-invocation-ledger"
    path = execution.IMPLEMENTATION
    prior = {
        "object_id": owner, "mechanism": execution.ADAPTER,
        "reason": "This object owns the nonmonetary invocation ledger and its local SQLite transaction boundary. "
                  "Fresh isolated executions of its exact source test record identity, accounting, recovery, "
                  "preconditions, commit uncertainty, concurrency and epoch invalidation; they do not claim "
                  "financial backing, issuer authentication, production history or full-kind conformance.",
        "evidence": [{"path": path, "sha256": "sha256:ad8d62ff47d8d4d92277fe2fba353bbbf82f088848dda07bc2202b5fdffadd3d"}],
    }
    paths = migration.package_namespace_review._REVIEWS[owner].owned_paths
    files = {key: migration.bytes_digest((root / key).read_bytes()) for key in paths}
    namespace = {"execution_checks": [deepcopy(prior)]}
    migration._refresh_reviewed_ledger_execution(root, namespace, {}, files)
    assert namespace["execution_checks"] == [{**prior, "evidence": [{"path": path, "sha256": files[path]}]}]
    migration._refresh_reviewed_ledger_execution(root, namespace, {}, files)
    substituted = {"execution_checks": [{**prior, "reason": "substituted selection"}]}
    with pytest.raises(ValueError, match="LEDGER_EXECUTION_PREDECESSOR_DIFFERS"):
        migration._refresh_reviewed_ledger_execution(root, substituted, {}, files)
    with pytest.raises(ValueError):
        migration._refresh_reviewed_ledger_execution(root, {"execution_checks": [deepcopy(prior)]},
                                                    {}, {**files, path: prior["evidence"][0]["sha256"][:-1] + "0"})


@pytest.mark.parametrize("owner", ["vstd-invocation-ledger", "vstd-transaction-execution-coordinator"])
def test_reopened_ledger_and_coordinator_roles_replay_authored_declarations(owner: str, tmp_path, monkeypatch) -> None:
    from verifier.runtime import package_manifest_migration as migration

    root = Path(__file__).resolve().parents[1]
    primary, _, _, changed = migration._REVIEWED_PRIMARY_TRANSITIONS[owner]
    is_ledger = primary == "LEDGER"
    if is_ledger:
        root = _historical_ledger_transition_root(tmp_path, monkeypatch)
    module = migration.package_namespace_review if is_ledger else migration.package_semantic_review_operations
    review = module._REVIEWS[owner]
    paths = set(review.owned_paths)
    if is_ledger:
        for operand in review.dependency_operands.values():
            paths.update(operand.anchors)
    files = {path: migration.bytes_digest((root / path).read_bytes()) for path in paths}
    refs = {path: {"path": path, "sha256": digest} for path, digest in files.items()}
    classifications = {primary: module._explicit_decision(review, primary, refs)}
    roles = ("TRANSACTION", "POLICY", "PROTOCOL") if is_ledger else ("POLICY", "PROTOCOL")
    for kind in roles:
        path = min(set(changed).intersection(review.role_paths[kind]))
        classifications[kind] = {"status": "UNRESOLVED", "reason": f"Reopened: the semantics of {path} "
                                 "changed after this answer was reviewed, so it is not inherited and must be reviewed again.",
                                 "evidence": []}
    declarations = review.declarations if is_ledger else module._declarations(review)
    blanks = {name: {"reason": "", "declaration": dict.fromkeys(decl, ""), "evidence": []}
              for name, decl in declarations.items() if name.split("-", 1)[0] in roles}
    row = {"object_id": owner, "kind": primary, "surfaces": ["file:" + path for path in review.owned_paths],
           "classification": classifications, "obligations": blanks}
    bad = deepcopy(row)
    next(iter(bad["obligations"].values()))["reason"] = "substitution"
    with pytest.raises(ValueError, match="REOPENED_DECLARATION_DIFFERS"):
        migration._readopt_ledger_and_coordinator_roles(root, {owner: bad}, files, [])
    migration._readopt_ledger_and_coordinator_roles(root, {owner: row}, files, [])
    for kind in roles:
        assert row["classification"][kind] == module._explicit_decision(review, kind, refs)
    assert len(row["obligations"]) == 3 * len(roles)
    for name, binding in row["obligations"].items():
        assert binding["declaration"] == declarations[name]
        assert binding["evidence"] == row["classification"][name.split("-", 1)[0]]["evidence"]


def test_invocation_ledger_recovery_requires_exact_source_bound_exchange() -> None:
    from verifier.runtime import package_contract_coverage as coverage, package_execution
    from verifier.runtime.package_manifest import validate_bridge

    root = Path(__file__).resolve().parents[1]
    document = json.loads((root / "objects.vstd").read_bytes())
    namespace = package._semantic_namespace(document)
    objects = validate_bridge(document)
    item = next(item for item in objects if item.object_id == "vstd-invocation-ledger")
    snapshot = InstanceEvidence(root, objects, namespace)
    route = next(r for r in obligation_catalog() if r["coordinate"] == "LEDGER-3.2")
    full = package_execution.evaluate_selected(snapshot, item, route)
    assert full["status"] == "PASS", full["reason"]
    assert coverage._verified_ledger_recovery(snapshot, item, route, full)
    compact = package._selected_check_reference(full)
    assert coverage._verified_ledger_recovery(snapshot, item, route, compact)
    assert not coverage._verified_ledger_recovery(
        snapshot, item, route, {**compact, "collection_digest": "sha256:" + "0" * 64})
    snapshot.execution_transports.pop((item.object_id, execution.ADAPTER))
    assert not coverage._verified_ledger_recovery(snapshot, item, route, full)

    family = "LEDGER-0.3-correction-and-recovery"
    fields = [{"field": name, "status": "PARTIAL"} for name in ("reconciliation", "recovery")]
    clauses = {"LEDGER-3.2": {
        "checked_local_reconciliation_and_recovery": True, "closure_status": "PASS",
        "checker_status": "PASS", "applicability": {"classification": "NECESSARY"}}}
    kinds = SimpleNamespace(declarations=snapshot.rows)
    assert coverage._ledger_recovery_declaration(item.object_id, kinds, family, fields, clauses)
    assert not coverage._ledger_recovery_declaration(item.object_id, kinds, family, fields[:1], clauses)
    assert not coverage._ledger_recovery_declaration(item.object_id, kinds, family, fields, {})
    assert not coverage._ledger_recovery_declaration("external", kinds, family, fields, clauses)
    changed = deepcopy(snapshot.rows[item.object_id])
    changed["obligations"][family]["declaration"]["recovery"] = "Global recovery is guaranteed."
    assert not coverage._ledger_recovery_declaration(
        item.object_id, SimpleNamespace(declarations={item.object_id: changed}), family, fields, clauses)


def test_commissioned_history_in_normal_worker_and_cache(tmp_path):
    from dataclasses import replace
    from pathlib import Path
    import json, time
    from verifier.core.namespace import composition_digest
    from verifier.core.artifact_delegation import PARENT_SCHEMA, LIFECYCLE_SCHEMA
    from verifier.runtime import (
        package_polish as p,
        package_execution as ex,
        local_ledger_execution as adapter,
        local_ledger_history as hist,
    )
    from verifier.runtime.tier_zero_profile import canonical_bytes, value_digest
    from verifier.runtime.self_polish_estate import bytes_digest
    from verifier.runtime.package_instance_evidence import InstanceEvidence, load_host_worker_authority
    from verifier.runtime.manifest_gate import obligation_catalog

    root = Path(ex.__file__).resolve().parents[3]
    doc = json.loads((root / "objects.vstd").read_bytes())
    ns = p._semantic_namespace(doc)
    objects = p.package_manifest.validate_bridge(doc)
    owner = next(i for i in objects if i.object_id == hist.OWNER)
    verifier = next(i for i in objects if i.object_id == "verifier-core-self")
    collection = composition_digest(objects)
    dispatcher = Path(ex.__file__)
    reply = {
        "subject_digest": bytes_digest(dispatcher.with_name(adapter.WORKER).read_bytes()),
        "operation": "worker.reply." + adapter.ADAPTER,
        "target_digest": ex.worker_reply_target(owner, collection, bytes_digest(dispatcher.read_bytes())),
    }
    proposal, append = hist.append_action(verifier, owner, collection)
    now = int(time.time())

    def make(grants, revoked=()):
        parent = {"schema_version": PARENT_SCHEMA, "grants": grants}
        lifecycle = {
            "schema_version": LIFECYCLE_SCHEMA,
            "parent_digest": value_digest(parent),
            "valid_from": now - 30,
            "valid_until": now + 1200,
            "revoked_grant_digests": list(revoked),
        }
        raw = canonical_bytes(
            {
                "schema_version": "verifier-worker-authority-selection-1",
                "verifier_id": verifier.object_id,
                "verifier_digest": verifier.digest,
                "collection_digest": collection,
                "parent": parent,
                "lifecycle": lifecycle,
            }
        )
        path = tmp_path / (bytes_digest(raw).split(":")[1] + ".json")
        path.write_bytes(raw)
        return load_host_worker_authority(path, bytes_digest(raw)), lifecycle

    route = next(r for r in obligation_catalog() if r["coordinate"] == "LEDGER-1.1")

    def run(host):
        snapshot = InstanceEvidence(
            root,
            objects,
            ns,
            worker_exchange_authority=host.bind(verifier, collection) if host else None,
            host_worker_authority=host,
            representation_updates=doc["representation_updates"],
        )
        result = ex.evaluate_selected(snapshot, owner, route)
        assert result["status"] == "PASS", result["reason"]
        return snapshot, result

    ordinary, result = run(None)
    assert "commissioned_local_history" not in result and not ordinary.ledger_history_checks
    single, _ = make([reply])
    single_snapshot, single_result = run(single)
    # A caller can supply a one-use transport. Absence of the extra grant
    # must be established without consuming another lifecycle observation.
    forbidden = replace(
        single.exchange,
        read_current_lifecycle=lambda: (_ for _ in ()).throw(AssertionError("unexpected lifecycle read")),
    )
    single_snapshot.host_worker_authority = replace(single, exchange=forbidden)
    single_snapshot.worker_exchange_authority = forbidden
    assert hist.prepare(single_snapshot, owner, tmp_path) is None
    assert "host_commissioned_append" not in single_result["replay"]["observations"]
    assert "commissioned_local_history" not in single_result and not single_snapshot.ledger_history_checks
    other, _ = make([reply, {**append, "target_digest": value_digest("other ledger")}])
    _, other_result = run(other)
    assert "host_commissioned_append" not in other_result["replay"]["observations"]
    active, lifecycle = make([reply, append])
    state = [lifecycle, now]
    # Keep the caller's independently pinned parent. Vary only its host-provided lifecycle in this control.
    live = replace(
        active.exchange,
        read_current_lifecycle=lambda: (canonical_bytes(state[0]), value_digest(state[0]), state[1]),
    )
    active = replace(active, exchange=live)
    snap, accepted = run(active)
    key = (owner.object_id, adapter.ADAPTER)
    proof = accepted["commissioned_local_history"]
    assert proof["object_digest"] == owner.digest and proof["collection_digest"] == collection
    assert (
        proof["grant_digest"] == value_digest(append)
        and proof["current_parent_digest"] == live.expected_parent_digest
    )
    assert proof["external_host_identity"] == "NOT_ESTABLISHED"
    issued = accepted["replay"]["observations"]["host_commissioned_append"]
    assert issued["receipt_digest"] == proof["receipt_digest"] and issued["proposal_digest"] == value_digest(
        proposal
    )
    assert ex.evaluate_selected(snap, owner, route, cached_only=True)["commissioned_local_history"] == proof
    state[0] = {**lifecycle, "revoked_grant_digests": [value_digest(append)]}
    revoked = ex.evaluate_selected(snap, owner, route, cached_only=True)
    assert revoked["status"] == "PASS" and "commissioned_local_history" not in revoked
    assert revoked["replay"]["observations"]["host_commissioned_append"] == issued
    state[0] = lifecycle
    receipt = snap.ledger_history_checks[key]
    snap.ledger_history_checks[key] = (
        {**receipt[0], "receipt_digest": value_digest("different row")},
        receipt[1],
    )
    assert "commissioned_local_history" not in ex.evaluate_selected(snap, owner, route, cached_only=True)
    snap.ledger_history_checks[key] = receipt
    snap.host_worker_authority = replace(active, collection_digest=value_digest("different collection"))
    assert "commissioned_local_history" not in ex.evaluate_selected(snap, owner, route, cached_only=True)
    snap.host_worker_authority = active
    # Revocation before launch preserves a reply-authorized worker, with no commissioned append.
    revoked_before, _ = make([reply, append], [value_digest(append)])
    _, fresh = run(revoked_before)
    assert "host_commissioned_append" not in fresh["replay"]["observations"]
    assert "commissioned_local_history" not in fresh
    # Revoke just the append between native parent provisioning and child launch.
    original = hist.start

    def revoke_before_launch(snapshot, item, request, preparation):
        state[0] = {**lifecycle, "revoked_grant_digests": [value_digest(append)]}
        return original(snapshot, item, request, preparation)

    hist.start = revoke_before_launch
    try:
        _, before_launch = run(active)
        assert "host_commissioned_append" not in before_launch["replay"]["observations"]
        assert "commissioned_local_history" not in before_launch
    finally:
        hist.start = original
        state[0] = lifecycle
    # A real append followed by revocation stays observable as historical
    # consumption. The still-authorized worker reply supplies no current append approval.
    original_accept = hist.accept

    def revoke_after_child(snapshot, item, selection, request, report, preparation):
        state[0] = {**lifecycle, "revoked_grant_digests": [value_digest(append)]}
        return original_accept(snapshot, item, selection, request, report, preparation)

    hist.accept = revoke_after_child
    try:
        late_snapshot, late = run(active)
        assert late["replay"]["observations"]["host_commissioned_append"]["status"] == "PASS"
        assert late_snapshot.ledger_history_checks and "commissioned_local_history" not in late
    finally:
        hist.accept = original_accept
        state[0] = lifecycle
    # A cached reply cannot extend the local append grant's observation window.
    def checked_at(instant):
        state[1] = instant
        return ex.evaluate_selected(snap, owner, route, cached_only=True)

    for instant in (now - 1, lifecycle["valid_until"] + 1, lifecycle["valid_from"] - 1):
        later = checked_at(instant)
        assert "commissioned_local_history" not in later
    restored = checked_at(now)
    assert restored["commissioned_local_history"]["grant_digest"] == value_digest(append)
    snap.host_worker_authority = active
    snap.recapture()

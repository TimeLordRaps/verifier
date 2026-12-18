"""Delegated replies bind a real fixed worker and survive replay only at the same coordinates."""
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
import json
import subprocess

import pytest

from verifier.core.artifact_delegation import LIFECYCLE_SCHEMA, PARENT_SCHEMA
from verifier.core.namespace import NamespaceObject
from verifier.runtime import package_execution as exchange
from verifier.runtime import local_ledger_execution as peer
from verifier.runtime.self_polish_estate import bytes_digest
from verifier.runtime.tier_zero_profile import canonical_bytes, value_digest
from verifier.runtime.worker_protocol_execution import check_owned_runner, observe_owned_runner


@pytest.fixture
def specimen():
    root = Path(exchange.__file__).resolve().parents[3]
    item = NamespaceObject.create("delegated-peer", "OBJECT", {}, {})
    collection = value_digest(["fixture collection", item.digest])
    def read(ref):
        raw = (root / ref["path"]).read_bytes()
        assert bytes_digest(raw) == ref["sha256"]
        return raw
    snap = SimpleNamespace(root=root, rows={item.object_id: {"surfaces": ["file:" + peer.IMPLEMENTATION]}},
                           read=read, collection_digest=collection, execution_transports={})
    selection = {"mechanism": peer.ADAPTER, "object_id": item.object_id, "reason": "Fixed local peer",
                 "evidence": [{"path": peer.IMPLEMENTATION, "sha256": bytes_digest((root / peer.IMPLEMENTATION).read_bytes())}]}
    dispatcher = Path(exchange.__file__)
    grant = {"subject_digest": bytes_digest(dispatcher.with_name(peer.WORKER).read_bytes()),
             "operation": "worker.reply." + peer.ADAPTER,
             "target_digest": exchange.worker_reply_target(item, collection, bytes_digest(dispatcher.read_bytes()))}
    return snap, item, selection, grant


def evidence(grant, revoked=False):
    parent = {"schema_version": PARENT_SCHEMA, "grants": [grant]}
    lifecycle = {"schema_version": LIFECYCLE_SCHEMA, "parent_digest": value_digest(parent),
                 "valid_from": 5, "valid_until": 7,
                 "revoked_grant_digests": [value_digest(grant)] if revoked else []}
    return exchange.WorkerExchangeAuthority(canonical_bytes(parent), value_digest(parent),
                                             lambda: (canonical_bytes(lifecycle), value_digest(lifecycle), 6))


def test_real_delegated_exchange_replays_and_rejects_receipt_substitution(specimen):
    snapshot, item, selection, grant = specimen
    authority = evidence(grant)
    receipt = exchange.execute_delegated_bound(snapshot, item, selection, authority)
    observation = snapshot.execution_transports[item.object_id, peer.ADAPTER]
    replay = dict(item=item, selection=selection, collection_digest=snapshot.collection_digest,
                  dispatch_authority=authority, acceptance_authority=authority)
    exchange.verify_delegated_exchange(receipt, observation, **replay)
    assert receipt["acceptance_authority"]["status"] == "PASS"
    with pytest.raises(ValueError, match="BINDING_DIFFERS"):
        exchange.verify_delegated_exchange({**receipt, "request_digest": value_digest("other nonce")}, observation, **replay)
    other = exchange.execute_delegated_bound(snapshot, item, selection, authority)
    assert other["report"]["request"]["nonce"] != receipt["report"]["request"]["nonce"]
    with pytest.raises(ValueError):
        exchange.verify_delegated_exchange(other, observation, **replay)


@pytest.mark.parametrize("substitution", ["parent", "subject_digest", "target_digest", "operation", "recipient", "collection", "revoked"])
def test_invalid_grant_stops_before_worker_launch(specimen, monkeypatch, substitution):
    snapshot, item, selection, grant = specimen
    if substitution in grant:
        grant[substitution] = "other.operation" if substitution == "operation" else value_digest("other artifact")
    if substitution == "recipient":
        grant["target_digest"] = exchange.worker_reply_target(item, snapshot.collection_digest, value_digest("other recipient"))
    elif substitution == "collection":
        snapshot.collection_digest = value_digest("other collection")
    authority = evidence(grant, revoked=substitution == "revoked")
    if substitution == "parent":
        authority = replace(authority, expected_parent_digest=value_digest("other parent"))
    monkeypatch.setattr(exchange, "_run_package_worker", lambda *args: pytest.fail("unauthorized launch"))
    with pytest.raises(ValueError, match="PACKAGE_EXECUTION_WORKER_AUTHORITY_FAIL"):
        exchange.execute_delegated_bound(snapshot, item, selection, authority)


@pytest.mark.parametrize("revoked", [True, False], ids=["revoked", "time-reversed"])
def test_changed_authority_between_launch_and_acceptance_refuses_real_reply(specimen, revoked):
    snapshot, item, selection, grant = specimen
    active = evidence(grant)
    current = evidence(grant, revoked=revoked).read_current_lifecycle()
    states = iter([active.read_current_lifecycle(), (*current[:2], 6 if revoked else 5)])
    authority = replace(active, read_current_lifecycle=lambda: next(states))
    error = "FAIL" if revoked else "TIME_REVERSED"
    with pytest.raises(ValueError, match=f"PACKAGE_EXECUTION_WORKER_AUTHORITY_{error}"):
        exchange.execute_delegated_bound(snapshot, item, selection, authority)
    record = snapshot.execution_transports[item.object_id, peer.ADAPTER]
    assert record["returncode"] == 0 and record["outcome"] == "REJECTED"


def test_ordinary_dispatch_cache_rechecks_revocation_and_preserves_historical_acceptance(specimen, monkeypatch):
    snapshot, item, selection, grant = specimen
    key = item.object_id, peer.ADAPTER
    active = evidence(grant)
    lifecycle = [active.read_current_lifecycle()]
    snapshot.worker_exchange_authority = replace(active, read_current_lifecycle=lambda: lifecycle[0])
    snapshot.worker_exchange_receipts = {}
    snapshot.execution_checks = {key: selection}
    snapshot.executions = {}
    snapshot.execution_failures = {}
    route = peer.catalog()[0]
    first = exchange.evaluate_selected(snapshot, item, route)
    assert first["status"] == "PASS", first["reason"]
    historical = snapshot.worker_exchange_receipts[key]
    observed = snapshot.execution_transports[key]
    monkeypatch.setattr(exchange, "_run_package_worker", lambda *args: pytest.fail("cached reply relaunched"))
    revoked = evidence(grant, revoked=True).read_current_lifecycle()
    original_checker = exchange.check_executed

    def revoke_during_check(*args):
        result = original_checker(*args)
        lifecycle[0] = revoked
        return result

    monkeypatch.setattr(exchange, "check_executed", revoke_during_check)
    interrupted = exchange.evaluate_selected(snapshot, item, route)
    assert (interrupted["status"], interrupted["reason"]) == ("FAIL", "PACKAGE_EXECUTION_WORKER_AUTHORITY_FAIL")
    monkeypatch.setattr(exchange, "check_executed", lambda *args: pytest.fail("revoked reply reached the domain checker"))
    denied = exchange.evaluate_selected(snapshot, item, route)
    assert (denied["status"], denied["reason"]) == ("FAIL", "PACKAGE_EXECUTION_WORKER_AUTHORITY_FAIL")
    exchange.verify_delegated_exchange(historical, observed, item=item, selection=selection,
        collection_digest=snapshot.collection_digest, dispatch_authority=active, acceptance_authority=active)


def test_ordinary_dispatch_with_invalid_host_selection_never_launches(specimen, monkeypatch):
    snapshot, item, selection, _ = specimen
    snapshot.worker_exchange_authority = object()
    monkeypatch.setattr(exchange, "_run_package_worker", lambda *args: pytest.fail("unauthorized launch"))
    with pytest.raises(ValueError, match="WORKER_AUTHORITY_REQUIRED"):
        exchange.execute_bound(snapshot, item, selection)


def test_retained_typed_request_worker_binds_all_requests_and_recovers():
    from verifier.runtime import package_manifest_migration as migration
    from verifier.runtime import retained_request_execution as requests

    root = Path(exchange.__file__).resolve().parents[3]
    item = NamespaceObject.create(requests.OWNER, "OBJECT", {}, {})
    pairs = requests._enrolled_pairs()
    files = {path: digest for p, ph, c, ch in pairs for path, digest in ((p, ph), (c, ch))}
    declaration = {"object_id": requests.OWNER, "kind": "PROTOCOL", "surfaces": ["file:" + p for p, _, _, _ in pairs]}
    rows = {requests.OWNER: declaration}
    namespace = {"execution_checks": []}
    migration._select_retained_typed_requests(root, namespace, rows, files)
    selection, = namespace["execution_checks"]
    key = requests.OWNER, requests.ADAPTER

    def read(ref):
        raw = (root / ref["path"]).read_bytes()
        assert bytes_digest(raw) == ref["sha256"]
        return raw

    snapshot = SimpleNamespace(root=root, rows=rows, collection_digest=value_digest([item.digest]),
                               read=read, execution_checks={key: selection}, execution_transports={},
                               executions={}, execution_failures={}, worker_exchange_authority=None)
    for route in requests.catalog():
        assert exchange.owns_route_implementation(declaration, route)
        answer = exchange.evaluate_selected(snapshot, item, route)
        assert answer["status"] == "PASS", answer
    observations = snapshot.executions[key]["observations"]
    assert len(observations) == 56
    assert not requests.check_observations(requests.RECOVERY, observations[:-1])
    forged = [list(row) for row in observations]
    forged[0][-2] = "UNKNOWN"
    assert not requests.check_observations(requests.RECOVERY, forged)
    assert not exchange.owns_route_implementation({**declaration, "surfaces": declaration["surfaces"][:-1]}, route)
    drift = {**files, pairs[0][2]: value_digest("substituted certificate")}
    with pytest.raises(ValueError, match="EXECUTION_SOURCE_DIFFERS"):
        migration._select_retained_typed_requests(root, {}, rows, drift)


def test_host_commissions_only_the_selected_fixture_journal_phase(tmp_path):
    from verifier.core.namespace import composition_digest
    from verifier.runtime.package_instance_evidence import load_host_worker_authority
    from verifier.runtime.package_semantic_review_partitions import FIXTURE_CORPUS_REVIEW_OBJECT_ID

    verifier = NamespaceObject.create("fixture-verifier", "VERIFIER", {}, {})
    owner = NamespaceObject.create(FIXTURE_CORPUS_REVIEW_OBJECT_ID, "DATA", {}, {})
    objects = (verifier, owner)
    collection = composition_digest(objects)
    worker_digest = bytes_digest(b"commissioned fixture worker")
    target = value_digest({"schema_version": "verifier-fixture-journal-target-1",
                           "verifier_digest": verifier.digest, "owner_digest": owner.digest,
                           "collection_digest": collection, "phase": "prepare"})
    grant = {"subject_digest": worker_digest, "operation": "fixture-corpus.prepare", "target_digest": target}
    parent = {"schema_version": PARENT_SCHEMA, "grants": [grant]}
    lifecycle = {"schema_version": LIFECYCLE_SCHEMA, "parent_digest": value_digest(parent),
                 "valid_from": 0, "valid_until": 2**40, "revoked_grant_digests": []}
    selector = {"schema_version": "verifier-worker-authority-selection-1", "verifier_id": verifier.object_id,
                "verifier_digest": verifier.digest, "collection_digest": collection,
                "parent": parent, "lifecycle": lifecycle}
    path = tmp_path / "host-selection.json"
    path.write_bytes(canonical_bytes(selector))
    authority = load_host_worker_authority(path, value_digest(selector))

    def check(phase, subject=worker_digest):
        return authority.fixture_phase_grant(verifier, objects, owner, subject, phase)["status"]

    assert check("prepare") == "PASS"
    assert check("recover") == "FAIL"
    assert check("prepare", bytes_digest(b"other worker")) == "FAIL"
    with pytest.raises(ValueError, match="SCOPE_DIFFERS"):
        authority.fixture_phase_grant(verifier, (owner,), owner, worker_digest, "prepare")
    lifecycle["revoked_grant_digests"].append(value_digest(grant))
    path.write_bytes(canonical_bytes(selector))
    with pytest.raises(ValueError, match="SELECTION_DIGEST_DIFFERS"):
        check("prepare")
    authority = load_host_worker_authority(path, value_digest(selector))
    assert check("prepare") == "FAIL"


@pytest.mark.parametrize("mutation", ["withdrawn", "reselected"])
def test_fixture_cached_recovery_rechecks_the_host_lifecycle(mutation, tmp_path):
    from verifier.core.namespace import composition_digest
    from verifier.runtime import fixture_corpus_execution as adapter, fixture_recovery_host as checker
    from verifier.runtime.package_instance_evidence import load_host_worker_authority
    from verifier.runtime.package_semantic_review_partitions import FIXTURE_CORPUS_REVIEW_OBJECT_ID

    verifier = NamespaceObject.create("fixture-verifier", "VERIFIER", {}, {})
    owner = NamespaceObject.create(FIXTURE_CORPUS_REVIEW_OBJECT_ID, "DATA", {}, {})
    objects = (verifier, owner)
    collection = composition_digest(objects)
    worker = bytes_digest(Path(adapter.__file__).read_bytes())
    pins = {"runtime/" + adapter.WORKER: worker}
    grants = []
    for phase in ("prepare", "recover"):
        target = value_digest({"schema_version": "verifier-fixture-journal-target-1",
                               "verifier_digest": verifier.digest, "owner_digest": owner.digest,
                               "collection_digest": collection, "phase": phase})
        grants.append({"subject_digest": worker, "operation": "fixture-corpus." + phase, "target_digest": target})
    parent = {"schema_version": PARENT_SCHEMA, "grants": grants}
    lifecycle = {"schema_version": LIFECYCLE_SCHEMA, "parent_digest": value_digest(parent),
                 "valid_from": 0, "valid_until": 2**40, "revoked_grant_digests": []}
    selector = {"schema_version": "verifier-worker-authority-selection-1", "verifier_id": verifier.object_id,
                "verifier_digest": verifier.digest, "collection_digest": collection, "parent": parent, "lifecycle": lifecycle}
    path = tmp_path / "operator.json"
    path.write_bytes(canonical_bytes(selector))
    first = load_host_worker_authority(path, value_digest(selector))
    from verifier.runtime.package_instance_evidence import InstanceEvidence

    snap = InstanceEvidence(Path(exchange.__file__).resolve().parents[3], objects, {},
                            host_worker_authority=first, worker_exchange_authority=first.exchange)
    traces = {phase: [checker._grant(snap, owner, pins, phase)] * 2 for phase in ("prepare", "recover")}
    report = {"modelled_cached_reply": 1}
    model = {"report_digest": value_digest(report), "authority": traces}
    snap.fixture_phase_receipts = {owner.object_id: {"receipt": model, "seal": checker._parent_seal(model)}}
    assert checker.verify(snap, owner, pins, report) is model
    model["journal"] = "replacement"
    with pytest.raises(OSError, match="PARENT_OBSERVATION_UNAVAILABLE"):
        checker.verify(snap, owner, pins, report)
    del model["journal"]
    lifecycle["revoked_grant_digests"].append(value_digest(grants[1]))
    path.write_bytes(canonical_bytes(selector))
    error = "PACKAGE_WORKER_AUTHORITY_SELECTION_DIGEST_DIFFERS"
    if mutation == "reselected":
        replacement = load_host_worker_authority(path, value_digest(selector))
        snap.host_worker_authority = replacement
        snap.worker_exchange_authority = replacement.exchange
        error = "PACKAGE_FIXTURE_PHASE_AUTHORITY_REFUSED"
    with pytest.raises(ValueError, match=error):
        checker.verify(snap, owner, pins, report)


def test_worker_transaction_authorization_joins_the_commissioned_owner_exchange():
    from copy import deepcopy
    import json

    from verifier.core.namespace import composition_digest
    from verifier.runtime import package_contract_coverage as coverage, package_contract_profiles as profiles
    from verifier.runtime import package_polish as package, worker_protocol_execution as protocol
    from verifier.runtime.manifest_gate import obligation_catalog
    from verifier.runtime.package_instance_evidence import HostWorkerAuthority, InstanceEvidence

    root = Path(exchange.__file__).resolve().parents[3]
    document = json.loads((root / "objects.vstd").read_bytes())
    # The manifest records the source content it describes, not a commit.
    coordinate = package.tier_zero_manifest.source_content_coordinate(root)
    manifest, _, objects = package.package_manifest.select(
        document, repository=coordinate["repository"], revision=coordinate["revision"],
    )
    owner = next(item for item in objects if item.object_id == "vstd-package-worker-exchange")
    verifier = next(item for item in objects if item.object_id == "verifier-core-self")
    collection = composition_digest(objects)
    dispatcher = Path(exchange.__file__)
    grant = {"subject_digest": bytes_digest(dispatcher.with_name(protocol.WORKER).read_bytes()),
             "operation": "worker.reply." + protocol.ADAPTER,
             "target_digest": exchange.worker_reply_target(owner, collection, bytes_digest(dispatcher.read_bytes()))}
    authorized = evidence(grant)
    lifecycle = [authorized.read_current_lifecycle()]
    selected_authority = replace(authorized, read_current_lifecycle=lambda: lifecycle[0])
    host = HostWorkerAuthority(verifier.object_id, verifier.digest, collection, selected_authority)
    snapshot = InstanceEvidence(
        root, objects, package._semantic_namespace(document),
        package_graph_id=next(r["object_id"] for r in manifest["objects"] if r["object_kind"] == "GRAPH"),
        worker_exchange_authority=selected_authority, host_worker_authority=host,
        representation_updates=document["representation_updates"],
    )
    route = next(r for r in obligation_catalog() if r["coordinate"] == "PROTOCOL-1.1")
    check = exchange.evaluate_selected(snapshot, owner, route)
    assert check and check["status"] == "PASS", (check or {}).get("reason")
    reference = package._selected_check_reference(check)
    clause = {"coordinate": route["coordinate"], "closure_status": "PASS", "checker_status": "PASS",
              "applicability": {"classification": "NECESSARY"}, "selected_check_digest": value_digest(reference)}
    family_id = "TRANSACTION-0.1-effects-and-authority"
    audit = profiles.declaration_field_evidence(family_id)
    family = {"obligation_id": family_id, "declaration_field_evidence": audit,
              "semantic_mapping_blocker": audit["reason"], "unmapped_declaration_fields": audit["unmapped_declaration_fields"]}
    row = snapshot.rows[owner.object_id]

    def review(selected_clause=clause, selected_family=family, subject=owner, declaration=row):
        return coverage._worker_transaction_authorization(
            snapshot, subject, verifier, declaration, selected_family, selected_clause, route,
        )

    assert review()["reply_grant_digest"] == value_digest(grant)
    assert review({**clause, "selected_check_digest": value_digest(check)})
    assert review({**clause, "selected_check_digest": value_digest("other check")}) is None
    assert review(subject=verifier) is None
    assert review(declaration={**row, "surfaces": []}) is None
    assert review(selected_family={**family, "semantic_mapping_blocker": "independent gap"}) is None
    changed = {**audit, "source_binding_digest": value_digest("other supporting source")}
    assert review(selected_family={**family, "declaration_field_evidence": changed}) is None

    snapshot.host_worker_authority = replace(host, verifier_digest=value_digest("other verifier"))
    assert review() is None
    snapshot.host_worker_authority = host
    lifecycle[0] = evidence(grant, revoked=True).read_current_lifecycle()
    assert review() is None
    lifecycle[0] = authorized.read_current_lifecycle()

    key = owner.object_id, protocol.ADAPTER
    receipt = snapshot.worker_exchange_receipts[key]
    parent = snapshot.execution_transports[key]
    old_receipt, old_parent = deepcopy(receipt), deepcopy(parent)
    different_certificate = value_digest("different kernel certificate")
    receipt["acceptance_authority"]["certificate_digest"] = different_certificate
    parent["delegated_authority"]["acceptance"]["certificate_digest"] = different_certificate
    parent["observation_digest"] = value_digest({k: v for k, v in parent.items() if k != "observation_digest"})
    receipt["observation_digest"] = parent["observation_digest"]
    reconsidered = exchange.evaluate_selected(snapshot, owner, route, cached_only=True)
    altered_clause = clause
    if reconsidered["status"] == "PASS":
        altered_clause = {**clause, "selected_check_digest": value_digest(package._selected_check_reference(reconsidered))}
    assert review(altered_clause) is None
    snapshot.worker_exchange_receipts[key], snapshot.execution_transports[key] = old_receipt, old_parent
    assert review()
    snapshot.recapture()


def test_declaring_owner_requires_its_selected_measurement_consumer():
    from pathlib import Path
    import hashlib, json
    from verifier.runtime import (
        package_execution as ex,
        resource_measurement_execution as impl,
        package_polish as p,
        package_manifest,
    )
    from verifier.runtime.manifest_gate import obligation_catalog
    from verifier.runtime.package_instance_evidence import (
        InstanceEvidence,
        HostWorkerAuthority,
    )
    from verifier.core.namespace import composition_digest
    from verifier.core.artifact_delegation import LIFECYCLE_SCHEMA, PARENT_SCHEMA
    from verifier.runtime.tier_zero_profile import canonical_bytes, value_digest
    from verifier.runtime import (
        package_contract_coverage as coverage,
        package_contract_profiles as profiles,
    )

    digest = lambda b: "sha256:" + hashlib.sha256(b).hexdigest()
    root = Path(ex.__file__).resolve().parents[3]
    raw = (root / "objects.vstd").read_bytes()
    doc = json.loads(raw)
    objs = package_manifest.validate_bridge(doc)
    owner = next(x for x in objs if x.object_id == "vstd-sim-resource-measurement")
    v = next(x for x in objs if x.object_id == "verifier-core-self")
    coll = composition_digest(objs)
    dispatcher = Path(ex.__file__)
    route = next(
        r for r in obligation_catalog() if r["coordinate"] == "MEASUREMENT-2.1"
    )

    def run(operation):
        grant = {
            "subject_digest": digest(dispatcher.with_name(impl.WORKER).read_bytes()),
            "operation": operation,
            "target_digest": ex.worker_reply_target(
                owner, coll, digest(dispatcher.read_bytes())
            ),
        }
        par = {"schema_version": PARENT_SCHEMA, "grants": [grant]}
        life = {
            "schema_version": LIFECYCLE_SCHEMA,
            "parent_digest": value_digest(par),
            "valid_from": 1,
            "valid_until": 120,
            "revoked_grant_digests": [],
        }
        auth = ex.WorkerExchangeAuthority(
            canonical_bytes(par),
            value_digest(par),
            lambda: (canonical_bytes(life), value_digest(life), 100),
        )
        h = HostWorkerAuthority(v.object_id, v.digest, coll, auth)
        s = InstanceEvidence(
            root,
            objs,
            p._semantic_namespace(doc),
            worker_exchange_authority=h.bind(v, coll),
            host_worker_authority=h,
            representation_updates=doc["representation_updates"],
        )
        out = ex.evaluate_selected(s, owner, route)
        return s, out

    declaring = owner
    owner = next(x for x in objs if x.object_id == "vstd-simulation")
    snap, check = run("worker.reply." + impl.ADAPTER)
    assert check and check["status"] == "PASS"
    family_id = coverage._MEASUREMENT_OWNER_FAMILY
    audit = profiles.declaration_field_evidence(family_id)
    family = {
        "obligation_id": family_id,
        "declaration_field_evidence": audit,
        "semantic_mapping_blocker": audit["reason"],
        "unmapped_declaration_fields": audit["unmapped_declaration_fields"],
    }
    clause = {
        "coordinate": route["coordinate"],
        "proposition_digest": route["proposition_digest"],
        "evidence_origin": "SOURCE_BOUND_FRESH_EXECUTION",
        "applicability": {"classification": "NECESSARY"},
        "checker_status": "PASS",
        "closure_status": "PASS",
        "selected_check_digest": value_digest(p._selected_check_reference(check)),
    }
    other = {"source": "independent-gap", "source_id": "retained"}
    residuals = [
        other,
        {"source": "admission-contract-semantic-remainder", "source_id": family_id, "status": "UNKNOWN",
         "question": "Fields: observation_time=PARTIAL, arrival_time=PARTIAL, uncertainty=BOUNDARY_EXCLUDED",
         "boundary": "Unresolved: observation_time=PARTIAL, arrival_time=PARTIAL, uncertainty=BOUNDARY_EXCLUDED"},
    ]

    def assess_owner(source=declaring, consumer=owner, selected=clause, review=family):
        return coverage._measurement_owner_remainder(
            residuals, snap, source, consumer, v, review, selected, route
        )

    remaining, proof = assess_owner()
    assert remaining == [other] and proof["consumer_digest"] == owner.digest
    assert proof["uncertainty"] == "NOT_ESTABLISHED_BEYOND_RAW_COUNTER_VALUES"
    assert all(x == "NOT_ESTABLISHED" for x in proof["limits"].values())
    assert assess_owner(source=owner) == (residuals, None)
    assert assess_owner(consumer=v) == (residuals, None)
    assert assess_owner(
        selected={**clause, "selected_check_digest": value_digest("unrelated")}
    ) == (residuals, None)
    assert assess_owner(review={**family, "semantic_mapping_blocker": "unrelated"}) == (
        residuals,
        None,
    )


def test_real_worker_deadline_and_bounded_returned_prefix():
    observation = observe_owned_runner()
    assert check_owned_runner(observation)

    for key, field, substitute in (
        ("timeout", "status", "EXITED"),
        ("exited", "cleanup", "UNKNOWN"),
        ("stdout_limit", "stdout", 1048577),
        ("stderr_limit", "stderr_overflowed", False),
    ):
        changed = deepcopy(observation)
        changed["observed"][key][field] = substitute
        assert not check_owned_runner(changed)

    changed = deepcopy(observation)
    changed["selected_seconds"]["verifier-manifest-publication-1"] = 31
    assert not check_owned_runner(changed)


def test_injected_transport_cannot_count_as_production(monkeypatch):
    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: None)
    with pytest.raises(ValueError, match="PRODUCTION_WORKER_TRANSPORT_DIFFERED"):
        observe_owned_runner()


def test_progress_field_requires_current_declaration_and_verified_replay():
    from verifier.runtime import package_contract_coverage as coverage
    from verifier.runtime import package_manifest_migration as migration

    root = Path(__file__).resolve().parents[1]
    document = migration.expand_compact_document(json.loads((root / "objects.vstd").read_bytes()))
    owner = "vstd-package-worker-exchange"
    family = coverage._WORKER_PROGRESS_FAMILY
    registered = next(row for row in document["namespace"]["objects"] if row["object_id"] == owner)
    current = registered["obligations"][family]["declaration"]
    assert migration.value_digest(current) in {
        coverage._WORKER_LEGACY_PROGRESS_DECLARATION, coverage._WORKER_OWNED_PROGRESS_DECLARATION,
    }
    legacy = dict(current, liveness=(
        "A 30-second subprocess timeout bounds waiting under the host contract; "
        "output is bounded after capture, not streaming memory."
    ))
    updated = dict(current, liveness=(
        "Under a responsive host, the production dispatcher waits for the launched worker using "
        "the selected adapter's finite deadline (30 seconds by default, integer range 1 through 90 seconds). "
        "It polls exit, elapsed time and spooled output, then checks owned-process cleanup separately. "
        "Returned output prefixes are bounded to 1048576 standard-output bytes and 65536 standard-error bytes. "
        "Launch time, total wall time, disk consumption and eventual worker success are outside this bound."
    ))
    fields = [
        {"field": "liveness", "status": "BOUNDARY_EXCLUDED"},
        {"field": "recovery", "status": "PARTIAL"},
    ]
    clause = {
        "closure_status": "PASS", "checker_status": "PASS",
        "applicability": {"classification": "NECESSARY"},
        "evidence_origin": "SOURCE_BOUND_FRESH_EXECUTION",
        "checked_local_recovery": True,
        "checked_owned_worker_liveness": True,
    }

    def check(declaration=updated, proof=clause, object_id=owner, selected_fields=fields):
        kinds = SimpleNamespace(declarations={owner: {"obligations": {family: {"declaration": declaration}}}})
        return coverage._worker_progress_declaration(object_id, kinds, family, selected_fields, {"PROTOCOL-2.2": proof})

    assert check()
    assert not check(declaration=legacy)
    assert not check(proof={**clause, "checked_owned_worker_liveness": False})
    assert not check(proof={**clause, "evidence_origin": "INSTALLED_SOURCE_VARIANT_APPLICABILITY_REVIEW"})
    assert not check(object_id="other-protocol")
    assert not check(selected_fields=fields[:1])

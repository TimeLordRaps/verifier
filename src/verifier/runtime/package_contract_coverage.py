"""Assess the package contract denominator for Verifier Standard (VSTD).

Terminology: identifier (ID); application programming interface (API);
command-line interface (CLI).

This is the aggregation checker, not a subject executor or a receipt importer.
It rebuilds expected clauses from installed contracts and source-derived kinds,
then checks the current invocation's results. A complete finite route join is
not a complete kind contract: the semantic questions remain separately visible.
No caller-authored list, applicability prose or PASS string closes that gap.
"""
from __future__ import annotations

from collections import Counter
from copy import deepcopy
from typing import Any, TYPE_CHECKING

from verifier.core.namespace import NamespaceObject, composition_digest
from verifier.domains.inventory import build_234_inventory
from verifier.runtime.namespace_contracts import registry_document
from verifier.runtime.tier_zero_profile import (
    canonical_bytes,
    validate_applicability_binding,
    value_digest,
)
from verifier.runtime import (
    added_kind_behavioral_routes,
    package_contract_profiles,
    package_execution,
    package_source_contracts,
)
from verifier.runtime.package_kind_requirements import accepts_subject

if TYPE_CHECKING:
    from verifier.runtime.package_kind_requirements import KindRequirements
    from verifier.runtime.tier_zero_reasoning.integration import RootReasonSelection


SCHEMA = "verifier-package-contract-coverage-2"
_CONSEQUENCE_FAMILIES = {
    "MARKET": "REAL_MARKET",
    "ROBOT": "REAL_PHYSICAL",
    "FINBOT": "REAL_FINANCIAL",
}
_APPLICABILITY_ASSESSMENT_KEYS = {
    "kind", "status", "reason", "effect_domain", "object_denominator",
    "reviewed_object_count", "applies_count", "does_not_apply_count",
    "unresolved_count", "invalid_count", "carrier_count", "carriers",
    "next_unresolved", "missing_object_ids", "extra_object_ids",
    "checker_or_specimen_execution_is_carrier_evidence",
    "source_binding_digest", "source_bound_refutation_count",
    "evidence_digest",
}


class _BehavioralRouteSnapshot:
    """Reuse an exact recognized row only within its selecting invocation."""

    def __init__(self) -> None:
        self._recognized: dict[int, tuple[dict[str, Any], dict[str, Any], bytes]] = {}

    def matches(self, route: dict[str, Any]) -> bool:
        identity = id(route)
        held = self._recognized.get(identity)
        if held is not None:
            if route != held[1] or canonical_bytes(route) != held[2]:
                raise ValueError("PACKAGE_BEHAVIORAL_ROUTE_CHANGED_DURING_ASSESSMENT")
            return True
        if not added_kind_behavioral_routes.is_route(route):
            return False
        self._recognized[identity] = (route, deepcopy(route), canonical_bytes(route))
        return True

    def recapture(self) -> None:
        for route, opening, opening_wire in self._recognized.values():
            if (route != opening or canonical_bytes(route) != opening_wire
                    or not added_kind_behavioral_routes.is_route(route)):
                raise ValueError("PACKAGE_BEHAVIORAL_ROUTE_CHANGED_DURING_ASSESSMENT")


def _is_digest(value: Any) -> bool:
    return (
        type(value) is str
        and len(value) == 71
        and value.startswith("sha256:")
        and all(character in "0123456789abcdef" for character in value[7:])
    )


def _promoted_applicability_status(
    family: str,
    assessment: Any,
) -> str:
    """Accept only the exact internally generated promotion receipt.

    UNKNOWN needs no promotion validation because it always remains a
    residual.  NECESSARY and source-bound CONDITION_NOT_MET can change the
    route denominator, so their compact receipt is validated before either is
    allowed to do so.  This validates a digest over the receipt; it does not
    re-hash the package GRAPH outside the promotion computation.
    """
    if not isinstance(assessment, dict) or assessment.get("status") == "UNKNOWN":
        return "UNKNOWN"
    if set(assessment) != _APPLICABILITY_ASSESSMENT_KEYS:
        return "UNKNOWN"
    if (
        assessment.get("kind") != family
        or assessment.get("effect_domain") != _CONSEQUENCE_FAMILIES[family]
        or type(assessment.get("reason")) is not str
        or not assessment["reason"].strip()
        or assessment.get("checker_or_specimen_execution_is_carrier_evidence")
            is not False
        or not _is_digest(assessment.get("source_binding_digest"))
        or not _is_digest(assessment.get("evidence_digest"))
        or assessment["evidence_digest"] != value_digest({
            key: value for key, value in assessment.items()
            if key != "evidence_digest"
        })
    ):
        return "UNKNOWN"
    count_names = (
        "object_denominator", "reviewed_object_count", "applies_count",
        "does_not_apply_count", "unresolved_count", "invalid_count",
        "carrier_count", "source_bound_refutation_count",
    )
    if any(
        type(assessment.get(name)) is not int or assessment[name] < 0
        for name in count_names
    ):
        return "UNKNOWN"
    denominator = assessment["object_denominator"]
    if (
        denominator <= 0
        or assessment["reviewed_object_count"]
            != assessment["applies_count"]
                + assessment["does_not_apply_count"]
                + assessment["unresolved_count"]
        or denominator
            != assessment["reviewed_object_count"] + assessment["invalid_count"]
        or assessment.get("missing_object_ids") != []
        or assessment.get("extra_object_ids") != []
        or type(assessment.get("carriers")) is not list
        or assessment["carrier_count"] != len(assessment["carriers"])
    ):
        return "UNKNOWN"
    carriers = assessment["carriers"]
    if any(
        type(row) is not dict
        or set(row) != {"object_id", "basis"}
        or type(row["object_id"]) is not str
        or not row["object_id"]
        or row["basis"] not in {
            "SOURCE_CLASSIFICATION_APPLIES",
            "DECLARED_" + _CONSEQUENCE_FAMILIES[family] + "_EFFECT",
        }
        for row in carriers
    ) or len({row["object_id"] for row in carriers}) != len(carriers):
        return "UNKNOWN"
    status = assessment.get("status")
    if status == "NECESSARY":
        return status if carriers else "UNKNOWN"
    if status == "SOURCE_BOUND_CONDITION_NOT_MET" and (
        assessment["applies_count"] == 0
        and assessment["does_not_apply_count"] == denominator
        and assessment["unresolved_count"] == 0
        and assessment["invalid_count"] == 0
        and assessment["carrier_count"] == 0
        and assessment["source_bound_refutation_count"] == denominator
        and assessment.get("next_unresolved") is None
    ):
        return status
    return "UNKNOWN"


def _family_profile_obligations(
    matrix_kinds: dict[str, Any],
    family: str,
) -> list[dict[str, Any]]:
    """Return the exact installed family IDs even if matrix output is damaged."""
    rows = matrix_kinds.get(family, {}).get("profile_obligations", [])
    if type(rows) is list and rows and all(
        type(row) is dict
        and type(row.get("obligation_id")) is str
        and row.get("earliest_executable_tier") in (1, 2, 3)
        for row in rows
    ):
        return rows
    installed = package_contract_profiles.profile(family)
    if installed is None:
        return []
    return [
        {
            "obligation_id": obligation_id,
            "earliest_executable_tier": min(
                int(coordinate.split("-", 1)[1].split(".", 1)[0])
                for coordinate in coordinates
            ),
        }
        for obligation_id, coordinates
        in installed["family_obligation_route_mapping"].items()
    ]


def _package_global_applicability_residuals(
    matrix: dict[str, Any],
    subjects: dict[str, NamespaceObject],
    kinds: KindRequirements,
    *,
    verifier_id: str,
) -> list[dict[str, Any]]:
    """Carry package-wide consequence UNKNOWN into one verifier-bound ledger.

    A family with zero effective objects still has an applicability question;
    otherwise omission of every MARKET/ROBOT/FINBOT label could erase the very
    obligations that detect mislabeling. Exact all-object source-bound
    CONDITION_NOT_MET closes the family only when the manifest also contains no
    effective carrier. A source-bound NECESSARY result must have an effective
    role so its installed routes remain in the ordinary instance denominator.
    """
    assessments = matrix.get("package_instance_applicability_assessments")
    matrix_kinds = matrix.get("kinds")
    if type(assessments) is not dict:
        assessments = {}
    if type(matrix_kinds) is not dict:
        matrix_kinds = {}
    effective_by_kind = {
        family: sorted(
            object_id
            for object_id in subjects
            if family in set(kinds.kinds(object_id))
        )
        for family in _CONSEQUENCE_FAMILIES
    }
    residuals: list[dict[str, Any]] = []
    for family in sorted(_CONSEQUENCE_FAMILIES):
        assessment = assessments.get(family)
        status = _promoted_applicability_status(family, assessment)
        effective = effective_by_kind.get(family, [])
        if status == "UNKNOWN":
            reason = (
                assessment.get("reason")
                if isinstance(assessment, dict) else None
            )
            question = (
                "Resolve every exact source-owned package object for " + family
                + "; UNKNOWN applicability is not an exemption even when no "
                "effective object currently carries the role."
            )
        elif status == "NECESSARY" and not effective:
            reason = (
                "Source-bound package evidence selects at least one " + family
                + " carrier, but the admitted package GRAPH has no effective "
                + family + " object; its routes cannot disappear by mislabeling."
            )
            question = (
                "Reconcile the source carrier with an effective package role and "
                "execute every installed family route."
            )
        elif status == "SOURCE_BOUND_CONDITION_NOT_MET" and effective:
            reason = (
                "The source review refutes " + family + " over its exact object "
                "denominator, but the admitted package GRAPH still assigns that "
                "effective role."
            )
            question = (
                "Reconcile the manifest role with current source before treating "
                "the family condition as not met."
            )
        else:
            continue
        if type(reason) is not str or not reason.strip():
            reason = "Package-wide consequence applicability remains unresolved."
        obligations = _family_profile_obligations(matrix_kinds, family)
        for obligation in obligations:
            if type(obligation) is not dict:
                continue
            obligation_id = obligation.get("obligation_id")
            earliest = obligation.get("earliest_executable_tier")
            if type(obligation_id) is not str or earliest not in (1, 2, 3):
                continue
            residuals.append({
                "source": "admission-contract-semantic-remainder",
                "source_id": obligation_id,
                "reason": reason,
                "status": "UNKNOWN",
                "question": question,
                "mechanism": (
                    "verifier.runtime.package_contract_profiles."
                    "reconcile_package_instance_applicability"
                ),
                "boundary": (
                    "Package-global applicability is bound to verifier "
                    + verifier_id
                    + ". Only exact all-object source-bound CONDITION_NOT_MET "
                    "with no effective manifest carrier closes this obligation; "
                    "checker/specimen PASS, zero objects, or an OBJECT label does not."
                ),
                "tier": earliest,
                "next_action": [
                    "vstd", "gate", "--object", verifier_id,
                    "--obligation", obligation_id,
                ],
            })
    return residuals


def _gate_action(coordinate: str, clause: dict[str, Any] | None,
                 route_obligations: dict[str, str] | None, route_tier: int) -> list[str]:
    """Return the exact gate action for one route, never a coordinate as obligation.

    A present clause names its own obligation. A missing clause is bound through
    the installed route catalog; an unbound coordinate falls back to its tier's
    polish action rather than inventing an obligation identifier.
    """
    if clause is not None:
        obligation_id = clause["obligation_id"]
    else:
        if route_obligations is None:
            # Direct callers do not own a catalog snapshot. Assessment passes
            # its already-selected mapping, so package-wide cost stays bounded.
            from verifier.runtime.manifest_gate import obligation_catalog
            route_obligations = {
                row["coordinate"]: row["obligation_id"] for row in obligation_catalog()
            }
        obligation_id = route_obligations.get(coordinate)
    if obligation_id is None:
        return ["vstd", "polish", str(route_tier)]
    return ["vstd", "gate", "--object", "{object_id}", "--obligation", obligation_id]


def _retained_typed_request_check(identifier, kinds, obligation_id, unmapped, clauses):
    from verifier.runtime import retained_request_execution as archive
    if identifier != archive.OWNER:
        return False
    requirements = {
        "PROTOCOL-0.2-ordering-and-replay": (archive.AUTHORITY, {("message_authority", "PARTIAL")},
            "sha256:82dee26a534233192cd625efbc0d92d505238e6d71c3f2ce701ca41f10668114"),
        "PROTOCOL-0.3-failures-and-progress": (archive.RECOVERY,
            {("liveness", "BOUNDARY_EXCLUDED"), ("recovery", "PARTIAL")},
            "sha256:382a65a69595d596ccdf68c1c8748b9ea27373bca6090ad46e37db358b9314d3"),
    }
    if obligation_id not in requirements:
        return False
    coord, fields, declaration_digest = requirements[obligation_id]
    owner = kinds.declarations.get(identifier, {})
    declaration = owner.get("obligations", {}).get(obligation_id, {}).get("declaration", {})
    check = clauses.get(coord, {})
    return (owner.get("object_id") == identifier and owner.get("kind") == "PROTOCOL"
            and {s[5:] for s in owner.get("surfaces", []) if s.startswith("file:")} ==
                {p for p, _, _, _ in archive._enrolled_pairs()}
            and value_digest(declaration) == declaration_digest
            and {(field.get("field"), field.get("status")) for field in unmapped} == fields
            and check.get("closure_status") == "PASS" and check.get("checker_status") == "PASS"
            and check.get("applicability", {}).get("classification") == "NECESSARY"
            and check.get("evidence_origin") == "SOURCE_BOUND_FRESH_EXECUTION"
            and _is_digest(check.get("selected_check_digest")))


def _measurement_observation_field(identifier, kinds, obligation_id, clauses):
    if (identifier != "vstd-simulation"
            or obligation_id != "MEASUREMENT-0.2-units-time-and-uncertainty"):
        return False
    owner = getattr(kinds, "declarations", {}).get(identifier, {})
    declaration = owner.get("obligations", {}).get(obligation_id, {}).get("declaration", {})
    check = clauses.get("MEASUREMENT-2.1", {})
    return (owner.get("object_id") == identifier and owner.get("kind") == "SIM"
            and "file:src/verifier/domains/contracts/sim_fresh_worker.py" in owner.get("surfaces", [])
            and declaration.get("observation_time") ==
            "Each transition interval; elapsed thread time is not a wall-clock timestamp."
            and check.get("checking_mechanism") == "verifier.runtime.resource_measurement_execution.evaluate"
            and check.get("closure_status") == "PASS" and check.get("checker_status") == "PASS"
            and check.get("applicability", {}).get("classification") == "NECESSARY"
            and check.get("evidence_origin") == "SOURCE_BOUND_FRESH_EXECUTION"
            and _is_digest(check.get("selected_check_digest")))


def _measurement_arrival_field(identifier, kinds, obligation_id, clauses):
    if not _measurement_observation_field(identifier, kinds, obligation_id, clauses):
        return False
    from verifier.runtime import resource_measurement_execution as measurement

    declaration = kinds.declarations[identifier]["obligations"][obligation_id]["declaration"]
    route = next(r for r in measurement.catalog() if r["coordinate"] == "MEASUREMENT-2.1")
    return (declaration.get("arrival_time") ==
            "Parent receives the bounded completed-process response; no absolute arrival timestamp or latency guarantee is exported."
            and clauses["MEASUREMENT-2.1"].get("proposition_digest") == route["proposition_digest"])


_SIM_UNCERTAINTY_BOUNDARY = (
    "Two fresh software-counter captures bind this uncertainty interpretation. Instrument resolution, "
    "tracer overhead, host honesty, physical calibration, and statistical error remain NOT_ESTABLISHED."
)


_WORKER_MESSAGE_AUTHORITY_BOUNDARY = (
    "The installed dispatcher and invoking interpreter are trusted. The kernel checks an artifact grant "
    "for the first nested local worker reply at dispatch and acceptance. External sender identity, "
    "authority for the outer invocation, and future authorization remain unestablished."
)


def _verified_worker_protocol_observations(evidence, item, route, selected):
    from verifier.runtime import package_polish, worker_protocol_execution as worker

    if evidence is None or item is None or item.object_id != "vstd-package-worker-exchange":
        return None
    key = (item.object_id, worker.ADAPTER)
    if key not in evidence.executions or key not in evidence.execution_transports:
        return None
    # Replay the independently retained parent observation and source census. This
    # installed route checks the local grant during both dispatch and acceptance.
    full = package_execution.evaluate_selected(evidence, item, route, cached_only=True)
    if type(full) is not dict or full.get("status") != "PASS":
        return None
    reference = selected.get("schema_version") == "verifier-package-check-reference-1"
    expected = package_polish._selected_check_reference(full) if reference else full
    if selected != expected:
        return None
    return full["replay"]["observations"]


_WORKER_PROGRESS_FAMILY = "PROTOCOL-0.3-failures-and-progress"
_WORKER_LEGACY_PROGRESS_DECLARATION = "sha256:d26bd27f4a3beb2e9e26efa646c5c82c943a7872b603ce1bef63696b3e7e320b"
_WORKER_OWNED_PROGRESS_DECLARATION = "sha256:d8f3687db1a8bd7781a71842a40185f40b8cd4d3441e0b360c1583921140a3b2"


def _worker_progress_declaration(object_id, kinds, obligation_id, fields, clauses):
    if object_id != "vstd-package-worker-exchange" or obligation_id != _WORKER_PROGRESS_FAMILY:
        return False
    declaration = kinds.declarations[object_id]["obligations"][obligation_id]["declaration"]
    clause = clauses.get("PROTOCOL-2.2", {})
    return (value_digest(declaration) == _WORKER_OWNED_PROGRESS_DECLARATION
            and len(fields) == 2
            and {(field.get("field"), field.get("status")) for field in fields}
                == {("liveness", "BOUNDARY_EXCLUDED"), ("recovery", "PARTIAL")}
            and clause.get("closure_status") == clause.get("checker_status") == "PASS"
            and clause.get("applicability", {}).get("classification") == "NECESSARY"
            and clause.get("evidence_origin") == "SOURCE_BOUND_FRESH_EXECUTION"
            and clause.get("checked_local_recovery") is True
            and clause.get("checked_owned_worker_liveness") is True)


_WORKER_TRANSACTION_FAMILY = "TRANSACTION-0.1-effects-and-authority"
_WORKER_TRANSACTION_LAUNCH_SOURCES = {
    "runtime/package_execution.py": "sha256:7119312db5de5b922296cee09e241e8edfd1f21895578513f8e62faf06a8f961",
    "runtime/worker_protocol_execution.py": "sha256:7d83b0403603ccaee190379aa58250f3fd3f88691303f07f0ec91ce99ee1cf98",
    "runtime/package_execution_observation.py": "sha256:bfcfbe358b503aac11edc41e58577754cfb8e23dc0282e10288158cf20ba4e9c",
}
_WORKER_TRANSACTION_BOUNDARY = (
    "The trusted host selects and launches one installed worker with its own isolated interpreter. "
    "The host-selected parent grant authorizes only the worker reply at this object and collection. "
    "External identity, authority for arbitrary launches and child effects remain unestablished."
)



_MEASUREMENT_OWNER_FAMILY = "MEASUREMENT-0.2-units-time-and-uncertainty"
_MEASUREMENT_OWNER_PINS = {
    "runtime/resource_measurement_worker.py": "sha256:5a171c78633300eec5876e7c125fa9a15ee08985e0fd3d1620ffdaa948a9d3c8",
    "runtime/resource_measurement_execution.py": "sha256:3be29eff01b17975075fede6b96a18121f1863332aa8be4b0f792ab601e1f29c",
    "domains/contracts/sim_resource_fresh.py": "sha256:b5259a07961d2b5dc09cc30b763ae479aeb3d328d28560bf0b3d3b7b00d0dc5b",
    "domains/contracts/sim_fresh_worker.py": "sha256:937a96ee1afe6c86616364d561426e0cb3a832f96ea789c489ffae1c5124a015",
}


def _measurement_owner_evidence(snapshot, declaring, consumer, verifier, family, clause, route):
    """Join the declared acquisition boundary to one commissioned simulation route."""
    from dataclasses import replace
    from verifier.runtime import package_polish, resource_measurement_execution as measurement
    from verifier.runtime.package_instance_evidence import HostWorkerAuthority

    if snapshot is None or consumer is None or route is None or not isinstance(snapshot.host_worker_authority, HostWorkerAuthority):
        return None
    if declaring.object_id != "vstd-sim-resource-measurement" or consumer.object_id != "vstd-simulation":
        return None
    if declaring not in snapshot.objects or consumer not in snapshot.objects or verifier not in snapshot.objects:
        return None
    audit = package_contract_profiles.declaration_field_evidence(_MEASUREMENT_OWNER_FAMILY)
    if (family.get("obligation_id") != _MEASUREMENT_OWNER_FAMILY or family.get("declaration_field_evidence") != audit
            or family.get("semantic_mapping_blocker") != audit["reason"]
            or family.get("unmapped_declaration_fields") != audit["unmapped_declaration_fields"]
            or route.get("coordinate") != "MEASUREMENT-2.1" or clause.get("coordinate") != route["coordinate"]
            or clause.get("proposition_digest") != route["proposition_digest"]
            or clause.get("applicability", {}).get("classification") != "NECESSARY"
            or clause.get("checker_status") != "PASS" or clause.get("closure_status") != "PASS"
            or clause.get("evidence_origin") != "SOURCE_BOUND_FRESH_EXECUTION"):
        return None
    binding = snapshot.rows[declaring.object_id]["obligations"].get(_MEASUREMENT_OWNER_FAMILY, {})
    if value_digest(binding.get("declaration")) != "sha256:71712e8388020f2d1bf9e888b295ec8e28dbd29710a5b6636fcc748b675907a8":
        return None
    key = consumer.object_id, measurement.ADAPTER
    try:
        check = package_execution.evaluate_selected(snapshot, consumer, route, cached_only=True)
        if not check or check["status"] != "PASS":
            return None
        if clause.get("selected_check_digest") not in (value_digest(check), value_digest(package_polish._selected_check_reference(check))):
            return None
        for path, approved in _MEASUREMENT_OWNER_PINS.items():
            owner = declaring if path.startswith("runtime/") else consumer
            surface = "file:src/verifier/" + path
            if [row["object_id"] for row in snapshot.rows.values() if surface in row["surfaces"]] != [owner.object_id]:
                return None
            if check["replay"]["source_pins"].get(path) != approved:
                return None
        auth = snapshot.host_worker_authority.bind(verifier, snapshot.collection_digest)
        if auth is not snapshot.worker_exchange_authority:
            return None
        receipt = snapshot.worker_exchange_receipts[key]
        life, digest, now = auth.read_current_lifecycle()
        start = receipt["dispatch_authority"]["evaluation_time"]
        finish = receipt["acceptance_authority"]["evaluation_time"]
        if not start <= finish <= now:
            return None
        package_execution.verify_delegated_exchange(receipt, snapshot.execution_transports[key],
            item=consumer, selection=check["selection"], collection_digest=snapshot.collection_digest,
            dispatch_authority=replace(auth, read_current_lifecycle=lambda: (life, digest, start)),
            acceptance_authority=replace(auth, read_current_lifecycle=lambda: (life, digest, finish)))
        observations = check["replay"]["observations"]
        if not measurement.check_observations(route["coordinate"], observations):
            return None
        return {"source_owner_digest": declaring.digest, "consumer_digest": consumer.digest,
                "collection_digest": snapshot.collection_digest, "selected_check_digest": value_digest(check),
                "uncertainty": observations["claim_scope"]["uncertainty"], "limits": observations["claim_scope"]["uncertainty_limits"]}
    except (KeyError, OSError, TypeError, ValueError):
        return None


def _selected_local_history(snapshot,item,route,selected):
    """Return bounded local history only for this exact, presently authorized execution."""
    from verifier.runtime import local_ledger_history as hist, package_execution as ex
    from verifier.runtime.manifest_gate import obligation_catalog
    if item.object_id != hist.OWNER or route.get('coordinate') != 'LEDGER-1.1' or item not in snapshot.objects:
        return None
    canonical=[row for row in obligation_catalog() if row.get('coordinate')=='LEDGER-1.1']
    if canonical != [route]:
        return None
    current=ex.evaluate_selected(snapshot,item,route,cached_only=True)
    if not current or current.get('status')!='PASS' or current!=selected:
        return None
    proof=current.get('commissioned_local_history')
    if not proof or proof.get('object_digest')!=item.digest or proof.get('collection_digest')!=snapshot.collection_digest:
        return None
    host=snapshot.host_worker_authority
    verifier=next((obj for obj in snapshot.objects if obj.object_id==host.verifier_id),None) if host else None
    if verifier is None:
        return None
    _,grant=hist.append_action(verifier,item,snapshot.collection_digest)
    if (proof.get('grant_digest')!=value_digest(grant) or proof.get('operation')!='ledger.append'
            or proof.get('local_history')!='READ_ONLY_REPLAYED' or proof.get('external_host_identity')!='NOT_ESTABLISHED'
            or proof.get('physical_ledger_uniqueness')!='NOT_ESTABLISHED'):
        return None
    return {'local_history':proof,'selected_route_digest':value_digest(selected),
            'external_host_identity':'UNKNOWN','physical_ledger_uniqueness':'UNKNOWN'}


_LEDGER_HISTORY_SOURCES = {'src/verifier/runtime/polish_invocation_ledger.py': 'sha256:f5a93c6ac52b62a2290d369149057328310494257063449930a79f39a57f9a6b', 'src/verifier/runtime/local_ledger_controls.py': 'sha256:524553a446e556f9ce97bd4911fa480304d72799013082a76fd6f68172907f98', 'src/verifier/runtime/local_ledger_control_checks.py': 'sha256:d78330f346cb80ca09dadc60806cd41e3c3f943968bc0eff18c40822d0d5d7db', 'src/verifier/runtime/local_ledger_execution.py': 'sha256:73eba23799dc6ceb8d865c5c65ee578223a78a4d0a4eb50d3b0861fd4d3b9ff3', 'src/verifier/runtime/local_ledger_history.py': 'sha256:9136e1999b5a444451c08a1bb7527b54428e0c842019bbea3d6a7385f67d24de', 'src/verifier/runtime/local_ledger_worker.py': 'sha256:64a3f39ea4ce6eb7f5379712992e53c66f85e6fe76a5d79dbd18ee6de2fa56a1'}

_LEDGER_AUTHORITY_FAMILY = "LEDGER-0.1-authoritative-history"
_LEDGER_LEGACY_HISTORY_DECLARATION = "sha256:dc5ede99cad9c4ae6627487a685ea54ee6fd01f5221e4b5918a0ec905a03ad02"
_LEDGER_AMENDED_HISTORY_DECLARATION = "sha256:c61af8835f28540c9fce46e459c14fb1c35b8edbaeddad8a017241091a4a6098"
_LEDGER_AMENDED_HISTORY_BINDING = "sha256:19fedf0e575e8ea4b18bda98d8a726d9878e3e77969eb3441bb793fc331c65a7"
_LEDGER_AUTHORITY_ROLE = "sha256:f3bd7c8742a056789fca1ac6793692ab8825e8ffa727ca8c250528738bfddfb7"


def _ledger_history_clause(snapshot, item, route, clause):
    from verifier.runtime import package_polish
    if snapshot is None or route is None or clause.get("applicability", {}).get("classification") != "NECESSARY":
        return None
    if (clause.get("coordinate") != "LEDGER-1.1" or clause.get("proposition_digest") != route.get("proposition_digest")
            or clause.get("checker_status") != "PASS" or clause.get("closure_status") != "PASS"
            or clause.get("evidence_origin") != "SOURCE_BOUND_FRESH_EXECUTION"):
        return None
    owner = snapshot.rows.get(item.object_id, {})
    binding = owner.get("obligations", {}).get(_LEDGER_AUTHORITY_FAMILY, {})
    declaration = value_digest(binding.get("declaration"))
    if declaration not in {_LEDGER_LEGACY_HISTORY_DECLARATION, _LEDGER_AMENDED_HISTORY_DECLARATION}:
        return None
    if declaration == _LEDGER_AMENDED_HISTORY_DECLARATION and not _amended_ledger_authority_owner(owner):
        return None
    refs = owner.get("classification", {}).get("LEDGER", {}).get("evidence", [])
    if len(refs) != len(_LEDGER_HISTORY_SOURCES) or {r["path"]:r["sha256"] for r in refs} != _LEDGER_HISTORY_SOURCES:
        return None
    check = package_execution.evaluate_selected(snapshot, item, route, cached_only=True)
    if not check or check.get("status") != "PASS":
        return None
    if clause.get("selected_check_digest") not in (
            value_digest(check), value_digest(package_polish._selected_check_reference(check))):
        return None
    for n,h in _LEDGER_HISTORY_SOURCES.items():
        if check.get("replay", {}).get("source_pins", {}).get(n.removeprefix("src/verifier/")) != h:
            return None
    return _selected_local_history(snapshot,item,route,check)

def _amended_ledger_authority_owner(owner):
    """Recognize the exact reviewed authority binding and its ledger owner."""
    role = owner.get("classification", {}).get("LEDGER", {})
    binding = owner.get("obligations", {}).get(_LEDGER_AUTHORITY_FAMILY, {})
    return (owner.get("object_id") == "vstd-invocation-ledger" and owner.get("kind") == "LEDGER"
            and {surface[5:] for surface in owner.get("surfaces", ()) if surface.startswith("file:")}
                == set(_LEDGER_HISTORY_SOURCES)
            and value_digest(role) == _LEDGER_AUTHORITY_ROLE
            and value_digest(binding) == _LEDGER_AMENDED_HISTORY_BINDING)


def _ledger_authority_remainder(residuals, owner, fields, local_history_evidence):
    """Discharge only the amended authority field after the fresh checked append."""
    if (local_history_evidence is None or not _amended_ledger_authority_owner(owner)
            or [(field.get("field"), field.get("status")) for field in fields] != [("authority", "PARTIAL")]):
        return residuals
    matches = [row for row in residuals if (row["source"], row["source_id"]) ==
               ("admission-contract-semantic-remainder", _LEDGER_AUTHORITY_FAMILY)]
    if len(matches) != 1 or matches[0]["status"] != "UNKNOWN":
        return residuals
    return [row for row in residuals if row is not matches[0]]


def _measurement_owner_remainder(residuals, snapshot, declaring, consumer, verifier, family, clause, route):
    evidence = _measurement_owner_evidence(snapshot, declaring, consumer, verifier, family, clause, route)
    if evidence is None:
        return residuals, None
    fields = family["unmapped_declaration_fields"]
    if [(field["field"], field["status"]) for field in fields] != [
            ("observation_time", "PARTIAL"), ("arrival_time", "PARTIAL"), ("uncertainty", "BOUNDARY_EXCLUDED")]:
        return residuals, None
    summary = ", ".join(f"{field['field']}={field['status']}" for field in fields)
    remaining = []
    for residual in residuals:
        if (residual.get("source"), residual.get("source_id")) != (
                "admission-contract-semantic-remainder", _MEASUREMENT_OWNER_FAMILY):
            remaining.append(residual)
            continue
        if residual.get("status") != "UNKNOWN" or any(
                summary not in residual.get(key, "") for key in ("question", "boundary")):
            return residuals, None
        if (evidence["uncertainty"] == "NOT_ESTABLISHED_BEYOND_RAW_COUNTER_VALUES"
                and evidence["limits"] == dict.fromkeys((
                    "instrument_resolution", "tracer_overhead", "host_honesty", "statistical_error",
                ), "NOT_ESTABLISHED")):
            continue
        remaining.append({**residual, "question": residual["question"].replace(summary, "uncertainty=BOUNDARY_EXCLUDED"),
                          "boundary": residual["boundary"].replace(summary, "uncertainty=BOUNDARY_EXCLUDED"),
                          "checked_fields": ["observation_time", "arrival_time"],
                          "remaining_fields": [{"field": "uncertainty", "status": "BOUNDARY_EXCLUDED"}]})
    return remaining, evidence


def _worker_transaction_authorization(evidence, item, verifier, owner, family, protocol_clause, route):
    """Join the declared local launch boundary to its own commissioned, current protocol exchange."""
    from dataclasses import replace
    from verifier.runtime import package_polish, worker_protocol_execution as worker
    from verifier.runtime.package_instance_evidence import HostWorkerAuthority

    audit = family.get("declaration_field_evidence") or {}
    fields = audit.get("unmapped_declaration_fields", ())
    if (family.get("obligation_id") != _WORKER_TRANSACTION_FAMILY
            or family.get("semantic_mapping_blocker") != audit.get("reason")
            or audit.get("status") != "UNKNOWN" or audit.get("status_counts") != {"MECHANIZED": 3, "PARTIAL": 1}
            or family.get("unmapped_declaration_fields") != fields
            or not _is_digest(audit.get("route_binding_digest"))
            or audit["route_binding_digest"] != audit.get("required_route_binding_digest")
            or not _is_digest(audit.get("source_binding_digest"))
            or audit["source_binding_digest"] != audit.get("required_source_binding_digest")):
        return None
    if (evidence is None or item.object_id != "vstd-package-worker-exchange"
            or owner.get("object_id") != item.object_id
            or "file:" + worker.IMPLEMENTATION not in owner.get("surfaces", ())
            or value_digest(owner.get("obligations", {}).get(_WORKER_TRANSACTION_FAMILY, {}).get("declaration"))
                != "sha256:38a5c610de0920f5d90dcfcc22be369f7cc05bc305cac436832ea7f649f87ff6"
            or [(f.get("field"), f.get("status")) for f in fields] != [("authorization", "PARTIAL")]
            or route is None or route.get("coordinate") != "PROTOCOL-1.1"
            or protocol_clause.get("coordinate") != route["coordinate"]
            or protocol_clause.get("checker_status") != "PASS" or protocol_clause.get("closure_status") != "PASS"
            or protocol_clause.get("applicability", {}).get("classification") != "NECESSARY"
            or not isinstance(evidence.host_worker_authority, HostWorkerAuthority)):
        return None
    try:
        authority = evidence.host_worker_authority.bind(verifier, evidence.collection_digest)
    except ValueError:
        return None
    if authority is not evidence.worker_exchange_authority:
        return None
    key = (item.object_id, worker.ADAPTER)
    if key not in evidence.execution_transports or key not in evidence.worker_exchange_receipts:
        return None
    check = package_execution.evaluate_selected(evidence, item, route, cached_only=True)
    if not check or check["status"] != "PASS":
        return None
    pins = check["replay"]["source_pins"]
    if any(pins.get(path) != expected for path, expected in _WORKER_TRANSACTION_LAUNCH_SOURCES.items()):
        return None
    compact = package_polish._selected_check_reference(check)
    if protocol_clause.get("selected_check_digest") not in (value_digest(check), value_digest(compact)):
        return None
    parent = evidence.execution_transports[key]
    receipt = evidence.worker_exchange_receipts[key]
    grant = receipt["acceptance_authority"]
    # Reconstruct the historical kernel verdicts from the host-selected bytes.
    # The receipt supplies the claimed times, never its own parent or lifecycle.
    try:
        lifecycle, lifecycle_digest, now = authority.read_current_lifecycle()
        dispatch_time = receipt["dispatch_authority"]["evaluation_time"]
        acceptance_time = grant["evaluation_time"]
        if not dispatch_time <= acceptance_time <= now:
            return None
        package_execution.verify_delegated_exchange(
            receipt, parent, item=item, selection=check["selection"], collection_digest=evidence.collection_digest,
            dispatch_authority=replace(authority, read_current_lifecycle=lambda: (lifecycle, lifecycle_digest, dispatch_time)),
            acceptance_authority=replace(authority, read_current_lifecycle=lambda: (lifecycle, lifecycle_digest, acceptance_time)),
        )
    except (KeyError, OSError, TypeError, ValueError):
        return None
    return {
        "source_coordinate": route["coordinate"], "source_result_digest": protocol_clause["selected_check_digest"],
        "object_digest": item.digest, "collection_digest": evidence.collection_digest,
        "selection_digest": check["selection_digest"], "parent_observation_digest": parent["observation_digest"],
        "worker": parent["worker"], "interpreter_flags": parent["flags"],
        "reply_grant_digest": grant["grant_digest"], "authority_parent_digest": authority.expected_parent_digest,
        "kernel_binding_digest": grant["binding_digest"], "boundary": _WORKER_TRANSACTION_BOUNDARY,
    }





def _verified_ledger_recovery(evidence, item, route, selected):
    """Recheck the selected record-integrity exchange and its recovery controls."""
    from verifier.runtime import local_ledger_execution as ledger, package_polish

    if evidence is None or item is None or item.object_id != "vstd-invocation-ledger":
        return False
    full = package_execution.evaluate_selected(evidence, item, route, cached_only=True)
    if type(full) is not dict or full.get("status") != "PASS":
        return False
    expected = (package_polish._selected_check_reference(full)
                if selected.get("schema_version") == "verifier-package-check-reference-1" else full)
    if selected != expected:
        return False
    # The same parent-observed exchange contains the persisted row, recorded
    # proposal, selected identity, missing store, and pre/post-commit faults.
    # Replay each independent oracle, including the transaction controls which
    # the record-integrity proposition by itself does not cover.
    try:
        return all(package_execution.check_executed(ledger, coordinate, full["replay"])
                   for coordinate in ("LEDGER-1.1", "LEDGER-3.1",
                                      "TRANSACTION-1.2", "TRANSACTION-2.1"))
    except (KeyError, TypeError, ValueError, OSError):
        return False


def _ledger_recovery_declaration(identifier, kinds, family, fields, clauses):
    if identifier != "vstd-invocation-ledger" or family != "LEDGER-0.3-correction-and-recovery":
        return False
    owner = kinds.declarations.get(identifier, {})
    declaration = owner.get("obligations", {}).get(family, {}).get("declaration")
    check = clauses.get("LEDGER-3.2", {})
    return (owner.get("object_id") == identifier and owner.get("kind") == "LEDGER"
            and {surface[5:] for surface in owner.get("surfaces", ()) if surface.startswith("file:")} ==
                set(_LEDGER_HISTORY_SOURCES)
            and value_digest(declaration) == "sha256:4d1b98199a22df3ee630690a32cf7e34da73b461085e57d2cab6bd4224d800d8"
            and sorted((field.get("field"), field.get("status")) for field in fields) ==
                [("reconciliation", "PARTIAL"), ("recovery", "PARTIAL")]
            and check.get("checked_local_reconciliation_and_recovery") is True
            and check.get("closure_status") == check.get("checker_status") == "PASS"
            and check.get("applicability", {}).get("classification") == "NECESSARY")


def _worker_message_authority(identifier, kinds, family, fields, clauses):
    if identifier != "vstd-package-worker-exchange" or family != "PROTOCOL-0.2-ordering-and-replay":
        return False
    owner = kinds.declarations.get(identifier, {})
    declaration = owner.get("obligations", {}).get(family, {}).get("declaration", {})
    clause = clauses.get("PROTOCOL-2.1", {})
    return (owner.get("object_id") == identifier
            and "file:src/verifier/runtime/package_execution.py" in owner.get("surfaces", ())
            and value_digest(declaration) == "sha256:0e3453b9c94b53c8e1b19e814cd2aee54e6dab7705fca0a5fac94a6bba5d8b51"
            and [(field.get("field"), field.get("status")) for field in fields] == [("message_authority", "PARTIAL")]
            and clause.get("closure_status") == clause.get("checker_status") == "PASS"
            and clause.get("applicability", {}).get("classification") == "NECESSARY"
            and clause.get("checked_local_message_authority") is True)


def _simulation_uncertainty_interpretation(identifier, kinds, obligation_id, unmapped, clauses):
    if not _measurement_arrival_field(identifier, kinds, obligation_id, clauses):
        return False
    declaration = kinds.declarations[identifier]["obligations"][obligation_id]["declaration"]
    expected = {("observation_time", "PARTIAL"), ("arrival_time", "PARTIAL"),
                ("uncertainty", "BOUNDARY_EXCLUDED")}
    return (value_digest(declaration) == "sha256:4f1c2fcedbaee50e99a8582dbcccac0db8e5d63e0c333ddcb1dc479d7d76410f"
            and len(unmapped) == len(expected)
            and {(field.get("field"), field.get("status")) for field in unmapped} == expected)


def _selected_provenance_observation(identifier, kinds, obligation_id, unmapped, clauses):
    """Bind the registered local decision engine's four rule fields to its actual behavioral check."""
    profiles = {
        "POLICY-0.1-rules-and-precedence": (
            "sha256:725e16d70a8eaeea89518acac4045aaa753ee7a46469e7d5923d762f002232da",
            [('decision_inputs', 'PARTIAL'), ('defaults', 'PARTIAL'), ('precedence', 'PARTIAL'), ('scope', 'PARTIAL')]),
        "POLICY-0.2-authority-and-exceptions": (
            "sha256:4c5b9c3900373e33575dea18bf092b963b92d4844e2605aca68a4df86b2b1fc5",
            [('activation', 'BOUNDARY_EXCLUDED'), ('authority', 'BOUNDARY_EXCLUDED'), ('exceptions', 'PARTIAL'), ('revisions', 'PARTIAL')]),
        "POLICY-0.3-enforcement-and-decisions": (
            "sha256:6a7def42b96cc3fd505e5c0fdf86fae7bd491c4d29201e051a3499317209de1c",
            [('bypass_handling', 'PARTIAL'), ('decision_evidence', 'PARTIAL'), ('enforcement_points', 'BOUNDARY_EXCLUDED'), ('unavailable_behavior', 'PARTIAL')]),
    }
    if identifier != "vstd-dataset-provenance-policy" or obligation_id not in profiles:
        return False
    from verifier.runtime import provenance_policy_execution as policy

    owner = kinds.declarations.get(identifier, {})
    declaration = owner.get("obligations", {}).get(obligation_id, {}).get("declaration", {})
    route = next(r for r in policy.catalog() if r["coordinate"] == policy.DECLARED_RULE_ROUTE)
    check = clauses.get(route["coordinate"], {})
    declaration_digest, fields = profiles[obligation_id]
    return (owner.get("object_id") == identifier and owner.get("kind") == "POLICY"
            and {s[5:] for s in owner.get("surfaces", ()) if s.startswith("file:")} == {
                policy.IMPLEMENTATION, "src/verifier/runtime/provenance_policy_execution.py",
                "src/verifier/runtime/provenance_policy_worker.py"}
            and value_digest(declaration) == declaration_digest
            and len(unmapped) == len(fields)
            and {(field.get("field"), field.get("status")) for field in unmapped} == set(fields)
            and check.get("proposition_digest") == route["proposition_digest"]
            and check.get("checking_mechanism") == route["checking_mechanism"]
            and check.get("closure_status") == check.get("checker_status") == "PASS"
            and check.get("applicability", {}).get("classification") == "NECESSARY"
            and check.get("evidence_origin") == "SOURCE_BOUND_FRESH_EXECUTION"
            and _is_digest(check.get("selected_check_digest")))


def _checked_provenance_rules(identifier, kinds, obligation_id, unmapped, clauses):
    return (obligation_id == "POLICY-0.1-rules-and-precedence"
            and _selected_provenance_observation(identifier, kinds, obligation_id, unmapped, clauses))


def _provenance_activation_revision_remainder(residuals, kinds, snapshot, item, unmapped, clauses):
    """Bind current graph activation and one-call license revisions only."""
    from verifier.runtime import package_polish, provenance_policy_execution as policy

    owner = "vstd-dataset-provenance-policy"
    family = "POLICY-0.2-authority-and-exceptions"
    if (snapshot is None or item is None or item.object_id != owner or item not in snapshot.objects
            or not _selected_provenance_observation(owner, kinds, family, unmapped, clauses)):
        return residuals, None
    candidates = [index for index, row in enumerate(residuals) if
                  (row.get("source"), row.get("source_id")) == ("admission-contract-semantic-remainder", family)]
    if len(candidates) != 1:
        return residuals, None
    index, = candidates
    before = residuals[index]
    summary = ", ".join(field["field"] + "=" + field["status"] for field in unmapped if field["field"] != "exceptions")
    if (before.get("status") != "UNKNOWN"
            or not str(before.get("mechanism") or "").startswith("verifier-provenance-exceptions-field-1 ")
            or any(before.get(key, "").count(summary) != 1 for key in ("question", "boundary"))):
        return residuals, None

    source = {"path": policy.IMPLEMENTATION,
              "sha256": "sha256:154e8e616eb3fe220e725ee3df132104474425748c60bb8a08aaf9f1bbc962b7"}
    selection = snapshot.execution_checks.get((owner, policy.ADAPTER), {})
    if source not in selection.get("evidence", ()):
        return residuals, None
    try:
        snapshot.read(source)
    except (OSError, ValueError):
        return residuals, None
    required = {policy.DECLARED_RULE_ROUTE, "POLICY-2.2"}
    routes = {route["coordinate"]: route for route in policy.catalog() if route["coordinate"] in required}
    if set(routes) != required:
        return residuals, None
    proofs = {}
    for coordinate, route in sorted(routes.items()):
        clause = clauses.get(coordinate, {})
        if (clause.get("checker_status") != "PASS" or clause.get("closure_status") != "PASS"
                or clause.get("applicability", {}).get("classification") != "NECESSARY"
                or clause.get("evidence_origin") != "SOURCE_BOUND_FRESH_EXECUTION"
                or clause.get("proposition_digest") != route["proposition_digest"]
                or clause.get("checking_mechanism") != route["checking_mechanism"]):
            return residuals, None
        checked = package_execution.evaluate_selected(snapshot, item, route, cached_only=True)
        if not checked or checked.get("status") != "PASS":
            return residuals, None
        receipt = value_digest(package_polish._selected_check_reference(checked))
        if clause.get("selected_check_digest") not in (receipt, value_digest(checked)):
            return residuals, None
        proofs[coordinate] = receipt

    kept = "authority=BOUNDARY_EXCLUDED"
    result = list(residuals)
    result[index] = {
        **before, **{key: before[key].replace(summary, kept) for key in ("question", "boundary")},
        "checked_fields": ["activation", "revisions"],
        "remaining_fields": [{"field": "authority", "status": "BOUNDARY_EXCLUDED"}],
    }
    evidence = {
        "schema": "verifier-provenance-local-activation-and-revisions-1",
        "owner": owner, "object_digest": item.digest, "collection_digest": snapshot.collection_digest,
        "declaration_digest": value_digest(kinds.declarations[owner]["obligations"][family]["declaration"]),
        "source": source, "selected_routes": proofs, "checked_fields": ["activation", "revisions"],
        "observations": ["same_graph_revocation", "explicit_and_default_license_inputs", "caller_local_selection"],
        "external_metadata_truth": "UNKNOWN", "legal_license_authority": "UNKNOWN",
        "persistent_activation_and_revision_service": "UNKNOWN",
    }
    return result, {**evidence, "digest": value_digest(evidence)}


def _provenance_caller_selector_evidence(residuals, kinds, snapshot, item, unmapped, clauses):
    """Check one local input-selection authority while retaining external authority."""
    from verifier.runtime import package_polish, provenance_policy_execution as policy

    owner = "vstd-dataset-provenance-policy"
    family = "POLICY-0.2-authority-and-exceptions"
    if (snapshot is None or item is None or item.object_id != owner or item not in snapshot.objects
            or not _selected_provenance_observation(owner, kinds, family, unmapped, clauses)):
        return None
    declaration = kinds.declarations[owner]["obligations"][family]["declaration"]
    expected = (
        "The caller selects the graph, predicate, and license list; authenticity of metadata and legal "
        "authority are outside this implementation."
    )
    remaining = [row for row in residuals if
                 (row.get("source"), row.get("source_id")) == ("admission-contract-semantic-remainder", family)]
    if (declaration.get("authority") != expected or len(remaining) != 1
            or remaining[0].get("status") != "UNKNOWN"
            or remaining[0].get("remaining_fields") != [{"field": "authority", "status": "BOUNDARY_EXCLUDED"}]):
        return None

    source = {"path": policy.IMPLEMENTATION,
              "sha256": "sha256:154e8e616eb3fe220e725ee3df132104474425748c60bb8a08aaf9f1bbc962b7"}
    key = (owner, policy.ADAPTER)
    selection = snapshot.execution_checks.get(key, {})
    transport = snapshot.execution_transports.get(key, {})
    if source not in selection.get("evidence", ()) or transport.get("outcome") != "ACCEPTED":
        return None
    try:
        snapshot.read(source)
    except (OSError, ValueError):
        return None

    required = {policy.DECLARED_RULE_ROUTE, "POLICY-1.1", "POLICY-2.2"}
    routes = {route["coordinate"]: route for route in policy.catalog() if route["coordinate"] in required}
    if set(routes) != required:
        return None
    checks = {}
    for coordinate, route in sorted(routes.items()):
        clause = clauses.get(coordinate, {})
        if (clause.get("checker_status") != "PASS" or clause.get("closure_status") != "PASS"
                or clause.get("applicability", {}).get("classification") != "NECESSARY"
                or clause.get("evidence_origin") != "SOURCE_BOUND_FRESH_EXECUTION"
                or clause.get("proposition_digest") != route["proposition_digest"]
                or clause.get("checking_mechanism") != route["checking_mechanism"]):
            return None
        check = package_execution.evaluate_selected(snapshot, item, route, cached_only=True)
        if (not check or check.get("status") != "PASS"
                or check.get("parent_observation_digest") != transport["observation_digest"]):
            return None
        reference = value_digest(package_polish._selected_check_reference(check))
        if clause.get("selected_check_digest") not in (reference, value_digest(check)):
            return None
        checks[coordinate] = reference

    evidence = {
        "schema": "verifier-provenance-local-policy-input-selector-1",
        "object_id": owner, "object_digest": item.digest,
        "collection_digest": snapshot.collection_digest,
        "declaration_digest": value_digest(declaration), "field": "authority",
        "scope": "Caller input selection for the installed public predicates on the supplied recorded graph.",
        "selectors": ["recorded graph", "named predicate", "per-call explicit or default license identifiers"],
        "source": source, "checks": checks, "parent_observation_digest": transport["observation_digest"],
        "local_caller_selection": "PASS", "authenticated_caller_principal": "UNKNOWN",
        "metadata_authenticity": "UNKNOWN", "legal_authority": "UNKNOWN",
        "external_policy_adoption": "UNKNOWN", "downstream_enforcement": "UNKNOWN",
    }
    return {**evidence, "digest": value_digest(evidence)}


def _provenance_local_enforcement_remainder(residuals, kinds, snapshot, item, unmapped, clauses):
    """Discharge the exact three-method policy remainder through current installed evidence."""
    from verifier.runtime import package_polish, provenance_policy_execution as policy

    owner = "vstd-dataset-provenance-policy"
    family = "POLICY-0.3-enforcement-and-decisions"
    if (snapshot is None or item is None or item.object_id != owner or item not in snapshot.objects
            or not _selected_provenance_observation(owner, kinds, family, unmapped, clauses)):
        return residuals, None
    matches = [row for row in residuals if
               (row.get("source"), row.get("source_id")) == ("admission-contract-semantic-remainder", family)]
    if len(matches) != 1 or matches[0].get("status") != "UNKNOWN":
        return residuals, None

    required = {policy.DECLARED_RULE_ROUTE, "POLICY-1.1", "POLICY-3.1", "POLICY-3.2"}
    routes = {route["coordinate"]: route for route in policy.catalog() if route["coordinate"] in required}
    for coordinate, route in routes.items():
        clause = clauses.get(coordinate, {})
        if (clause.get("checker_status") != "PASS" or clause.get("closure_status") != "PASS"
                or clause.get("applicability", {}).get("classification") != "NECESSARY"
                or clause.get("evidence_origin") != "SOURCE_BOUND_FRESH_EXECUTION"
                or clause.get("proposition_digest") != route["proposition_digest"]
                or clause.get("checking_mechanism") != route["checking_mechanism"]):
            return residuals, None

    # This stock helper recaptures the exact installed public API source and
    # all three current rules, malformed lineage and encoding refusal receipts.
    bounded_refusals = _provenance_exceptions_field(snapshot, item, clauses)
    if bounded_refusals is None:
        return residuals, None
    absent_target = package_execution.evaluate_selected(snapshot, item, routes["POLICY-1.1"], cached_only=True)
    if not absent_target or absent_target.get("status") != "PASS":
        return residuals, None
    absent_check = value_digest(package_polish._selected_check_reference(absent_target))
    if clauses["POLICY-1.1"].get("selected_check_digest") not in (absent_check, value_digest(absent_target)):
        return residuals, None

    evidence = {
        "schema": "verifier-provenance-local-enforcement-fields-1",
        "owner": owner, "object_digest": item.digest, "collection_digest": snapshot.collection_digest,
        "declaration_digest": value_digest(kinds.declarations[owner]["obligations"][family]["declaration"]),
        "checked_fields": ["enforcement_points", "bypass_handling", "unavailable_behavior"],
        "selected_routes": {coordinate: clauses[coordinate]["selected_check_digest"] for coordinate in sorted(required)},
        "bounded_refusal_receipt": bounded_refusals,
        "boundary": "Three installed public methods over the caller-supplied recorded graph.",
        "authority": "UNKNOWN", "external_metadata_truth": "UNKNOWN", "downstream_enforcement": "UNKNOWN",
    }
    return [row for row in residuals if row is not matches[0]], {**evidence, "digest": value_digest(evidence)}


def _coordinator_request_authority(identifier, kinds, obligation_id, unmapped, clauses):
    from verifier.runtime import transaction_authority_execution as authority

    if (identifier != "vstd-transaction-execution-coordinator"
            or obligation_id != "TRANSACTION-0.1-effects-and-authority"
            or [(field.get("field"), field.get("status")) for field in unmapped] != [("authorization", "PARTIAL")]):
        return False
    owner = getattr(kinds, "declarations", {}).get(identifier, {})
    binding = owner.get("obligations", {}).get(obligation_id, {})
    check = clauses.get(authority.COORDINATE, {})
    return (owner.get("object_id") == identifier and owner.get("kind") == "TRANSACTION"
            and "file:" + authority.IMPLEMENTATION in owner.get("surfaces", [])
            and binding.get("declaration", {}).get("authorization") == authority.DECLARED_AUTHORIZATION
            and check.get("closure_status") == "PASS" and check.get("checker_status") == "PASS"
            and check.get("applicability", {}).get("classification") == "NECESSARY"
            and check.get("evidence_origin") == "SOURCE_BOUND_FRESH_EXECUTION"
            and _is_digest(check.get("selected_check_digest")))



def _provenance_exceptions_field(snapshot, item, clauses):
    """Join the reviewed public signatures to the three actual selected route receipts."""
    from verifier.runtime import package_polish, provenance_policy_execution as policy
    if snapshot is None or item is None or item.object_id != "vstd-dataset-provenance-policy":
        return None
    source = {"path": policy.IMPLEMENTATION,
              "sha256": "sha256:154e8e616eb3fe220e725ee3df132104474425748c60bb8a08aaf9f1bbc962b7"}
    selection = snapshot.execution_checks.get((item.object_id, policy.ADAPTER), {})
    if source not in selection.get("evidence", ()):
        return None
    # These reviewed bytes expose only three predicate signatures. None accepts
    # an override or keyword catch-all; each predicate has a distinct policy ID.
    try:
        snapshot.read(source)
    except (OSError, ValueError):
        return None
    proofs = {}
    for route in policy.catalog():
        coordinate = route["coordinate"]
        if coordinate not in (policy.DECLARED_RULE_ROUTE, "POLICY-3.1", "POLICY-3.2"):
            continue
        clause = clauses.get(coordinate, {})
        if (clause.get("checker_status") != "PASS" or clause.get("closure_status") != "PASS"
                or clause.get("applicability", {}).get("classification") != "NECESSARY"):
            return None
        check = package_execution.evaluate_selected(snapshot, item, route, cached_only=True)
        if not check or check.get("status") != "PASS":
            return None
        digest = value_digest(check)
        if clause.get("selected_check_digest") not in (
                digest, value_digest(package_polish._selected_check_reference(check))):
            return None
        proofs[coordinate] = digest
    if set(proofs) != {policy.DECLARED_RULE_ROUTE, "POLICY-3.1", "POLICY-3.2"}:
        return None
    return value_digest({"schema": "verifier-provenance-exceptions-field-1", "field": "exceptions",
                         "owner": item.object_id, "object_digest": item.digest,
                         "collection_digest": snapshot.collection_digest, "source": source,
                         "routes": proofs})


_DOCUMENTARY_REVISION_SELECTIONS = {
    "vstd-current-actor-policy-assets": (
        "sha256:233035b958db3c85174e3347d85d9c0b16cecef361eddba4117c88159b444916",
        "sha256:11c4f72600568f22a3fe54c088758948992cb83d6cb628289697e49ade1f04d7",
        "sha256:c3d18a45b55be4e5592015bdc1f081b5c6720d2a7bc0ba0f6ccead8b885c7ceb"),
    "vstd-current-agent-policy-assets": (
        "sha256:5170c1e28b53465a425772b74c147ad38d3b61abbf9b3931533c2f7e41a56b95",
        "sha256:c5b39e62c5725355a57eae105fa56e951d17043b9daddbf873ac5c1b34b00169",
        "sha256:decae199531d77130ea16f979b2a84ab857862b6e1ff83cadddf3efd3c6a66ec"),
    "vstd-current-arch-policy-assets": (
        "sha256:65b2a2c7debdba53f7beb6b285e8676dbb4938f773fb00f6987513867c3c045e",
        "sha256:a5225614ed9f20ee36e7736571e16cc4a54695451fce1561b68fa30682f71873",
        "sha256:e45368de077393575693a673455b7cd958df4a5efe49eb8116e29ff90b85d99a"),
    "vstd-current-bench-policy-assets": (
        "sha256:a9e7f26ae60273d34b045ac89704599c3cbf7082bf619e7cce9edf705e4f0d6f",
        "sha256:6dc100b91a188f87f95fa7c3a51eba70179a078ee0e7cb87ae9db10ea4ae2225",
        "sha256:10be45b6542b784a14016b90f05dd2e06a5006f72c99add6f5cabfadf2e55ebb"),
    "vstd-current-bot-policy-assets": (
        "sha256:8e27faed3e6ad989fb8614080a8c20a41707b226d7bd587f242132482d8ef02d",
        "sha256:e6f4d988a07dea8b3b31ba8df0b966f8d289dfd3f2efc958039951aebf25a58a",
        "sha256:02b0849a6fcb332abb05ee05b25e71ed063de164d42b4d58c6d7995922fab9e4"),
    "vstd-current-data-policy-assets": (
        "sha256:c05b2dbd1ef8943b5d0d667e6af0b573c9315726932409a9197e398bc8b042f9",
        "sha256:12b28c26761f711c215b0c985579734f8817fb599a2d6b45b49413702aaad9a7",
        "sha256:2d1d1d62290b65fa7d4e39ef5aae4ebe938e4b136f459f667f9aee47d5d64c66"),
    "vstd-current-env-policy-assets": (
        "sha256:834d4e388e9b48dff1a14a7a3d7697c38bd6dc228f0ace44ab54ed52fb346185",
        "sha256:f813458a105cedeed7e87cf9c8f4be6ca78c1abdea8ad3b77fa796fe0e44a180",
        "sha256:5ab926fe7641f2e8420a5f7ca22093791283478b0fd79977d35cba3d325f2249"),
    "vstd-current-event-policy-assets": (
        "sha256:14944991ce58792bb12fa79522c130cefdb7b754e5dc9580baf7dd27b2ec29a1",
        "sha256:80c30cf89c0b899185088b99b68548f681c3ae0d565b8b64a3c7b62b46666666",
        "sha256:c231684763dc88eb7daf105f9d3fc7f6748428d419a2049d910c69122fe6e04b"),
    "vstd-current-graph-policy-assets": (
        "sha256:473e34c0d9c4539fde51fdba3948967bded79cc14547dc06a29da578fc86b095",
        "sha256:a7a405303ba6d422502252c06271aa2eb72f2d88ad105a8cb07d75cc1f589403",
        "sha256:3f090e3dc7b2301fa729aafb61a8419676a1f9dca5bea37b0c62a147bc666b53"),
    "vstd-current-hardware-policy-assets": (
        "sha256:e106a1aaf08cbdc52493a0f15df68e2114d8675593581c4bd20257ef92721045",
        "sha256:6fa57eacaa213cd87fb87724b77dea8dde51d53126a3516b5e8c9087879b2626",
        "sha256:c82e9691ec235c3b0bcccd22cf011a0f8003abb1fcec482b38ca447d9c8bf90d"),
    "vstd-current-harness-policy-assets": (
        "sha256:b5df7754ea4a88f3a81e81e08a9711c0fa44c342578a5b832556623a3c7b91f9",
        "sha256:42e3ef6ab32302921f666d3646c482fbfa9432794000fc35373381853e5b90c9",
        "sha256:64f40cf7fe47a5f5d1b69519639ceccbba5a0097e37ff49c5a9a71ac691b2798"),
    "vstd-current-human-policy-assets": (
        "sha256:2304603820da57b9454fc8066a6582d6890dd951ddee70121aec5f9cc3eea2d8",
        "sha256:e9211442989a14107f76b55690f65eaa5687fc36b2a3cb11df4410c66f6c449e",
        "sha256:c092f2fad048cc00175991b790f31ca286da99d8c42d86382f6c237cd91293fe"),
    "vstd-current-hyper-policy-assets": (
        "sha256:a36a3ea73b0185799b6888302b84e87e9bb143c76847e801e766b5e35095f897",
        "sha256:8ad28e518f0307e3a26e6cfb8aceb45d617d9d7631bb86a381d7ed06832cbb4c",
        "sha256:5cf3de16d3a384b784e0cef3a3cdb4463900f7d3d6f6296ab5b9e08a5ec2f201"),
    "vstd-current-model-policy-assets": (
        "sha256:1b16d5d9b0767ad74f2ee38a813e63f913bea97bef2e6f7c038f81aeeea2b36a",
        "sha256:badb2707ad7bd213b95e3e9b8e22c333a7907980075150477b1231261674dcc2",
        "sha256:938b8569b9f48cdd05a931e7d6a3d946dd3b69a957070985eed8759c6aea1a8e"),
    "vstd-current-object-policy-assets": (
        "sha256:ff49e2dcaec35ca82b8332af9b9f013d126d0742d9b328992595e04d710fcb84",
        "sha256:bf83e73d0b180727c73b0816baa9684771a23d551dc9e7b60421789e655cd651",
        "sha256:988cbf2e4d1146bb3febe835ddfc23d1144d63f523eac2d41287bc26b0f3905a"),
    "vstd-current-owner-policy-assets": (
        "sha256:aecff3f2553b60e6c6ccf82f767d5d5be5300637ffba3ae5f68bdf6a1cd7446f",
        "sha256:26bb800c0f879289625ca82a96809a54488c9ad20602207986b1b702c8888aea",
        "sha256:24f7778a7c1993ec25c93fb97b1f4a2db19cbe12547edab2a611b7803aa6108c"),
    "vstd-current-receipt-policy-assets": (
        "sha256:70569e017a902f73bf496c1d72b878e75d12167e536b44df47ca2bb16dfbb684",
        "sha256:2fc4605cb246e584ae89b5e3a370391f03a04525e4fed1a0d0908ff0f8cc735e",
        "sha256:65392b7600c8fcbadbebfe050770887854bffb52323547d1c3674cf5c418585f"),
    "vstd-current-sim-policy-assets": (
        "sha256:7d1e70ff468bcbb95386fb17fcce7264153008af15668fe3bffe92f351c2a183",
        "sha256:8fa471d1690675862771412cf9852c2a57d056a47c9add8ea665e7f834df2b1d",
        "sha256:56a76acd0b3d79047b78328b7ffa27f4b2816c81dba705a7396e5e8ccb017d55"),
    "vstd-current-space-policy-assets": (
        "sha256:30b071bb9d68c4daa9df69e9f719b0ad8e1ec7cd8d843470221f703249ec9371",
        "sha256:792184b98e234b4fd66fbc6d269d01384b21a5c4ddada3ea2910ae1d65f1d128",
        "sha256:7390dd4e2e63529ef6375c981301730a92bf30eaef094a923a8564c5dd1f3917"),
    "vstd-current-time-policy-assets": (
        "sha256:d26436b49b5092e1854da31e78816ebf8c81506c482289b71cc1f827b8755b63",
        "sha256:34a05e9ebe874987097efe5cad15e493a30820a4e6330c88aa94315ca9ab79a1",
        "sha256:1f6064be2fb605fb45c2931eab36491669a4c3b000241948bafe33f07408c99f"),
    "vstd-current-token-policy-assets": (
        "sha256:e229bf81716146d3ecb7253e12beb2d1d632ce711244300018ffaa662a341eb8",
        "sha256:b50c647cf6592d1aed6c084b47685b926b5cf038533c8b43433169124641e807",
        "sha256:af10ac2cdcdca1853eb42e3685a19c8735699cbbf7f557bce550a60821b18dc0"),
    "vstd-current-train-policy-assets": (
        "sha256:ed38976d255fc319d79054d04ea799ae658a074366461d3c06dabcc8c24a17d9",
        "sha256:9e0f2950fe73169513726edfa39ae427c1ceb913da3c0a81ae023259a519f221",
        "sha256:673f32e6f5a24dd1bfc5dc18ad8e0d4eef69c3b66cecad58501a9fa02cc72f7c"),
    "vstd-current-verifier-policy-assets": (
        "sha256:8fb3b1fc3ba423615e4174567427def1a8ff60d98e2ad98dca3a925291b69fbf",
        "sha256:f44c4f85e76b893acbd116c0a221ca3f59e08dcda3ae4ae8376167c986e64c74",
        "sha256:58df66bcb4184555745f6a9df9ec4030ff5b65340d9ed6fbcfe57991725d02dc"),
}


def _documentary_revision(snapshot, item, identifier, family, fields):
    """Check the current document bytes promised by this exact source-bound declaration."""
    if (family != "POLICY-0.2-authority-and-exceptions" or identifier not in _DOCUMENTARY_REVISION_SELECTIONS
            or snapshot is None or item is None or item.object_id != identifier
            or sum(f.get("field") == "revisions" and f.get("status") == "PARTIAL" for f in fields) != 1):
        return None
    subject_digest, declaration_digest, evidence_digest = _DOCUMENTARY_REVISION_SELECTIONS[identifier]
    owner = snapshot.rows.get(identifier, {})
    binding = owner.get("obligations", {}).get(family, {})
    refs = binding.get("evidence")
    if (item.digest != subject_digest or item not in snapshot.objects
            or owner.get("object_id") != identifier or owner.get("kind") != "POLICY"
            or value_digest(binding.get("declaration")) != declaration_digest
            or value_digest(refs) != evidence_digest
            or refs != owner.get("classification", {}).get("POLICY", {}).get("evidence")
            or owner.get("surfaces") != ["file:" + ref["path"] for ref in refs]):
        return None
    paths = [ref["path"] for ref in refs]
    denominator = ", ".join(paths)
    if identifier == "vstd-current-sim-policy-assets":
        from hashlib import sha256
        commitment = sha256("\n".join(paths).encode("utf-8")).hexdigest()
        denominator = (f"{len(paths)} exact paths bound by sha256:{commitment}; "
                       "the complete current path/digest denominator is carried by evidence")
    role = owner.get("payload", {}).get("representation_role")
    expected = (f"{identifier} ({role}) is represented by current bytes at {denominator}; "
                "the review binds those bytes but does not execute or validate them.")
    if binding["declaration"]["revisions"].partition("Field declaration: ")[2] != expected:
        return None
    try:
        for ref in refs:
            snapshot.read(ref)
    except (OSError, ValueError):
        return None
    return value_digest({"subject": subject_digest, "collection": snapshot.collection_digest,
                         "declaration": declaration_digest, "field": "revisions", "evidence": refs})


_DOCUMENTARY_SCOPE_SELECTIONS = {
    "vstd-current-actor-policy-assets": (
        "sha256:1a9cd6262c6ee2178331289f04dae9c5ea571638edaec797d3949453566a8f38",
        "sha256:bc644f396d072b1de1964e967ab2462773bb347c8d2ab50f3bc659e920fbc70c"),
    "vstd-current-agent-policy-assets": (
        "sha256:07140681b3dc00dfc484427a1eb0091e32c993c484c5665df56e11d5e23ca750",
        "sha256:698ec6c0e6429f30acd7be276ed064c76d13ea8703068906c9fb14822582bbab"),
    "vstd-current-arch-policy-assets": (
        "sha256:08383dcda703bcd248c465070d992d45cd2337aaf2a5244f878f7125bf4c2eec",
        "sha256:85bfb756e1dba54baabba496943e4622016ddd7523b440d2e8589cbeec994127"),
    "vstd-current-bench-policy-assets": (
        "sha256:50f0c150b370bcb30481d9834453fbea32873cbd9309bb6b9726634dd51c69f1",
        "sha256:5d662ed9baca9a07817a6b957bb722380111b1a7720ef3d8bb6d1f18fd304c81"),
    "vstd-current-bot-policy-assets": (
        "sha256:902bc19e813ff0198e8d7d435a472d34967380887200b01ae5e28bafa557dd27",
        "sha256:a1e600cfbce06fe6fcc82d95bb4393cd50790b0288a83f2a9ae9f73388b42316"),
    "vstd-current-data-policy-assets": (
        "sha256:9022747dcacdcc4c939b71ae89169e33689c99b1c9ded9eef34e234dadf513a6",
        "sha256:e9470c2fd54144f2e0b857b9c296250e61f7683391118508a5b2a3ccac6391fd"),
    "vstd-current-env-policy-assets": (
        "sha256:d8008c339a5c0ae0a68b4e1186fe8e69aa7f251f964c878390396e8d0f11a147",
        "sha256:61f66b702d9b2c396fa960593e14ba42e72e304f8e5078df1a79580da2ba53f8"),
    "vstd-current-event-policy-assets": (
        "sha256:06076a4185dbe39d2e37ce46ebc96ad95120826bf3e091745240d1f199e353f2",
        "sha256:c018f24eb5c931189199dc2cb93ca6a22399b0d82c38d26fdfab77ea21f165be"),
    "vstd-current-graph-policy-assets": (
        "sha256:186066c11dccbc361929bfc1f1719aaad2eda116f9980728fae28d02e5e4c13e",
        "sha256:f82ac34e5688aa92363054a94bd12e39afa9d1fb8f20b982b61baf781c8469d4"),
    "vstd-current-hardware-policy-assets": (
        "sha256:5b9fa2da29da9a6c21bb47be28912ca394844e191b8d7c172fccf7b049d94af7",
        "sha256:12c3cbfb913451a7b00812ec3e6bec8856af52a9194055c93e690e24d48c818c"),
    "vstd-current-harness-policy-assets": (
        "sha256:05d4ec9f8f16366b41645c912fc4243791a605d8b4af860392f7ea5fed6973eb",
        "sha256:19a595284b5b094cff94a8b53df36688de7f5386368b31629c02e889c91fde34"),
    "vstd-current-human-policy-assets": (
        "sha256:7992fc9e6900561fb51bf05ea881fa459c4cac879f951b24395441fcfc7d1a48",
        "sha256:77646140c43c92fe91b0925afa9dfc44be61de568efd2dc3e6573a2bb925288e"),
    "vstd-current-hyper-policy-assets": (
        "sha256:91ed5b9cc1cad707aabc75f29af274690cab9e43a611ef88e2bc7f8d012196af",
        "sha256:c86b0b6132fd58a6d7d4ce31d64a08b035ffc1790071b40ad3af7c0e3e8089bb"),
    "vstd-current-model-policy-assets": (
        "sha256:20ae9e2a95061c515b9a17c8d7374dc6f142dfc36d5f85875f1b7bd587377c09",
        "sha256:d2310747b28a5671ad3396b37923d30c077ab9215393394add38d0404e8a8f1f"),
    "vstd-current-object-policy-assets": (
        "sha256:518e9087832e990c8c6f00f279507cde6274437bc74aa3cc5cec7fa7e00e46de",
        "sha256:a302ec346f61f1e85063578db9a60e80a2d1f5f9624f62f1b8a028f1134d5f63"),
    "vstd-current-owner-policy-assets": (
        "sha256:83f813fe85a13c014f2ca86b5e87f475b5d7bf0bd59bb1c19b868d7a4ba0c189",
        "sha256:21ed6574d0758fae1368819d098193adfad718d0bee000b299a3d075033c1709"),
    "vstd-current-receipt-policy-assets": (
        "sha256:805bb352f6aa8e861674065d38d1e5e98ca7a03edd5dade4835c92425caca1b1",
        "sha256:74210f968ce495e763f14bcdea6d6793a7f294995ae45dee76de4234090e9c78"),
    "vstd-current-sim-policy-assets": (
        "sha256:8f0ae563a54d3dd73e33f1563e08a5e50627fd471c256eeebe1bd6f289aa4b66",
        "sha256:9d6fbe1842590103e48e62e909d10a61fb20a45c90b4ed37760401e5c3677d36"),
    "vstd-current-space-policy-assets": (
        "sha256:3cdcdaf5d4cefd0c22302ef6ed93ea257005770df132e47b6b203937e238db9c",
        "sha256:f7a695aa672cd116c880a064161b3573fa22c0f081eb84c8a250d573f8674970"),
    "vstd-current-time-policy-assets": (
        "sha256:423c526fce1dbb16f3e6105e130c1a92922e38d379ecdec1905b9cdb6acbf74e",
        "sha256:0f2edd9867293748e071ab7c4a5a8d959f7d72c0186be37d150751310d9ccac8"),
    "vstd-current-token-policy-assets": (
        "sha256:762680aa18af0b91684b0e540af796ab667a17fe82c9dec80d3fda25a0004567",
        "sha256:8506ee5a8b9accf4c7570ed48858ea521c2f3fd68a89ddcd24141a27bbcc46a1"),
    "vstd-current-train-policy-assets": (
        "sha256:d42fc3a53d38c34956552d27d5f2c70e454f43329b3a1c1c65b8819805e5d808",
        "sha256:f6a16c48b695bf6dce35a748b75b3b4f0deb9c3ae3536af45ad1b8d3a13f13c9"),
    "vstd-current-verifier-policy-assets": (
        "sha256:7dc3bd8b7b0b77c4ccd9d22667e03757ce2347580359e2db0663be4aa56fa29d",
        "sha256:85674792000dd3ab858eb0362b5e78a0d3631fca567a36b0de76431efb067994"),
}


_TEST_POLICY_SCOPE_SELECTIONS = {
    "vstd-test-artifact-evidence-regressions": (
        "sha256:d091ddd35c4e7a2f29f6290bcfde0564236e1f859b81a6f4fdf609e04b279b94",
        "sha256:4a6991a3cc5594e48e5be3ede697ba601543df3bbe1faa865dd81bc055b18bff",
        "sha256:274769ea74cf3c84bce93b734f801cdfb42bcc32c7d2ac4fde37ca6088dc82a8",
        "sha256:b5cc8d819c00c013f299263fc6929469a2e04f5461fc0bd8e0c7a4337f7b8384",
    ),
    "vstd-test-current-object-regressions": (
        "sha256:30948449e3e9fc9217b5d91f556f33c146599e59ef5fc2d1dac1e6e949a55ffa",
        "sha256:6509a52e39e93885dffc351a2eb2d3ab3eef0c79522c0fd18ced6e459e0108bd",
        "sha256:cb210674d7f525bcc0f9f3cb9a9401bfae3534c1c971d52e33963bb756649c46",
        "sha256:1c8f0b2a3b4238b8572d7d43bfc46274647118fe257734d4ee8ac94573037066",
    ),
    "vstd-test-governance-authority-regressions": (
        "sha256:d2b29e2928f2a7e85e20cb74ed28dd00b7c6dc1c91259a80af51bbb8b565b99f",
        "sha256:e6e2148d51a2bbf84e5b968406d87c253e1b37805cb14389aeb4242d8f2d20d1",
        "sha256:fac6673e664af691a4b5c593bb85f41b2ef3eab4df6c0d371045ddd4dda7fce4",
        "sha256:97b767d1a559138a4472c46e4c1c7b32a7d361bae029124d4b0edb441fb58250",
    ),
    "vstd-test-graph-composition-regressions": (
        "sha256:7a322484435feb3f8571deb7ddfb369ad657a26521f8c61d49a18d30a0d491d5",
        "sha256:7945a83c2214fb2369635d25e7afeaf9ec41e4cb02b506ba008c57403a68cbfa",
        "sha256:95abb97c3828f9496d31cabd745032c82101aae47e8252914860dbadf784d8ba",
        "sha256:89da6c61f94c97c973b77027291fde0b9caf823a78056bca42c06f7a42b07704",
    ),
    "vstd-test-hardware-environment-regressions": (
        "sha256:94f2c549c900ec5413f2665f067500217852400d7d8719382e147e301ba7486d",
        "sha256:ce206a1cf16bd0db728b74d36edb2c6bc160d133069131ef10900535c5313d89",
        "sha256:43bf10c0a2507ff7e2d68e82851c01e2c34d85d781e0bbb4ecce123a85d7fb8a",
        "sha256:57bbd8e166469446c4d45ed1bb893498b5dd0838aa8c840e9feca1b6b95a3e98",
    ),
    "vstd-test-packaging-compatibility-regressions": (
        "sha256:e08f1f005f6abb882d9d9cdddec9186bc00b7896320849f5ec3a0a685cca1a54",
        "sha256:06b398f058f4047bc834b69040a2898f11dd59a8c38a6419c8947a9b06d867cb",
        "sha256:fdd0452c165634af25e2d056a1df90f119eb870c65454ce68b11dbeb9f2c060d",
        "sha256:7ec20489eea6c5778f25b6da6ff693b3163201dc732253fede8ed48f20c61a0d",
    ),
    "vstd-test-prdel-regressions": (
        "sha256:dbf193f08cbaa53c615b8024209a8536d5762b5a5c54ff9110d0f2411811f162",
        "sha256:180250371fcd136bc30d91441fc07685000e4671eaab885dfd52906bd3334253",
        "sha256:1d156b598819d04df450f5bb4346e4efe25bb8f4616e5adf4e42c10e7b9e65b2",
        "sha256:09a08dcd8541d1aa99843c6ed8eb14500f4da396bd2b4440a0e9b4bdb310c500",
    ),
    "vstd-test-release-publication-regressions": (
        "sha256:f2da4c9aca29b51fbe390492fcd96ec00d6edbc5f7515525bd28bd9510f0739e",
        "sha256:2806e607795b5b6df01e1d9ea39627e564d651cc9b64821792265963031c2a8c",
        "sha256:5c5599206199ffe503ccc56af7207441c6d909b86ba893d74c2de0e9a7750297",
        "sha256:90c1449e84c70beb316ebdf2dfc6bb0cf17f7c1760ef18a376d630b7cbb0987f",
    ),
    "vstd-test-runtime-execution-regressions": (
        "sha256:90b462859c5b04f39d037696681c77e50c51ab50c2011ebddcb12d4f68b7b069",
        "sha256:6fc12dd6eb93b37905f99486e08b0dceb32c2431d3bc102be8d5d252dd908f6d",
        "sha256:cf441b7ec86b4ac1e63913e275be9110c2af89e09e8152037a68bb5cd290de56",
        "sha256:845a092e4e50d49a43397d7ddf78095ad9f803e6ef64b00ca50d8fdf8f5738ab",
    ),
    "vstd-test-security-privacy-regressions": (
        "sha256:0ae6d4f49853533f0df3400eb19e8028218cfb82ba27da5a4d6805a8bd68dd75",
        "sha256:fecf415c1ec4fc3ff6d912bc772df6586700e83a18329e6c5a865c948aa78c96",
        "sha256:72d0808a9cbacf5bea4fe4e98d2f6ab5721cf67de56be43ac869dccd6d2e78df",
        "sha256:e3e554e9558852fe6398368736417189c16eb52829bf80632e2cf7568b1c7f6f",
    ),
    "vstd-test-simulation-model-regressions": (
        "sha256:c0f07d324a54200b947bd4a559f0da4701eeeb0b7acc2242d98c1c17a2a5bc01",
        "sha256:50ecdca75998ac7461eabfa403448e86f21eab5dbc354068667b0c9b8baaa255",
        "sha256:ee3494ce0071b2ce5af43c70c26167f34eb1eedabf47ad3b73fc25182ea91a14",
        "sha256:25d85aaf5a9183e879403cbaf26e5790eac8077de63bca3b5423db9a4de82df2",
    ),
}


_ASSET_POLICY_SCOPE_SELECTIONS = {
    "vstd-artifact-control-assets": (
        "PROTOCOL",
        "sha256:33e925248daca185289653a670dca1d9fe0c166eebbcd6d2a70f6f1c10cf9ac0",
        "sha256:09c352be00d1c1e914552cefb089b89eca0758bc773de83b0f6fd20296785782",
        "sha256:40b16fb534d375d4a1fdbfac659a8b5dd026d1baa2ecf64546e0f0be169f75d8",
        "sha256:5e440b61224b34db35bf1587f8b64b23d88aafc2b6dd32d6a2a875a867f9ecbb",
    ),
    "vstd-bounded-completeness-assets": (
        "VERIFIER",
        "sha256:6ee887bc673f9312c62e495cfec7573ebfc43e10c34ffd446f5197c13da21e47",
        "sha256:44142d4a8d08d7abeabb026240c7da0e41cfe2813db3ea538a2f263c1d5dd89e",
        "sha256:e610f7c03188fb557363e61c819c06de288a89ffbda5fda0e9ca5ea0e4a328ae",
        "sha256:7efb93d75a777e5e3e5313f03683d8042245073a06d0710bcd7e9bb4fd3a289c",
    ),
    "vstd-certificate-dependency-assets": (
        "POLICY",
        "sha256:505f7b80812789ff7e7d908fd47b3a427f735c3d6284f832b4f67a15b84f3b67",
        "sha256:f7841ead575233e79ceaedb2604da25d4f4ade7f2eddca05c4c747d0f021068b",
        "sha256:f82b7b2b205a8f0c7a33eeeb8d90ba2fee6d977cc902884979b91698567f8467",
        "sha256:a895ef1bff2f92080376b0070de35bd8f38cbf7c7369ebcdc4fe98994d9ff0e2",
    ),
    "vstd-competition-evaluation-profile-assets": (
        "POLICY",
        "sha256:3695e6c43311d4522865d55111154bb9050efed5c5e58490f6b3d8337a4a8462",
        "sha256:711ee81435d3b35ad00b3bcac2da5a9a218d02d5692420f57507f6c997295892",
        "sha256:90f9b5ac5ef17b5223e85792614c5558cf708280df462acdaf08f6712f7f0311",
        "sha256:c5f6fa8127bff1367df15d63061147c47917d420dde232f5fe4ad0fd22dd590d",
    ),
    "vstd-consent-protocol-assets": (
        "PROTOCOL",
        "sha256:8f3efc363598fa75694a528592ccaee451e6d6d8915a32fcec0d541c4750d9bb",
        "sha256:6f93c1ca8e9bd810e9972c42dfe1ca93fd541fdb67cf807b924b3a8a1454002e",
        "sha256:015efed5b8e4e4890fb2f19db58075d4a273bb58c4c74f16aa7f2ce874058eb9",
        "sha256:a9d6895884c9a3cc79ec85e426bb37cf3d3e6b86c724bbf9f237d129623b2617",
    ),
    "vstd-core-application-release-assets": (
        "POLICY",
        "sha256:55445887080927708a5711f6a99cdef6c4c08da90e52e1c094ceee4e7bf535be",
        "sha256:ce0b4efc6f72186998697cad5628b11f65c42e8833a8001f2480bf5f06cafec0",
        "sha256:de595cedf0edc814df0e5574a5cbe0ef25c45fa2ecd9bee278246facae64a8f3",
        "sha256:27b3cfa5a351d71492dcf18291d732d469d5c39a1267e032260e64f1447a966b",
    ),
    "vstd-corrigibility-control-assets": (
        "POLICY",
        "sha256:fd404fa97d1a10c6cf8e1c982b458e198376fb56929b35a279b6f81a3a7373b9",
        "sha256:cac890fd3c01eebfa95e914be9c67ad1b00aedb8e902dcd2ceaf7e13e5f78d1c",
        "sha256:98caa6587f75c038834ede670610e362adf12f97383384a7eecfa713f2e9c870",
        "sha256:f5427f884e29e9865f1715c33ad53f07bd42e5969d1a86a9906a2b3afc3a8b54",
    ),
    "vstd-current-collective-protocol-assets": (
        "PROTOCOL",
        "sha256:33fae39fd5229e463f2051b45021d14dd9ef78c6543b4f0736732a88b4ca6c99",
        "sha256:511721d32521bfaed0689b2b0e95e8aeff53aeebd87b80957c7520f621677028",
        "sha256:5f36d76b0525b458f1de8b65f9a80037dcf565040fc549f3ca059bcc6052b347",
        "sha256:50df4a8e47c88b1635beb6c0042e45af70c91b2a37b44482c49822f3ca844740",
    ),
    "vstd-current-identity-protocol-assets": (
        "PROTOCOL",
        "sha256:0949c6cc3f9e20f48e265a7c4daa4d528cfc5a7d7eb22e2a55a5e6afcf1cca1d",
        "sha256:7ed425a181c54225c1fc5730cd36f9286fc07900189febcacce85da99feb8c0d",
        "sha256:5ad2343728bf81018453ac44684d636df2c9edb3f6319f5f28ebdd33efa8c360",
        "sha256:eb8efe6a215b181ee331b16bb1216e6e945c95e6f1c613e87adc327def7eb33e",
    ),
    "vstd-current-independence-privacy-assets": (
        "POLICY",
        "sha256:882dfcf2ab246de1c820044905168403d3049ccfc5211d66703e162617686ade",
        "sha256:d7f8296dc73273786c54a14498df3ec4e1a4a5badaf61055ff34bca77a58dc67",
        "sha256:bc6165f61e73452e11e51a3cb7980bec8d2f4a0c3a1cc1ee9a260f800d111c25",
        "sha256:286bf8202ea27ed404ef0f15bde3b340e82cb2d2bf337e98ed01e2fae24aa3f7",
    ),
    "vstd-current-permission-slot-assets": (
        "PROTOCOL",
        "sha256:41b972d9bc586ca2aa2ccc5113f6620d515d983455c759a36f8dbedc79aab76b",
        "sha256:e15b3dea488a26a8b9bb3385fc38465888fb4435ac30893b7f5528a9a5051179",
        "sha256:cfa24ca289fe02896ae1d8564e2b56590ce0ded1b645aacb24dd835c6944cdbb",
        "sha256:3c173ffc5a19f6f9993a843ef279762a0879d01dcee6a6187f7767aed3144b0e",
    ),
    "vstd-current-role-protocol-assets": (
        "PROTOCOL",
        "sha256:5b23432c66f219f851185935c6af9d031d2551805cc0c2c174784e61fb548a76",
        "sha256:cac32d17284e1b8fc31a65f93dccb8a9707f790a7d15d9b7a3d63b4bba7b2709",
        "sha256:f5e8362d54bd1bbc8fe98e7c61fa18aa5ed773dd36afd0e2e8a5534e552a422c",
        "sha256:0f7c278522c519f2c059d9efe35e4f116808e17f226b5dd400e53f1c2e46f708",
    ),
    "vstd-current-subject-security-assets": (
        "PROTOCOL",
        "sha256:d6c7b1c15fc1a8120e7d17238a6b4ee72bc3f665c524c766005af3f10ae6bf63",
        "sha256:ffc318bf5efdc58707ed1f0c163ac9c534f707e2f286c454bb2f1c07e2d752ea",
        "sha256:7c84d8b0453d8b495b27ee851ac9fa4abaa9734163a95e213c9affea9b3ffd35",
        "sha256:17716d7c7fb925ec5a4aac8c44232cc5cc6a16969cb5c3d5ddf361246a71f395",
    ),
    "vstd-current-typed-facet-assets": (
        "POLICY",
        "sha256:a818c314f4fa8e29cc09a776eb3be5bf31947c4c8037e20d3330b8fff5285583",
        "sha256:87ea689109c9bccb08ca63ac0d12e275875e5bbca84bbdd5b5b1123bb1da6c38",
        "sha256:71d9ffa9e45462d3669465a9b09ef106f76044f5452f5c94791ad1072571a32a",
        "sha256:92faad925d058ea22b9c8b09511b0de3ab3ab10eb7c8cee4dad1c203c4a3f0ea",
    ),
    "vstd-dangerous-pathway-assets": (
        "VERIFIER",
        "sha256:2260210715f8b72b0dadbce84dcc4c610e686083771104212d40fb096ead1dc7",
        "sha256:0209e4a2d817b88fa8c333800c469b90cc6b6248859903eff72960f84fd23913",
        "sha256:fd40bf919da6612e9c840f730cc002629723bcc7d5ec5f2075923de326540ae2",
        "sha256:3c15e6df8dae6b5301b03670e7e1f018ed6c76ab3468c7f213a650c2908bdaa3",
    ),
    "vstd-deriver-self-status-assets": (
        "VERIFIER",
        "sha256:2c28159dbcfde172fa714990a03bf7ae291233a10710a167f33b205b9a138c8c",
        "sha256:ee0475ca223eefb242bc5445277283da9f732a6e8f032d7232b0c57a453689ed",
        "sha256:ebcef6448492445d8b14bf25099e23ddfdff8c5eb38152f823e179d6e50e2e14",
        "sha256:1f8c5242ce94baf3a4d319a78e4602ca916d7ecf4c9172ead4a2e87a0c1d4c86",
    ),
    "vstd-domain-certification-assets": (
        "PROTOCOL",
        "sha256:5301c0fd355bedc6b8985a83d350958c69b9b0a09f192102004a3e3db18b73e0",
        "sha256:b2607cc09e38ec5bf2093850b24c740ec50c835e82aa7615ce524d8ff27f2149",
        "sha256:d5f19ca699d3a8c36f1bc7cbef2b289b549ab03b6fc7c1c77db4e5c9dbeef899",
        "sha256:479dcadd9448ffe0fc44f3d42c5534015b4b1785325926e201a42662ca7cc5cc",
    ),
    "vstd-experimental-workflow-profile-assets": (
        "PROTOCOL",
        "sha256:4daf6e8610250890d046692cce1ab312c6a40d8c7a3e8994525946cc106134f8",
        "sha256:b479c7784db5a870e3379663bd2c96683a0c04c0117fd3764ab24bf6773ff378",
        "sha256:be452c6734916d729c7ded05900a0059e6e6cb51de6e7373cb8e9a48960ebd09",
        "sha256:8ec6e79cf6d6ad33a321755374840bc08cd5ba23f38f054b2166ff5f4d5c392d",
    ),
    "vstd-finite-authority-assets": (
        "POLICY",
        "sha256:2ee5b150b735280f8eac8f822a5ae19bf1ea0feb6b645bb8d625959bd1e853b2",
        "sha256:2cfe9ae1cafec9aea66ac8f73b9a37e0227015440f9cf21d10999eee950812e6",
        "sha256:ac882192f00d1039a78bf652916b0ea3e18fcdb524391dc49c5e3c4dbf56fc05",
        "sha256:f59b12b08f23168081b0cf4c6b24399bab1bcb2fe14112ffcf3d8a3f2b5b1f8a",
    ),
    "vstd-finite-record-issuance-assets": (
        "PROTOCOL",
        "sha256:08e75c95ccb7fbf7cb326f9dc194ac4f140345915f15942603a084f0845e03e9",
        "sha256:87cdb60f191f1b31c523069ef4efc18542295892c302b77ba2b456cf06c5802e",
        "sha256:4483fcba50e290128537320553f3f3aeb069b77788e88c2c3f216827af83d20d",
        "sha256:d39d6c8749e824309241b48801266908b879c297708c6c75581f595fd0e9befd",
    ),
    "vstd-global-cycle-assets": (
        "VERIFIER",
        "sha256:173e359379e6f27380f53f520642da5fcee2bbe4945dd311a7a1d7562a7f28a4",
        "sha256:e0a1ba8f09109db95a1287909da3c603cdce4d17cf6aacf6cbc142e79e9c9d2a",
        "sha256:096b2666804c76af68ad1a3c3fba58de52065f67497b24fe1390ae0884c83602",
        "sha256:683789cc32ac9bdf21f649061918da3dcfb7a36d466772de1fb16c3875cd9e3e",
    ),
    "vstd-language-runner-isolation-assets": (
        "PROTOCOL",
        "sha256:b995713304d7af3788db29ae41cea3fdde26283e25b01f646c194448655c80b8",
        "sha256:4af781872c202ed6150e94c4f22baaddd1f572733e3d98cd5fa0fd2a6b5da13c",
        "sha256:d8bd10fc21046c3d65d98447576304711da9eb5385d18900d028b9e7c8fd936f",
        "sha256:93f1dd24435b3869854720d04d9e5ff88bb1852aef3284095cb11f4d6fc8f0e5",
    ),
    "vstd-package-polish-assets": (
        "POLICY",
        "sha256:3d60788174ca3ed42d622b7a819d25a62e1b799cf18ed700c395ca8c3e82f21b",
        "sha256:83185ddcd91e981925965d6e2cc06de98094159ee15730c0eabca2a331efaed8",
        "sha256:4ac68dd2b3434c429d8017dffd0e71387380337771eefbb6532d8e7778b2391f",
        "sha256:1f3ad04f42805de4f9bcaf77bda512cbba777415a924dfbf21f5d35ccd28a7da",
    ),
    "vstd-package-self-polish-assets": (
        "VERIFIER",
        "sha256:03f75c226e03abc53cfd8a892356fcc26acb138092cf710da51df19474a2d18d",
        "sha256:88394f208f238a1b36cdd341744f63e1d65c26dc0a3822f15fc4b57b5cd73d4f",
        "sha256:44c21b3d91b625cf3e4a927ba5965b5cfd0566dda1c254f8bc8e14acb4502690",
        "sha256:2373c280fa7da6763cb39f68e2462ccc6cd60bbe80d07d592eb45d1b6e113724",
    ),
    "vstd-prdel-language-assets": (
        "PROTOCOL",
        "sha256:ecd6e01deb409db7c896cb403d3d2e3a9e6525953278018e63f2a26c51e69ba4",
        "sha256:c248e61853cac80656f82d2d9fa92be922b84acf275723001a9d2c4bf8314e0c",
        "sha256:1d6c721eed64242716e65c0a3a95929a523fa25930e071771e83e63b7e2fa2a1",
        "sha256:35fe734b97d7ef43425c3f6c23dae5c990ccc6ebc9d697554ee9f7069f50f641",
    ),
    "vstd-profile-architecture-assets": (
        "POLICY",
        "sha256:4a6562c571913e3f42c7ddf28d8d702a23637b38686eb35ab94e7f9f2aa50d87",
        "sha256:400d797ea4de146bada1823e23e66ba2547ebfe6a2772ebd5f8f6b15ad769f9d",
        "sha256:99fce4458bfe106a6ba61149df8c6b9df3f646b08c73c58abc5767258a6a3fae",
        "sha256:9ec5c218afe3c7d766e2ec29595c2a527c5743e610cb6615551a94881c8fb80a",
    ),
    "vstd-proposition-transfer-assets": (
        "VERIFIER",
        "sha256:c40dd67a98ddf12de1c5a85a4b8b4de7fe3454b690e37ddbbb5a1a00696ba26e",
        "sha256:a060490c1582dbd51e61180abd8c1a98ad16af1c9ca89371962b7474c8cceec2",
        "sha256:3bf90b4104279f039911756961a4e2d11f650fcd0ba666a970780982ffa239f3",
        "sha256:6b8d536365a20725f54ca46d689af28048f9298c861ac740f441eaa47513d395",
    ),
    "vstd-public-checkability-assets": (
        "PROTOCOL",
        "sha256:a1ec0ba2643264d9c110bfce1aa372b37297459db43a915cf091c04dadd53edc",
        "sha256:f4cb568cf208cadfd5b0e948e33761838d45b9ef209f7ed307987a1a80226ac1",
        "sha256:20f5893ec1696568e232586cc5d75b5bf1e2ab8334e18d5c6e9c0011fc75eb32",
        "sha256:07abc2e9f5f939fc40d8216ae919329d3703cd2a4b4f931922b5b78a009ba4ec",
    ),
    "vstd-relation-boundary-assets": (
        "VERIFIER",
        "sha256:438eb2d5ce8fa5d3dc3778e9ee954269593676fd32fcf37c5f7cf5fbe77f5af6",
        "sha256:975a2f6ee03cc93d7e410432b3921062ed49b616c31551687cc49d367692578a",
        "sha256:314e48eb367e95c10e9fa6e6e3a782a287e23eb71b2fb265c9eb8a200745f419",
        "sha256:e69c5a99a76fbae17a4116d1f2209ce4443d5bc0d7f216b81472c50fa8b0bd9f",
    ),
    "vstd-repository-admission-assets": (
        "POLICY",
        "sha256:16d034b737614f5ac86998a6979aa324029bb30076df5f5920fdd6aae86c09b4",
        "sha256:142979f08bc1da5c9c827060d7fe0868aeb99ebb8cc6bf5aef8f6b980b8d1e51",
        "sha256:64e601106ea2adea74a2cbfe786bc2f7b6fff5c899ac2cf9bc9d425872922167",
        "sha256:9d7de829c3737f376332fa5fcedfe49cee4141b573f25dc7e207a5efa340778a",
    ),
    "vstd-runtime-authority-correspondence-assets": (
        "VERIFIER",
        "sha256:70170636e7d131461f44bf032ad14e616ecfbb47c64e8a5d851e4557fce0c9ba",
        "sha256:b90098719d1da94c68f5771dece2b183622fc26ad55781f0a425d5807edccd7e",
        "sha256:cb0d62f8c768e1e8cac008a21e05a89927743b57e43eb0dc29da2622c35326dd",
        "sha256:59efdadcd6304bad2509f14338e299be528419fa5c32aa0192bc209003c1c4bd",
    ),
    "vstd-selected-secret-gate-assets": (
        "POLICY",
        "sha256:f4a9fdde40e43fa19acbac8b42b9049e8dcb93914f1d6dc1aa6b0629d86f0bfb",
        "sha256:5c786d18973a4992813b87508f59eeac1983da6bd395f5acc963db1e6538e66b",
        "sha256:d509386cf15bb5bb1967d9d565f232ca326cbbf5fbef40a6060e709d78ce5323",
        "sha256:3113965d28938033e62c16bbea7525967479e50f7d9321ec789c8f9954165c92",
    ),
    "vstd-silo-protocol-assets": (
        "PROTOCOL",
        "sha256:314158d1d1f8035258a6d117b3fcde7e0c1059161925f8f10ff7afaace306524",
        "sha256:7471dcb968b4d8185abef7be853b916d8064636f39a6bbd6ac35d0c437bc8985",
        "sha256:8017f58d4bf1b6f7fd167ff267d8a6ab0df900b01079b468c447504c7bd2e911",
        "sha256:4b2087535c45c83ccd944f79c74facf5e50b2233bb746b5420fae159710db62a",
    ),
    "vstd-source-grounding-assets": (
        "VERIFIER",
        "sha256:11663037995f1d7cbeab3cf89bd82854d5f0c56bc8da4db5ebcedf22836764fd",
        "sha256:f35a6200a6ae77aac83088e118632f155f063299490620fbae3d01743a3d85e5",
        "sha256:fad98c420b91e83c520cf328bb008bed86af09df4dd2b03a4a8455af59b2e0f4",
        "sha256:3867eb62518d49d95fcc8249e761e4e8cfe0b222501a78f8a68e611aa020deda",
    ),
    "vstd-spacetime-context-assets": (
        "POLICY",
        "sha256:1d8d6cc3f819faf80534577161e35ce1f2e7d52c4af9803bdd5d6a6e0e30d17d",
        "sha256:1de94e16aaa6fe6496c0f4742dd9f9dce474014310ccdd27ce70780b6cc27a8a",
        "sha256:581cd84807417192e01853bf3c921fe5207fc5f64dc5e1a93fbac33cd13effae",
        "sha256:b8cc706eb1b4b8c4eba7c95366c07de2ccb9e41004387b9b212473e11b993328",
    ),
    "vstd-three-hardware-integration-profile-assets": (
        "POLICY",
        "sha256:08586a7702fe3a3b5a4861a9601196654201d10d8a9b8dc1bae6dd2c9fa470b0",
        "sha256:42df5846686e9c11b1884ee45bd33b72581dfebc42b37094fcd3b8a49f830c11",
        "sha256:15e1a32b3af4145b97c25743a4cb5fd8601a372a2f485d5940fc4a937c57dfb6",
        "sha256:81cfc6d179e58b1924ad9788d3ca25cbbaaf8f93276cde6483c21099d57249e2",
    ),
    "vstd-typed-formation-assets": (
        "PROTOCOL",
        "sha256:b5c4867f05c15b3e9e674556c00bbaa622800c48b6c12a9b64de99c4da7673bd",
        "sha256:ad369e9b94c9d4a5df3d294f6aea1cb3505ba69b31fccb7b703089b357e15f2e",
        "sha256:e6a823c8325c93c20e18075a446d4081388b74cc20abcaab51a76d12d53c33e9",
        "sha256:59c10581ff8087e3656ecdcde74b70401e684f13dea158a12999b9e0504ca4c3",
    ),
    "vstd-zero-identity-token-assets": (
        "PROTOCOL",
        "sha256:02adc5061409353b0d3e9be209f84df39a448d0430154152988ad16ef3b9461b",
        "sha256:eec67d4f2c7252914e85f6951b8d1014e681fed5271281a78fe6b2f047750b1c",
        "sha256:5eb1e061dec372b66b590c1cfb69cf76f0884675376874da56b6d96d3025ec4c",
        "sha256:8fea2310c83c2c74a539419fcbf49a8623b061dc6e15a140d2628f0d3bce8747",
    ),
}


def _source_partition_scope(snapshot, item, identifier, family, fields):
    from verifier.runtime import package_original_kind_catalog_tests_normative as catalog

    test_selection = _TEST_POLICY_SCOPE_SELECTIONS.get(identifier)
    if identifier in _DOCUMENTARY_SCOPE_SELECTIONS:
        subject, _, evidence = _DOCUMENTARY_REVISION_SELECTIONS[identifier]
        declaration, partition = _DOCUMENTARY_SCOPE_SELECTIONS[identifier]
        expected_kind = "POLICY"
    elif identifier in _ASSET_POLICY_SCOPE_SELECTIONS:
        expected_kind, subject, declaration, evidence, partition = _ASSET_POLICY_SCOPE_SELECTIONS[identifier]
    elif test_selection:
        subject, declaration, evidence, partition = test_selection
        expected_kind = "VERIFIER"
    else:
        return None
    if (family != "POLICY-0.1-rules-and-precedence" or snapshot is None or item is None
            or item.object_id != identifier or item not in snapshot.objects or item.digest != subject
            or sum(f.get("field") == "scope" and f.get("status") == "PARTIAL" for f in fields) != 1):
        return None
    owner = snapshot.rows.get(identifier, {})
    binding = owner.get("obligations", {}).get(family, {})
    refs = binding.get("evidence")
    surfaces = owner.get("surfaces", [])
    accepted_evidence = {evidence}
    if identifier == "vstd-test-runtime-execution-regressions":
        # Preserve the original scope receipt and the exact historical ledger test repair.
        accepted_evidence.add("sha256:1b8ab2ce6d2da5932af4ace18a478aaca1eddd41a65754ca37620e0d90a49042")
        accepted_evidence.add("sha256:cbf7f66404637dc5faebda923777965bfc20db5d0be32dec768c75cc2a8ae19c")
    if (owner.get("object_id") != identifier or owner.get("kind") != expected_kind
            or value_digest(binding.get("declaration")) != declaration
            or value_digest(refs) not in accepted_evidence
            or refs != owner.get("classification", {}).get("POLICY", {}).get("evidence")):
        return None
    expected_surfaces = ["file:" + ref["path"] for ref in refs]
    if identifier in _DOCUMENTARY_SCOPE_SELECTIONS and surfaces != expected_surfaces:
        return None
    if identifier not in _DOCUMENTARY_SCOPE_SELECTIONS and sorted(s for s in surfaces if s.startswith("file:")) != sorted(expected_surfaces):
        return None
    specs = catalog.current_source_partition()
    try:
        audits = catalog.validate_source_partition(specs)
        audit = next(a for a in audits if a.object_id == identifier)
        spec = next(s for s in specs if s.object_id == identifier)
        if (audit.coordinate_digest != partition
                or list(spec.owned_paths) != [ref["path"] for ref in refs]):
            return None
        for ref in refs:
            snapshot.read(ref)
    except (ValueError, OSError, StopIteration):
        return None
    return value_digest({"subject": item.digest, "collection": snapshot.collection_digest,
                         "declaration": value_digest(binding["declaration"]), "field": "scope",
                         "partition": audit.coordinate_digest, "evidence": refs})

def _emulator_arbitration_receipt(snapshot, item, kinds, family, clause):
    from verifier.runtime import emulator_control_execution as emulator, package_polish

    owner = "vstd-firmware-emulator-accounting"
    if (family != "CONTROLLER-0.3-intervention-and-failure" or item is None
            or item.object_id != owner or snapshot is None or item not in snapshot.objects
            or clause.get("closure_status") != "PASS" or clause.get("checker_status") != "PASS"
            or clause.get("applicability", {}).get("classification") != "NECESSARY"
            or clause.get("evidence_origin") != "SOURCE_BOUND_FRESH_EXECUTION"):
        return None
    binding = kinds.declarations[owner]["obligations"].get(family)
    if value_digest(binding) != "sha256:b7650c9b3a591fb699942750e3962c857f6e8ce5a308ac6c8e24394a1bfba8c9":
        return None
    route = next(row for row in emulator.catalog() if row["coordinate"] == "CONTROLLER-3.1")
    if (clause.get("proposition_digest") != route["proposition_digest"]
            or clause.get("checking_mechanism") != route["checking_mechanism"]):
        return None
    key = owner, emulator.ADAPTER
    authority = snapshot.worker_exchange_authority
    receipt = snapshot.worker_exchange_receipts.get(key)
    parent = snapshot.execution_transports.get(key)
    selection = snapshot.execution_checks.get(key)
    if authority is None or not all(isinstance(row, dict) for row in (receipt, parent, selection)):
        return None
    # The cached evaluator binds the original parent observation and rechecks the current grant.
    checked = package_execution.evaluate_selected(snapshot, item, route, cached_only=True)
    if not checked or checked.get("status") != "PASS":
        return None
    if clause.get("selected_check_digest") not in (
        value_digest(checked), value_digest(package_polish._selected_check_reference(checked)),
    ):
        return None
    return value_digest(receipt)



def _residuals(kind: str, tier: int, kinds: KindRequirements,
               slots: dict[tuple[str, int], Any],
               clauses: list[dict[str, Any]],
               matrix_obligations: dict[str, dict[str, Any]] | None = None,
               *, route_obligations: dict[str, str] | None = None, object_id: str | None = None,
               instance_evidence=None, subject=None,
               ) -> list[dict[str, Any]]:
    """Expose unclosed package-variant routes without source-only erasure.

The installed profile is an independently pinned current-package denominator.
Passing source-adaptation routes are necessary, but a behavioral route closes
only through a necessary finite check or an exact evidenced non-trigger. A
profiled kind without a KIND-1.90 clause still keeps every installed coordinate
that lacks its own PASS as an UNKNOWN residual. Unprofiled local extensions keep
the earlier explicit semantic questions.
"""
    contract = kinds.registry[kind]
    installed_profile = package_contract_profiles.profile(kind)
    rows: list[dict[str, Any]] = []
    if installed_profile is not None:
        # Every installed coordinate stays open until its own PASS clause exists,
        # whether or not a KIND-1.90 source clause was selected for this object.
        # A missing clause is an absence of evidence, never an erased route.
        required = package_contract_profiles.required_coordinates(kind, tier)
        by_coordinate = {row["coordinate"]: row for row in clauses}
        for coordinate in required or ():
            clause = by_coordinate.get(coordinate)
            if clause is not None and clause.get("closure_status") == "PASS":
                continue
            route_tier = int(coordinate.split("-", 1)[1].split(".", 1)[0])
            rows.append({
                "source": "installed-package-variant-profile",
                "source_id": coordinate,
                "reason": installed_profile["reason"],
                "status": "UNKNOWN",
                "question": (
                    "Run or explicitly refute the exact installed package-variant "
                    f"route {coordinate}; generic source adaptation is not behavioral closure."
                ),
                "mechanism": None if clause is None else clause["checking_mechanism"],
                "boundary": installed_profile["claim_boundary"],
                "tier": route_tier,
                "next_action": _gate_action(coordinate, clause, route_obligations, route_tier),
            })
    from verifier.runtime import manifest_write_execution
    selected_profile = (
        installed_profile
        if installed_profile is not None and any(
            row.get("coordinate") in set(installed_profile["source_routes"].values())
            for row in clauses
        ) else None
    )
    if selected_profile is not None:
        by_coordinate = {row["coordinate"]: row for row in clauses}
        # Added-kind Tier-0 obligations name semantic families. Their mapped
        # tier-matched .90 route executes the exact current source, interfaces,
        # and omission controls, so it can discharge the source-representation
        # variant. Domain routes retain runtime claims and consequences.
        # Proving one installed implementation condition false closes only that
        # route; without a NECESSARY executable mapping the family stays open.
        obligations = {obligation.id: obligation for obligation in contract.obligations}
        for obligation_id, coordinates in selected_profile[
                "family_obligation_route_mapping"].items():
            obligation = obligations.get(obligation_id)
            if obligation is None:
                # Legacy profiles use one adapter-owned SOURCE-0.1 mapping for
                # their complete route set. Their native route denominator is
                # already represented by the coordinate residuals above.
                continue
            route_tiers = {
                coordinate: int(coordinate.split("-", 1)[1].split(".", 1)[0])
                for coordinate in coordinates
            }
            required_tier = min(route_tiers.values())
            in_scope = [coordinate for coordinate in coordinates
                        if route_tiers[coordinate] <= tier]
            if not in_scope:
                rows.append({
                    "source": "admission-contract-semantic-remainder",
                    "source_id": obligation_id,
                    "reason": obligation.reason,
                    "status": "UNKNOWN",
                    "question": (
                        f"Retain {obligation_id} in the cumulative denominator and "
                        f"execute its mapped Tier {required_tier} source and behavioral "
                        "routes; a lower selected tier is not an exemption."
                    ),
                    "mechanism": None,
                    "boundary": (
                        "Every applicable added-kind Tier-0 declaration remains visible "
                        "at Polish 1, 2, and 3. A route first available at a later tier "
                        "stays UNKNOWN rather than disappearing from the denominator."
                    ),
                    "tier": required_tier,
                    "next_action": ["vstd", "polish", str(required_tier)],
                })
                continue
            selected = [by_coordinate[coordinate] for coordinate in in_scope
                        if coordinate in by_coordinate]
            matrix_obligation = (
                matrix_obligations.get(obligation_id)
                if matrix_obligations is not None else None
            )
            semantic_blocker = (
                matrix_obligation.get("semantic_mapping_blocker")
                if type(matrix_obligation) is dict else
                package_contract_profiles.semantic_mapping_blocker(obligation_id)
            )
            unmapped_fields = (
                matrix_obligation.get("unmapped_declaration_fields", [])
                if type(matrix_obligation) is dict else []
            )
            if semantic_blocker is not None and not (
                    _worker_message_authority(object_id, kinds, obligation_id, unmapped_fields, by_coordinate)
                    or _worker_progress_declaration(object_id, kinds, obligation_id, unmapped_fields, by_coordinate)
                    or _ledger_recovery_declaration(object_id, kinds, obligation_id, unmapped_fields, by_coordinate)
                    or _simulation_uncertainty_interpretation(object_id, kinds, obligation_id, unmapped_fields, by_coordinate)
                    or (object_id == "vstd-manifest-write"
                        and obligation_id == "TRANSACTION-0.1-effects-and-authority"
                        and [(f.get("field"), f.get("status")) for f in unmapped_fields] == [("authorization", "PARTIAL")]
                        and kinds.declarations[object_id]["obligations"][obligation_id]["declaration"].get("authorization")
                        == "Explicit CLI invocation and local filesystem permissions; no publication or semantic admission authority."
                        and manifest_write_execution.selected_local_permission_check(
                            instance_evidence, subject,
                            by_coordinate.get("TRANSACTION-1.4", {})))
                    or _coordinator_request_authority(object_id, kinds, obligation_id, unmapped_fields, by_coordinate)
                    or _checked_provenance_rules(object_id, kinds, obligation_id, unmapped_fields, by_coordinate)
                    or _retained_typed_request_check(object_id, kinds, obligation_id, unmapped_fields, by_coordinate)):
                if _measurement_observation_field(object_id, kinds, obligation_id, by_coordinate):
                    unmapped_fields = [row for row in unmapped_fields
                                       if (row.get("field"), row.get("status")) != ("observation_time", "PARTIAL")]
                scoped_policy_observations = ()
                exceptions_receipt = None
                if obligation_id in {"POLICY-0.2-authority-and-exceptions",
                                     "POLICY-0.3-enforcement-and-decisions"} and _selected_provenance_observation(
                        object_id, kinds, obligation_id, unmapped_fields, by_coordinate):
                    if obligation_id == "POLICY-0.3-enforcement-and-decisions":
                        unmapped_fields = [field for field in unmapped_fields if field["field"] != "decision_evidence"]
                        scoped_policy_observations = ("decision_evidence", "local_method_refusals", "local_indeterminacy")
                    else:
                        scoped_policy_observations = ("per_call_license_selection", "same_graph_revocation",
                                                      "override_argument_refusal")
                        exceptions_receipt = _provenance_exceptions_field(instance_evidence, subject, by_coordinate)
                        if exceptions_receipt:
                            unmapped_fields = [field for field in unmapped_fields if field["field"] != "exceptions"]
                            scoped_policy_observations += ("exceptions",)
                            semantic_blocker = "Unmechanized declaration fields: " + ", ".join(
                                field["field"] + "=" + field["status"] for field in unmapped_fields)

                recovery_clause = by_coordinate.get("PROTOCOL-2.2", {})
                if (object_id == "vstd-package-worker-exchange" and obligation_id == _WORKER_PROGRESS_FAMILY
                        and recovery_clause.get("checked_local_recovery") is True
                        and recovery_clause.get("closure_status") == recovery_clause.get("checker_status") == "PASS"
                        and value_digest(kinds.declarations[object_id]["obligations"][obligation_id]["declaration"])
                            in {_WORKER_LEGACY_PROGRESS_DECLARATION, _WORKER_OWNED_PROGRESS_DECLARATION}):
                    semantic_blocker = "Local recovery refusals were replayed. Liveness remains outside the checked boundary."
                    unmapped_fields = [row for row in unmapped_fields
                                       if (row.get("field"), row.get("status")) != ("recovery", "PARTIAL")]
                if _measurement_arrival_field(object_id, kinds, obligation_id, by_coordinate):
                    unmapped_fields = [row for row in unmapped_fields
                                       if (row.get("field"), row.get("status")) != ("arrival_time", "PARTIAL")]
                scope_receipt = _source_partition_scope(instance_evidence, subject, object_id, obligation_id, unmapped_fields)
                revision_receipt = _documentary_revision(
                    instance_evidence, subject, object_id, obligation_id, unmapped_fields)
                if revision_receipt is not None or scope_receipt is not None:
                    checked_field = "revisions" if revision_receipt else "scope"
                    unmapped_fields = [field for field in unmapped_fields if field["field"] != checked_field]
                    semantic_blocker = "Unmechanized declaration fields: " + ", ".join(
                        field["field"] + "=" + field["status"] for field in unmapped_fields)
                arbitration_receipt = None
                if (object_id == "vstd-firmware-emulator-accounting"
                        and obligation_id == "CONTROLLER-0.3-intervention-and-failure"
                        and [(field["field"], field["status"]) for field in unmapped_fields]
                        == [("feedback_loss", "PARTIAL"), ("arbitration", "PARTIAL")]):
                    arbitration_receipt = _emulator_arbitration_receipt(
                        instance_evidence, subject, kinds, obligation_id, by_coordinate.get("CONTROLLER-3.1", {}))
                    if arbitration_receipt is not None:
                        unmapped_fields = [field for field in unmapped_fields if field["field"] != "arbitration"]
                        semantic_blocker = ("Unmechanized declaration fields: feedback_loss=PARTIAL. "
                                            "Only serialized software commands on distinct emulator partitions were checked.")
                field_summary = ", ".join(
                    str(row.get("field")) + "=" + str(row.get("status"))
                    for row in unmapped_fields if type(row) is dict
                )
                rows.append({
                    "source": "admission-contract-semantic-remainder",
                    "source_id": obligation_id,
                    "reason": obligation.reason,
                    "status": "UNKNOWN",
                    **({"checked_local_policy_observations": list(scoped_policy_observations)}
                       if scoped_policy_observations and not exceptions_receipt else {}),
                    "question": (
                        "Add and source-bind an executable package-instance mechanism "
                        f"that covers the unmechanized semantics of {obligation_id}"
                        + (": " + field_summary if field_summary else ".")
                    ),
                    "mechanism": ("verifier-emulated-control-1 " + arbitration_receipt if arbitration_receipt else
                                  "verifier-provenance-exceptions-field-1 " + exceptions_receipt
                                  if exceptions_receipt else
                                  "verifier-documentary-revision-field-1 " + revision_receipt if revision_receipt else
                                  ("verifier-test-partition-scope-field-1 " if object_id in _TEST_POLICY_SCOPE_SELECTIONS else "verifier-asset-partition-scope-field-1 " if object_id in _ASSET_POLICY_SCOPE_SELECTIONS else "verifier-documentary-scope-field-1 ") + scope_receipt if scope_receipt else None),
                    "boundary": (
                        semantic_blocker
                        + " Catalog, source-adapter, schema, or retained specimen PASS "
                          "does not close this declaration family."
                    ),
                    "tier": required_tier,
                    "next_action": ["vstd", "polish", str(max(tier, required_tier))],
                })
                continue
            # Missing/failed/unknown routes already have exact coordinate
            # residuals above. Add the family residual only for the dangerous
            # false-closure case: every route looks closed solely through one
            # or more non-trigger refutations.
            if (len(selected) != len(in_scope)
                    or any(clause.get("closure_status") != "PASS"
                           for clause in selected)):
                continue
            discharged = any(
                clause.get("closure_status") == "PASS"
                and clause.get("checker_status") == "PASS"
                and clause.get("applicability", {}).get("classification") == "NECESSARY"
                and clause.get("fulfillment_required") is not False
                for clause in selected
            )
            if discharged:
                continue
            family_tier = max(
                int(coordinate.split("-", 1)[1].split(".", 1)[0])
                for coordinate in in_scope
            )
            rerun_obligation = next(
                (by_coordinate[coordinate]["obligation_id"]
                 for coordinate in in_scope if coordinate in by_coordinate),
                None,
            )
            rows.append({
                "source": "installed-package-variant-profile",
                "source_id": obligation_id,
                "reason": obligation.reason,
                "status": "UNKNOWN",
                "question": (
                    "Implement or register and source-bind an executable behavioral "
                    f"adapter for this object's variant of obligation family "
                    f"{obligation_id}, then run its exact mapped route. An installed "
                    "implementation non-trigger is not family conformance."
                ),
                "mechanism": None,
                "boundary": (
                    "Each implementation-specific CONDITION_NOT_MET result refutes "
                    "only its named route. Source declarations, catalog membership, "
                    "and adaptation PASS do not establish this behavioral family."
                ),
                "tier": family_tier,
                "next_action": (
                    ["vstd", "gate", "--object", "{object_id}",
                     "--obligation", rerun_obligation]
                    if rerun_obligation is not None else
                    ["vstd", "polish", str(tier)]
                ),
            })
        return rows
    rows.append({"source": "installed-kind-contract", "source_id": kind,
             "reason": contract.reason, "status": "UNKNOWN",
             "question": "Establish that the necessary clauses, applicability predicates and cross-object consequences are complete for this actual kind variant through the requested tier.",
             "mechanism": None, "boundary": "Kind registration and finite route coverage cannot establish this proposition.",
             "tier": tier, "next_action": ["vstd", "polish", str(tier)]})
    for depth in range(1, tier + 1):
        slot = slots.get((kind, depth))
        if slot is not None:
            rows.append({"source": "native-slot-planning-context", "source_id": f"{kind}-{depth}",
                "reason": slot.rationale, "status": "UNKNOWN", "question": slot.governing_question,
                "mechanism": None, "boundary": "This slot rationale is not a numbered obligation or a whole-slot proof.",
                "tier": depth, "next_action": ["vstd", "polish", str(depth)]})
    for index, obligation in enumerate(contract.obligations, start=1):
        if index > tier and installed_profile is None:
            continue
        rows.append({"source": "admission-contract-semantic-remainder", "source_id": obligation.id,
            "reason": obligation.reason, "status": "UNKNOWN",
            "question": "Mechanize the applicable behavioral meaning of: " + ", ".join(obligation.declaration_fields) + ".",
            "mechanism": None, "boundary": "The admission declaration has its own Tier-0 gate; filling its fields does not establish higher-tier behavior.",
            "tier": index, "next_action": ["vstd", "polish", str(index)]})
    return rows


def _selected_check_binds_route(
    route: dict[str, Any], selected: dict[str, Any], *, object_id: str,
    object_digest: str, collection_digest: str,
) -> bool:
    """Reject a PASS copied from another proposition, object, or snapshot."""
    if any((
        selected.get("object_id") != object_id,
        selected.get("object_digest") != object_digest,
        selected.get("collection_digest") != collection_digest,
    )):
        return False
    if package_source_contracts.is_route(route):
        body = {key: value for key, value in selected.items()
                if key != "result_digest"}
        return (
            selected.get("adapter") == package_source_contracts.ADAPTER
            and selected.get("coordinate") == route["coordinate"]
            and selected.get("result_digest") == value_digest(body)
        )
    if package_execution.route_mechanism(route) is not None:
        fields = ("coordinate", "obligation_id", "semantic_version",
                  "proposition_digest", "checking_mechanism")
    else:
        fields = ("coordinate", "semantic_version", "proposition_digest",
                  "checking_mechanism")
    return all(selected.get(field) == route[field] for field in fields)


def _clause_metadata(
    route: dict[str, Any], row: dict[str, Any], *, object_id: str,
    object_digest: str, collection_digest: str,
    accepted_status: str | None = None,
    installed_route: dict[str, Any] | None = None,
    instance_evidence=None, subject=None,
) -> dict[str, Any]:
    """Retain the applicability proof that decides finite profile closure."""
    applicability = row.get("applicability")
    selected = row.get("selected_package_check")
    if type(applicability) is not dict:
        applicability = {}
    if type(selected) is not dict:
        selected = {}
    classification = applicability.get("classification")
    accepted = row.get("status") if accepted_status is None else accepted_status
    necessary = (
        accepted == "PASS"
        and row.get("checker_status") == "PASS"
        and applicability.get("status") == "PASS"
        and applicability.get("assessment_required") is True
        and classification == "NECESSARY"
        and selected.get("status") == "PASS"
        and selected.get("fulfillment_required") is not False
        and _selected_check_binds_route(
            route, selected, object_id=object_id,
            object_digest=object_digest,
            collection_digest=collection_digest,
        )
    )
    if installed_route is None:
        # Focused callers do not own a catalog snapshot. Package assessment
        # passes its already-selected canonical row so the full 281-route
        # catalog is not rebuilt once for every object/obligation clause.
        from verifier.runtime import manifest_gate
        installed = [
            candidate for candidate in manifest_gate.obligation_catalog()
            if candidate == route
        ]
        installed_route = installed[0] if len(installed) == 1 else None
    try:
        declaration = (
            validate_applicability_binding(installed_route)
            if installed_route == route else None
        )
    except (TypeError, ValueError):
        declaration = None
    source_adaptation = package_source_contracts.source_route_for_obligation(
        selected.get("adaptation_obligation_id")
    )
    refuted = (
        type(declaration) is dict
        and declaration.get("mode") == "CONDITIONAL"
        and not package_source_contracts.is_route(route)
        and accepted == "PASS"
        and row.get("checker_status") == "NOT_REQUIRED"
        and applicability.get("status") == "PASS"
        and applicability.get("assessment_required") is True
        and classification == "CONDITION_NOT_MET"
        and selected.get("status") == "PASS"
        and selected.get("evidence_origin")
            == "INSTALLED_SOURCE_VARIANT_APPLICABILITY_REVIEW"
        and selected.get("applicability_established") is True
        and selected.get("applicability_classification") == "CONDITION_NOT_MET"
        and selected.get("fulfillment_required") is False
        and selected.get("condition") == declaration.get("condition")
        and selected.get("applicability_digest")
            == route.get("applicability_digest")
        and selected.get("condition_status") == "NOT_TRIGGERED"
        and selected.get("object_id") == object_id
        and selected.get("object_digest") == object_digest
        and selected.get("collection_digest") == collection_digest
        and selected.get("native_coordinate") == route["coordinate"]
        and selected.get("conditional_coordinate") == route["coordinate"]
        and type(source_adaptation) is dict
        and source_adaptation.get("tier") == route.get("tier")
        and source_adaptation.get("obligation_id")
            == selected.get("adaptation_obligation_id")
        and type(selected.get("adaptation_result_digest")) is str
        and selected["adaptation_result_digest"].startswith("sha256:")
        and selected.get("result_digest") == value_digest({
            key: value for key, value in selected.items()
            if key != "result_digest"
        })
    )
    closure = "PASS" if necessary or refuted else (
        "FAIL" if accepted == "FAIL" else "UNKNOWN"
    )
    scoped = {}
    if (necessary and object_id == "vstd-invocation-ledger" and route["coordinate"] == "LEDGER-3.2"
            and _verified_ledger_recovery(instance_evidence, subject, route, selected)):
        scoped["checked_local_reconciliation_and_recovery"] = True
    if (necessary and object_id == "vstd-package-worker-exchange"
            and route["coordinate"] in {"PROTOCOL-2.1", "PROTOCOL-2.2"}):
        from verifier.runtime import worker_protocol_execution as worker

        observed = _verified_worker_protocol_observations(instance_evidence, subject, route, selected)
        if observed is not None:
            if route["coordinate"] == "PROTOCOL-2.1":
                scoped["checked_local_message_authority"] = True
            elif worker.checked_recovery_verdicts(observed):
                scoped["checked_local_recovery"] = True
                if worker.check_owned_runner(observed.get("owned_runner")):
                    scoped["checked_owned_worker_liveness"] = True
    return {
        **scoped,
        "checker_status": row.get("checker_status"),
        "applicability": {
            "status": applicability.get("status"),
            "classification": classification,
            "assessment_required": applicability.get("assessment_required"),
            "reason": applicability.get("reason"),
        },
        "fulfillment_required": selected.get("fulfillment_required"),
        "condition": selected.get("condition"),
        "condition_status": selected.get("condition_status"),
        "evidence_origin": selected.get("evidence_origin"),
        "selected_check_digest": value_digest(selected) if selected else None,
        "closure_status": closure,
    }


def _required_family_scope_residual(family: str, tier: int, *, owner: str | None = None) -> dict[str, Any]:
    subject = family if owner is None else f"{family} on {owner}"
    return {
        "source": "admission-contract-semantic-remainder",
        "source_id": family if owner is None else canonical_bytes([owner, family]).decode("utf-8"),
        "reason": "The root reasons explicitly require this admission family.",
        "status": "UNKNOWN",
        "question": f"Establish the effective source scope and executable evidence for {subject}.",
        "mechanism": None,
        "boundary": "This requirement stays open until its family has executable evidence.",
        "tier": tier,
        "next_action": ["vstd", "polish", str(tier)],
    }


_REVIEWED_ROLE_ABSENCE_MARKERS = frozenset((
    "vstd-domain-contracts-package-marker", "vstd-domains-package-marker",
    "vstd-runtime-package-marker", "vstd-schema-package-marker",
    "vstd-scitt-native-package-marker", "vstd-vgsat-package-marker",
))


def _checked_untriggered_required_family(
    kinds: KindRequirements, identifier: str, kind: str, families: set[str],
) -> str | None:
    """Answer a checked admission-family requirement without dropping it.

    This is only for source-owned initializer markers whose role has a current
    installed documentary refutation. It does not prove any supported role or
    erase package-wide applicability; the caller must retain the checked
    family IDs and receipt in the verifier contract.
    """
    if (identifier not in _REVIEWED_ROLE_ABSENCE_MARKERS
            or kind not in _CONSEQUENCE_FAMILIES or kind in kinds.kinds(identifier)):
        return None
    expected = {item.id for item in kinds.registry[kind].obligations
                if item.id.startswith(kind + "-0.")}
    if len(expected) != 3 or families != expected:
        return None
    replay = getattr(kinds, "documented_source_kind_absence", None)
    if not callable(replay):
        return None
    checked = replay(identifier, kind)
    if (type(checked) is not dict
            or set(checked) != {"kind", "status", "refutation_receipt_digest", "source_census_digest"}
            or checked["kind"] != kind or checked["status"] != "DOCUMENTED"
            or checked["source_census_digest"] != kinds.report["source_census_digest"]
            or not _is_digest(checked["refutation_receipt_digest"])):
        return None
    return checked["refutation_receipt_digest"]


def _proven_owned_source_absence(kinds: KindRequirements, identifier: str, kind: str) -> str | None:
    """Return the replayed owned-source refutation receipt for one role, or None.

    The receipt is the installed documentary refutation that
    ``documented_source_kind_absence`` replays against the current source
    census.  It exists only where the role is neither adopted nor required by
    the consequence graph, the manifest answer is a source-bound
    DOES_NOT_APPLY and the refutation verdict is DOCUMENTED.
    """
    replay = getattr(kinds, "documented_source_kind_absence", None)
    if not callable(replay):
        return None
    checked = replay(identifier, kind)
    if (type(checked) is not dict
            or set(checked) != {"kind", "status", "refutation_receipt_digest", "source_census_digest"}
            or checked["kind"] != kind or checked["status"] != "DOCUMENTED"
            or checked["source_census_digest"] != kinds.report["source_census_digest"]
            or not _is_digest(checked["refutation_receipt_digest"])):
        return None
    return checked["refutation_receipt_digest"]


def _proven_unreviewed_owned_source_absence(kinds: KindRequirements, identifier: str, kind: str) -> str | None:
    """Return the replayed refutation receipt for a role with no reviewed answer, or None.

    Agent-added (Claude, 2026-12-25), not yet read by Tyler: the same four-key
    DOCUMENTED receipt as ``_proven_owned_source_absence``, for a role whose
    manifest answer is still UNRESOLVED.
    """
    replay = getattr(kinds, "unreviewed_source_kind_absence", None)
    if not callable(replay):
        return None
    checked = replay(identifier, kind)
    if (type(checked) is not dict
            or set(checked) != {"kind", "status", "refutation_receipt_digest", "source_census_digest"}
            or checked["kind"] != kind or checked["status"] != "DOCUMENTED"
            or checked["source_census_digest"] != kinds.report["source_census_digest"]
            or not _is_digest(checked["refutation_receipt_digest"])):
        return None
    return checked["refutation_receipt_digest"]


def assess(tier: int, objects: tuple[NamespaceObject, ...], kinds: KindRequirements,
           instances: list[dict[str, Any]], *, verifier_id: str,
           reason_selection: RootReasonSelection | None = None, instance_evidence=None) -> dict[str, Any]:
    """Check a fresh internal result set against the entire required denominator.

This accepts only in-process outputs from the package evaluator, not portable
evidence. The surrounding evaluator owns source/manifest recapture and actual
checker execution. Missing rows refute the aggregation contract; a present row
with missing evidence remains UNKNOWN. No optional-obligation disposition exists.
"""
    from verifier.runtime.manifest_gate import obligation_catalog
    from verifier.hardware.adapters.base import coarse_machine_environment

    if type(tier) is not int or tier not in (1, 2, 3, 4):
        raise ValueError("PACKAGE_CONTRACT_TIER_INVALID")
    subjects = {item.object_id: item for item in objects}
    selected_collection_digest = composition_digest(objects)
    if (len(subjects) != len(objects) or set(subjects) != set(kinds.objects)
            or verifier_id not in subjects or subjects[verifier_id].kind.value != "VERIFIER"):
        raise ValueError("PACKAGE_CONTRACT_OBJECT_SET_DIFFERS")
    # Each admitted NamespaceObject is immutable for this assessment.
    subject_digests = {identifier: item.digest for identifier, item in subjects.items()}
    routes = [row for row in obligation_catalog() if row["tier"] <= tier]
    if len({row["coordinate"] for row in routes}) != len(routes):
        raise ValueError("PACKAGE_CONTRACT_CATALOG_DUPLICATED")
    route_by_coordinate = {row["coordinate"]: row for row in routes}
    route_obligations = {
        coordinate: row["obligation_id"] for coordinate, row in route_by_coordinate.items()
    }
    profile_document = package_contract_profiles.document()
    matrix_document = package_contract_profiles.contract_coverage_matrix()
    matrix_kinds = matrix_document.get("kinds", {})
    slots = {(slot.object_kind.value, slot.tier.value): slot for slot in build_234_inventory()}
    behavioral_snapshot = _BehavioralRouteSnapshot()

    def applies(identifier: str, route: dict[str, Any]) -> bool:
        if route["object_kind"] not in kinds.kinds(identifier):
            return False
        item = subjects[identifier]
        if package_source_contracts.is_route(route):
            return package_source_contracts.applies_to(
                item, kinds.declarations[identifier], route, kinds
            )
        if package_execution.route_mechanism(route) is not None:
            return package_execution.requires_route_assessment(
                kinds.declarations[identifier], route,
                selected_mechanisms=kinds.execution_mechanisms[identifier],
            )
        if behavioral_snapshot.matches(route):
            return True
        # ``route["object_kind"]`` is already present in the independently
        # derived effective-kind set above.  Use that required role to rebuild
        # the denominator, while the package-instance evaluator separately
        # refuses to cast a differently declared record into that role.
        return accepts_subject(route, route["object_kind"])

    authored_routes: dict[str, dict[str, set[str]]] = {}
    required_families: dict[tuple[str, str], set[str]] = {}
    authored_family_role_decisions: dict[tuple[str, str], list[str]] = {}
    if reason_selection is not None:
        for decision in reason_selection.classification_decisions:
            key = (decision["object_id"], decision["object_kind"])
            authored_family_role_decisions.setdefault(key, []).append(decision["decision"])
        admission_families = {
            family.id: kind for kind, contract in kinds.registry.items()
            for family in contract.obligations
            if family.id.startswith(kind + "-0.")
        }
        for decision in reason_selection.obligation_decisions:
            if decision["decision"] != "REQUIRED":
                continue
            identifier, coordinate = decision["object_id"], decision["coordinate"]
            route = route_by_coordinate.get(coordinate)
            if route is None:
                family_kind = admission_families.get(coordinate)
                if family_kind is not None and identifier in subjects:
                    required_families.setdefault((identifier, family_kind), set()).add(coordinate)
                continue
            if identifier not in subjects:
                raise ValueError("PACKAGE_CONTRACT_REQUIRED_OBJECT_OUTSIDE_SCOPE")
            authored_routes.setdefault(identifier, {}).setdefault(
                route["object_kind"], set()
            ).add(route["coordinate"])
    expected = {
        (identifier, route["coordinate"]): route
        for identifier in subjects
        for route in routes
        if applies(identifier, route)
    }
    for identifier, kinds_and_routes in authored_routes.items():
        for coordinates in kinds_and_routes.values():
            for coordinate in coordinates:
                expected[identifier, coordinate] = route_by_coordinate[coordinate]
    received: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for row in instances:
        received.setdefault((row["object_id"], row["coordinate"]), []).append(row)
    findings: list[dict[str, Any]] = []

    def reject(code: str, identifier: str, coordinate: str, explanation: str) -> None:
        route = expected.get((identifier, coordinate))
        findings.append({"code": code, "status": "FAIL", "object_id": identifier,
            "coordinate": coordinate, "obligation_id": route["obligation_id"] if route else None,
            # A focused checker can pass while package assembly still loses its
            # result. Re-run this whole denominator; clauses retain focused gates.
            "explanation": explanation, "rerun_argv": ["vstd", "polish", str(tier)]})

    # Static catalog/profile/schema presence is only the route plan. Surface a
    # broken plan in the same object-focused package report before considering
    # any instance result, rather than letting a specimen or smaller catalog
    # silently redefine the denominator.
    for matrix_finding in matrix_document.get("findings", []):
        kind = matrix_finding.get("kind")
        targets = [
            identifier for identifier in sorted(subjects)
            if type(kind) is str and kind in kinds.kinds(identifier)
        ] or [verifier_id]
        coordinate = matrix_finding.get("coordinate") or (
            (kind or "PACKAGE") + "-CONTRACT-MATRIX"
        )
        for identifier in targets:
            reject(
                matrix_finding["code"],
                identifier,
                coordinate,
                matrix_finding["reason"],
            )
            findings[-1]["obligation_id"] = matrix_finding.get("obligation_id")

    # Effective roles are additive. Independently close each inheritance chain
    # so a corrupted or substituted KindRequirements provider cannot erase the
    # OBJECT/POLICY/etc. base contract while retaining only a specialization.
    for identifier in sorted(subjects):
        effective = set(kinds.kinds(identifier))
        for kind in sorted(effective):
            try:
                required_roles = set(
                    package_contract_profiles.accumulated_roles(kinds.registry, kind)
                )
            except ValueError as error:
                reject(
                    "PACKAGE_CONTRACT_ACCUMULATED_ROLE_INVALID",
                    identifier,
                    kind + "-ROLE-ACCUMULATION",
                    str(error),
                )
                findings[-1]["obligation_id"] = kind + "-ROLE-ACCUMULATION"
                continue
            missing_roles = sorted(required_roles - effective)
            if missing_roles:
                reject(
                    "PACKAGE_CONTRACT_ACCUMULATED_ROLE_MISSING",
                    identifier,
                    kind + "-ROLE-ACCUMULATION",
                    (
                        kind + " requires accumulated base role(s) "
                        + ", ".join(missing_roles)
                        + "; a specialization never replaces inherited obligations."
                    ),
                )
                findings[-1]["obligation_id"] = kind + "-ROLE-ACCUMULATION"

    for identifier, coordinate in sorted(set(received) - set(expected)):
        reject("PACKAGE_CONTRACT_INSTANCE_UNEXPECTED", identifier, coordinate,
               "This result is outside the source-derived object/kind/tier denominator.")
    clauses: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for (identifier, coordinate), route in sorted(expected.items()):
        object_digest = subject_digests[identifier]
        rows = received.get((identifier, coordinate), [])
        identity = {"object_id": identifier, "object_digest": object_digest, "coordinate": coordinate,
                    "tier": route["tier"], "proposition_digest": route["proposition_digest"]}
        binding = {**identity, "instance_digest": value_digest(identity),
                   "object_kind": route["object_kind"], "verifier_id": verifier_id,
                   "checking_mechanism": route["checking_mechanism"], "scope": route["scope"],
                   "native_specimen_is_instance_evidence": False}
        status, digest, source_row = "FAIL", None, {}
        if len(rows) != 1:
            reject("PACKAGE_CONTRACT_INSTANCE_MISSING" if not rows else "PACKAGE_CONTRACT_INSTANCE_DUPLICATED",
                   identifier, coordinate, "Exactly one current result is required for this object and installed proposition.")
        else:
            row = rows[0]
            source_row = row
            digest = value_digest(row)
            contradiction = True
            if value_digest({key: row.get(key) for key in binding}) != value_digest(binding):
                reject("PACKAGE_CONTRACT_INSTANCE_BINDING_DIFFERS", identifier, coordinate,
                       "The selected object, proposition, tier, checker or assigned VERIFIER differs from the expected clause.")
            else:
                applicability = row.get("applicability", {})
                selected_check = row.get("selected_package_check")
                necessary_pass = (
                    applicability.get("classification") == "NECESSARY"
                    and row.get("checker_status") == "PASS"
                )
                refuted_condition_pass = (
                    applicability.get("classification") == "CONDITION_NOT_MET"
                    and row.get("checker_status") == "NOT_REQUIRED"
                    and type(selected_check) is dict
                    and selected_check.get("fulfillment_required") is False
                    and selected_check.get("condition_status") == "NOT_TRIGGERED"
                )
                candidate = _clause_metadata(
                    route, row, object_id=identifier,
                    object_digest=object_digest,
                    collection_digest=selected_collection_digest,
                    accepted_status=row.get("status"),
                    installed_route=route,
                )
                contradiction = (
                    row.get("status") not in {"PASS", "FAIL", "UNKNOWN"}
                    or (row["status"] == "PASS" and (
                        row.get("blockers") != []
                        or applicability.get("status") != "PASS"
                        or not (necessary_pass or refuted_condition_pass)
                        or candidate["closure_status"] != "PASS"
                        or applicability.get("assessment_required") is not True
                        or not applicability.get("reason", "").strip()
                        or type(selected_check) is not dict
                        or selected_check.get("status") != "PASS"))
                )
            if contradiction:
                reject("PACKAGE_CONTRACT_VERDICT_CONTRADICTION", identifier, coordinate,
                       "A finite PASS requires the actual selected checker, established applicability and no unresolved blockers.")
            else:
                status = row["status"]
        reason = route.get("reason") or slots[(route["object_kind"], route["tier"])].rationale
        if not reason.strip() or not route["exact_claim"].strip():
            raise ValueError("PACKAGE_CONTRACT_REASON_OR_CLAIM_MISSING")
        clauses.setdefault((identifier, route["object_kind"]), []).append({
            "obligation_id": route["obligation_id"], "coordinate": coordinate, "tier": route["tier"],
            "semantic_version": route["semantic_version"], "proposition_digest": route["proposition_digest"],
            "reason": reason, "exact_claim": route["exact_claim"],
            "checking_mechanism": route["checking_mechanism"], "status": status,
            "result_digest": digest, "rerun_argv": ["vstd", "gate", "--object", identifier,
                "--obligation", route["obligation_id"]],
            **_clause_metadata(
                route, source_row, object_id=identifier,
                object_digest=object_digest,
                collection_digest=selected_collection_digest,
                accepted_status=status,
                installed_route=route,
                instance_evidence=instance_evidence, subject=subjects[identifier],
            )})
    contracts = []
    for identifier in sorted(subjects):
        effective = kinds.kinds(identifier)
        authored = authored_routes.get(identifier, {})
        for kind in sorted(effective | authored.keys()):
            source_classified = kind in effective
            selected = clauses.get((identifier, kind), [])
            statuses = Counter(row["closure_status"] for row in selected)
            installed_profile = package_contract_profiles.profile(kind) if source_classified else None
            profile = (
                installed_profile
                if installed_profile is not None and any(
                    row["coordinate"] in set(installed_profile["source_routes"].values())
                    for row in selected
                ) else None
            )
            required = (
                {
                    row["coordinate"]
                    for row in matrix_kinds.get(kind, {}).get("routes", [])
                    if row.get("tier") in range(1, tier + 1)
                }
                # The Tiers 1-3 matrix does not list the Tier 4 import-closure
                # source route; a Tier 4 assessment requires it in addition.
                | ({package_contract_profiles.tier_four_source_route(kind)} if tier >= 4 else set())
                if profile is not None else set()
            )
            observed = {row["coordinate"] for row in selected}
            missing = sorted(required - observed)
            unexpected = sorted(observed - required - authored.get(kind, set())) if profile is not None else []
            for coordinate in missing:
                route = route_by_coordinate.get(coordinate)
                reject("PACKAGE_CONTRACT_PROFILE_INSTANCE_MISSING", identifier,
                       coordinate,
                       "The installed package-variant profile requires this source or behavioral route, but no current instance was assessed.")
                if route is None:
                    findings[-1]["obligation_id"] = coordinate
            for coordinate in unexpected:
                reject("PACKAGE_CONTRACT_PROFILE_ROUTE_UNEXPECTED", identifier,
                       coordinate,
                       "A current route is outside the independently pinned package-variant profile; update the profile rather than silently widening closure.")
            finite = (
                "FAIL" if statuses["FAIL"] or missing or unexpected else
                "PASS" if selected and statuses["PASS"] == len(selected) else
                "UNKNOWN"
            )
            matrix_obligations = {
                row["obligation_id"]: row
                for row in matrix_kinds.get(kind, {}).get(
                    "profile_obligations", []
                )
                if type(row) is dict
                and type(row.get("obligation_id")) is str
            }
            residuals = _residuals(
                kind,
                tier,
                kinds,
                slots,
                selected,
                matrix_obligations,
                route_obligations=route_obligations, object_id=identifier,
                instance_evidence=instance_evidence, subject=subjects[identifier],
            ) if source_classified else []
            history_evidence = None
            if identifier == "vstd-invocation-ledger" and kind == "LEDGER" and finite == "PASS":
                history_clause = next((entry for entry in clauses.get((identifier, kind), ()) if entry["coordinate"] == "LEDGER-1.1"), {})
                history_evidence = _ledger_history_clause(instance_evidence, subjects[identifier], route_by_coordinate.get("LEDGER-1.1"), history_clause)
                residuals = _ledger_authority_remainder(
                    residuals, kinds.declarations[identifier],
                    matrix_obligations.get(_LEDGER_AUTHORITY_FAMILY, {}).get("unmapped_declaration_fields", ()),
                    history_evidence,
                )
            measurement_evidence = None
            if identifier == "vstd-sim-resource-measurement" and kind == "MEASUREMENT" and finite == "PASS":
                consumer_clause = next((c for c in clauses.get(("vstd-simulation", kind), ())
                                        if c["coordinate"] == "MEASUREMENT-2.1"), {})
                residuals, measurement_evidence = _measurement_owner_remainder(
                    residuals, instance_evidence, subjects[identifier], subjects.get("vstd-simulation"), subjects[verifier_id],
                    matrix_obligations.get(_MEASUREMENT_OWNER_FAMILY, {}), consumer_clause, route_by_coordinate.get("MEASUREMENT-2.1"),
                )
            worker_authorization = None
            if identifier == "vstd-package-worker-exchange" and kind == "TRANSACTION" and finite == "PASS":
                protocol_clause = next((c for c in clauses.get((identifier, "PROTOCOL"), ())
                                        if c["coordinate"] == "PROTOCOL-1.1"), {})
                worker_authorization = _worker_transaction_authorization(
                    instance_evidence, subjects[identifier], subjects[verifier_id], kinds.declarations[identifier],
                    matrix_obligations.get(_WORKER_TRANSACTION_FAMILY, {}),
                    protocol_clause, route_by_coordinate.get("PROTOCOL-1.1"),
                )
                if worker_authorization is not None:
                    residuals = [r for r in residuals if (r.get("source"), r.get("source_id")) !=
                                 ("admission-contract-semantic-remainder", _WORKER_TRANSACTION_FAMILY)]
            local_provenance_enforcement = None
            local_provenance_activation_revisions = None
            local_provenance_caller_selector = None
            if identifier == "vstd-dataset-provenance-policy" and kind == "POLICY" and finite == "PASS":
                policy_fields = matrix_obligations.get("POLICY-0.3-enforcement-and-decisions", {}).get(
                    "unmapped_declaration_fields", ())
                residuals, local_provenance_enforcement = _provenance_local_enforcement_remainder(
                    residuals, kinds, instance_evidence, subjects[identifier], policy_fields,
                    {entry["coordinate"]: entry for entry in selected},
                )
                role_fields = matrix_obligations.get("POLICY-0.2-authority-and-exceptions", {}).get(
                    "unmapped_declaration_fields", ())
                residuals, local_provenance_activation_revisions = _provenance_activation_revision_remainder(
                    residuals, kinds, instance_evidence, subjects[identifier], role_fields,
                    {entry["coordinate"]: entry for entry in selected},
                )

                if local_provenance_activation_revisions is not None:
                    local_provenance_caller_selector = _provenance_caller_selector_evidence(
                        residuals, kinds, instance_evidence, subjects[identifier], role_fields,
                        {entry["coordinate"]: entry for entry in selected},
                    )
            for residual in residuals:
                action = residual.get("next_action")
                if type(action) is list:
                    residual["next_action"] = [identifier if value == "{object_id}" else value
                                               for value in action]
            profile_status = (
                "NOT_PROFILED" if profile is None else
                "PASS" if finite == "PASS" and not residuals else
                "FAIL" if finite == "FAIL" else "UNKNOWN"
            )
            kind_requirement = kinds.basis(identifier, kind) if source_classified else {
                "kind": kind,
                "declared": False,
                "necessity": "CONDITIONAL_UNRESOLVED",
                "reasons": [
                    f"reasons.vstd retains the exact required clause {coordinate}. "
                    f"Source applicability of {kind} remains NOT_ESTABLISHED."
                    for coordinate in sorted(authored[kind])
                ],
                "source_census_digest": kinds.report["source_census_digest"],
            }
            source_scope_absence = None
            if source_classified and profile is None and installed_profile is not None and finite == "PASS":
                omitted = set(package_contract_profiles.required_coordinates(kind, tier) or ()) - observed
                reviewed_source_routes = set(installed_profile["source_routes"].values())
                replay_absence = getattr(kinds, "documented_source_kind_absence", None)
                if (omitted and omitted <= reviewed_source_routes and callable(replay_absence)
                        and all(row["closure_status"] == "PASS"
                                and row["condition_status"] == "NOT_TRIGGERED"
                                and row["fulfillment_required"] is False for row in selected)):
                    source_scope_absence = replay_absence(identifier, kind)
                    if source_scope_absence is not None:
                        reference = source_scope_absence["refutation_receipt_digest"]
                        kind_requirement["reasons"] = [
                            *kind_requirement["reasons"],
                            "The current owned-source review documents the absence of this "
                            "role variant under receipt " + reference + ". The exact required "
                            "native clauses retain their installed non-trigger evidence. The "
                            "source-role representation routes omitted from this scope are "
                            + ", ".join(sorted(omitted)) + ".",
                        ]
                        residuals = [
                            residual for residual in residuals
                            if residual["source"] != "installed-package-variant-profile"
                            or residual["source_id"] not in omitted
                        ]
            # Proven absence counts.  The root ledger conservatively retains
            # APPLIES for a role whose current owned-source review refutes it.
            # That ledger line stays recorded; the role closes only when every
            # selected clause is an exact non-trigger and the refutation replays
            # against this source census.  No behavior of the role is claimed.
            proven_absence = None
            if (source_classified and residuals
                    and finite == "PASS" and selected
                    and authored_family_role_decisions.get((identifier, kind)) == ["APPLIES"]
                    and all(row["closure_status"] == "PASS"
                            and row["condition_status"] == "NOT_TRIGGERED"
                            and row["fulfillment_required"] is False for row in selected)):
                proven_absence = _proven_owned_source_absence(kinds, identifier, kind)
                unreviewed_absence = proven_absence is None
                if unreviewed_absence:
                    proven_absence = _proven_unreviewed_owned_source_absence(kinds, identifier, kind)
                if proven_absence is not None:
                    closed = sorted({str(residual.get("source_id")) for residual in residuals})
                    proven_absence_exclusion = (
                        "Proven absence of " + kind + " on " + identifier + ": reasons.vstd retains "
                        "APPLIES and that ledger line stays recorded, but the current owned-source "
                        + ("refutation, replayed on these bytes for a role the manifest has not yet answered "
                           "(an agent-added path, not yet read by Tyler), documents its absence"
                           if unreviewed_absence else "review refutes this role")
                        + " under receipt " + proven_absence + " for source census "
                        + kinds.report["source_census_digest"] + ". Its " + str(len(closed))
                        + " retained requirements (" + ", ".join(closed) + ") are counted as closed by "
                        "that refutation and its exact non-trigger clauses; no behavior of the role is established."
                    )
                    residuals = []
            if not source_classified:
                residuals.extend(
                    _required_family_scope_residual(family, tier)
                    for family in sorted(required_families.get((identifier, kind), ()))
                )
            authored_conditions_closed = (
                not source_classified and not residuals and finite == "PASS"
                and all(row["condition_status"] == "NOT_TRIGGERED"
                        and row["fulfillment_required"] is False
                        and row["closure_status"] == "PASS" for row in selected)
            )
            exclusions = list(installed_profile["bounded_exclusions"]) if installed_profile is not None else []
            if proven_absence is not None:
                exclusions.append(proven_absence_exclusion)
            if identifier == "vstd-invocation-ledger" and kind == "LEDGER":
                family = "LEDGER-0.3-correction-and-recovery"
                fields = matrix_obligations.get(family, {}).get("unmapped_declaration_fields", [])
                if _ledger_recovery_declaration(identifier, kinds, family, fields, {c["coordinate"]: c for c in selected}):
                    exclusions.append("Recovery and reconciliation cover the selected local SQLite records and "
                                      "observed faults. Backup restoration, global uniqueness, production history, "
                                      "and power-loss durability remain NOT_ESTABLISHED.")
            if identifier == "vstd-package-worker-exchange" and kind == "PROTOCOL":
                family = "PROTOCOL-0.2-ordering-and-replay"
                fields = matrix_obligations.get(family, {}).get("unmapped_declaration_fields", [])
                if _worker_message_authority(identifier, kinds, family, fields, {c["coordinate"]: c for c in selected}):
                    exclusions.append(_WORKER_MESSAGE_AUTHORITY_BOUNDARY)
            if identifier == "vstd-simulation" and kind == "MEASUREMENT":
                family = "MEASUREMENT-0.2-units-time-and-uncertainty"
                fields = matrix_obligations.get(family, {}).get("unmapped_declaration_fields", [])
                if _simulation_uncertainty_interpretation(
                        identifier, kinds, family, fields, {row["coordinate"]: row for row in selected}):
                    exclusions.append(_SIM_UNCERTAINTY_BOUNDARY)
            contracts.append({"object_id": identifier, "object_digest": subject_digests[identifier],
                "kind": kind, "kind_requirement": kind_requirement,
                "profile_version": None if profile is None else profile["profile_version"],
                "profile_digest": None if profile is None else profile["profile_digest"],
                "profile_status": profile_status,
                **({"commissioned_local_history_evidence": history_evidence} if history_evidence else {}),
                **({"measurement_owner_evidence": measurement_evidence} if measurement_evidence else {}),
                **({"local_provenance_enforcement_evidence": local_provenance_enforcement}
                   if local_provenance_enforcement else {}),
                **({"local_provenance_caller_selector_evidence": local_provenance_caller_selector}
                   if local_provenance_caller_selector else {}),
                **({"local_provenance_activation_revision_evidence": local_provenance_activation_revisions}
                   if local_provenance_activation_revisions else {}),
                **({"transaction_authorization_evidence": worker_authorization} if worker_authorization else {}),
                "bounded_exclusions": exclusions,
                "finite_check_status": finite, "clauses": selected,
                "residual_requirements": residuals,
                "status": ("FAIL" if finite == "FAIL" else "PASS"
                           if (authored_conditions_closed
                               or (source_scope_absence is not None and not residuals)
                               or (proven_absence is not None and not residuals)
                               or (profile_status == "PASS" and not residuals))
                           else "UNKNOWN")})
    package_global_residuals = _package_global_applicability_residuals(
        matrix_document,
        subjects,
        kinds,
        verifier_id=verifier_id,
    )
    # The verifier ledger retains checked family demand when there is no
    # evaluated owner-kind row. The finite instance index stays unchanged.
    evaluated_contracts = {(row["object_id"], row["kind"]) for row in contracts}
    checked_required_family_exclusions = []
    for (identifier, kind), families in sorted(required_families.items()):
        if (identifier, kind) in evaluated_contracts:
            continue
        # The root ledger must itself select exactly one denial for this
        # role. A source absence cannot override APPLIES, ambiguous authority,
        # or a missing authored disposition. Required family rows are retained
        # as checked non-triggers instead of inferring an exemption.
        receipt = (_checked_untriggered_required_family(kinds, identifier, kind, families)
                   if not findings
                   and authored_family_role_decisions.get((identifier, kind)) == ["DOES_NOT_APPLY"]
                   else None)
        if receipt is None:
            package_global_residuals.extend(
                _required_family_scope_residual(family, tier, owner=identifier)
                for family in sorted(families)
            )
        else:
            for family in sorted(families):
                checked_required_family_exclusions.append(
                    "Required family " + family + " on " + identifier
                    + ": owned-source condition not triggered, native refutation " + receipt + "."
                )
    if package_global_residuals or checked_required_family_exclusions:
        verifier_contract = next(
            (
                row for row in contracts
                if row["object_id"] == verifier_id and row["kind"] == "VERIFIER"
            ),
            None,
        )
        if verifier_contract is None:
            reject(
                "PACKAGE_CONTRACT_GLOBAL_APPLICABILITY_TARGET_MISSING",
                verifier_id,
                "PACKAGE-INSTANCE-APPLICABILITY",
                "Package-global consequence residuals require the admitted VERIFIER contract.",
            )
        else:
            verifier_contract["bounded_exclusions"].extend(checked_required_family_exclusions)
            verifier_contract["residual_requirements"].extend(
                package_global_residuals
            )
            if package_global_residuals:
                if verifier_contract["profile_status"] != "FAIL":
                    verifier_contract["profile_status"] = "UNKNOWN"
                if verifier_contract["status"] != "FAIL":
                    verifier_contract["status"] = "UNKNOWN"
    behavioral_snapshot.recapture()
    aggregate_status = ("FAIL" if findings or any(row["status"] == "FAIL" for row in contracts)
                        else "PASS" if contracts and all(row["status"] == "PASS" for row in contracts)
                        else "UNKNOWN")
    report = {"schema_version": SCHEMA, "through_tier": tier,
        "registry_digest": registry_document(kinds.registry)["digest"],
        "profile_registry_digest": profile_document["document_digest"],
        "collection_digest": selected_collection_digest,
        "source_census_digest": kinds.report["source_census_digest"], "verifier_id": verifier_id,
        "expected_instance_count": len(expected), "observed_instance_count": len(instances),
        "denominator_status": "FAIL" if findings else "PASS",
        "finite_check_status": ("FAIL" if findings or any(row["finite_check_status"] == "FAIL" for row in contracts)
                                else "PASS" if contracts and all(row["finite_check_status"] == "PASS" for row in contracts) else "UNKNOWN"),
        "status": aggregate_status,
        "normative_coverage": "PASS" if aggregate_status == "PASS" else "NOT_ESTABLISHED",
        "contracts": contracts, "findings": findings,
        "claim_boundary": "Internal current-result aggregation for exact installed source-representation and native-route applicability contracts. Package-global MARKET, ROBOT and FINBOT applicability remains verifier-bound even when zero effective objects carry a family. PASS is bounded to the selected source GRAPH; it is not runtime-domain truth, external authority, confinement, release or deployment. An empty finite route set is not PASS."}
    return {**report, "assessment_digest": value_digest(report)}

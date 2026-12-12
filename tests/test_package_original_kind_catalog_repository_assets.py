"""Adversarial tests for the repository-asset original-kind catalog partition.

The tests bind the literal audit to the live imported ownership rows, then
mutate copies of the audit and source rows to show that every substitution,
omission, unestablished APPLIES, unquoted DOES_NOT_APPLY, and OBJECT bypass
fails closed.  Verifier Standard (VSTD) and JavaScript Object Notation (JSON)
are expanded in the module that owns these claims.
"""

from __future__ import annotations

import ast
from dataclasses import replace
import hashlib
from pathlib import Path

import pytest

from verifier.runtime import package_original_kind_catalog_repository_assets as audit_module
from verifier.runtime import package_semantic_ownership as ownership
from verifier.runtime.package_original_kind_catalog_repository_assets import (
    CLAIM_BOUNDARY,
    REPOSITORY_ASSET_ORIGINAL_KIND_AUDITS,
    REPOSITORY_ASSET_PARTIAL_PROFILE,
    RepositoryAssetOriginalKindAudit,
    RepositoryAssetOriginalKindQuestion,
    UNRESOLVED,
    current_source_partition,
    review_document,
    validate_source_partition,
)
from verifier.runtime.package_original_kind_profiles import (
    APPLIES,
    DOES_NOT_APPLY,
    ORIGINAL_NON_OBJECT_KINDS,
    OriginalKindProfile,
    profile_digest,
    validate_full_closure,
    validate_profile,
)
from verifier.runtime.package_semantic_ownership_model import SemanticOwnershipSpec, root_role_decision
from verifier.runtime.package_semantic_ownership_repository_assets import (
    REPOSITORY_ASSET_OWNERSHIP_SPECS,
)

# Pinned refutation table after the second adversarial pass: no DOES_NOT_APPLY survives.
# The former object-facet request denial is UNRESOLVED behind an effect-boundary
# blocker: its request schema is consumed by a checking procedure outside the
# name-based owned-source closure, so a clean screen cannot exhaust the boundary.
EXPECTED_DNE_KINDS: dict[str, tuple[str, ...]] = {}
UNCLOSED_ROW = "vstd-retained-object-facet-requests"
UNCLOSED_CONSUMER = "src/verifier/domains/contracts/object_facets.py"
UNCLOSED_SCHEMA = "verifier-current-object-facets-request-1"
# The prior 54 DOES_NOT_APPLY cells, reconciled against the demotion ledger.
PRIOR_DNE_KINDS = {
    "vstd-accelerator-profile-wire-schema": ("IDENTITY",),
    "vstd-documentation-claim-boundary-policy": ("ACTOR", "VERIFIER"),
    "vstd-documentation-core-architecture": ("VERIFIER",),
    "vstd-documentation-hosting-protocol": ("ACTOR", "RECEIPT"),
    "vstd-documentation-reader-reference": ("RECEIPT", "VERIFIER"),
    "vstd-documentation-remote-submission-protocols": ("ACTOR", "IDENTITY", "ROLE"),
    "vstd-documentation-environment-graph-architecture": ("ENV",),
    "vstd-github-contribution-form-policy": ("VERIFIER",),
    "vstd-github-documentation-deployment-protocol": ("ACTOR", "ROLE"),
    "vstd-github-external-link-policy": ("ACTOR", "IDENTITY"),
    "vstd-github-promotion-policy-protocols": ("ACTOR", "EVENT", "HUMAN", "RECEIPT", "ROLE", "VERIFIER"),
    "vstd-github-release-workflow-protocol": ("ACTOR", "RECEIPT", "VERIFIER"),
    "vstd-github-source-description-workflow-protocol": ("ACTOR", "VERIFIER"),
    "vstd-github-verification-workflow-protocols": ("RECEIPT", "VERIFIER"),
    "vstd-receipt-wire-schema-catalog": ("IDENTITY", "VERIFIER"),
    "vstd-repository-agent-operating-policy": ("ACTOR", "ROLE", "VERIFIER"),
    "vstd-repository-community-governance-policy": ("ACTOR", "IDENTITY", "ROLE"),
    "vstd-repository-legal-notices": ("IDENTITY", "RECEIPT"),
    "vstd-repository-release-procedure-policy": ("ACTOR", "RECEIPT"),
    "vstd-repository-source-admission-designs": ("RECEIPT", "VERIFIER"),
    "vstd-retained-graph-statics-certificate": ("VERIFIER",),
    "vstd-retained-graph-statics-policy-input": ("ACTOR", "VERIFIER"),
    "vstd-retained-graph-statics-request": ("VERIFIER",),
    "vstd-retained-object-facet-certificates": ("ACTOR", "VERIFIER"),
    "vstd-retained-object-facet-requests": ("VERIFIER",),
    "vstd-retained-typed-facet-certificates": ("ACTOR", "ROLE", "VERIFIER"),
}
PROMOTED_PRIOR_DNE = {
    ("vstd-accelerator-profile-wire-schema", "IDENTITY"),
}
# Rows whose declarations contain only proof boundaries; no kind is refuted.
PROOF_ONLY_ROWS = (
    "vstd-documentation-adjacent-standards-crosswalks",
    "vstd-documentation-artifact-interoperability-architecture",
    "vstd-documentation-control-domain-candidates",
    "vstd-documentation-derived-metadata",
    "vstd-documentation-local-tool-protocols",
    "vstd-documentation-user-navigation",
    "vstd-generated-distribution-metadata",
    "vstd-repository-citation-metadata",
    "vstd-repository-file-and-package-policy",
    "vstd-repository-history-and-roadmap",
    "vstd-repository-overview",
    "vstd-retained-facet-policy-inputs",
    "vstd-retained-typed-facet-requests",
    "vstd-root-uv-dependency-resolution",
)
# Kinds whose misidentification has operational consequence; a refutation or
# applicability here needs counterexample review (see the accelerator test).
HIGH_RISK_KINDS = ("AGENT", "BOT", "HARDWARE", "MODEL", "OWNER", "SIM", "TOKEN")
RECEIPT_ROOT_ROWS = (
    "vstd-retained-object-facet-certificates",
    "vstd-retained-typed-facet-certificates",
    "vstd-retained-graph-statics-certificate",
)
ARCH_ROWS = (
    "vstd-documentation-core-architecture",
    "vstd-documentation-artifact-interoperability-architecture",
    "vstd-documentation-environment-graph-architecture",
    "vstd-documentation-adjacent-standards-crosswalks",
    "vstd-repository-source-admission-designs",
)

# These seven paths are the only byte changes behind the three reviewed aggregate
# content-coordinate updates.  Keep their bytes and semantic markers independent
# of the aggregate: rebinding an aggregate alone must not conceal a role change.
REVIEWED_CONTENT_REFRESH = {
    "vstd-documentation-claim-boundary-policy": {
        "digest": "sha256:5ab49dd47d14e59b05a39bebaef482b265f3a1befcb1801206e445243c4fca1d",
        "applies": (),
        "files": {
            "docs/ACCOUNTABILITY_RELEASE_SCOPE.md": (
                5920,
                "d9a8f6ee00f123815359333f1223972c27e4d4336eeaeff960cfc6e0e50b3734",
                ("38-kind extensible namespace",),
            ),
            "docs/API_STABILITY.md": (
                38164,
                "598b7c8a5cb5f31ea9cc9813b9b9961a9138bd31ccfaf437212151f7b6a02207",
                ("not all 38 kinds in the extensible namespace",),
            ),
            "docs/RELEASE_FEATURE_GROUNDING.md": (
                6166,
                "67c827c4a9feb8ff261b5e81bcca43abcc93e224403dda5e8571a4ca9e49091d",
                (
                    "the exact bytes of docs/PR_SOURCE_FEATURES.part-02.json",
                    "Each part is at most\n1,048,576 bytes",
                    "The single-file format remains readable for existing commits.",
                ),
            ),
        },
    },
    "vstd-generated-distribution-metadata": {
        "digest": "sha256:6e1a73d620d0dff38987efa4250b1e0eeeb2e2600ec4b341755d8689803ec960",
        "applies": (("DATA", "primary"),),
        "files": {
            "src/verifier_standard.egg-info/PKG-INFO": (
                79771,
                "6a6ee23da1a8a4299ef5e39c37e43fde9212a738b87f160b402c22d3db3eab20",
                ("Metadata-Version: 2.4", "Name: verifier-standard", 'Requires-Dist: cryptography==50.0.0; extra == "seal"', 'Requires-Dist: cryptography==50.0.0; extra == "scitt"', 'Provides-Extra: discovery-toml', 'Requires-Dist: tomli>=2.0.1; python_version < "3.11" and extra == "discovery-toml"', 'Requires-Dist: tomli>=2.0.1; python_version < "3.11" and extra == "test"'),
            ),
            "src/verifier_standard.egg-info/SOURCES.txt": (
                69049,
                "71a171de2bed7d76531fb11549714a2771aef6156b5939f9662e62fae59e3562",
                ("src/verifier/runtime/package_semantic_ownership_repository_assets.py", "src/verifier/runtime/package_source_profile_pending.py", "src/verifier/runtime/package_source_profile_pending_view.py", "src/verifier/runtime/package_source_profile_diagnostic.py"),
            ),
            "src/verifier_standard.egg-info/requires.txt": (
                783,
                "c5c082f9f202a731e6fe99625b7db672e5f2c5b49a0a1c79c72b5a267df90162",
                (
                    "[discovery-javascript]",
                    "[discovery-rust]",
                    "[discovery-shell]",
                    "[discovery-workflows]",
                    '[discovery-toml:python_version < "3.11"]\ntomli>=2.0.1',
                    '[test:python_version < "3.11"]\ntomli>=2.0.1',
                ),
            ),
        },
    },
    "vstd-github-verification-workflow-protocols": {
        "digest": "sha256:4e0f11ba0ff0b487a3f27826e6c3a128313dd842ce6855446213186c14e5eb16",
        "applies": (),
        "files": {
            ".github/workflows/ci.yml": (
                43591,
                "5d2387a7b424801ea6425354fa761e45cd6ad08e814969a7d0aed448f7ccffe0",
                ("  optional-discovery:", "tests/test_namespace_javascript.py", "Require a clean checkout before capturing provenance"),
            ),
        },
    },
}


def _assert_optional_cryptography_extra_contract(package_info: str, requirements: str) -> None:
    """Check the lean test extra and exact optional-backend requirements."""
    from email.parser import Parser
    from packaging.requirements import Requirement
    from packaging.utils import canonicalize_name

    headers = Parser().parsestr(package_info, headersonly=True).get_all("Requires-Dist", [])
    extras = set()
    for header in headers:
        requirement = Requirement(header)
        if canonicalize_name(requirement.name) != "cryptography":
            continue
        assert str(requirement.specifier) == "==50.0.0"
        marker = str(requirement.marker)
        assert marker in ('extra == "seal"', 'extra == "scitt"')
        extras.add(marker)
    assert extras == {'extra == "seal"', 'extra == "scitt"'}
    sections: dict[str, list[str]] = {}
    selected: list[str] | None = None
    for line in requirements.splitlines():
        if line.startswith("[") and line.endswith("]"):
            name = line[1:-1]
            assert name not in sections
            selected = sections[name] = []
        elif selected is not None and line.strip():
            selected.append(line.strip())
    assert "test" in sections
    assert all(canonicalize_name(Requirement(line).name) != "cryptography"
               for line in sections["test"])
    for extra in ("seal", "scitt"):
        assert "cryptography==50.0.0" in sections.get(extra, [])


def test_optional_cryptography_extra_contract_rejects_wrong_metadata() -> None:
    metadata = ('Requires-Dist: cryptography==50.0.0; extra == "seal"\n'
                'Requires-Dist: cryptography==50.0.0; extra == "scitt"\n')
    requirements = "[test]\npytest>=8\n[seal]\ncryptography==50.0.0\n[scitt]\ncryptography==50.0.0\n"
    _assert_optional_cryptography_extra_contract(metadata, requirements)
    _assert_optional_cryptography_extra_contract(
        metadata.replace('cryptography==50.0.0; extra == "seal"',
                         'CrYpToGrApHy==50.0.0;extra=="seal"'), requirements)
    for line in ('Requires-Dist: cryptography==50.0.0; extra == "test"\n',
                 'Requires-Dist: CrYpToGrApHy==50.0.0;extra=="test"\n',
                 'Requires-Dist: CRYPTOGRAPHY>=50; extra != "seal"\n'):
        with pytest.raises(AssertionError):
            _assert_optional_cryptography_extra_contract(metadata + line, requirements)
    with pytest.raises(AssertionError):
        _assert_optional_cryptography_extra_contract(
            metadata, requirements.replace("[test]\n", "[test]\nCrYpToGrApHy==50.0.0\n"))
    with pytest.raises(AssertionError):
        _assert_optional_cryptography_extra_contract(
            metadata.replace('Requires-Dist: cryptography==50.0.0; extra == "seal"\n', ""), requirements)
    with pytest.raises(AssertionError):
        _assert_optional_cryptography_extra_contract(
            metadata, requirements.replace("[scitt]\ncryptography==50.0.0", "[scitt]\n"))


def test_generated_metadata_enforces_optional_extra_contract() -> None:
    package_info = (audit_module.REPOSITORY_ROOT / "src/verifier_standard.egg-info/PKG-INFO").read_text(encoding="utf-8")
    requirements = (audit_module.REPOSITORY_ROOT / "src/verifier_standard.egg-info/requires.txt").read_text(encoding="utf-8")
    _assert_optional_cryptography_extra_contract(package_info, requirements)


def _audit(object_id: str) -> RepositoryAssetOriginalKindAudit:
    return next(row for row in REPOSITORY_ASSET_ORIGINAL_KIND_AUDITS if row.object_id == object_id)


def _spec(object_id: str) -> SemanticOwnershipSpec:
    return next(spec for spec in current_source_partition() if spec.object_id == object_id)


def _with_question(
    row: RepositoryAssetOriginalKindAudit, kind: str, status: str, evidence: str
) -> RepositoryAssetOriginalKindAudit:
    questions = tuple(
        RepositoryAssetOriginalKindQuestion(kind, status, evidence, "mutated")
        if question.kind == kind
        else question
        for question in row.questions
    )
    return replace(row, questions=questions)


def _replaced_source(object_id: str, **changes: object) -> tuple[SemanticOwnershipSpec, ...]:
    return tuple(
        replace(spec, **changes) if spec.object_id == object_id else spec
        for spec in current_source_partition()
    )


def _audits_with(row: RepositoryAssetOriginalKindAudit) -> tuple[RepositoryAssetOriginalKindAudit, ...]:
    return tuple(
        row if existing.object_id == row.object_id else existing
        for existing in REPOSITORY_ASSET_ORIGINAL_KIND_AUDITS
    )


def _counts() -> tuple[int, int, int]:
    statuses = [q.status for row in REPOSITORY_ASSET_ORIGINAL_KIND_AUDITS for q in row.questions]
    return statuses.count(APPLIES), statuses.count(DOES_NOT_APPLY), statuses.count(UNRESOLVED)


def test_denominator_is_the_imported_repository_asset_partition() -> None:
    assert len(REPOSITORY_ASSET_OWNERSHIP_SPECS) == 40
    assert len(REPOSITORY_ASSET_ORIGINAL_KIND_AUDITS) == 40
    paths = [path for spec in REPOSITORY_ASSET_OWNERSHIP_SPECS for path in spec.owned_paths]
    assert len(paths) == len(set(paths)) == 235
    assert {row.object_id for row in REPOSITORY_ASSET_ORIGINAL_KIND_AUDITS} == {
        spec.object_id for spec in REPOSITORY_ASSET_OWNERSHIP_SPECS
    }


def test_partition_rows_are_the_aggregate_rows_by_identity() -> None:
    aggregate = {id(spec) for spec in ownership.SEMANTIC_OWNERSHIP_SPECS}
    assert all(id(spec) in aggregate for spec in REPOSITORY_ASSET_OWNERSHIP_SPECS)


def test_repository_paths_are_disjoint_from_other_imported_partitions() -> None:
    own = {path for spec in REPOSITORY_ASSET_OWNERSHIP_SPECS for path in spec.owned_paths}
    other_names = (
        "DOMAIN_OWNERSHIP_SPECS",
        "EXPERIMENT_OWNERSHIP_SPECS",
        "HARDWARE_INTEROP_OWNERSHIP_SPECS",
        "PYTHON_APPS_OWNERSHIP_SPECS",
        "PUBLIC_CLI_OWNERSHIP_SPECS",
        "SCRIPT_EXAMPLE_OWNERSHIP_SPECS",
        "TEST_FIXTURE_OWNERSHIP_SPECS",
        "NORMATIVE_ASSET_OWNERSHIP_SPECS",
    )
    for name in other_names:
        for spec in getattr(ownership, name):
            assert not own & set(spec.owned_paths), (name, spec.object_id)


def test_every_row_answers_all_25_original_kinds_in_order() -> None:
    for row in REPOSITORY_ASSET_ORIGINAL_KIND_AUDITS:
        assert tuple(question.kind for question in row.questions) == ORIGINAL_NON_OBJECT_KINDS
        assert len(row.questions) == 25
        assert "OBJECT" not in {question.kind for question in row.questions}


def test_decision_counts_are_exact() -> None:
    # 44 primary or root-role APPLIES, no surviving DOES_NOT_APPLY, 956 UNRESOLVED.
    assert _counts() == (44, 0, 956)
    assert sum(_counts()) == 40 * 25


def test_applies_table_is_exactly_primary_and_root_receipt_roles() -> None:
    applies = {
        (row.object_id, question.kind, question.evidence)
        for row in REPOSITORY_ASSET_ORIGINAL_KIND_AUDITS
        for question in row.questions
        if question.status == APPLIES
    }
    expected = {
        (row.object_id, row.expected_primary, "primary")
        for row in REPOSITORY_ASSET_ORIGINAL_KIND_AUDITS
        if row.expected_primary in ORIGINAL_NON_OBJECT_KINDS
    }
    expected |= {(object_id, "RECEIPT", "root_role_decision") for object_id in RECEIPT_ROOT_ROWS}
    expected |= {
        ("vstd-accelerator-profile-wire-schema", kind, "root_role_decision")
        for kind in ORIGINAL_NON_OBJECT_KINDS
    }
    assert applies == expected
    assert len(applies) == 44
    assert {object_id for object_id, _kind, _basis in applies} >= set(ARCH_ROWS)


def test_does_not_apply_table_is_pinned_to_direct_quotes() -> None:
    dne = {
        row.object_id: tuple(
            sorted(
                question.kind
                for question in row.questions
                if question.status == DOES_NOT_APPLY
            )
        )
        for row in REPOSITORY_ASSET_ORIGINAL_KIND_AUDITS
    }
    assert {object_id: kinds for object_id, kinds in dne.items() if kinds} == {
        object_id: tuple(sorted(kinds)) for object_id, kinds in EXPECTED_DNE_KINDS.items()
    }


def _declared_text(object_id: str) -> str:
    spec = _spec(object_id)
    return "\n".join(
        (spec.representation_role, spec.necessity_reason, spec.consequence_boundary)
    )


def test_each_quote_occurs_verbatim_in_its_owned_declaration() -> None:
    for row in REPOSITORY_ASSET_ORIGINAL_KIND_AUDITS:
        text = _declared_text(row.object_id)
        for question in row.questions:
            if question.status == DOES_NOT_APPLY:
                assert question.evidence in text, (row.object_id, question.kind)


def test_every_quote_is_a_whole_negated_declaration_sentence() -> None:
    # A quote must start and end at sentence boundaries and carry its own negation,
    # so a bare noun such as a receipt type or a substring of another clause cannot refute.
    for row in REPOSITORY_ASSET_ORIGINAL_KIND_AUDITS:
        text = _declared_text(row.object_id)
        for question in row.questions:
            if question.status != DOES_NOT_APPLY:
                continue
            start = text.index(question.evidence)
            assert start == 0 or text[start - 1] in " \n", (row.object_id, question.kind)
            assert question.evidence.endswith(".")
            assert audit_module._is_negated(question.evidence), (row.object_id, question.kind)


def test_negation_detection_rejects_bare_noun_quotes() -> None:
    assert audit_module._is_negated("Stored certificate bytes are not fresh replay.")
    assert audit_module._is_negated("does not host an environment")
    assert not audit_module._is_negated("trusted platform receipt")
    assert not audit_module._is_negated("The files do notice receipts")


def test_no_derived_exclusion_for_kinds_without_a_quote() -> None:
    # Omission, complement, primary difference and OBJECT labeling never refute.
    for row in REPOSITORY_ASSET_ORIGINAL_KIND_AUDITS:
        for question in row.questions:
            if question.status == DOES_NOT_APPLY:
                assert question.evidence
                assert question.reason.endswith(
                    question.evidence + "\", which directly denies that this exact row is "
                    + audit_module._KIND_CRITERIA[question.kind] + "."
                )


def test_live_source_validates_exactly() -> None:
    assert validate_source_partition() == current_source_partition()
    for row in REPOSITORY_ASSET_ORIGINAL_KIND_AUDITS:
        assert row.expected_owned_content_digest == audit_module.owned_content_digest(
            row.expected_owned_paths
        )
    assert audit_module._EXPECTED_IDENTITY_SCREEN_DIGESTS == {}


def test_reviewed_content_refresh_is_byte_bound_and_preserves_decisions() -> None:
    for object_id, review in REVIEWED_CONTENT_REFRESH.items():
        row = _audit(object_id)
        assert row.expected_owned_content_digest == review["digest"]
        assert audit_module.owned_content_digest(row.expected_owned_paths) == review["digest"]

        decisions = tuple(
            (question.kind, question.evidence)
            for question in row.questions
            if question.status == APPLIES
        )
        assert decisions == review["applies"]
        assert not any(question.status == DOES_NOT_APPLY for question in row.questions)
        for question in row.questions:
            assert question.reason == audit_module._reason(
                question.kind,
                question.status,
                question.evidence,
                row.scope,
            )

        for relative_path, (size, digest, markers) in review["files"].items():
            payload = (audit_module.REPOSITORY_ROOT / relative_path).read_bytes()
            assert len(payload) == size
            assert hashlib.sha256(payload).hexdigest() == digest
            text = payload.decode("utf-8")
            assert all(marker in text for marker in markers)


def test_primary_kind_is_never_refuted() -> None:
    for row in REPOSITORY_ASSET_ORIGINAL_KIND_AUDITS:
        if row.expected_primary in ORIGINAL_NON_OBJECT_KINDS:
            status = next(q.status for q in row.questions if q.kind == row.expected_primary)
            assert status == APPLIES


def test_partial_profile_contains_only_decided_rows_and_no_unresolved_decisions() -> None:
    decided_rows = {
        row.object_id
        for row in REPOSITORY_ASSET_ORIGINAL_KIND_AUDITS
        if any(question.status != UNRESOLVED for question in row.questions)
    }
    profile_rows = {assignment.object_id for assignment in REPOSITORY_ASSET_PARTIAL_PROFILE.assignments}
    assert profile_rows == decided_rows
    assert len(profile_rows) == 17
    assert UNCLOSED_ROW not in profile_rows
    decisions = [
        decision
        for assignment in REPOSITORY_ASSET_PARTIAL_PROFILE.assignments
        for decision in assignment.decisions
    ]
    assert len(decisions) == 44
    assert {decision.status for decision in decisions} == {APPLIES}


def test_partial_profile_is_sealed_and_recomputes() -> None:
    profile = validate_profile(REPOSITORY_ASSET_PARTIAL_PROFILE)
    assert profile_digest(profile) == profile.canonical_digest
    assert profile.claim_boundary == CLAIM_BOUNDARY
    assert "proves no full package closure" in CLAIM_BOUNDARY


def test_partial_profile_cannot_close_a_package_denominator() -> None:
    object_ids = tuple(sorted(spec.object_id for spec in REPOSITORY_ASSET_OWNERSHIP_SPECS))
    with pytest.raises(ValueError, match="DENOMINATOR_INCOMPLETE"):
        validate_full_closure(
            REPOSITORY_ASSET_PARTIAL_PROFILE, object_ids, expected_object_count=40
        )


def test_profile_digest_tamper_is_rejected() -> None:
    tampered = OriginalKindProfile(
        profile_id=REPOSITORY_ASSET_PARTIAL_PROFILE.profile_id,
        revision=REPOSITORY_ASSET_PARTIAL_PROFILE.revision,
        claim_boundary=REPOSITORY_ASSET_PARTIAL_PROFILE.claim_boundary,
        assignments=REPOSITORY_ASSET_PARTIAL_PROFILE.assignments[1:],
        canonical_digest=REPOSITORY_ASSET_PARTIAL_PROFILE.canonical_digest,
    )
    with pytest.raises(ValueError, match="DIGEST_INVALID"):
        validate_profile(tampered)


def test_profile_path_digest_tamper_is_rejected() -> None:
    first = REPOSITORY_ASSET_PARTIAL_PROFILE.assignments[0]
    bad_first = replace(first, expected_owned_path_set_digest="sha256:" + "0" * 64)
    tampered = OriginalKindProfile(
        profile_id=REPOSITORY_ASSET_PARTIAL_PROFILE.profile_id,
        revision=REPOSITORY_ASSET_PARTIAL_PROFILE.revision,
        claim_boundary=REPOSITORY_ASSET_PARTIAL_PROFILE.claim_boundary,
        assignments=(bad_first,) + REPOSITORY_ASSET_PARTIAL_PROFILE.assignments[1:],
        canonical_digest=REPOSITORY_ASSET_PARTIAL_PROFILE.canonical_digest,
    )
    with pytest.raises(ValueError):
        validate_profile(tampered)


def test_path_drift_is_rejected() -> None:
    spec = _spec("vstd-repository-overview")
    drifted = _replaced_source("vstd-repository-overview", owned_paths=("README.rst",))
    assert spec.owned_paths == ("README.md",)
    with pytest.raises(ValueError, match="PATH_DRIFT:vstd-repository-overview"):
        validate_source_partition(drifted)


def test_boundary_text_drift_changes_the_coordinate_digest() -> None:
    drifted = _replaced_source(
        "vstd-documentation-hosting-protocol",
        consequence_boundary="Altered boundary text that no longer quotes the refutation.",
    )
    with pytest.raises(ValueError, match="COORDINATE_DRIFT:vstd-documentation-hosting-protocol"):
        validate_source_partition(drifted)


def test_primary_drift_is_rejected() -> None:
    drifted = _replaced_source("vstd-repository-overview", primary_kind="PROTOCOL")
    with pytest.raises(ValueError, match="PRIMARY_DRIFT:vstd-repository-overview"):
        validate_source_partition(drifted)


def test_missing_source_row_is_rejected() -> None:
    specs = tuple(
        spec for spec in current_source_partition() if spec.object_id != "vstd-repository-overview"
    )
    with pytest.raises(ValueError, match="DENOMINATOR_DRIFT"):
        validate_source_partition(specs)


def test_extra_source_row_is_rejected() -> None:
    extra = replace(_spec("vstd-repository-overview"), object_id="vstd-extra-unaudited-row")
    with pytest.raises(ValueError, match="DENOMINATOR_DRIFT"):
        validate_source_partition(current_source_partition() + (extra,))


def test_duplicate_source_row_is_rejected() -> None:
    with pytest.raises(ValueError, match="SOURCE_PARTITION_INVALID"):
        validate_source_partition(current_source_partition() + (_spec("vstd-repository-overview"),))


def test_object_primary_bypass_is_rejected() -> None:
    drifted = _replaced_source("vstd-repository-overview", primary_kind="OBJECT")
    row = replace(_audit("vstd-repository-overview"), expected_primary="OBJECT")
    audits = _audits_with(row)
    with pytest.raises(ValueError, match="OBJECT_BYPASS:vstd-repository-overview"):
        validate_source_partition(drifted, audits)


def test_unestablished_applies_is_rejected() -> None:
    row = _with_question(_audit("vstd-repository-overview"), "TIME", APPLIES, "primary")
    with pytest.raises(ValueError, match="UNESTABLISHED_APPLIES:vstd-repository-overview:TIME"):
        validate_source_partition(None, _audits_with(row))


def test_applies_with_wrong_basis_is_rejected() -> None:
    row = _with_question(_audit(RECEIPT_ROOT_ROWS[0]), "RECEIPT", APPLIES, "primary")
    with pytest.raises(ValueError, match="UNESTABLISHED_APPLIES"):
        validate_source_partition(None, _audits_with(row))


def test_primary_applies_cannot_be_downgraded_to_unresolved() -> None:
    row = _with_question(_audit("vstd-repository-overview"), "DATA", UNRESOLVED, "")
    with pytest.raises(ValueError, match="ESTABLISHED_ROLE_OMITTED:vstd-repository-overview"):
        validate_source_partition(None, _audits_with(row))


def test_primary_cannot_be_refuted() -> None:
    row = _with_question(_audit("vstd-repository-overview"), "DATA", DOES_NOT_APPLY, "README")
    with pytest.raises(ValueError, match="ESTABLISHED_ROLE_REFUTED:vstd-repository-overview:DATA"):
        validate_source_partition(None, _audits_with(row))


def test_root_receipt_role_cannot_be_refuted() -> None:
    row = _with_question(
        _audit(RECEIPT_ROOT_ROWS[0]), "RECEIPT", DOES_NOT_APPLY, "certificate result records"
    )
    with pytest.raises(ValueError, match="ESTABLISHED_ROLE_REFUTED"):
        validate_source_partition(None, _audits_with(row))


def test_fabricated_exclusion_quote_is_rejected() -> None:
    row = _with_question(
        _audit("vstd-repository-overview"), "RECEIPT", DOES_NOT_APPLY, "not a receipt at all"
    )
    with pytest.raises(ValueError, match="EXCLUSION_NOT_SOURCE_BOUND:vstd-repository-overview:RECEIPT"):
        validate_source_partition(None, _audits_with(row))


def test_exclusion_without_a_quote_is_rejected() -> None:
    row = _with_question(_audit("vstd-repository-overview"), "RECEIPT", DOES_NOT_APPLY, "")
    with pytest.raises(ValueError, match="EXCLUSION_NOT_SOURCE_BOUND"):
        validate_source_partition(None, _audits_with(row))


def test_unresolved_carrying_evidence_is_rejected() -> None:
    row = _with_question(_audit("vstd-repository-overview"), "RECEIPT", UNRESOLVED, "artifact receipt")
    with pytest.raises(ValueError, match="UNRESOLVED_CARRIES_EVIDENCE"):
        validate_source_partition(None, _audits_with(row))


def test_unknown_status_is_rejected() -> None:
    row = _with_question(_audit("vstd-repository-overview"), "RECEIPT", "MAYBE", "")
    with pytest.raises(ValueError, match="STATUS_INVALID"):
        validate_source_partition(None, _audits_with(row))


def test_omitted_question_is_rejected_at_construction() -> None:
    row = _audit("vstd-repository-overview")
    with pytest.raises(AssertionError):
        audit_module._record(
            "vstd-repository-overview",
            "DATA",
            row.expected_owned_paths,
            row.expected_source_coordinate_digest,
            row.scope,
            tuple(
                audit_module._question(question.kind, question.status)
                for question in row.questions[:-1]
            ),
        )


def test_reordered_questions_are_rejected_at_construction() -> None:
    row = _audit("vstd-repository-overview")
    selections = tuple((q.kind, q.status, q.evidence) for q in row.questions)
    with pytest.raises(AssertionError, match="order differs"):
        audit_module._record(
            "vstd-repository-overview",
            "DATA",
            row.expected_owned_paths,
            row.expected_source_coordinate_digest,
            row.scope,
            tuple(reversed(selections)),
        )


def test_invalid_status_is_rejected_at_construction() -> None:
    row = _audit("vstd-repository-overview")
    selections = tuple((q.kind, q.status, q.evidence) for q in row.questions)
    selections = ((selections[0][0], "MAYBE", ""),) + selections[1:]
    with pytest.raises(AssertionError, match="status invalid"):
        audit_module._record(
            "vstd-repository-overview",
            "DATA",
            row.expected_owned_paths,
            row.expected_source_coordinate_digest,
            row.scope,
            selections,
        )


def test_review_document_is_complete_and_never_upgrades_unresolved() -> None:
    document = review_document()
    assert len(document) == 40
    for object_id, entry in document.items():
        assert len(entry["questions"]) == 25
        assert entry["expected_owned_content_digest"] == _audit(
            object_id
        ).expected_owned_content_digest
        for kind, answer in entry["questions"].items():
            if answer["status"] == UNRESOLVED:
                assert answer["evidence"] == ""
            assert kind in ORIGINAL_NON_OBJECT_KINDS
        assert (entry["partial_profile_digest"] is not None) == any(
            answer["status"] != UNRESOLVED for answer in entry["questions"].values()
        ), object_id


def test_module_uses_only_standard_library_and_verifier_modules() -> None:
    source = Path(audit_module.__file__).read_text(encoding="utf-8")
    roots = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            roots.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".")[0])
    assert roots <= {
        "__future__", "ast", "base64", "copy", "dataclasses", "hashlib",
        "json", "pathlib", "re", "types", "typing", "verifier",
    }


def test_module_source_is_ascii_and_has_no_local_paths() -> None:
    raw = Path(audit_module.__file__).read_bytes()
    raw.decode("ascii")
    assert b"C:\\" not in raw and b"/Users/" not in raw


def test_refutation_quote_borrowed_from_another_row_is_rejected() -> None:
    # Substitution: a true negated sentence from a different owned row cannot refute this row.
    borrowed = _spec("vstd-repository-release-procedure-policy").consequence_boundary
    row = _with_question(_audit("vstd-documentation-hosting-protocol"), "ACTOR", DOES_NOT_APPLY, borrowed)
    with pytest.raises(ValueError, match="EXCLUSION_NOT_SOURCE_BOUND:vstd-documentation-hosting-protocol:ACTOR"):
        validate_source_partition(None, _audits_with(row))


def test_refutation_quote_without_negation_is_rejected() -> None:
    # A noun phrase that occurs in a negated sentence is not itself a refutation.
    row = _with_question(
        _audit("vstd-github-verification-workflow-protocols"),
        "RECEIPT",
        DOES_NOT_APPLY,
        "trusted platform receipt",
    )
    with pytest.raises(ValueError, match="EXCLUSION_NOT_NEGATED:vstd-github-verification-workflow-protocols:RECEIPT"):
        validate_source_partition(None, _audits_with(row))


def test_unresolved_cannot_be_upgraded_without_a_declared_quote() -> None:
    row = _with_question(_audit("vstd-repository-overview"), "ACTOR", DOES_NOT_APPLY, "")
    with pytest.raises(ValueError, match="EXCLUSION_NOT_SOURCE_BOUND:vstd-repository-overview:ACTOR"):
        validate_source_partition(None, _audits_with(row))


def test_proof_only_rows_refute_nothing() -> None:
    # "does not prove", "does not establish" and "do not show" are proof boundaries.
    # Every row whose declaration holds only such boundaries keeps all non-primary kinds UNRESOLVED.
    assert set(PROOF_ONLY_ROWS) <= {row.object_id for row in REPOSITORY_ASSET_ORIGINAL_KIND_AUDITS}
    assert not set(PROOF_ONLY_ROWS) & set(EXPECTED_DNE_KINDS)
    for object_id in PROOF_ONLY_ROWS:
        row = _audit(object_id)
        for question in row.questions:
            if question.kind != row.expected_primary:
                assert question.status == UNRESOLVED, (object_id, question.kind)


def test_high_risk_kinds_are_retained_only_for_the_unclosed_accelerator_schema() -> None:
    # Counterexample review: the accelerator row's "does not detect hardware, measure a
    # device" sentence does not refute HARDWARE, because its declared profile schema
    # describes device-class, architecture and capability fields, a device-inventory shape.
    schema = Path(__file__).resolve().parents[1] / "receipts" / "schema"
    assert '"device_class"' in (schema / "vstd3_accelerator_profile.json").read_text(encoding="utf-8")
    for row in REPOSITORY_ASSET_ORIGINAL_KIND_AUDITS:
        for question in row.questions:
            if question.kind in HIGH_RISK_KINDS:
                expected = (
                    APPLIES
                    if row.object_id == "vstd-accelerator-profile-wire-schema"
                    else UNRESOLVED
                )
                assert question.status == expected, (row.object_id, question.kind)


def test_declared_refutation_sentence_drift_is_rejected() -> None:
    drifted = _replaced_source(
        "vstd-retained-graph-statics-policy-input",
        consequence_boundary="The stored policy is a retained decision rule with altered text.",
    )
    with pytest.raises(ValueError, match="COORDINATE_DRIFT:vstd-retained-graph-statics-policy-input"):
        validate_source_partition(drifted)


def test_negated_quote_alone_cannot_bypass_the_identity_ledger() -> None:
    # A verbatim, negated sentence from the row's own declaration is not enough:
    # this one denies only proof and reachability, so it must not refute ACTOR.
    text = _spec("vstd-repository-overview").consequence_boundary
    assert "does not establish" in text and text in _declared_text("vstd-repository-overview")
    row = _with_question(_audit("vstd-repository-overview"), "ACTOR", DOES_NOT_APPLY, text)
    with pytest.raises(ValueError, match="DENIAL_NOT_IDENTITY_BASED:vstd-repository-overview:ACTOR"):
        validate_source_partition(None, _audits_with(row))


def test_contradicting_owned_source_blocks_an_identity_denial(monkeypatch: pytest.MonkeyPatch) -> None:
    # The EVENT sentence is a whole-kind denial on paper, but the invoked policy scripts
    # build "action" and "event_name" records.  Even a ledgered denial must not survive.
    object_id = "vstd-github-promotion-policy-protocols"
    quote = (
        "Static workflow bytes are not a dispatched event, trusted run, human acceptance, "
        "queue state, approval, merge authority or integration proof."
    )
    monkeypatch.setitem(audit_module.IDENTITY_DENIALS, (object_id, "EVENT"), (quote, "not a dispatched event"))
    row = _with_question(_audit(object_id), "EVENT", DOES_NOT_APPLY, quote)
    with pytest.raises(ValueError, match="SOURCE_COUNTEREXAMPLE:vstd-github-promotion-policy-protocols:EVENT"):
        validate_source_partition(None, _audits_with(row))


def test_identity_denial_ledger_matches_the_surviving_denials() -> None:
    survivors = {
        (row.object_id, question.kind)
        for row in REPOSITORY_ASSET_ORIGINAL_KIND_AUDITS
        for question in row.questions
        if question.status == DOES_NOT_APPLY
    }
    assert set(audit_module.IDENTITY_DENIALS) == survivors
    for (object_id, kind), (quote, clause) in audit_module.IDENTITY_DENIALS.items():
        assert quote in _declared_text(object_id), (object_id, kind)
        assert clause in quote, (object_id, kind)


def test_demotion_ledger_reconciles_the_prior_table_exactly() -> None:
    prior = {(object_id, kind) for object_id, kinds in PRIOR_DNE_KINDS.items() for kind in kinds}
    ledger = [(object_id, kind) for object_id, kind, _basis in audit_module.DEMOTED_EXCLUSIONS]
    survivors = {(object_id, kind) for object_id, kinds in EXPECTED_DNE_KINDS.items() for kind in kinds}
    assert len(ledger) == len(set(ledger)) == 53
    assert set(ledger) | survivors | PROMOTED_PRIOR_DNE == prior
    assert not set(ledger) & survivors
    assert not set(ledger) & PROMOTED_PRIOR_DNE
    for object_id, kind, basis in audit_module.DEMOTED_EXCLUSIONS:
        assert basis in audit_module._DEMOTION_BASES, (object_id, kind)
        assert _audit(object_id).questions[ORIGINAL_NON_OBJECT_KINDS.index(kind)].status == UNRESOLVED
    assert (UNCLOSED_ROW, "VERIFIER", audit_module.UNCLOSED_EFFECT_BOUNDARY) in audit_module.DEMOTED_EXCLUSIONS


def test_source_counterexample_demotion_reproduces_its_hit() -> None:
    object_id = "vstd-github-promotion-policy-protocols"
    spec = _spec(object_id)
    hits = audit_module.owned_source_hits(spec.owned_paths, "EVENT", object_id)
    assert any(hit.startswith("scripts/check_policy_notification.py:") for hit in hits)
    assert any(hit.startswith("scripts/check_pr_policy.py:") for hit in hits)
    assert (object_id, "EVENT", audit_module.SOURCE_COUNTEREXAMPLE) in audit_module.DEMOTED_EXCLUSIONS


def test_owned_closure_follows_invoked_scripts_and_excludes_declarations() -> None:
    object_id = "vstd-github-promotion-policy-protocols"
    closure = audit_module.owned_source_closure(_spec(object_id).owned_paths, object_id)
    assert {"scripts/check_pr_policy.py", "scripts/check_policy_notification.py"} <= set(closure)
    assert not [path for path in closure if path.startswith(audit_module._DECLARATION_PREFIXES)]


def test_every_screen_kind_has_a_closed_marker_table() -> None:
    assert set(audit_module._OWNED_SOURCE_SCREEN) == set(ORIGINAL_NON_OBJECT_KINDS)
    assert all(markers for markers in audit_module._OWNED_SOURCE_SCREEN.values())


def test_unavailable_owned_bytes_fail_closed(tmp_path: Path) -> None:
    # An identity denial without readable owned bytes cannot be screened, so it fails.
    with pytest.raises(ValueError, match="OWNED_SOURCE_UNAVAILABLE"):
        validate_source_partition(None, REPOSITORY_ASSET_ORIGINAL_KIND_AUDITS, source_root=tmp_path)


def _write(root: Path, relpath: str, text: str) -> None:
    path = root / relpath
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_closure_resolves_named_submodules_and_transitive_imports(tmp_path: Path) -> None:
    # A package named in "from pkg import name" adds only the submodule files that exist,
    # a multi-line import is read in full, and a name without a file is tolerated.
    _write(tmp_path, "docs/owned.md", "Run `python scripts/driver.py` to check.\n")
    _write(tmp_path, "scripts/driver.py", "from verifier.pkg import a\nfrom verifier.pkg import (\n    b,\n    missing,\n)\n")
    _write(tmp_path, "src/verifier/pkg/__init__.py", "")
    _write(tmp_path, "src/verifier/pkg/a.py", "VALUE = 1\n")
    _write(tmp_path, "src/verifier/pkg/b.py", "from verifier.pkg.c import thing\n")
    _write(tmp_path, "src/verifier/pkg/c.py", "thing = 2\n")
    _write(tmp_path, "src/verifier/pkg/unrelated.py", "OTHER = 3\n")
    closure = audit_module.owned_source_closure(("docs/owned.md",), "", tmp_path)
    assert closure == (
        "scripts/driver.py",
        "src/verifier/pkg/__init__.py",
        "src/verifier/pkg/a.py",
        "src/verifier/pkg/b.py",
        "src/verifier/pkg/c.py",
    )


def test_closure_fails_closed_on_unresolved_or_oversized_closure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(tmp_path, "docs/owned.md", "Run `python scripts/driver.py` to check.\n")
    _write(tmp_path, "scripts/driver.py", "import verifier.nope\n")
    with pytest.raises(ValueError, match="IMPORT_UNRESOLVED:verifier.nope"):
        audit_module.owned_source_closure(("docs/owned.md",), "", tmp_path)
    _write(tmp_path, "scripts/driver.py", "from verifier.pkg import a\n")
    _write(tmp_path, "src/verifier/pkg/__init__.py", "")
    _write(tmp_path, "src/verifier/pkg/a.py", "VALUE = 1\n")
    monkeypatch.setattr(audit_module, "SOURCE_CLOSURE_LIMIT", 1)
    with pytest.raises(ValueError, match="CLOSURE_LIMIT"):
        audit_module.owned_source_closure(("docs/owned.md",), "", tmp_path)


def test_verifier_screen_separates_retry_fields_from_checker_identity() -> None:
    # Good: a retry or recovery field is not a checker.  Bad: a replay procedure, a
    # verdict record, or a decision procedure is checker identity.
    screen = dict(audit_module._OWNED_SOURCE_SCREEN["VERIFIER"])
    for benign in ('"replay": profile.retry,', '"recovery": policy.limit,'):
        assert not [name for name, pattern in screen.items() if pattern.search(benign)], benign
    assert "procedure-definition" in [name for name, pattern in screen.items() if pattern.search("def replay_check(request):")]
    assert "verdict-or-checker-key" in [name for name, pattern in screen.items() if pattern.search('"verdict": "PASS",')]
    assert "decision-procedure" in [name for name, pattern in screen.items() if pattern.search("decision_procedure = None")]


def test_binary_owned_asset_is_opaque_to_kind_screening(tmp_path: Path) -> None:
    path = tmp_path / "assets" / "opaque.bin"
    path.parent.mkdir(parents=True)
    path.write_bytes(b"\xff\xfe\x00{\"verdict\":\"PASS\"}")
    with pytest.raises(ValueError, match="OWNED_SOURCE_NOT_UTF8:assets/opaque.bin"):
        audit_module.owned_source_hits(("assets/opaque.bin",), "VERIFIER", root=tmp_path)


def test_json_schema_consumer_closure_retains_roles_without_effect_claims() -> None:
    schema = _audit("vstd-accelerator-profile-wire-schema")
    schema_text = (audit_module.REPOSITORY_ROOT / schema.expected_owned_paths[0]).read_text(
        encoding="utf-8"
    )
    assert '"device_class"' in schema_text and '"architecture"' in schema_text
    assert next(q for q in schema.questions if q.kind == "HARDWARE").status == APPLIES
    assert next(q for q in schema.questions if q.kind == "ARCH").status == APPLIES

    request = _audit("vstd-retained-graph-statics-request")
    request_text = (audit_module.REPOSITORY_ROOT / request.expected_owned_paths[0]).read_text(
        encoding="utf-8"
    )
    assert '"object_kind":"GRAPH"' in request_text
    assert next(q for q in request.questions if q.kind == "GRAPH").status == UNRESOLVED


def test_owned_content_digest_detects_stale_bytes(tmp_path: Path) -> None:
    _write(tmp_path, "docs/asset.json", '{"kind":"DATA"}\n')
    before = audit_module.owned_content_digest(("docs/asset.json",), tmp_path)
    _write(tmp_path, "docs/asset.json", '{"kind":"OBJECT"}\n')
    after = audit_module.owned_content_digest(("docs/asset.json",), tmp_path)
    assert before != after


def test_owned_content_digest_substitution_is_rejected() -> None:
    row = _audit("vstd-repository-overview")
    forged = replace(row, expected_owned_content_digest="sha256:" + "0" * 64)
    with pytest.raises(
        ValueError,
        match="CONTENT_DIGEST_SUBSTITUTION:vstd-repository-overview",
    ):
        validate_source_partition(None, _audits_with(forged))


def test_path_alias_and_symlink_cannot_substitute_owned_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(tmp_path, "docs/asset.json", "{}\n")
    with pytest.raises(ValueError, match="OWNED_SOURCE_PATH_ALIAS"):
        audit_module.owned_content_digest(("docs/../docs/asset.json",), tmp_path)

    link = tmp_path / "docs" / "alias.json"
    try:
        link.symlink_to(tmp_path / "docs" / "asset.json")
    except OSError:
        # Windows may deny symlink creation without Developer Mode.  Exercise the
        # same branch deterministically instead of turning the safety gate UNKNOWN.
        _write(tmp_path, "docs/alias.json", "{}\n")
        real_is_symlink = Path.is_symlink
        monkeypatch.setattr(
            Path,
            "is_symlink",
            lambda selected: selected == link or real_is_symlink(selected),
        )
    with pytest.raises(ValueError, match="OWNED_SOURCE_SYMLINK"):
        audit_module.owned_content_digest(("docs/alias.json",), tmp_path)


def test_same_status_reason_forgery_is_rejected() -> None:
    row = _audit("vstd-repository-overview")
    forged = replace(
        row,
        questions=tuple(
            replace(question, reason="forged same-status rationale")
            if question.kind == "DATA"
            else question
            for question in row.questions
        ),
    )
    with pytest.raises(ValueError, match="REASON_DRIFT:vstd-repository-overview:DATA"):
        validate_source_partition(None, _audits_with(forged))


def test_validation_rejects_a_mixed_pre_and_post_source_snapshot(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original = audit_module.owned_content_digest
    calls = 0

    def changing_digest(paths: object, root: Path = audit_module.REPOSITORY_ROOT) -> str:
        nonlocal calls
        calls += 1
        digest = original(paths, root)
        return digest if calls <= len(REPOSITORY_ASSET_ORIGINAL_KIND_AUDITS) else digest + "-changed"

    monkeypatch.setattr(audit_module, "owned_content_digest", changing_digest)
    with pytest.raises(ValueError, match="SOURCE_CHANGED:vstd-accelerator-profile-wire-schema"):
        validate_source_partition()


def test_denial_screen_rejects_a_mixed_source_closure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # No denial survives, so reinstate the former one with its effect-boundary blocker
    # lifted: only then does validation reach the screen snapshot.
    original = audit_module.owned_screen_digest
    calls = 0

    def changing_screen(paths: object, object_id: str, root: Path) -> str:
        nonlocal calls
        calls += 1
        digest = original(paths, object_id, root)  # type: ignore[arg-type]
        return digest if calls == 1 else digest + "-changed"

    quote = _spec(UNCLOSED_ROW).necessity_reason
    monkeypatch.delitem(audit_module.UNCLOSED_EFFECT_BLOCKERS, (UNCLOSED_ROW, "VERIFIER"))
    monkeypatch.setitem(
        audit_module.IDENTITY_DENIALS, (UNCLOSED_ROW, "VERIFIER"), (quote, "without being mechanisms themselves")
    )
    monkeypatch.setattr(audit_module, "owned_screen_digest", changing_screen)
    reinstated = _with_question(_audit(UNCLOSED_ROW), "VERIFIER", DOES_NOT_APPLY, quote)
    with pytest.raises(
        ValueError,
        match="SCREEN_SOURCE_CHANGED:vstd-retained-object-facet-requests:VERIFIER",
    ):
        validate_source_partition(None, _audits_with(reinstated))


def test_former_denial_is_unresolved_behind_an_exact_effect_boundary_blocker() -> None:
    # The request messages are read by a checking procedure outside the name-based closure,
    # so the clean VERIFIER screen cannot exhaust the effect boundary.
    row = _audit(UNCLOSED_ROW)
    question = next(q for q in row.questions if q.kind == "VERIFIER")
    assert (question.status, question.evidence) == (UNRESOLVED, "")
    assert audit_module.UNCLOSED_EFFECT_BLOCKERS == {(UNCLOSED_ROW, "VERIFIER"): (UNCLOSED_CONSUMER, UNCLOSED_SCHEMA)}
    assert (UNCLOSED_ROW, "VERIFIER", audit_module.UNCLOSED_EFFECT_BOUNDARY) in audit_module.DEMOTED_EXCLUSIONS
    closure = audit_module.owned_source_closure(_spec(UNCLOSED_ROW).owned_paths, UNCLOSED_ROW)
    assert UNCLOSED_CONSUMER not in closure
    root = audit_module.REPOSITORY_ROOT
    consumer = (root / UNCLOSED_CONSUMER).read_text(encoding="utf-8")
    assert "def recheck_object_facets_certificate(" in consumer
    for relpath in row.expected_owned_paths:
        assert UNCLOSED_SCHEMA in (root / relpath).read_text(encoding="utf-8"), relpath


def test_excluded_consumer_contains_a_verifier_counterexample_the_closure_misses() -> None:
    # Counterexample evidence: the screen's own VERIFIER markers match the consumer's
    # checker identity key, but only if the consumer is in the closure, which it is not.
    consumer = (audit_module.REPOSITORY_ROOT / UNCLOSED_CONSUMER).read_text(encoding="utf-8")
    matched = [
        (number, name)
        for number, line in enumerate(consumer.splitlines(), 1)
        for name, pattern in audit_module._OWNED_SOURCE_SCREEN["VERIFIER"]
        if pattern.search(line)
    ]
    assert ("verdict-or-checker-key" in {name for _number, name in matched})
    assert UNCLOSED_CONSUMER not in audit_module.owned_source_closure(
        _spec(UNCLOSED_ROW).owned_paths, UNCLOSED_ROW
    )


def test_reinstating_the_denial_is_blocked_by_the_effect_boundary() -> None:
    quote = _spec(UNCLOSED_ROW).necessity_reason
    reinstated = _with_question(_audit(UNCLOSED_ROW), "VERIFIER", DOES_NOT_APPLY, quote)
    with pytest.raises(ValueError, match="EFFECT_BOUNDARY_BLOCKED:vstd-retained-object-facet-requests:VERIFIER"):
        validate_source_partition(None, _audits_with(reinstated))


def test_effect_boundary_blocker_must_reproduce_outside_the_closure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(
        audit_module.UNCLOSED_EFFECT_BLOCKERS,
        (UNCLOSED_ROW, "VERIFIER"),
        (UNCLOSED_CONSUMER, "verifier-current-object-facets-request-0"),
    )
    with pytest.raises(ValueError, match="EFFECT_BOUNDARY_NOT_REPRODUCED:vstd-retained-object-facet-requests:VERIFIER"):
        validate_source_partition()


def test_effect_boundary_blocker_cannot_name_a_missing_consumer(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(
        audit_module.UNCLOSED_EFFECT_BLOCKERS,
        (UNCLOSED_ROW, "VERIFIER"),
        ("src/verifier/domains/contracts/absent_consumer.py", UNCLOSED_SCHEMA),
    )
    with pytest.raises(ValueError, match="EFFECT_BOUNDARY_NOT_REPRODUCED"):
        validate_source_partition()


def test_unclosed_basis_without_a_blocker_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delitem(audit_module.UNCLOSED_EFFECT_BLOCKERS, (UNCLOSED_ROW, "VERIFIER"))
    with pytest.raises(ValueError, match="EFFECT_BOUNDARY_NOT_REPRODUCED"):
        validate_source_partition()


def test_demotion_basis_outside_the_closed_vocabulary_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    demotions = tuple(
        (object_id, kind, "FREE_TEXT_BASIS" if (object_id, kind) == (UNCLOSED_ROW, "VERIFIER") else basis)
        for object_id, kind, basis in audit_module.DEMOTED_EXCLUSIONS
    )
    monkeypatch.setattr(audit_module, "DEMOTED_EXCLUSIONS", demotions)
    with pytest.raises(ValueError, match="DEMOTION_INVALID:" + UNCLOSED_ROW):
        validate_source_partition()


def test_closed_screen_cannot_see_dynamic_reflective_or_relative_consumers(tmp_path: Path) -> None:
    # Dynamic import, reflection and a relative import in a consumer that never names the
    # owned path or object id are outside the closure.  A clean screen is therefore not
    # exhaustive proof that no VERIFIER effect exists, so no DOES_NOT_APPLY may rest on it.
    _write(tmp_path, "docs/req.json", '{"schema_version":"verifier-x-request-1"}\n')
    _write(
        tmp_path,
        "scripts/dispatch.py",
        'import importlib\nmodule = importlib.import_module("verifier.checker")\n'
        'result = getattr(module, "check" + "_request")({"verdict": "PASS"})\n',
    )
    _write(tmp_path, "src/verifier/pkg/relay.py", "from .checker import run\n")
    _write(tmp_path, "src/verifier/pkg/checker.py", 'RESULT = {"verdict": "PASS"}\n')
    assert audit_module.owned_source_closure(("docs/req.json",), "", tmp_path) == ()
    assert audit_module.owned_source_hits(("docs/req.json",), "VERIFIER", "", tmp_path) == ()


def test_imported_checker_is_screened_when_the_owned_bytes_name_its_driver(tmp_path: Path) -> None:
    _write(tmp_path, "docs/req.json", "Run `python scripts/driver.py` to check.\n")
    _write(tmp_path, "scripts/driver.py", "from verifier.pkg import checker as ck\n")
    _write(tmp_path, "src/verifier/pkg/__init__.py", "")
    _write(tmp_path, "src/verifier/pkg/checker.py", 'RESULT = {"verdict": "PASS"}\n')
    assert audit_module.owned_source_hits(("docs/req.json",), "VERIFIER", "", tmp_path) == (
        "src/verifier/pkg/checker.py:1:verdict-or-checker-key",
    )


@pytest.mark.parametrize(
    "statement",
    [
        "import verifier.pkg.checker as ck\n",
        "from verifier.pkg import checker as ck\n",
        "from verifier.pkg import (\n    other as o,\n    checker as ck,\n)\n",
    ],
)
def test_aliased_imports_resolve_to_the_aliased_module(tmp_path: Path, statement: str) -> None:
    _write(tmp_path, "docs/req.json", "Run `python scripts/driver.py`.\n")
    _write(tmp_path, "scripts/driver.py", statement)
    _write(tmp_path, "src/verifier/pkg/__init__.py", "")
    _write(tmp_path, "src/verifier/pkg/checker.py", "VALUE = 1\n")
    _write(tmp_path, "src/verifier/pkg/other.py", "VALUE = 2\n")
    closure = audit_module.owned_source_closure(("docs/req.json",), "", tmp_path)
    assert "src/verifier/pkg/checker.py" in closure


@pytest.mark.parametrize(
    "relpath",
    ["./docs/req.json", "docs//req.json", "docs\\req.json", "/docs/req.json", "docs/req.json/"],
)
def test_path_spelling_aliases_cannot_select_other_owned_bytes(tmp_path: Path, relpath: str) -> None:
    _write(tmp_path, "docs/req.json", "{}\n")
    with pytest.raises(ValueError, match="OWNED_SOURCE_PATH_ALIAS"):
        audit_module.owned_content_digest((relpath,), tmp_path)


def test_referent_fields_do_not_establish_object_identity(tmp_path: Path) -> None:
    # A mechanism digest and an object kind are references to other things; only an
    # identity key such as mechanism_id is checker identity for the VERIFIER screen.
    _write(tmp_path, "docs/request.json", '{"object_kind":"OBJECT","mechanism_digest":"sha256:00"}\n')
    assert audit_module.owned_source_hits(("docs/request.json",), "VERIFIER", "", tmp_path) == ()
    _write(tmp_path, "docs/identity.json", '{"mechanism_id":"verifier.x"}\n')
    assert audit_module.owned_source_hits(("docs/identity.json",), "VERIFIER", "", tmp_path) == (
        "docs/identity.json:1:verdict-or-checker-key",
    )


def test_synonym_denial_absent_from_declared_text_is_rejected() -> None:
    # "validators" is a synonym for a checker, not the declared sentence.
    row = _with_question(
        _audit("vstd-repository-overview"),
        "ACTOR",
        DOES_NOT_APPLY,
        "The overview is not a decider or approver.",
    )
    with pytest.raises(ValueError, match="EXCLUSION_NOT_SOURCE_BOUND:vstd-repository-overview:ACTOR"):
        validate_source_partition(None, _audits_with(row))


def test_reason_text_borrowed_from_another_kind_is_rejected() -> None:
    row = _audit("vstd-repository-overview")
    borrowed = audit_module._reason("ACTOR", UNRESOLVED, "", row.scope)
    forged = replace(
        row,
        questions=tuple(
            replace(question, reason=borrowed) if question.kind == "DATA" else question
            for question in row.questions
        ),
    )
    with pytest.raises(ValueError, match="REASON_DRIFT:vstd-repository-overview:DATA"):
        validate_source_partition(None, _audits_with(forged))


def test_accumulated_root_role_must_be_answered_and_cannot_be_refuted() -> None:
    # A source root decision accumulates a second kind onto the primary role.  The audit
    # must answer it with the matching basis and reason; omission or refutation fails.
    object_id = "vstd-repository-overview"
    spec = _spec(object_id)
    extended = replace(
        spec,
        root_role_decisions=spec.root_role_decisions
        + (root_role_decision("ROLE", "APPLIES", "Synthetic accumulated root role for this test."),),
    )
    base = _audit(object_id)
    rebound = replace(
        base, expected_source_coordinate_digest=audit_module._source_coordinate_digest(extended)
    )
    with pytest.raises(ValueError, match="ESTABLISHED_ROLE_OMITTED:" + object_id):
        validate_source_partition(_replaced_source(object_id, root_role_decisions=extended.root_role_decisions), _audits_with(rebound))
    answered = _with_question(
        rebound,
        "ROLE",
        APPLIES,
        "root_role_decision",
    )
    answered = replace(
        answered,
        questions=tuple(
            replace(q, reason=audit_module._reason("ROLE", APPLIES, "root_role_decision", rebound.scope))
            if q.kind == "ROLE" else q
            for q in answered.questions
        ),
    )
    assert validate_source_partition(
        _replaced_source(object_id, root_role_decisions=extended.root_role_decisions), _audits_with(answered)
    )
    refuted = _with_question(rebound, "ROLE", DOES_NOT_APPLY, "The overview is not a role.")
    with pytest.raises(ValueError, match="ESTABLISHED_ROLE_REFUTED:" + object_id + ":ROLE"):
        validate_source_partition(
            _replaced_source(object_id, root_role_decisions=extended.root_role_decisions), _audits_with(refuted)
        )


@pytest.mark.parametrize("scope", ["POLICY_TRAIN_TOKEN", "POLICY_ACTOR_HUMAN"])
def test_policy_document_screen_reader_successor_is_scoped(scope):
    from hashlib import sha256
    from pathlib import Path

    record = audit_module._document_policy_record(scope)
    path = "src/verifier/runtime/package_original_kind_catalog_tests_normative.py"
    historical = dict(record["pins"])
    root = Path(__file__).resolve().parents[1]
    successor = "sha256:" + sha256((root / path).read_bytes()).hexdigest()
    assert historical[path] != successor
    select = audit_module._policy_document_review_pins
    assert select(scope, record, {path: successor}) == {**historical, path: successor}
    assert select(scope, record, {path: historical[path]}) == historical
    assert select(scope, record, {path: "sha256:" + "0" * 64}) == historical
    assert select("POLICY_BENCH_HARDWARE", record, {path: successor}) == historical
    assert record["pins"] == historical
    if scope == "POLICY_ACTOR_HUMAN":
        coverage = "src/verifier/runtime/package_contract_coverage.py"
        physical = "sha256:" + sha256((root / coverage).read_bytes()).hexdigest()
        observed = {path: successor, coverage: physical}
        assert select(scope, record, observed) == {**historical, **observed}
        assert select("POLICY_TRAIN_TOKEN", record, observed)[coverage] == historical[coverage]
        assert select(scope, record, {coverage: "sha256:" + "0" * 64}) == historical


def test_non_legacy_document_policy_cohorts_cover_standard_markdown_owners() -> None:
    from verifier.runtime import package_kind_requirements as pkr
    cohorts = set(audit_module.document_policy_cohorts())
    assert {"POLICY_TRAIN_TOKEN", "POLICY_ACTOR_HUMAN", "POLICY_BENCH_HARDWARE",
            "POLICY_COLLECTIVE_IDENTITY", "POLICY_CURRENT_STANDARD_DOCS"} <= cohorts
    record = audit_module._document_policy_record("POLICY_CURRENT_STANDARD_DOCS")
    assert set(record["owned"]) == {
        "vstd-current-independence-privacy-assets",
        "vstd-current-object-policy-assets",
        "vstd-current-subject-security-assets",
        "vstd-public-checkability-assets",
    }
    assert len(record["role_boundaries"]) == len(ORIGINAL_NON_OBJECT_KINDS)
    with pytest.raises(ValueError, match="DOCUMENT_POLICY_UNKNOWN_REGISTRATION"):
        audit_module._document_policy_record("NONEXISTENT_POLICY_SCOPE")
    # Verify _UV_LOCK_CATALOG_BASE still binds normalized repository assets source.
    assert len(pkr._UV_LOCK_CATALOG_BASE) == len("sha256:") + 64

def test_v38_batch1_declarative_document_policy_cohorts_and_negative_controls(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    cohorts = set(audit_module.document_policy_cohorts())
    expected_scopes = {
        "DOC_POLICY_ROLE_AND_FINITE_PROTOCOLS",
        "DOC_POLICY_GLOBAL_CYCLE_VERIFIER",
        "DOC_POLICY_ADMISSION_DESIGNS_ARCH",
        "DOC_POLICY_SIMULATION_RISK_RECEIPT_SCHEMA",
        "DOC_POLICY_TEST_SPACETIME_SCHEMA",
    }
    assert expected_scopes <= cohorts
    assert audit_module.document_policy_opening_catalog("DOC_POLICY_ADMISSION_DESIGNS_ARCH") == "repository_assets"
    assert audit_module.document_policy_opening_catalog("DOC_POLICY_ROLE_AND_FINITE_PROTOCOLS") == "tests_normative"
    rec = audit_module._document_policy_record("DOC_POLICY_ADMISSION_DESIGNS_ARCH")
    assert audit_module._document_policy_descriptor_valid(rec, scope="DOC_POLICY_ADMISSION_DESIGNS_ARCH")
    bad_nested = {
        **rec,
        "owned": {"vstd-repository-source-admission-designs": ("nested/BAD_DESIGN.md",)},
        "pins": {"nested/BAD_DESIGN.md": rec["pins"]["ADMITTED_ROOT_BINDING_DESIGN.md"]},
    }
    assert not audit_module._document_policy_descriptor_valid(
        bad_nested, scope="DOC_POLICY_ADMISSION_DESIGNS_ARCH"
    )
    mutated_decl = dict(audit_module._DOCUMENT_POLICY_DECLARATIVE_SCOPES)
    mutated_decl["DOC_POLICY_GLOBAL_CYCLE_VERIFIER"] = {
        **mutated_decl["DOC_POLICY_GLOBAL_CYCLE_VERIFIER"],
        "owner_kinds": {"vstd-global-cycle-assets": "POLICY"},
    }
    monkeypatch.setattr(audit_module, "_DOCUMENT_POLICY_DECLARATIVE_SCOPES", mutated_decl)
    assert audit_module.document_policy_opening_catalog("DOC_POLICY_GLOBAL_CYCLE_VERIFIER") == "tests_normative"
    from verifier.runtime import namespace_manifest as nm, package_manifest_migration as pmm
    from verifier.runtime.tier_zero_reasoning import integration
    _, doc = nm.read_manifest(audit_module.REPOSITORY_ROOT / "objects.vstd")
    exp = pmm.expand_compact_document(doc)
    rows = {r["object_id"]: r for r in exp["namespace"]["objects"]}
    rs = integration.select_root_reasons(audit_module.REPOSITORY_ROOT)
    files = {"reasons.vstd": audit_module._document_policy_bytes_digest(audit_module.REPOSITORY_ROOT, "reasons.vstd")}
    g_rec = audit_module._document_policy_record("DOC_POLICY_GLOBAL_CYCLE_VERIFIER")
    files.update(g_rec["pins"])
    with pytest.raises(ValueError, match="DOCUMENT_POLICY_OWNER_SCOPE_DIFFERS"):
        audit_module.compile_document_policy_denials(
            audit_module.REPOSITORY_ROOT, rows, files, exp["namespace"]["consequence_graph"], rs,
            scope="DOC_POLICY_GLOBAL_CYCLE_VERIFIER",
        )


def test_v38_batch2_static_link_cohorts_and_negative_controls(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from verifier.runtime import (
        package_kind_requirements as pkr,
        package_original_kind_catalog as cat,
        package_original_kind_catalog_tests_normative as tn,
    )

    cohorts = set(audit_module.document_policy_cohorts())
    expected_scopes = {
        "DOC_POLICY_LINKED_STANDARD_SPECS",
        "DOC_POLICY_LINKED_REPO_DOCS_POLICY",
        "DOC_POLICY_LINKED_REPO_DOCS_ARCH",
        "DOC_POLICY_LINKED_REPO_DOCS_DATA",
    }
    assert expected_scopes <= cohorts
    assert audit_module.document_policy_opening_catalog("DOC_POLICY_LINKED_REPO_DOCS_ARCH") == "repository_assets"
    assert audit_module.document_policy_opening_catalog("DOC_POLICY_LINKED_STANDARD_SPECS") == "tests_normative"

    root = audit_module.REPOSITORY_ROOT
    rec = audit_module._document_policy_record("DOC_POLICY_LINKED_REPO_DOCS_DATA")
    cat_paths = {
        path for _name, mod, _prof in cat._CATALOGS
        for row in mod.review_document().values() for path in row["expected_owned_paths"]
    }
    files = {p: audit_module._document_policy_bytes_digest(root, p) for p in cat_paths}
    assert audit_module._verify_static_link_scope(root, files, rec)

    # Synthetic negative controls: active script tag, image embed, disallowed scheme, missing target, bad schema ref
    owner = "vstd-synthetic-static-link-owner"
    target_ok = tmp_path / "target.md"
    target_ok.write_text("# Target\n", encoding="utf-8")
    doc_path = tmp_path / "doc.md"

    def run_synthetic_md(md_body: str) -> bool:
        doc_path.write_text(md_body, encoding="utf-8")
        doc_pin = audit_module._document_policy_bytes_digest(tmp_path, "doc.md")
        tgt_pin = audit_module._document_policy_bytes_digest(tmp_path, "target.md")
        syn_files = {"doc.md": doc_pin, "target.md": tgt_pin}
        scr = tn.counterexample_screen(owner, ("doc.md",), tmp_path)
        syn_rec = {
            "owned": {owner: ("doc.md",)},
            "pins": {"doc.md": doc_pin},
            "screens": {owner: scr.bytes_digest},
        }
        return audit_module._verify_static_link_scope(tmp_path, syn_files, syn_rec)

    assert run_synthetic_md("[ok](target.md) [ext](https://example.org/spec)\n")
    assert not run_synthetic_md("[ok](target.md)\n<script>alert(1)</script>\n")
    assert not run_synthetic_md("[ok](target.md)\n![embed](img.png)\n")
    assert not run_synthetic_md("[ok](target.md)\n\x00\n")
    assert not run_synthetic_md("[bad](javascript:alert(1))\n")
    assert not run_synthetic_md("[bad](http://example.org/insecure)\n")
    assert not run_synthetic_md("[broken](missing-file.md)\n")

    schema_path = tmp_path / "spec.schema.json"
    def run_synthetic_json(payload_text: str) -> bool:
        schema_path.write_text(payload_text, encoding="utf-8")
        sc_pin = audit_module._document_policy_bytes_digest(tmp_path, "spec.schema.json")
        tgt_pin = audit_module._document_policy_bytes_digest(tmp_path, "target.md")
        scr = tn.counterexample_screen(owner, ("spec.schema.json",), tmp_path)
        return audit_module._verify_static_link_scope(
            tmp_path,
            {"spec.schema.json": sc_pin, "target.md": tgt_pin},
            {"owned": {owner: ("spec.schema.json",)}, "pins": {"spec.schema.json": sc_pin}, "screens": {owner: scr.bytes_digest}},
        )

    assert run_synthetic_json('{"$schema":"https://json-schema.org/draft/2020-12/schema","$id":"https://example.org/s.json","$ref":"target.md"}\n')
    assert not run_synthetic_json('{"$id":"https://example.org/s.json","$ref":"target.md"}\n')
    assert not run_synthetic_json('{"$schema":"https://json-schema.org/draft/2020-12/schema","$id":"http://example.org/insecure.json","$ref":"target.md"}\n')
    assert not run_synthetic_json('{"$schema":"https://json-schema.org/draft/2020-12/schema","$id":"https://example.org/s.json","$ref":"missing.schema.json"}\n')

    # KindRequirements fail-closed check when static scope verification is missing or tampered on disk
    class DummyKR:
        _static_link_owner_roles = {("vstd-documentation-user-navigation", "ACTOR"): "DOC_POLICY_LINKED_REPO_DOCS_DATA"}
        _verified_static_link_scopes: dict = {}
        _verified_crosswalk_scope = None
        _current_refutation_context = {"files": {}}
        root = audit_module.REPOSITORY_ROOT
    assert pkr.KindRequirements.documented_source_kind_absence(DummyKR(), "vstd-documentation-user-navigation", "ACTOR") is None

    class DummyTamperedKR:
        _static_link_owner_roles = {("vstd-documentation-user-navigation", "ACTOR"): "DOC_POLICY_LINKED_REPO_DOCS_DATA"}
        _verified_static_link_scopes = {"DOC_POLICY_LINKED_REPO_DOCS_DATA": ("seal",)}
        _verified_crosswalk_scope = None
        _current_refutation_context = {"files": {}}
        root = tmp_path
    assert pkr.KindRequirements.documented_source_kind_absence(DummyTamperedKR(), "vstd-documentation-user-navigation", "ACTOR") is None


def test_v38_batch4_static_link_cohorts_and_cache_tamper_controls(
    tmp_path: Path,
) -> None:
    from verifier.runtime import package_original_kind_catalog as cat
    from verifier.runtime import package_original_kind_catalog_tests_normative as tn

    cohorts = set(audit_module.document_policy_cohorts())
    expected_scopes = {
        "DOC_POLICY_LINKED_REPO_POLICY_ROOT",
        "DOC_POLICY_LINKED_REPO_ARCH",
        "DOC_POLICY_LINKED_REPO_DATA_REF",
        "DOC_POLICY_LINKED_NORMATIVE_STANDARD_POLICIES",
        "DOC_POLICY_LINKED_NORMATIVE_VERIFIERS",
        "DOC_POLICY_LINKED_VGSAT_ARCHITECTURE",
        "DOC_POLICY_LINKED_VGSAT_GOVERNANCE",
        "DOC_POLICY_LINKED_EXAMPLES_CATALOG",
        "DOC_POLICY_LINKED_EXAMPLES_RISC0",
        "DOC_POLICY_LINKED_EXAMPLES_SELECTED_VAL",
        "DOC_POLICY_LINKED_EXAMPLES_ZERO_ID_POLICY",
        "DOC_POLICY_LINKED_EXAMPLES_ZIZK_GUIDE",
    }
    assert expected_scopes <= cohorts
    assert audit_module.document_policy_opening_catalog("DOC_POLICY_LINKED_REPO_POLICY_ROOT") == "repository_assets"
    assert audit_module.document_policy_opening_catalog("DOC_POLICY_LINKED_NORMATIVE_VERIFIERS") == "tests_normative"
    assert audit_module.document_policy_opening_catalog("DOC_POLICY_LINKED_VGSAT_GOVERNANCE") == "experiments_hardware"
    assert audit_module.document_policy_opening_catalog("DOC_POLICY_LINKED_EXAMPLES_RISC0") == "scripts_examples"

    root = audit_module.REPOSITORY_ROOT
    cat_paths = {
        path for _name, mod, _prof in cat._CATALOGS
        for row in mod.review_document().values() for path in row["expected_owned_paths"]
    }
    files = {p: audit_module._document_policy_bytes_digest(root, p) for p in cat_paths}
    verified_cache: dict = {}
    for scope in sorted(expected_scopes):
        rec = audit_module._document_policy_record(scope)
        assert audit_module._verify_static_link_scope(root, files, rec, verified_cache=verified_cache)
        assert audit_module._verify_static_link_scope(root, files, rec, verified_cache=verified_cache)

    # Cached static-link verification must fail closed when a pinned file or external target changes on disk.
    owner = "vstd-synthetic-cached-link-owner"
    target_ok = tmp_path / "target.md"
    target_ok.write_text("# Target\n", encoding="utf-8")
    doc_path = tmp_path / "doc.md"
    doc_path.write_text("[ok](target.md) [ext](https://example.org/spec)\n", encoding="utf-8")
    doc_pin = audit_module._document_policy_bytes_digest(tmp_path, "doc.md")
    tgt_pin = audit_module._document_policy_bytes_digest(tmp_path, "target.md")
    syn_files = {"doc.md": doc_pin, "target.md": tgt_pin}
    scr = tn.counterexample_screen(owner, ("doc.md",), tmp_path)
    syn_rec = {"owned": {owner: ("doc.md",)}, "pins": {"doc.md": doc_pin}, "screens": {owner: scr.bytes_digest}}
    syn_cache: dict = {}
    assert audit_module._verify_static_link_scope(tmp_path, syn_files, syn_rec, verified_cache=syn_cache)
    assert audit_module._verify_static_link_scope(tmp_path, syn_files, syn_rec, verified_cache=syn_cache)

    target_ok.unlink()
    assert not audit_module._verify_static_link_scope(tmp_path, syn_files, syn_rec, verified_cache=syn_cache)
    target_ok.write_text("# Target\n", encoding="utf-8")
    assert audit_module._verify_static_link_scope(tmp_path, syn_files, syn_rec, verified_cache=syn_cache)

    doc_path.write_text("[tampered](target.md)\n", encoding="utf-8")
    assert not audit_module._verify_static_link_scope(tmp_path, syn_files, syn_rec, verified_cache=syn_cache)


def test_v38_batch5_static_json_and_link_cohorts_and_negative_controls(
    tmp_path: Path,
) -> None:
    from verifier.runtime import package_original_kind_catalog as cat
    from verifier.runtime import package_original_kind_catalog_tests_normative as tn

    cohorts = set(audit_module.document_policy_cohorts())
    expected_scopes = {
        "DOC_POLICY_JSON_ARTIFACT_FIRST_STUDY",
        "DOC_POLICY_JSON_VERDICT_NEUTRALITY",
        "DOC_POLICY_JSON_TYPED_FACET_REQUESTS",
        "DOC_POLICY_JSON_REPO_DATA_ARTIFACTS",
        "DOC_POLICY_JSON_ZERO_ID_STATUS_MODEL",
        "DOC_POLICY_JSON_ZERO_ID_FIXTURES",
        "DOC_POLICY_JSON_FLAGSHIP_RECEIPTS",
        "DOC_POLICY_JSON_EXAMPLES_PIPELINE_PRDEL",
        "DOC_POLICY_JSON_VERIFICATION_GEOMETRY",
        "DOC_POLICY_JSON_SCITT_COMPARISON",
        "DOC_POLICY_JSON_TYPED_FORMATION",
        "DOC_POLICY_JSON_TEST_FORMATION_CORPUS",
        "DOC_POLICY_JSON_NORMATIVE_PROFILES",
    }
    assert expected_scopes <= cohorts
    assert audit_module.document_policy_opening_catalog("DOC_POLICY_JSON_ARTIFACT_FIRST_STUDY") == "experiments_hardware"
    assert audit_module.document_policy_opening_catalog("DOC_POLICY_JSON_REPO_DATA_ARTIFACTS") == "repository_assets"
    assert audit_module.document_policy_opening_catalog("DOC_POLICY_JSON_ZERO_ID_STATUS_MODEL") == "scripts_examples"
    assert audit_module.document_policy_opening_catalog("DOC_POLICY_JSON_NORMATIVE_PROFILES") == "tests_normative"

    root = audit_module.REPOSITORY_ROOT
    cat_paths = {
        path for _name, mod, _prof in cat._CATALOGS
        for row in mod.review_document().values() for path in row["expected_owned_paths"]
    }
    files = {p: audit_module._document_policy_bytes_digest(root, p) for p in cat_paths}
    verified_cache: dict = {}
    for scope in sorted(expected_scopes):
        rec = audit_module._document_policy_record(scope)
        assert audit_module._verify_declarative_link_check(
            "static_json_and_links", root, files, rec, verified_cache=verified_cache,
        )
        assert audit_module._verify_declarative_link_check(
            "static_json_and_links", root, files, rec, verified_cache=verified_cache,
        )
        # Mode isolation: static_markdown_links must still refuse JSON_INSTANCE scopes.
        assert not audit_module._verify_declarative_link_check(
            "static_markdown_links", root, files, rec, verified_cache=verified_cache,
        )

    # Synthetic negative controls on static_json_and_links.
    owner = "vstd-synthetic-json-instance-owner"
    data_path = tmp_path / "record.json"
    data_path.write_text('{"status": "PASS", "note": "bounded static data"}\n', encoding="utf-8")
    pin = audit_module._document_policy_bytes_digest(tmp_path, "record.json")
    scr = tn.counterexample_screen(owner, ("record.json",), tmp_path)
    syn_rec = {"owned": {owner: ("record.json",)}, "pins": {"record.json": pin}, "screens": {owner: scr.bytes_digest}}
    syn_files = {"record.json": pin}
    syn_cache: dict = {}
    assert audit_module._verify_declarative_link_check(
        "static_json_and_links", tmp_path, syn_files, syn_rec, verified_cache=syn_cache,
    )
    assert not audit_module._verify_declarative_link_check(
        "static_markdown_links", tmp_path, syn_files, syn_rec, verified_cache=syn_cache,
    )
    assert not audit_module._verify_declarative_link_check(
        "unknown_mode", tmp_path, syn_files, syn_rec, verified_cache=syn_cache,
    )
    # Tamper on disk must fail closed even with a warm cache.
    data_path.write_text('{"status": "FAIL"}\n', encoding="utf-8")
    assert not audit_module._verify_declarative_link_check(
        "static_json_and_links", tmp_path, syn_files, syn_rec, verified_cache=syn_cache,
    )

    for label, bad_raw in (
        ("duplicate_key", b'{"a": 1, "a": 2}\n'),
        ("nonfinite_nan", b'{"a": NaN}\n'),
        ("active_html", b'{"a": "<script>alert(1)</script>"}\n'),
        ("js_uri", b'{"a": "javascript:void(0)"}\n'),
        ("nul_byte", b'{"a": "ok"}\x00\n'),
    ):
        bad_path = tmp_path / f"bad_{label}.json"
        bad_path.write_bytes(bad_raw)
        bad_pin = audit_module._document_policy_bytes_digest(tmp_path, bad_path.name)
        bad_scr = tn.counterexample_screen(owner, (bad_path.name,), tmp_path)
        bad_rec = {
            "owned": {owner: (bad_path.name,)},
            "pins": {bad_path.name: bad_pin},
            "screens": {owner: bad_scr.bytes_digest},
        }
        assert not audit_module._verify_declarative_link_check(
            "static_json_and_links", tmp_path, {bad_path.name: bad_pin}, bad_rec,
        ), label


def test_v38_batch8_markdown_code_spans_plain_text_and_negative_controls(
    tmp_path: Path,
) -> None:
    from verifier.runtime import package_original_kind_catalog as cat
    from verifier.runtime import package_original_kind_catalog_tests_normative as tn

    cohorts = set(audit_module.document_policy_cohorts())
    expected_scopes = {
        "DOC_POLICY_JSON_PRDEL_LANG_ASSETS": "static_json_and_links",
        "DOC_POLICY_MD_STANDARD_SPEC_ASSETS": "static_markdown_links",
        "DOC_POLICY_MD_REPO_GOVERNANCE": "static_markdown_links",
        "DOC_POLICY_MD_REPO_HISTORY_ROADMAP": "static_markdown_links",
        "DOC_POLICY_TXT_GITHUB_LINK_POLICY": "static_plain_text",
        "DOC_POLICY_TXT_SELECTED_VALIDATION": "static_plain_text",
    }
    assert set(expected_scopes) <= cohorts

    root = audit_module.REPOSITORY_ROOT
    cat_paths = {
        path for _name, mod, _prof in cat._CATALOGS
        for row in mod.review_document().values() for path in row["expected_owned_paths"]
    }
    files = {p: audit_module._document_policy_bytes_digest(root, p) for p in cat_paths}
    verified_cache: dict = {}
    for scope, mode in sorted(expected_scopes.items()):
        rec = audit_module._document_policy_record(scope)
        assert audit_module._verify_declarative_link_check(
            mode, root, files, rec, verified_cache=verified_cache,
        ), scope
        assert audit_module._verify_declarative_link_check(
            mode, root, files, rec, verified_cache=verified_cache,
        ), scope
        wrong_mode = "static_plain_text" if mode != "static_plain_text" else "static_markdown_links"
        assert not audit_module._verify_declarative_link_check(
            wrong_mode, root, files, rec, verified_cache=verified_cache,
        ), (scope, wrong_mode)

    # Markdown code-span stripper: code spans pass; raw markup and unclosed fences/backticks fail closed.
    owner = "vstd-synthetic-md-code-span-owner"
    good_md = (
        "# Title\n\n"
        "Reference `vstd gate --object <object>` and [spec](https://example.com/spec).\n\n"
        "```text\n<script>not_html_inside_fence</script>\n```\n"
    )
    good_path = tmp_path / "good.md"
    good_path.write_text(good_md, encoding="utf-8")
    good_pin = audit_module._document_policy_bytes_digest(tmp_path, "good.md")
    good_scr = tn.counterexample_screen(owner, ("good.md",), tmp_path)
    good_rec = {"owned": {owner: ("good.md",)}, "pins": {"good.md": good_pin}, "screens": {owner: good_scr.bytes_digest}}
    good_cache: dict = {}
    assert audit_module._verify_declarative_link_check(
        "static_markdown_links", tmp_path, {"good.md": good_pin}, good_rec, verified_cache=good_cache,
    )
    # Disk tamper fails closed even with warm cache.
    good_path.write_text(good_md + "<script>x</script>\n", encoding="utf-8")
    assert not audit_module._verify_declarative_link_check(
        "static_markdown_links", tmp_path, {"good.md": good_pin}, good_rec, verified_cache=good_cache,
    )

    for label, bad_md in (
        ("raw_script", "# Title\n<script>alert(1)</script>\n[spec](https://example.com)\n"),
        ("raw_object_outside_code", "# Title\nUse <object> directly.\n[spec](https://example.com)\n"),
        ("raw_image_embed", "# Title\n![alt](img.png)\n[spec](https://example.com)\n"),
        ("unclosed_fence", "# Title\n```text\n<script>alert(1)</script>\n[spec](https://example.com)\n"),
        ("mismatched_fence", "# Title\n```text\n<object>\n~~~\n[spec](https://example.com)\n"),
        ("unclosed_backtick", "# Title\n`<object>\n[spec](https://example.com)\n"),
    ):
        bp = tmp_path / f"bad_{label}.md"
        bp.write_text(bad_md, encoding="utf-8")
        bpin = audit_module._document_policy_bytes_digest(tmp_path, bp.name)
        bscr = tn.counterexample_screen(owner, (bp.name,), tmp_path)
        brec = {"owned": {owner: (bp.name,)}, "pins": {bp.name: bpin}, "screens": {owner: bscr.bytes_digest}}
        assert not audit_module._verify_declarative_link_check(
            "static_markdown_links", tmp_path, {bp.name: bpin}, brec,
        ), label

    # Plain-text verifier positive & negative controls.
    txt_owner = "vstd-synthetic-plain-txt-owner"
    tp = tmp_path / "allow.txt"
    tp.write_text("https://example.com/a\n", encoding="utf-8")
    tpin = audit_module._document_policy_bytes_digest(tmp_path, "allow.txt")
    tscr = tn.counterexample_screen(txt_owner, ("allow.txt",), tmp_path)
    trec = {"owned": {txt_owner: ("allow.txt",)}, "pins": {"allow.txt": tpin}, "screens": {txt_owner: tscr.bytes_digest}}
    tcache: dict = {}
    assert audit_module._verify_declarative_link_check(
        "static_plain_text", tmp_path, {"allow.txt": tpin}, trec, verified_cache=tcache,
    )
    assert not audit_module._verify_declarative_link_check(
        "static_markdown_links", tmp_path, {"allow.txt": tpin}, trec, verified_cache=tcache,
    )
    tp.write_text("https://example.com/b\n", encoding="utf-8")
    assert not audit_module._verify_declarative_link_check(
        "static_plain_text", tmp_path, {"allow.txt": tpin}, trec, verified_cache=tcache,
    )

    for label, raw_bytes in (
        ("txt_script", b"<script>alert(1)</script>\n"),
        ("txt_js_uri", b"javascript:void(0)\n"),
        ("txt_svg_data", b"data:image/svg+xml,<svg/>\n"),
        ("txt_nul", b"ok\x00\n"),
        ("txt_embed", b"![alt](x.png)\n"),
    ):
        bp = tmp_path / f"bad_{label}.txt"
        bp.write_bytes(raw_bytes)
        bpin = audit_module._document_policy_bytes_digest(tmp_path, bp.name)
        bscr = tn.counterexample_screen(txt_owner, (bp.name,), tmp_path)
        brec = {"owned": {txt_owner: (bp.name,)}, "pins": {bp.name: bpin}, "screens": {txt_owner: bscr.bytes_digest}}
        assert not audit_module._verify_declarative_link_check(
            "static_plain_text", tmp_path, {bp.name: bpin}, brec,
        ), label

def test_standard_spec_source_successor_preserves_exact_predecessor_and_scope():
    import json
    from pathlib import Path
    from verifier.runtime import package_manifest_migration
    from verifier.runtime.tier_zero_profile import value_digest

    scope = "DOC_POLICY_MD_STANDARD_SPEC_ASSETS"
    prior = audit_module._PRIOR_STANDARD_SPEC_RECORD
    current = audit_module._document_policy_record(scope)
    assert value_digest([scope, prior]) == "sha256:bfc62bfd64fbcfb9c8947e604cbcb777467fe414e979011a45c783e3ae7853b8"
    from copy import deepcopy
    earlier = audit_module._STANDARD_294_RECORDS[scope]
    previous = audit_module._STANDARD_298_PUBLICATIONS[scope][0]
    published = audit_module._PUBLISHED_STANDARD_SPEC_RECORD
    assert value_digest([scope, published]) == "sha256:8d61354c46afb375c090cad76994426e2c4df98c922d154e798931539d8d8840"
    assert value_digest([scope, earlier]) == "sha256:7a0cd4542d80e059f3822e9de1899ecf10645a3a5b4783be57f6ef7cbba72544"
    assert value_digest([scope, previous]) == "sha256:b619d88a3c189739777319d7026277f9e3a2d2c8b56cd3b89051ec369fa95a2a"
    assert audit_module.document_policy_cohort_seal(scope) == "sha256:47166003baa3e539e8c970b6e203fc9cf543f5c677d7fbde5ad1c57f35d6b42d"
    assert {p for p in current["pins"] if current["pins"][p] != published["pins"][p]} == {
        "src/verifier/standard/PACKAGE_POLISH.md"}
    assert {k for k in current if prior[k] != current[k]} == {"pins", "screens", "proofs", "owner_shapes"}
    assert set(current["pins"]) == set(prior["pins"])
    assert len(prior["pins"]) == 41
    assert {p for p in current["pins"] if current["pins"][p] != prior["pins"][p]} == {
        "src/verifier/standard/PACKAGE_POLISH.md", "src/verifier/standard/POLISH_INVOCATION_LEDGER.md"}
    assert {key for key in current["proofs"] if prior["proofs"][key] != current["proofs"][key]} == {"reader_scope"}
    assert {o for o in current["screens"] if current["screens"][o] != prior["screens"][o]} == {"vstd-package-polish-assets"}
    assert len(current["owned"]) == 3 and len(current["role_boundaries"]) == 25

    doc = package_manifest_migration.expand_compact_document(json.loads((Path(__file__).resolve().parents[1] / "objects.vstd").read_bytes()))
    selected = {row["object_id"]: row for row in doc["namespace"]["objects"] if row["object_id"] in current["owned"]}
    def project(record):
        projected = {}
        for owner, selected_row in selected.items():
            row = deepcopy(selected_row)
            standard = "src/verifier/standard/PACKAGE_POLISH.md"
            for group in ("classification", "obligations"):
                for cell in row[group].values():
                    for ref in cell["evidence"]:
                        if ref["path"] == standard:
                            assert ref["sha256"] in {current["pins"][standard], previous["pins"][standard]}
                            ref["sha256"] = record["pins"][standard]
            decisions = {kind: audit_module._document_policy_decision(owner, kind, scope, record)
                         for kind in record["role_boundaries"]}
            projected[owner] = {**row, "classification": {**row["classification"], **decisions}}
            expected = (audit_module._STANDARD_298_REVIEWS[scope]["before"][owner] if record is previous
                        else record["owner_shapes"][owner]["prospective"])
            assert value_digest(projected[owner]) == expected
        return projected

    old_rows, new_rows = project(previous), project(current)
    assert audit_module.retained_document_policy_selected(old_rows, scope)
    assert audit_module.retained_document_policy_selected(new_rows, scope)
    # A partial replacement may carry authentic individual cells yet no complete enrollment.
    mixed = {**old_rows, "vstd-package-polish-assets": new_rows["vstd-package-polish-assets"]}
    with pytest.raises(ValueError, match="DOCUMENT_POLICY_RETAINED_CELL_DIFFERS|DOCUMENT_POLICY_RETAINED_OWNER_SCOPE_DIFFERS"):
        audit_module.retained_document_policy_selected(mixed, scope)
    owner = "vstd-domain-certification-assets"
    tampered = {**old_rows, owner: {**old_rows[owner], "payload": {}}}
    with pytest.raises(ValueError, match="DOCUMENT_POLICY_RETAINED_CELL_DIFFERS|DOCUMENT_POLICY_RETAINED_OWNER_SCOPE_DIFFERS"):
        audit_module.retained_document_policy_selected(tampered, scope)


def test_explanation_readers_replay_all_selected_roles_and_refuse_mixed_images():
    from verifier.runtime import package_original_kind_catalog as catalog

    root = Path(__file__).resolve().parents[1]
    original = audit_module._EXPLANATION_DEFINITION_BENCH_REVIEW["reader_pins"]
    paths = set(original) | set(catalog._EXPLANATION_SCHEMA_SOURCES)
    files = {path: "sha256:" + hashlib.sha256((root / path).read_bytes()).hexdigest() for path in paths}
    receipts = {audit_module._explanation_definition_bench_effect(root, files, role=role)
                for role in ("BENCH", "BOT", "SIM", "TRAIN")}
    assert len(receipts) == 4
    for path in ("src/verifier/runtime/gate.py", "src/verifier/runtime/package_original_kind_catalog.py"):
        with pytest.raises(ValueError, match="PACKAGE_EXPLANATION_BENCH_READER_DIFFERS"):
            audit_module._explanation_definition_bench_effect(root, {**files, path: original[path]})


def test_spacetime_train_uses_the_exact_namespace_selected_for_recompilation():
    from verifier.runtime import package_original_kind_catalog as catalog, package_polish
    from verifier.runtime import tier_zero_manifest
    from verifier.runtime.tier_zero_reasoning import integration

    root = Path(__file__).resolve().parents[1]
    raw = package_polish._read_manifest(root)
    namespace = package_polish._semantic_namespace(tier_zero_manifest._strict_json_document(raw))
    owner, kind = audit_module._TEST_SPACETIME_TRAIN
    resident = next(row for row in namespace["objects"] if row["object_id"] == owner)
    ledger = integration.select_root_reasons(root)
    files = {**audit_module._TEST_SPACETIME_TRAIN_REVIEW["sources"], "reasons.vstd": ledger.authority["sha256"]}
    candidate = {**resident, "classification": {**resident["classification"],
                 kind: {"status": "UNRESOLVED", "reason": "UNRESOLVED.", "evidence": []}}}
    staged = {**namespace, "objects": [candidate if row is resident else row for row in namespace["objects"]]}
    rows = {row["object_id"]: row for row in staged["objects"]}
    graph = staged["consequence_graph"]
    with pytest.raises(ValueError, match="PACKAGE_TEST_SPACETIME_TRAIN_SELECTED_SCOPE_DIFFERS"):
        audit_module.compile_metadata_schema_role(root, rows, files, graph, owner, kind, ledger,
                                                  selection_namespace=namespace)
    decision, _ = audit_module.compile_metadata_schema_role(
        root, rows, files, graph, owner, kind, ledger, selection_namespace=staged,
    )
    catalog._require_current_literal_schema_role(
        {owner: resident}, decision, owner, "PACKAGE_TEST_SPACETIME_TRAIN", kind,
    )
    enrolled = {row["object_id"]: row for row in namespace["objects"]}
    context = catalog.literal_schema_actor_admission_context(
        enrolled, graph, ledger, selection_namespace=namespace,
    )
    assert context["metadata_schema_selection_namespace"] is namespace


@pytest.mark.parametrize(("partition", "owner", "kind", "prior_digest"), [
    ("scripts", "vstd-selected-validation-guide", "BENCH",
     "sha256:b19c74615ef82ca1b904b5a9070185afccda3d6c0d6f2b14a94ac8e20701495a"),
    ("normative", "vstd-bounded-completeness-assets", "VERIFIER",
     "sha256:8a69f82f0183ecc308bab528d43d9b14b8b6f531ce5b0c4038883bf5f047318a"),
])
def test_document_owner_shape_recognizes_only_exact_review_rationales(partition, owner, kind, prior_digest):
    from verifier.runtime import namespace_consequences, package_original_kind_catalog as catalog
    from verifier.runtime.tier_zero_profile import value_digest

    profile = (catalog.scripts_examples.SCRIPT_EXAMPLE_PARTIAL_PROFILE if partition == "scripts"
               else catalog.tests_normative.PARTIAL_PROFILE)
    assignment = next(a for a in profile.assignments if a.object_id == owner)
    audit = next(d for d in assignment.decisions if d.kind == kind)
    prefix = f"Audited original-kind profile {profile.profile_id} revision {profile.revision} ("
    body = ") binds this object and exact owned source set. " + assignment.scope_reason + " " + audit.reason
    compact = namespace_consequences.compiled_classification_reason
    before = compact(audit.status, prefix + prior_digest + body)
    current = prefix + profile.canonical_digest + body

    def row(reason):
        return {"object_id": owner, "classification": {kind: {"reason": reason, "status": audit.status,
                "evidence": []}}, "operands": {}}

    expected = (value_digest(row(before)),)
    assert audit_module._document_policy_owner_matches(row(current), expected)
    assert audit_module._document_policy_owner_matches(row(compact(audit.status, current)), expected)
    assert not audit_module._document_policy_owner_matches(row(current + " Altered."), expected)
    assert not audit_module._document_policy_owner_matches({**row(current), "operands": {"actor": []}}, expected)
    if partition == "scripts":
        published = "sha256:a72a1dd0c970dadb9ace0d999937b8a3b54b3ea235e5442f67df05ac3f638bcb"
        recorded = compact(audit.status, prefix + published + body)
        assert audit_module._document_policy_owner_matches(row(recorded), expected)
        for substituted in (prefix + "sha256:" + "0" * 64 + body, prefix + published + body + " Altered."):
            assert not audit_module._document_policy_owner_matches(row(compact(audit.status, substituted)), expected)
    altered = row(current)
    altered["classification"][kind]["evidence"].append({"path": "another-file"})
    assert not audit_module._document_policy_owner_matches(altered, expected)


@pytest.mark.parametrize(("scope", "added", "tampered_role", "count"), [
    (audit_module._RETAINED_FACET_SCOPE,
     {"ACTOR", "AGENT", "ARCH", "COLLECTIVE", "ENV", "EVENT", "GRAPH", "HYPER",
      "IDENTITY", "MODEL", "OWNER", "ROLE", "SPACE", "TIME", "TOKEN", "VERIFIER"},
     "VERIFIER", 138),
    ("EVENT_GRAPH",
     {"ARCH", "DATA", "ENV", "EVENT", "GRAPH", "HARNESS", "HYPER", "RECEIPT", "SPACE", "TIME", "VERIFIER"},
     "EVENT", 50),
    ("ACTOR_HYPER",
     {"ACTOR", "AGENT", "ARCH", "BOT", "COLLECTIVE", "DATA", "EVENT", "GRAPH", "HUMAN", "HYPER",
      "IDENTITY", "OWNER", "RECEIPT", "ROLE", "SPACE", "TIME", "TOKEN", "VERIFIER"},
     "ACTOR", 50),
    (audit_module._CROSSWALK_PAGES_SCOPE,
     {"ACTOR", "AGENT", "BENCH", "COLLECTIVE", "DATA", "ENV", "EVENT", "GRAPH", "HARDWARE", "HARNESS", "HUMAN",
      "HYPER", "IDENTITY", "MODEL", "OWNER", "RECEIPT", "ROLE", "SPACE", "TIME", "TOKEN", "VERIFIER"},
     "VERIFIER", 24),
])
def test_selected_document_roles_preserve_native_demands_and_refuse_substitution(scope, added, tampered_role, count):
    import json
    from verifier.runtime import package_manifest_migration as migration
    from verifier.runtime.tier_zero_reasoning import integration

    root = Path(__file__).resolve().parents[1]
    namespace = migration.expand_compact_document(
        json.loads((root / "objects.vstd").read_bytes())
    )["namespace"]
    rows = {row["object_id"]: row for row in namespace["objects"]}
    record = audit_module._document_policy_record(scope)
    previous = audit_module._document_policy_predecessor(scope)
    assert set(record["role_boundaries"]) - set(previous["role_boundaries"]) == added
    assert record["pins"] == previous["pins"]
    extra_paths = set()
    if scope == audit_module._CROSSWALK_PAGES_SCOPE:
        from verifier.runtime import package_original_kind_catalog as cat

        extra_paths = {
            path for _name, mod, _prof in cat._CATALOGS
            for row in mod.review_document().values() for path in row["expected_owned_paths"]
        }
    files = {path: migration.bytes_digest((root / path).read_bytes())
             for path in {*record["pins"], *extra_paths, "reasons.vstd"}}
    reasons = integration.select_root_reasons(root)

    def compile_selected(selected, selected_namespace):
        return audit_module.compile_document_policy_denials(
            root, selected, files, namespace["consequence_graph"], reasons,
            scope=scope, selection_namespace=selected_namespace,
        )

    assert audit_module.retained_document_policy_selected(rows, scope)
    decisions = compile_selected(rows, namespace)
    assert sum(map(len, decisions.values())) == count
    assert set(decisions) == set(record["owned"])
    projected = dict(rows)
    for owner, cells in decisions.items():
        assert set(cells) == set(record["role_boundaries"])
        assert all(cell["status"] == DOES_NOT_APPLY for cell in cells.values())
        prior = rows[owner]
        projected[owner] = {**prior, "classification": {**prior["classification"], **cells}}
    selected_namespace = {**namespace, "objects": list(projected.values())}
    assert compile_selected(projected, selected_namespace) == decisions
    assert all(projected[owner]["obligations"] == rows[owner]["obligations"] for owner in decisions)

    owner = next(iter(decisions))
    row = projected[owner]
    forged_role = {**row["classification"][tampered_role], "reason": "substituted"}
    forged = {**projected, owner: {**row, "classification": {**row["classification"], tampered_role: forged_role}}}
    with pytest.raises(ValueError, match="DOCUMENT_POLICY_OWNER_RECOMPILATION_SHAPE_DIFFERS"):
        compile_selected(forged, {**namespace, "objects": list(forged.values())})
    if scope in {audit_module._RETAINED_FACET_SCOPE, audit_module._CROSSWALK_PAGES_SCOPE}:
        expected_error = (
            "DOCUMENT_POLICY_ARCHIVE_SELECTION_SCOPE_DIFFERS"
            if scope == audit_module._RETAINED_FACET_SCOPE
            else "DOCUMENT_POLICY_CROSSWALK_SELECTION_SCOPE_DIFFERS"
        )
        with pytest.raises(ValueError, match=expected_error):
            compile_selected(projected, {**namespace, "objects": [
                candidate for candidate in projected.values() if candidate["object_id"] != owner
            ]})

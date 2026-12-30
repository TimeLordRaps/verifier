"""Source-representation contracts for package GRAPH polish through Tier 3.

Terminology: identifier (ID).

The native object routes describe retained runtime-domain records.  Verifier's
root package graph instead contains source-owned representations of installed
implementations and data assets.  This module supplies the necessary adaptation:
it checks those exact source representations without pretending that source
text is a runtime DATA set, physical HARDWARE, a live SENSOR, or another native
domain specimen.

The adaptation is deliberately closed over installed review catalogs.  A
repository-authored label, reason, digest, or PASS string cannot add an object
to that catalog.  Unsupported objects remain unresolved and their native routes
are not waived.  JavaScript Object Notation (JSON); Secure Hash Algorithm
256-bit (SHA-256).
"""
from __future__ import annotations

import ast
from copy import deepcopy
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
from typing import Any, Iterable, Mapping, TYPE_CHECKING

from verifier.core.namespace import NamespaceObject, composition_digest
from verifier.runtime import (
    namespace_consequences,
    package_namespace_review,
    package_original_kind_catalog_retained,
    package_original_review_computation,
    package_original_review_people,
    package_original_review_systems,
    package_semantic_review_admission,
    package_semantic_review_commands,
    package_semantic_review_core,
    package_semantic_review_hardware_cli,
    package_semantic_review_operations,
    package_semantic_review_package_object,
    package_semantic_review_partitions,
    package_semantic_review_polish,
    package_semantic_review_records,
    package_semantic_review_scripts,
    package_semantic_review_self_polish,
    package_semantic_review_subjects,
    package_semantic_review_verifier,
)
from verifier.runtime.namespace_contracts import ancestors, namespace_registry
from verifier.runtime.tier_zero_profile import (
    applicability_declaration,
    applicability_digest,
    canonical_bytes,
    validate_applicability_binding,
    value_digest,
)

if TYPE_CHECKING:
    from verifier.runtime.package_kind_requirements import KindRequirements


ADAPTER = "verifier-package-source-contracts-1"
_OWNED_GAPS_UNRESOLVED = "owned source has unresolved discovery gaps"
# A manifest cell that is still an open question (UNRESOLVED, no evidence) beside an
# installed review that answers it has not yet adopted the audited answer.  Nothing
# contradicts the review, so the route is unestablished rather than refuted.
_UNADOPTED_ANSWER = "installed review answer is not adopted by the manifest: "
_UNADOPTED_LABEL = "specialization label has no standing claim in the manifest: "
SEMANTIC_VERSION = "verifier-package-source-contracts-1"
COORDINATE_NUMBER = 90
_TIERS = {
    1: ("source-representation-facets", "Source representation facets"),
    2: ("source-representation-dynamics", "Source representation dynamics"),
    3: ("source-representation-statics", "Source representation statics"),
    4: ("source-representation-closure", "Source representation closure"),
}
_REVIEW_MODULES = (
    package_namespace_review,
    package_original_review_computation,
    package_original_review_people,
    package_original_review_systems,
    package_semantic_review_admission,
    package_semantic_review_commands,
    package_semantic_review_core,
    package_semantic_review_hardware_cli,
    package_semantic_review_operations,
    package_semantic_review_package_object,
    package_semantic_review_partitions,
    package_semantic_review_polish,
    package_semantic_review_records,
    package_semantic_review_scripts,
    package_semantic_review_self_polish,
    package_semantic_review_subjects,
    package_semantic_review_verifier,
)
_ADDED = frozenset(
    kind for kind, contract in namespace_registry().items()
    if contract.extends is not None
)


def _validate_admission_ledger(value: Any) -> list[str]:
    """Return ordered IDs only for an exact, nonempty, unique reason ledger."""
    if type(value) is not list or not value:
        raise ValueError("PACKAGE_SOURCE_ADMISSION_LEDGER_INVALID")
    identifiers: list[str] = []
    for row in value:
        if (type(row) is not dict
                or set(row) != {"obligation_id", "reason", "claim_boundary"}
                or any(type(row[field]) is not str or not row[field].strip()
                       for field in row)):
            raise ValueError("PACKAGE_SOURCE_ADMISSION_LEDGER_INVALID")
        identifiers.append(row["obligation_id"])
    if len(identifiers) != len(set(identifiers)):
        raise ValueError("PACKAGE_SOURCE_ADMISSION_LEDGER_DUPLICATED")
    return identifiers


def _admission_contract(kind: str) -> list[dict[str, str]]:
    """Return the atomic admission reason ledger owned by this adapter.

    The legacy namespace deliberately has no per-kind 0.x obligations.  A
    source adapter still needs a nonempty proposition before its Tier 1-3
    result can mean anything, but that proposition must not be mislabeled as
    repository-wide VSTD-T0 credit.  The synthetic ``SOURCE-0.1`` proposition
    is therefore owned and bounded here.  Added kinds keep their installed
    namespace obligations and reasons unchanged.
    """
    contract = namespace_registry()[kind]
    if contract.obligations:
        ledger = [
            {
                "obligation_id": obligation.id,
                "reason": obligation.reason,
                "claim_boundary": (
                    f"This installed {kind} admission obligation establishes only "
                    "the declared contract and its current owned-source binding; it "
                    "does not establish the declared behavior, effects, authority, "
                    "safety, release, or deployment."
                ),
            }
            for obligation in contract.obligations
        ]
        _validate_admission_ledger(ledger)
        return ledger

    identifier = f"{kind}-SOURCE-0.1-installed-review-binding"
    ledger = [
        {
            "obligation_id": identifier,
            "reason": (
                f"A {kind} source-representation result requires the exact installed "
                "review and current owned-source denominator so that a repository "
                "label, stale review, or unrelated same-named object cannot acquire "
                "source-adapter conformance."
            ),
            "claim_boundary": (
                f"This adapter-owned {kind} proposition establishes only installed-"
                "review and current owned-source binding for the selected source "
                "representation. It grants no repository-wide VSTD-T0 credit and "
                "does not establish typed composition, Facets, Dynamics, or Statics "
                "behavior, kind semantics, a native runtime-domain instance, external "
                "authority, release, or deployment."
            ),
        }
    ]
    _validate_admission_ledger(ledger)
    return ledger


def _review_catalog() -> dict[str, dict[str, Any]]:
    """Load installed reviews and compose retained-root ownership explicitly.

    A consequence review may cover a strict subset of a retained root's current
    fallback ownership. The original-kind audit owns that full path denominator;
    the consequence review owns only its named role decisions. Keeping both
    scopes explicit lets source adaptation recapture every owned file without
    silently widening a narrower semantic claim.
    """
    result: dict[str, dict[str, Any]] = {}
    for module in _REVIEW_MODULES:
        document = module.review_document()
        if type(document) is not dict:
            raise ValueError("PACKAGE_SOURCE_REVIEW_DOCUMENT_INVALID")
        for object_id, row in document.items():
            if object_id in result:
                raise ValueError("PACKAGE_SOURCE_REVIEW_OBJECT_DUPLICATED:" + object_id)
            if type(object_id) is not str or type(row) is not dict:
                raise ValueError("PACKAGE_SOURCE_REVIEW_DOCUMENT_INVALID")
            result[object_id] = row
    # The exact reviewed representations are local retained lineage inputs and outputs.
    lineage_reviews = {'vstd-current-marker-lineage-certificates': {'claim_boundary': 'Bounded static lineage '
                                                                    'representation only. No '
                                                                    'unrelated implementation or '
                                                                    'package verdict.',
                                                  'classification': {'DATA': {'evidence_paths': ['docs/verification/marker-lineage-certificate-source.json'],
                                                                              'reason': 'Canonical '
                                                                                        'lineage '
                                                                                        'certificate '
                                                                                        'bytes '
                                                                                        'selected '
                                                                                        'for native '
                                                                                        'replay on '
                                                                                        'six first '
                                                                                        'retained '
                                                                                        'configurations; '
                                                                                        'retention '
                                                                                        'does not '
                                                                                        'itself '
                                                                                        'assert '
                                                                                        'PASS.',
                                                                              'status': 'APPLIES'}},
                                                  'classification_scope_paths': ['docs/verification/marker-lineage-certificate-source.json'],
                                                  'declarations': {},
                                                  'owned_paths': ['.vstd/instance-evidence/proposed-marker-lineage/vstd-domain-contracts-package-marker.certificate.json',
                                                                  '.vstd/instance-evidence/proposed-marker-lineage/vstd-domains-package-marker.certificate.json',
                                                                  '.vstd/instance-evidence/proposed-marker-lineage/vstd-runtime-package-marker.certificate.json',
                                                                  '.vstd/instance-evidence/proposed-marker-lineage/vstd-schema-package-marker.certificate.json',
                                                                  '.vstd/instance-evidence/proposed-marker-lineage/vstd-scitt-native-package-marker.certificate.json',
                                                                  '.vstd/instance-evidence/proposed-marker-lineage/vstd-vgsat-package-marker.certificate.json',
                                                                  'docs/verification/marker-lineage-certificate-source.json'],
                                                  'primary_kind': 'DATA'},
     'vstd-current-marker-lineage-policy-inputs': {'claim_boundary': 'Bounded static lineage '
                                                                     'representation only. No '
                                                                     'unrelated implementation or '
                                                                     'package verdict.',
                                                   'classification': {'POLICY': {'evidence_paths': ['docs/verification/marker-lineage-policy-source.json'],
                                                                                 'reason': 'Policy '
                                                                                           'inputs '
                                                                                           'that '
                                                                                           'bind the '
                                                                                           'lineage '
                                                                                           'certificate '
                                                                                           'checker, '
                                                                                           'trust '
                                                                                           'roots, '
                                                                                           'and size '
                                                                                           'limits '
                                                                                           'for six '
                                                                                           'explicit '
                                                                                           'first '
                                                                                           'retained '
                                                                                           'configurations.',
                                                                                 'status': 'APPLIES'}},
                                                   'classification_scope_paths': ['docs/verification/marker-lineage-policy-source.json'],
                                                   'declarations': {'POLICY-0.1-rules-and-precedence': {'decision_inputs': 'The '
                                                                                                                           'request '
                                                                                                                           'commits '
                                                                                                                           'the '
                                                                                                                           'policy '
                                                                                                                           'digest, '
                                                                                                                           'trust '
                                                                                                                           'roots, '
                                                                                                                           'mechanism '
                                                                                                                           'and '
                                                                                                                           'certificate '
                                                                                                                           'size '
                                                                                                                           'bound.',
                                                                                                        'defaults': 'A '
                                                                                                                    'mismatch '
                                                                                                                    'is '
                                                                                                                    'refused. '
                                                                                                                    'Evidence '
                                                                                                                    'absence '
                                                                                                                    'may '
                                                                                                                    'yield '
                                                                                                                    'an '
                                                                                                                    'UNKNOWN '
                                                                                                                    'certificate, '
                                                                                                                    'never '
                                                                                                                    'a '
                                                                                                                    'PASS.',
                                                                                                        'precedence': 'Validate '
                                                                                                                      'the '
                                                                                                                      'selected '
                                                                                                                      'policy '
                                                                                                                      'and '
                                                                                                                      'exact '
                                                                                                                      'request '
                                                                                                                      'digest '
                                                                                                                      'before '
                                                                                                                      'evaluating '
                                                                                                                      'evidence '
                                                                                                                      'bytes.',
                                                                                                        'scope': 'The '
                                                                                                                 'policy '
                                                                                                                 'selects '
                                                                                                                 'only '
                                                                                                                 'the '
                                                                                                                 'local '
                                                                                                                 'OBJECT-2.1 '
                                                                                                                 'lineage '
                                                                                                                 'checker '
                                                                                                                 'for '
                                                                                                                 'the '
                                                                                                                 'six '
                                                                                                                 'registered '
                                                                                                                 'subjects.'},
                                                                    'POLICY-0.2-authority-and-exceptions': {'activation': 'An '
                                                                                                                          'instance '
                                                                                                                          'check '
                                                                                                                          'binds '
                                                                                                                          'a '
                                                                                                                          'policy '
                                                                                                                          'file '
                                                                                                                          'and '
                                                                                                                          'the '
                                                                                                                          'exact '
                                                                                                                          'request '
                                                                                                                          'before '
                                                                                                                          'semantic '
                                                                                                                          'replay.',
                                                                                                            'authority': 'The '
                                                                                                                         'local '
                                                                                                                         'runtime '
                                                                                                                         'selects '
                                                                                                                         'an '
                                                                                                                         'exact '
                                                                                                                         'checker '
                                                                                                                         'and '
                                                                                                                         'a '
                                                                                                                         'bounded '
                                                                                                                         'local '
                                                                                                                         'trust-root '
                                                                                                                         'identifier; '
                                                                                                                         'this '
                                                                                                                         'asserts '
                                                                                                                         'no '
                                                                                                                         'external '
                                                                                                                         'signatory '
                                                                                                                         'authority.',
                                                                                                            'exceptions': 'There '
                                                                                                                          'is '
                                                                                                                          'no '
                                                                                                                          'alternate-policy '
                                                                                                                          'or '
                                                                                                                          'unbound-evidence '
                                                                                                                          'exception '
                                                                                                                          'in '
                                                                                                                          'this '
                                                                                                                          'route.',
                                                                                                            'revisions': 'A '
                                                                                                                         'different '
                                                                                                                         'selected '
                                                                                                                         'policy '
                                                                                                                         'changes '
                                                                                                                         'its '
                                                                                                                         'request '
                                                                                                                         'digest '
                                                                                                                         'binding '
                                                                                                                         'and '
                                                                                                                         'cannot '
                                                                                                                         'reuse '
                                                                                                                         'a '
                                                                                                                         'certificate '
                                                                                                                         'from '
                                                                                                                         'the '
                                                                                                                         'old '
                                                                                                                         'one.'},
                                                                    'POLICY-0.3-enforcement-and-decisions': {'bypass_handling': 'Policy '
                                                                                                                                'disagreement '
                                                                                                                                'or '
                                                                                                                                'a '
                                                                                                                                'different '
                                                                                                                                'selected '
                                                                                                                                'certificate '
                                                                                                                                'is '
                                                                                                                                'refused; '
                                                                                                                                'no '
                                                                                                                                'substitute '
                                                                                                                                'verdict '
                                                                                                                                'is '
                                                                                                                                'synthesized.',
                                                                                                             'decision_evidence': 'The '
                                                                                                                                  'canonical '
                                                                                                                                  'certificate '
                                                                                                                                  'records '
                                                                                                                                  'its '
                                                                                                                                  'request, '
                                                                                                                                  'policy, '
                                                                                                                                  'mechanism, '
                                                                                                                                  'retained '
                                                                                                                                  'evidence '
                                                                                                                                  'and '
                                                                                                                                  'result, '
                                                                                                                                  'then '
                                                                                                                                  'the '
                                                                                                                                  'rechecker '
                                                                                                                                  'rebuilds '
                                                                                                                                  'it.',
                                                                                                             'enforcement_points': 'The '
                                                                                                                                   'installed '
                                                                                                                                   'OBJECT-2.1 '
                                                                                                                                   'builder '
                                                                                                                                   'and '
                                                                                                                                   'rechecker '
                                                                                                                                   'validate '
                                                                                                                                   'policy '
                                                                                                                                   'selection '
                                                                                                                                   'and '
                                                                                                                                   'evidence '
                                                                                                                                   'bounds.',
                                                                                                             'unavailable_behavior': 'Absence '
                                                                                                                                     'of '
                                                                                                                                     'the '
                                                                                                                                     'evidence '
                                                                                                                                     'cannot '
                                                                                                                                     'produce '
                                                                                                                                     'a '
                                                                                                                                     'passing '
                                                                                                                                     'lineage '
                                                                                                                                     'result.'}},
                                                   'owned_paths': ['.vstd/instance-evidence/proposed-marker-lineage/vstd-domain-contracts-package-marker.policy.json',
                                                                   '.vstd/instance-evidence/proposed-marker-lineage/vstd-domains-package-marker.policy.json',
                                                                   '.vstd/instance-evidence/proposed-marker-lineage/vstd-runtime-package-marker.policy.json',
                                                                   '.vstd/instance-evidence/proposed-marker-lineage/vstd-schema-package-marker.policy.json',
                                                                   '.vstd/instance-evidence/proposed-marker-lineage/vstd-scitt-native-package-marker.policy.json',
                                                                   '.vstd/instance-evidence/proposed-marker-lineage/vstd-vgsat-package-marker.policy.json',
                                                                   'docs/verification/marker-lineage-policy-source.json'],
                                                   'primary_kind': 'POLICY'},
     'vstd-current-marker-lineage-request-inputs': {'claim_boundary': 'Bounded static lineage '
                                                                      'representation only. No '
                                                                      'unrelated implementation or '
                                                                      'package verdict.',
                                                    'classification': {'PROTOCOL': {'evidence_paths': ['docs/verification/marker-lineage-request-source.json'],
                                                                                    'reason': 'Canonical '
                                                                                              'lineage '
                                                                                              'request '
                                                                                              'messages '
                                                                                              'that '
                                                                                              'bind '
                                                                                              'the '
                                                                                              'precise '
                                                                                              'subject, '
                                                                                              'version '
                                                                                              'and '
                                                                                              'collection '
                                                                                              'for '
                                                                                              'six '
                                                                                              'first '
                                                                                              'retained '
                                                                                              'configurations.',
                                                                                    'status': 'APPLIES'}},
                                                    'classification_scope_paths': ['docs/verification/marker-lineage-request-source.json'],
                                                    'declarations': {'PROTOCOL-0.1-participants-and-states': {'participants': 'Local '
                                                                                                                              'request '
                                                                                                                              'producer, '
                                                                                                                              'certificate '
                                                                                                                              'mechanism, '
                                                                                                                              'and '
                                                                                                                              'native '
                                                                                                                              'package '
                                                                                                                              'replay '
                                                                                                                              'evaluator; '
                                                                                                                              'no '
                                                                                                                              'network '
                                                                                                                              'quorum.',
                                                                                                              'roles': 'The '
                                                                                                                       'producer '
                                                                                                                       'selects '
                                                                                                                       'scope, '
                                                                                                                       'the '
                                                                                                                       'mechanism '
                                                                                                                       'derives '
                                                                                                                       'the '
                                                                                                                       'receipt, '
                                                                                                                       'and '
                                                                                                                       'replay '
                                                                                                                       'compares '
                                                                                                                       'it '
                                                                                                                       'under '
                                                                                                                       'the '
                                                                                                                       'exact '
                                                                                                                       'request '
                                                                                                                       'and '
                                                                                                                       'policy.',
                                                                                                              'states': 'A '
                                                                                                                        'bounded '
                                                                                                                        'request '
                                                                                                                        'is '
                                                                                                                        'selected, '
                                                                                                                        'evidence '
                                                                                                                        'is '
                                                                                                                        'resolved '
                                                                                                                        'or '
                                                                                                                        'unavailable, '
                                                                                                                        'then '
                                                                                                                        'evaluation '
                                                                                                                        'refuses '
                                                                                                                        'or '
                                                                                                                        'returns '
                                                                                                                        'a '
                                                                                                                        'bounded '
                                                                                                                        'certificate.',
                                                                                                              'transitions': 'Only '
                                                                                                                             'an '
                                                                                                                             'exact '
                                                                                                                             'request '
                                                                                                                             'and '
                                                                                                                             'policy '
                                                                                                                             'select '
                                                                                                                             'replay; '
                                                                                                                             'the '
                                                                                                                             'verifier '
                                                                                                                             'rejects '
                                                                                                                             'unrecognized '
                                                                                                                             'semantic '
                                                                                                                             'versions.'},
                                                                     'PROTOCOL-0.2-ordering-and-replay': {'compatibility': 'The '
                                                                                                                           'checker '
                                                                                                                           'requires '
                                                                                                                           'the '
                                                                                                                           'registered '
                                                                                                                           'request '
                                                                                                                           'schema, '
                                                                                                                           'semantic '
                                                                                                                           'version, '
                                                                                                                           'objective '
                                                                                                                           'and '
                                                                                                                           'proposition '
                                                                                                                           'digest.',
                                                                                                          'message_authority': 'The '
                                                                                                                               'selected '
                                                                                                                               'package '
                                                                                                                               'entry '
                                                                                                                               'and '
                                                                                                                               'exact '
                                                                                                                               'request '
                                                                                                                               'bytes '
                                                                                                                               'identify '
                                                                                                                               'the '
                                                                                                                               'expected '
                                                                                                                               'subject '
                                                                                                                               'and '
                                                                                                                               'collection; '
                                                                                                                               'no '
                                                                                                                               'global '
                                                                                                                               'author '
                                                                                                                               'identity '
                                                                                                                               'claim.',
                                                                                                          'ordering': 'Selection '
                                                                                                                      'identities '
                                                                                                                      'are '
                                                                                                                      'keyed '
                                                                                                                      'by '
                                                                                                                      'subject '
                                                                                                                      'and '
                                                                                                                      'coordinate. '
                                                                                                                      'Reordering '
                                                                                                                      'independent '
                                                                                                                      'entries '
                                                                                                                      'is '
                                                                                                                      'not '
                                                                                                                      'a '
                                                                                                                      'different '
                                                                                                                      'transition.',
                                                                                                          'replay': 'Exact '
                                                                                                                    'historical '
                                                                                                                    'replay '
                                                                                                                    'is '
                                                                                                                    'deterministic '
                                                                                                                    'within '
                                                                                                                    'the '
                                                                                                                    'same '
                                                                                                                    'selection. '
                                                                                                                    'A '
                                                                                                                    'different '
                                                                                                                    'subject '
                                                                                                                    'or '
                                                                                                                    'collection '
                                                                                                                    'cannot '
                                                                                                                    'reuse '
                                                                                                                    'the '
                                                                                                                    'receipt.'},
                                                                     'PROTOCOL-0.3-failures-and-progress': {'failure_assumptions': 'This '
                                                                                                                                   'local '
                                                                                                                                   'route '
                                                                                                                                   'assumes '
                                                                                                                                   'bounded '
                                                                                                                                   'readable '
                                                                                                                                   'input '
                                                                                                                                   'and '
                                                                                                                                   'the '
                                                                                                                                   'selected '
                                                                                                                                   'checker; '
                                                                                                                                   'it '
                                                                                                                                   'supplies '
                                                                                                                                   'no '
                                                                                                                                   'network '
                                                                                                                                   'progress '
                                                                                                                                   'guarantee.',
                                                                                                            'liveness': 'For '
                                                                                                                        'supplied '
                                                                                                                        'bounded '
                                                                                                                        'inputs '
                                                                                                                        'the '
                                                                                                                        'checker '
                                                                                                                        'terminates '
                                                                                                                        'with '
                                                                                                                        'a '
                                                                                                                        'certificate '
                                                                                                                        'or '
                                                                                                                        'refusal; '
                                                                                                                        'no '
                                                                                                                        'global '
                                                                                                                        'completion '
                                                                                                                        'promise '
                                                                                                                        'is '
                                                                                                                        'made.',
                                                                                                            'recovery': 'Retry '
                                                                                                                        'only '
                                                                                                                        'with '
                                                                                                                        'the '
                                                                                                                        'exact '
                                                                                                                        'compatible '
                                                                                                                        'selection '
                                                                                                                        'after '
                                                                                                                        'restoring '
                                                                                                                        'valid '
                                                                                                                        'evidence, '
                                                                                                                        'or '
                                                                                                                        'generate '
                                                                                                                        'a '
                                                                                                                        'new '
                                                                                                                        'receipt '
                                                                                                                        'for '
                                                                                                                        'a '
                                                                                                                        'changed '
                                                                                                                        'selection.',
                                                                                                            'safety': 'Incompatible, '
                                                                                                                      'duplicate, '
                                                                                                                      'wrong-subject '
                                                                                                                      'and '
                                                                                                                      'wrong-collection '
                                                                                                                      'selections '
                                                                                                                      'are '
                                                                                                                      'refused; '
                                                                                                                      'missing '
                                                                                                                      'evidence '
                                                                                                                      'cannot '
                                                                                                                      'pass.'}},
                                                    'owned_paths': ['.vstd/instance-evidence/proposed-marker-lineage/vstd-domain-contracts-package-marker.request.json',
                                                                    '.vstd/instance-evidence/proposed-marker-lineage/vstd-domains-package-marker.request.json',
                                                                    '.vstd/instance-evidence/proposed-marker-lineage/vstd-runtime-package-marker.request.json',
                                                                    '.vstd/instance-evidence/proposed-marker-lineage/vstd-schema-package-marker.request.json',
                                                                    '.vstd/instance-evidence/proposed-marker-lineage/vstd-scitt-native-package-marker.request.json',
                                                                    '.vstd/instance-evidence/proposed-marker-lineage/vstd-vgsat-package-marker.request.json',
                                                                    'docs/verification/marker-lineage-request-source.json'],
                                                    'primary_kind': 'PROTOCOL'}}
    if result.keys() & lineage_reviews.keys():
        raise ValueError("PACKAGE_LINEAGE_SOURCE_REVIEW_DUPLICATED")
    result.update(lineage_reviews)
    retained = package_original_kind_catalog_retained.review_document()
    for object_id, row in list(result.items()):
        original = retained.get(object_id)
        if original is None:
            continue
        consequence_paths = row.get("owned_paths")
        owned_paths = original.get("expected_owned_paths")
        if (
            type(consequence_paths) is not list
            or not consequence_paths
            or any(type(path) is not str or not path for path in consequence_paths)
            or len(consequence_paths) != len(set(consequence_paths))
            or type(owned_paths) is not list
            or not owned_paths
            or any(type(path) is not str or not path for path in owned_paths)
            or len(owned_paths) != len(set(owned_paths))
            or original.get("expected_primary") != row.get("primary_kind")
        ):
            raise ValueError(
                "PACKAGE_SOURCE_RETAINED_OWNERSHIP_REVIEW_INVALID:" + object_id
            )
        if set(consequence_paths) == set(owned_paths):
            continue
        if not set(consequence_paths) < set(owned_paths):
            raise ValueError(
                "PACKAGE_SOURCE_RETAINED_OWNERSHIP_SCOPE_INVALID:" + object_id
            )
        composed = deepcopy(row)
        composed["classification_scope_paths"] = list(consequence_paths)
        composed["owned_paths"] = list(owned_paths)
        composed["ownership_review"] = {
            "profile": "verifier-package-original-kind-retained-partial",
            "owned_path_set_digest": original[
                "expected_owned_path_set_digest"
            ],
            "scope_reason": original["scope_reason"],
            "claim_boundary": original["claim_boundary"],
        }
        result[object_id] = composed
    return result


# Membership and the owned-source denominator are installed authority, not a
# manifest-supplied extension point. Object identifiers alone are deliberately
# insufficient: tests, forks, and unrelated repositories may legitimately use
# the same readable identifiers without becoming Verifier's reviewed package.
# The full documents are still loaded afresh into each assessment so their
# values and mechanism bytes participate in current-source recapture.
_INSTALLED_REVIEWS = _review_catalog()
_INSTALLED_REVIEW_IDS = frozenset(_INSTALLED_REVIEWS)


# Each tier names only the mechanism it checks; cumulative tiers repeat lower scope.
_TIER_SCOPE = {
    1: ("the installed review binding, exact owned-file denominator, and current "
        "source digests, with the admission ledger"),
    2: ("the discovered source interfaces, imports, and exports of the reviewed "
        "source, cumulative with the Tier 1 binding"),
    3: ("the complete installed classification review within its explicit semantic "
        "scope, the full owned-source denominator, specialization set after projecting "
        "exact compiler-owned whole-graph consequence roles, and live negative "
        "controls, cumulative with the Tier 2 interfaces"),
    4: ("the static Python import closure of the reviewed owned source: every "
        "import resolves to current census source owned by a reviewed package "
        "object, to the Python standard library, to a distribution declared or "
        "locked by a tracked pyproject.toml, requirements file or uv.lock, or is an "
        "ImportError-guarded "
        "optional import, or names the one registered package that its reviewed "
        "test writes after checking it is absent, from a generator at its "
        "reviewed digest, cumulative with the Tier 3 classification review"),
}


def _route_reason(kind: str, tier: int) -> str:
    """Return the tier's bounded source-only claim and its excluded claims."""
    return (
        f"The {kind} source-representation route establishes only {_TIER_SCOPE[tier]} "
        "for the selected package object. It does not establish typed composition, "
        "which the package graph gate checks separately, nor the Facets, Dynamics, or "
        f"Statics{' or Closure' if tier >= 4 else ''} behavior or the {kind} kind "
        "semantics. Behavioral applicability "
        "remains an independent necessary or conditional route."
    )


def _route(kind: str, tier: int) -> dict[str, Any]:
    slug, name = _TIERS[tier]
    covered = _admission_contract(kind)
    coordinate = f"{kind}-{tier}.{COORDINATE_NUMBER}"
    exact_claims = {
        1: (
            "The installed review's exact owned-file denominator, applicable kind, "
            "repository reason, declaration fields, and current source digests match "
            "this manifest object."
        ),
        2: (
            "Every discovered source interface, source import, and export belonging to "
            "the reviewed object is represented at current bytes, with no owned parser "
            "or dynamic-surface gap."
        ),
        3: (
            "The complete installed scoped kind/refutation review, full owned-source "
            "denominator, specialization set, consequence selection, and live "
            "omission/substitution controls agree for this exact source-owned object."
        ),
        4: (
            "Every static import in the object's owned Python source, read at its "
            "current census digest, resolves to census source owned by a reviewed "
            "package object, to the Python standard library, to a distribution "
            "declared or locked by a tracked pyproject.toml, requirements file or "
            "uv.lock, or sits in "
            "an ImportError-guarded optional block, cumulative with the Tier 3 "
            "review of this exact source-owned object."
        ),
    }
    reason = _route_reason(kind, tier)
    applicability = applicability_declaration(
        mode="NECESSARY",
        condition=(
            f"The admitted object is selected into the installed {kind} source-"
            f"representation profile evaluated at Tier {tier}."
        ),
        reason=reason,
    )
    declaration_digest = applicability_digest(applicability)
    identity = {
        "semantic_version": SEMANTIC_VERSION,
        "coordinate": coordinate,
        "object_kind": kind,
        "tier": tier,
        "covered_admission_obligations": covered,
        "exact_claim": exact_claims[tier],
        "applicability": applicability,
        "applicability_digest": declaration_digest,
    }
    return {
        "coordinate": coordinate,
        "obligation_id": coordinate + "-" + slug,
        "obligation_name": name,
        "object_kind": kind,
        "tier": tier,
        "reason": reason,
        "applicability": applicability,
        "applicability_digest": declaration_digest,
        "exact_claim": exact_claims[tier],
        "semantic_version": SEMANTIC_VERSION,
        "proposition_digest": value_digest(identity),
        "checking_mechanism": "verifier.runtime.package_source_contracts.SourceContractAssessment.evaluate",
        "scope": "exact_installed_source_representation_" + slug.replace("-", "_"),
        "adapter": ADAPTER,
        "covered_admission_obligations": covered,
    }


def catalog() -> list[dict[str, Any]]:
    """Return one readable cumulative source route per installed kind and tier."""
    kinds = sorted(namespace_registry())
    return [_route(kind, tier) for tier in sorted(_TIERS) for kind in kinds]


_CATALOG = {(row["object_kind"], row["tier"]): row for row in catalog()}


def is_route(route: Mapping[str, Any]) -> bool:
    return route.get("adapter") == ADAPTER and route == _CATALOG.get(
        (route.get("object_kind"), route.get("tier"))
    )


def source_route_for_obligation(obligation_id: Any) -> dict[str, Any] | None:
    """Return one immutable-copy view of an installed source adaptation route."""

    if type(obligation_id) is not str:
        return None
    selected = [
        route for route in _CATALOG.values()
        if route.get("obligation_id") == obligation_id
    ]
    return deepcopy(selected[0]) if len(selected) == 1 else None


def can_refute_native_runtime_variant(route: Mapping[str, Any]) -> bool:
    """Return whether source evidence may attempt this route's non-trigger.

    This is an eligibility predicate, not proof of a refutation.  Source-owned,
    generic representation, and necessary routes cannot produce conditional
    source authority.  Malformed applicability deliberately raises so callers
    can preserve their own fail-closed boundary.
    """

    if is_route(route) or route.get("scope") == (
        "generic_canonical_representation_and_address"
    ):
        return False
    return validate_applicability_binding(route)["mode"] == "CONDITIONAL"


def applies_to(item: NamespaceObject, declaration: Mapping[str, Any],
               route: Mapping[str, Any], kinds: KindRequirements) -> bool:
    """Added roles accumulate; legacy source routes belong to the primary kind."""
    if not is_route(route):
        return False
    review = _INSTALLED_REVIEWS.get(item.object_id)
    if review is None or review.get("primary_kind") != declaration.get("kind"):
        return False
    file_surfaces = {surface.removeprefix("file:")
                     for surface in declaration.get("surfaces", [])
                     if type(surface) is str and surface.startswith("file:")}
    if file_surfaces != set(review.get("owned_paths", [])):
        return False
    kind = route["object_kind"]
    if kind in _ADDED:
        expected = review.get("classification", {}).get(kind)
        selected = declaration.get("classification", {}).get(kind)
        return (kind in kinds.kinds(item.object_id)
                and type(expected) is dict and expected.get("status") == "APPLIES"
                and type(selected) is dict and selected.get("status") == "APPLIES")
    if kind == "OBJECT":
        if "OBJECT" in kinds.kinds(item.object_id):
            return True
        # This narrowly scoped source adaptation does not add an OBJECT
        # specialization. Bind the exact installed marker, its selected
        # physical source and the reviewed source route before dispatch.
        from verifier.runtime import namespace_admission
        if route not in [_CATALOG["OBJECT", depth] for depth in (1, 2, 3)]:
            return False
        owner = item.object_id
        path = namespace_admission._MARKER_REQUIRED_PATHS.get(owner)
        if (
            path is None
            or owner not in namespace_admission._MARKER_PROSPECTIVE_LINEAGE_CHECKS
            or declaration != kinds.declarations.get(owner)
            or file_surfaces != {path}
            or item.kind.value != declaration.get("kind")
            or declaration.get("specializations")
            or item.operands
        ):
            return False
        observed = next((row["sha256"] for row in kinds.census["files"]
                         if row["path"] == path), None)
        lineage_id = owner + "-retained-lineage"
        lineage = item.payload.get("lineage")
        return (
            observed is not None
            and observed == namespace_admission._MARKER_REQUIRED_SOURCE_PINS.get(path)
            and type(lineage) is dict and type(lineage.get("version")) is int
            and lineage == {"lineage_id": lineage_id, "version": 1,
                            "predecessor": None, "operand_digests": {}}
        )
    if item.kind.value == kind and declaration.get("kind") == kind:
        return True
    selected = declaration.get("classification", {}).get(kind)
    return (kind in kinds.kinds(item.object_id)
            and type(selected) is dict and selected.get("status") == "APPLIES")


def _is_open_cell(cell: Any) -> bool:
    """Return whether a manifest cell is still an unanswered, evidence-free question."""
    return (
        type(cell) is dict
        and cell.get("status") == "UNRESOLVED"
        and not cell.get("evidence")
    )


def _compiled_consequence_kinds(declaration: Mapping[str, Any]) -> set[str]:
    """Return exact whole-graph roles that the one-object review does not own."""

    object_id = declaration.get("object_id")
    decisions = declaration.get("classification")
    if type(object_id) is not str or type(decisions) is not dict:
        return set()
    return {
        kind
        for kind, decision in decisions.items()
        if type(kind) is str
        and namespace_consequences.is_compiled_role_decision(
            object_id, kind, decision
        )
    }


def _documented_obligation_retention_keys(
        root: Path, declarations: Mapping[str, Mapping[str, Any]], *,
        _reason_selection: Any = None,
        ) -> frozenset[tuple[str, str]]:
    """Select exact reasons.vstd answers that retain demand, not source roles.

    The compiled registry intentionally preserves the original open or denied
    cell.  Its separately bound root-reason answer is therefore the authority
    for this projection; guessing from the cell's prose would conflate
    ``objects.vstd`` with the sole authored ``reasons.vstd`` ledger.
    """

    if _reason_selection is None and not (root / "reasons.vstd").is_file():
        return frozenset()
    from verifier.runtime.tier_zero_reasoning import integration as reason_integration

    selection = (
        _reason_selection if _reason_selection is not None
        else reason_integration.select_root_reasons(root)
    )
    answers = reason_integration.documented_applicability_answers(
        selection, list(declarations.values())
    )
    return frozenset(
        (answer["object_id"], answer["object_kind"])
        for answer in answers
    )


def _is_unestablished(error: str) -> bool:
    """Return whether an error names missing evidence rather than a contradiction."""
    return error == _OWNED_GAPS_UNRESOLVED or error.startswith(
        (_UNADOPTED_ANSWER, _UNADOPTED_LABEL,
         _CLOSURE_UNRESOLVED_PREFIX)
    )


def _evidence_matches(value: Any, paths: set[str], files: Mapping[str, str]) -> bool:
    if type(value) is not list or len(value) != len(paths):
        return False
    selected: dict[str, str] = {}
    for row in value:
        if (type(row) is not dict or set(row) != {"path", "sha256"}
                or type(row["path"]) is not str or type(row["sha256"]) is not str
                or row["path"] in selected):
            return False
        selected[row["path"]] = row["sha256"]
    return set(selected) == paths and all(files.get(path) == digest
                                           for path, digest in selected.items())


_NEGATIVE_CONTROL_SCHEMA = "verifier-source-denominator-negative-control-1"


def _unique_strings(value: Any) -> tuple[str, ...] | None:
    """Return a nonempty, duplicate-free string sequence or fail closed."""
    if type(value) is not list or not value or any(
            type(item) is not str or not item for item in value):
        return None
    selected = tuple(value)
    return selected if len(selected) == len(set(selected)) else None


def _owned_path_denominator_matches(owned_paths: Any, declared_surfaces: Any,
                                    files: Mapping[str, str]) -> bool:
    """The one predicate used by admission and its owned-path negative probes."""
    expected = _unique_strings(owned_paths)
    selected = _unique_strings(declared_surfaces)
    if expected is None or selected is None or not isinstance(files, Mapping):
        return False
    file_paths = tuple(
        surface.removeprefix("file:") for surface in selected
        if surface.startswith("file:")
    )
    return (len(file_paths) == len(set(file_paths))
            and set(file_paths) == set(expected)
            and all(path in files for path in expected))


def _surface_index(discovered: Any) -> dict[str, frozenset[str]] | None:
    """Validate every discovered surface once and group the identifiers by owning path.

    The mapping holds every surface of the repository, and each route of each object
    asks for the surfaces of a few owned files. Validating and bucketing the whole
    denominator once keeps that question proportional to the owned files instead of
    to the repository. A malformed row refuses the whole denominator, as before.
    """
    if not isinstance(discovered, Mapping):
        return None
    by_path: dict[str, set[str]] = {}
    for identifier, row in discovered.items():
        if (type(identifier) is not str or not identifier
                or type(row) is not dict
                or row.get("surface_id") != identifier
                or type(row.get("path")) is not str
                or not row["path"]):
            return None
        by_path.setdefault(row["path"], set()).add(identifier)
    return {path: frozenset(identifiers) for path, identifiers in by_path.items()}


def _expected_declared_surfaces(discovered: Any, owned_paths: set[str],
                                *, index: Mapping[str, frozenset[str]] | None = None
                                ) -> set[str] | None:
    if (type(owned_paths) is not set or not owned_paths
            or any(type(path) is not str or not path for path in owned_paths)):
        return None
    if index is None:
        index = _surface_index(discovered)
        if index is None:
            return None
    expected: set[str] = set()
    for path in owned_paths:
        expected.update(index.get(path, ()))
    return expected or None


def _declared_surface_denominator_matches(declared_surfaces: Any,
                                          discovered: Any,
                                          owned_paths: set[str],
                                          *, index: Mapping[str, frozenset[str]] | None = None
                                          ) -> bool:
    """The one predicate used by interface coverage and its surface probes."""
    selected = _unique_strings(declared_surfaces)
    expected = _expected_declared_surfaces(discovered, owned_paths, index=index)
    return selected is not None and expected is not None and set(selected) == expected


def _control_evidence(control: str, predicate: str, baseline: bool,
                      denominator: Mapping[str, Any],
                      probes: list[tuple[str, Any, bool]]) -> dict[str, Any]:
    rows = [
        {
            "mutation": mutation,
            "candidate_digest": value_digest(candidate),
            "accepted": accepted,
            "status": "FAIL" if accepted else "PASS",
        }
        for mutation, candidate, accepted in probes
    ]
    status = "PASS" if baseline and all(row["status"] == "PASS" for row in rows) else "FAIL"
    return {
        "schema": _NEGATIVE_CONTROL_SCHEMA,
        "control": control,
        "predicate": predicate,
        "status": status,
        "baseline": {"accepted": baseline, "status": "PASS" if baseline else "FAIL"},
        "probes": rows,
        "denominator_digest": value_digest(dict(denominator)),
    }


def _owned_path_negative_control(owned_paths: Any, declared_surfaces: Any,
                                 files: Mapping[str, str]) -> dict[str, Any]:
    """Execute omission and substitution against the admission predicate itself."""
    baseline = _owned_path_denominator_matches(owned_paths, declared_surfaces, files)
    selected = list(_unique_strings(declared_surfaces) or ())
    expected = list(_unique_strings(owned_paths) or ())
    target = "file:" + expected[0] if expected else None
    if target not in selected:
        target = next((surface for surface in selected if surface.startswith("file:")), None)
    omitted = list(selected)
    if target in omitted:
        omitted.remove(target)
    duplicated = [*selected, target] if target is not None else ["file:invalid", "file:invalid"]
    substitute_path = "__vstd_negative_control_substitution__.py"
    while substitute_path in files or substitute_path in set(expected):
        substitute_path = "_" + substitute_path
    substituted = [
        "file:" + substitute_path if surface == target else surface
        for surface in selected
    ]
    substituted_files = dict(files)
    original_path = target.removeprefix("file:") if target is not None else None
    substituted_files[substitute_path] = files.get(original_path, "sha256:" + "0" * 64)
    cases = [
        ("OMITTED", {"surfaces": omitted},
         _owned_path_denominator_matches(owned_paths, omitted, files)),
        ("EMPTY", {"surfaces": []},
         _owned_path_denominator_matches(owned_paths, [], files)),
        ("MALFORMED", {"surfaces": [None]},
         _owned_path_denominator_matches(owned_paths, [None], files)),
        ("DUPLICATED", {"surfaces": duplicated},
         _owned_path_denominator_matches(owned_paths, duplicated, files)),
        ("DIGEST_PRESERVING_SUBSTITUTION", {
            "surfaces": substituted,
            "substituted_path": substitute_path,
            "substituted_sha256": substituted_files[substitute_path],
        }, _owned_path_denominator_matches(owned_paths, substituted, substituted_files)),
    ]
    return _control_evidence(
        "missing_owned_source_refused",
        "_owned_path_denominator_matches",
        baseline,
        {"owned_paths": owned_paths, "declared_surfaces": declared_surfaces},
        cases,
    )


def _declared_surface_negative_control(declared_surfaces: Any, discovered: Any,
                                       owned_paths: set[str],
                                       *, index: Mapping[str, frozenset[str]] | None = None
                                       ) -> dict[str, Any]:
    """Execute omission and metadata substitution against the interface predicate."""
    if index is None:
        index = _surface_index(discovered)
    baseline = _declared_surface_denominator_matches(
        declared_surfaces, discovered, owned_paths, index=index)
    selected = list(_unique_strings(declared_surfaces) or ())
    expected = _expected_declared_surfaces(discovered, owned_paths, index=index) or set()
    target = sorted(expected)[0] if expected else (selected[0] if selected else None)
    omitted = list(selected)
    if target in omitted:
        omitted.remove(target)
    duplicated = [*selected, target] if target is not None else ["invalid", "invalid"]
    substitute = "surface:__vstd_negative_control_substitution__"
    while substitute in expected or substitute in selected:
        substitute = "_" + substitute
    substituted = [substitute if surface == target else surface for surface in selected]
    cases = [
        ("OMITTED", {"surfaces": omitted},
         _declared_surface_denominator_matches(
             omitted, discovered, owned_paths, index=index)),
        ("EMPTY", {"surfaces": []},
         _declared_surface_denominator_matches(
             [], discovered, owned_paths, index=index)),
        ("MALFORMED", {"surfaces": [None]},
         _declared_surface_denominator_matches(
             [None], discovered, owned_paths, index=index)),
        ("DUPLICATED", {"surfaces": duplicated},
         _declared_surface_denominator_matches(
             duplicated, discovered, owned_paths, index=index)),
        ("DIGEST_PRESERVING_SUBSTITUTION", {
            "surfaces": substituted,
            "owned_paths": sorted(owned_paths),
        }, _declared_surface_denominator_matches(
             substituted, discovered, owned_paths, index=index)),
    ]
    return _control_evidence(
        "omitted_surface_refused",
        "_declared_surface_denominator_matches",
        baseline,
        {"owned_paths": sorted(owned_paths), "declared_surfaces": declared_surfaces,
         "expected_surfaces": sorted(expected)},
        cases,
    )


def _read_behavioral_variant(
    route: Mapping[str, Any],
) -> tuple[bool, dict[str, Any] | None]:
    from verifier.runtime import added_kind_behavioral_routes

    if not added_kind_behavioral_routes.is_route(route):
        return False, None
    selected = [
        row for row in added_kind_behavioral_routes.catalog()
        if row.get("obligation_id") == route.get("obligation_id")
    ]
    if len(selected) != 1:
        return True, None
    expected = dict(selected[0])
    expected["applicability_digest"] = applicability_digest(expected["applicability"])
    return True, expected


class _BehavioralVariantBinding:
    """Bind the selected rows for one independently recaptured replay."""

    def __init__(self) -> None:
        self._rows = {}

    def select(self, route: Mapping[str, Any]) -> tuple[bool, dict[str, Any] | None]:
        if type(route) is not dict:
            return _read_behavioral_variant(route)
        identity = id(route)
        held = self._rows.get(identity)
        if held is None:
            selected = _read_behavioral_variant(route)
            self._rows[identity] = (route, deepcopy(route), canonical_bytes(route), selected)
            return selected
        if route != held[1] or canonical_bytes(route) != held[2]:
            raise ValueError("PACKAGE_BEHAVIORAL_VARIANT_CHANGED_DURING_REPLAY")
        return held[3]

    def recapture(self) -> None:
        for route, opening, opening_wire, selected in self._rows.values():
            if route != opening or canonical_bytes(route) != opening_wire:
                raise ValueError("PACKAGE_BEHAVIORAL_VARIANT_CHANGED_DURING_REPLAY")
            fresh = _read_behavioral_variant(route)
            if fresh != selected or canonical_bytes(fresh) != canonical_bytes(selected):
                raise ValueError("PACKAGE_BEHAVIORAL_VARIANT_CHANGED_DURING_REPLAY")


class SourceContractAssessment:
    """One immutable source/discovery snapshot shared by all adapted routes."""

    def __init__(self, root: Path, objects: tuple[NamespaceObject, ...],
                 kinds: KindRequirements,
                 _behavioral_variants: _BehavioralVariantBinding | None = None,
                 *, _reason_selection: Any = None) -> None:
        self._behavioral_variants = _behavioral_variants
        self._reason_selection = _reason_selection
        self.root = root.resolve(strict=True)
        self.objects = {item.object_id: item for item in objects}
        self.collection_digest = composition_digest(objects)
        self.kinds = kinds
        self.declarations = kinds.declarations
        self.documented_obligation_retention_keys = (
            _documented_obligation_retention_keys(
                self.root, self.declarations, _reason_selection=_reason_selection,
            )
        )
        self._authored_required_routes: dict[tuple[str, str], str] | None = None
        self._authored_route_reason_authority: dict[str, str] = {}
        self.reviews = _review_catalog()
        self.files = {row["path"]: row["sha256"] for row in kinds.census["files"]}
        observed = kinds.observed
        self.discovered = {row["surface_id"]: row for row in observed["surfaces"]}
        self._surface_paths = _surface_index(self.discovered)
        self.all_declared_surfaces: set[str] = set()
        for row in self.declarations.values():
            selected = _unique_strings(row.get("surfaces")) if type(row) is dict else None
            if selected is not None:
                self.all_declared_surfaces.update(selected)
        self.gaps_by_path: dict[str, list[dict[str, Any]]] = {}
        for gap in observed["gaps"]:
            self.gaps_by_path.setdefault(gap["path"], []).append(gap)
        self.imports_by_path: dict[str, list[dict[str, Any]]] = {}
        for row in observed["source_import_bindings"]:
            path = self.discovered[row["surface_id"]]["path"]
            self.imports_by_path.setdefault(path, []).append(row)
        self.exports_by_path: dict[str, list[dict[str, Any]]] = {}
        for row in observed["export_bindings"]:
            path = self.discovered[row["surface_id"]]["path"]
            self.exports_by_path.setdefault(path, []).append(row)
        self._cache: dict[tuple[str, str, int], dict[str, Any]] = {}
        self._digest_cache: dict[tuple[str, str, int], str] = {}
        self._base_cache: dict[tuple[str, str], tuple[Any, Any, set[str], tuple[str, ...]]] = {}
        self._interfaces_cache: dict[tuple[str, str], tuple[dict[str, int], tuple[str, ...]]] = {}
        self._statics_cache: dict[tuple[str, str], tuple[dict[str, Any], tuple[str, ...]]] = {}
        self._classified_by_kind_cache: dict[str, dict[str, dict[str, Any]]] = {}
        self._refutation_cache: dict[tuple[str, str, str, str | None], dict[str, Any] | None] = {}
        self._closure_owned: frozenset[str] | None = None
        # One closure memo for this fixed census: its path layout and each owned
        # file's parse per exact digest (bytes are still checked on every call).
        self._closure_memo: dict[str, Any] = {}
        # Native route declarations are installed-process state for the life of
        # this immutable source snapshot.  Build their validated index lazily:
        # source-only routes never need it, while package replay may ask the
        # same question thousands of times across object instances.
        self._core_runtime_route_cells: dict[
            tuple[str, int, str], list[tuple[dict[str, Any], dict[str, Any]]]
        ] | None = None
        self._core_runtime_route_declarations: dict[
            tuple[str, int, str], dict[str, Any]
        ] | None = None
        self._core_runtime_public_routes: dict[
            tuple[str, int, str], list[dict[str, Any]]
        ] | None = None

    def _installed_core_runtime_routes(self) -> tuple[
        dict[tuple[str, int, str], list[tuple[dict[str, Any], dict[str, Any]]]],
        dict[tuple[str, int, str], dict[str, Any]],
    ]:
        """Return one assessment-local, fully validated core route index."""

        if (
            self._core_runtime_route_cells is None
            or self._core_runtime_route_declarations is None
        ):
            from verifier.runtime import core_tier_progression

            inventory = core_tier_progression.installed_core_route_inventory()
            declarations = core_tier_progression.installed_core_route_declarations()
            cells: dict[
                tuple[str, int, str],
                list[tuple[dict[str, Any], dict[str, Any]]],
            ] = {}
            for cell in inventory["family_cells"]:
                for route in cell["registered_route_memberships"]:
                    key = cell["object_kind"], cell["tier"], route["coordinate"]
                    cells.setdefault(key, []).append((cell, route))
            # Cache the readable facade beside the production-shape index.
            # This is validation authority only; the enclosing preflight cell
            # remains the source of selected kind/tier.
            from verifier.runtime import manifest_gate

            public: dict[
                tuple[str, int, str], list[dict[str, Any]]
            ] = {}
            for route in manifest_gate.obligation_catalog():
                key = (
                    route.get("object_kind"),
                    route.get("tier"),
                    route.get("coordinate"),
                )
                if key in cells:
                    public.setdefault(key, []).append(route)
            # Treat the three related views as one immutable snapshot.  A
            # facade-build exception must not leave the production cells and
            # declarations installed without their whole-row validation view;
            # the next call must be able to rebuild all three from scratch.
            if any(len(public.get(key, [])) != 1 for key in cells):
                raise ValueError("INSTALLED_CORE_RUNTIME_FACADE_DIFFERS")
            self._core_runtime_route_cells = cells
            self._core_runtime_route_declarations = declarations
            self._core_runtime_public_routes = public
        return (
            self._core_runtime_route_cells,
            self._core_runtime_route_declarations,
        )

    def _base(self, item: NamespaceObject) -> tuple[dict[str, Any], dict[str, Any], set[str], list[str]]:
        declaration = self.declarations[item.object_id]
        review = self.reviews.get(item.object_id)
        errors: list[str] = []
        if type(review) is not dict:
            return declaration, {}, set(), ["installed object review is absent"]
        owned_paths = review.get("owned_paths")
        selected_paths = _unique_strings(owned_paths)
        paths = set(selected_paths or ())
        scope_values = review.get("classification_scope_paths", owned_paths)
        selected_scope = _unique_strings(scope_values)
        scope_paths = set(selected_scope or ())
        declared_kind = declaration.get("kind")
        expected_base = (ancestors(self.kinds.registry, declared_kind)[-1]
                         if type(declared_kind) is str and declared_kind in self.kinds.registry
                         else None)
        if review.get("primary_kind") != declared_kind or item.kind.value != expected_base:
            errors.append("reviewed primary kind differs")
        if not _owned_path_denominator_matches(
                owned_paths, declaration.get("surfaces"), self.files):
            errors.append("reviewed owned-file denominator differs")
        if not scope_paths or not scope_paths <= paths:
            errors.append("reviewed classification scope differs")
        if paths and any(path not in self.files for path in paths):
            errors.append("reviewed source is absent from the current census")
        return declaration, review, paths, errors

    def _authored_required_route_basis(
            self, item: NamespaceObject, kind: str, coordinate: str,
    ) -> dict[str, Any] | None:
        """Identify one exact authored check without adopting its whole role."""
        if self._authored_required_routes is None:
            self._authored_required_routes = {}
            if self._reason_selection is not None or (self.root / "reasons.vstd").is_file():
                from verifier.runtime.tier_zero_reasoning import integration

                selected = (
                    self._reason_selection if self._reason_selection is not None
                    else integration.select_root_reasons(self.root)
                )
                self._authored_required_routes = {
                    (row["object_id"], row["coordinate"]): row["reason_id"]
                    for row in selected.obligation_decisions
                    if row["decision"] == "REQUIRED"
                }
                self._authored_route_reason_authority = {
                    "ledger_digest": selected.authority["sha256"],
                    "reason_ir_digest": selected.ir_digest,
                }
        reason_id = self._authored_required_routes.get((item.object_id, coordinate))
        if reason_id is None:
            return None
        return {
            "kind": kind,
            "declared": False,
            "necessity": "CONDITIONAL_UNRESOLVED",
            "reasons": ["The sole root reasons ledger requires this exact conditional route."],
            "source_census_digest": self.kinds.report["source_census_digest"],
            "authored_route": {
                "coordinate": coordinate, "reason_id": reason_id,
                **self._authored_route_reason_authority,
            },
        }

    def _base_cached(
        self, item: NamespaceObject,
    ) -> tuple[dict[str, Any], dict[str, Any], set[str], list[str]]:
        key = (item.object_id, item.digest)
        cached = self._base_cache.get(key)
        if cached is None:
            declaration, review, paths, errors = self._base(item)
            cached = (declaration, review, paths, tuple(errors))
            self._base_cache[key] = cached
        declaration, review, paths, base_errors = cached
        return declaration, review, paths, list(base_errors)

    def _reviewed_conditional_kind_refutation(
        self,
        item: NamespaceObject,
        kind: str,
        coordinate: str | None = None,
    ) -> dict[str, Any] | None:
        """Bind one selected route's non-trigger without erasing its denominator.

        Namespace discovery deliberately retains source hints after a clean
        ``DOES_NOT_APPLY`` because static discovery cannot establish universal
        semantic absence.  A package route asks a narrower question: whether
        this exact source representation is the conditional retained-domain
        subject.  The installed review may answer that question only when its
        negative cell, current evidence, source ownership, and conditional
        requirement basis all agree exactly.
        """
        cache_key = (item.object_id, item.digest, kind, coordinate)
        cacheable = item.object_id in self.declarations
        if cacheable and cache_key in self._refutation_cache:
            cached = self._refutation_cache[cache_key]
            return None if cached is None else dict(cached)

        result = self._compute_reviewed_conditional_kind_refutation(item, kind, coordinate)
        if cacheable:
            self._refutation_cache[cache_key] = None if result is None else dict(result)
        return result

    def _compute_reviewed_conditional_kind_refutation(
        self,
        item: NamespaceObject,
        kind: str,
        coordinate: str | None = None,
    ) -> dict[str, Any] | None:
        declaration, review, paths, errors = self._base_cached(item)
        if errors:
            return None
        reason_only = kind not in self.kinds.kinds(item.object_id)
        if reason_only:
            if coordinate is None:
                return None
            basis = self._authored_required_route_basis(item, kind, coordinate)
        else:
            try:
                basis = self.kinds.basis(item.object_id, kind)
            except (KeyError, TypeError, ValueError, AttributeError):
                return None
        by_kind = self._classified_by_kind_cache.get(item.object_id)
        if by_kind is None:
            classified = getattr(self.kinds, "objects", {}).get(item.object_id, {})
            assessment_rows = classified.get("classification", [])
            by_kind = {
                row["kind"]: row for row in assessment_rows
                if type(row) is dict and type(row.get("kind")) is str
            }
            self._classified_by_kind_cache[item.object_id] = by_kind
        assessed = by_kind.get(kind)
        basis_reasons = basis.get("reasons") if type(basis) is dict else None
        actual = declaration.get("classification", {}).get(kind)
        retention_only = bool(
            type(assessed) is dict
            and assessed.get("detail_profile")
                == "DOCUMENTED_APPLIES_RETENTION"
            and assessed.get("reason_decision") == "APPLIES"
            and assessed.get("reason_status") == "DOCUMENTED"
            and assessed.get("semantic_classification_status")
                == "NOT_ESTABLISHED"
            and assessed.get("declared") is False
            and assessed.get("source_declared") is False
            and type(basis_reasons) is list
            and basis_reasons
            and all(
                type(reason) is str
                and reason.startswith((
                    "reasons.vstd: APPLIES;",
                    "Unrefuted source hint at ",
                    "Repository selected ",
                ))
                for reason in basis_reasons
            )
        )
        nonstructural_retention = bool(
            type(assessed) is dict
            and assessed.get("decision") == "APPLIES"
            and assessed.get("support_status") == "PASS"
            and assessed.get("source_declared") is False
            and assessed.get("non_applicability") == "NOT_ESTABLISHED"
            and assessed.get("semantic_classification_status")
                == "NOT_ESTABLISHED"
            and namespace_consequences.is_nonstructural_role_decision(
                item.object_id, kind, actual,
            )
        )
        if (
            type(basis) is not dict
            or basis.get("kind") != kind
            or (
                basis.get("necessity") != "CONDITIONAL_UNRESOLVED"
                and not retention_only
                and not nonstructural_retention
            )
            or declaration.get("kind") == kind
            or (
                kind in declaration.get("specializations", [])
                and not nonstructural_retention
            )
        ):
            return None
        documented_refutation = False
        if type(assessed) is dict:
            documented_refutation = bool(
                assessed.get("decision") == "DOES_NOT_APPLY"
                and assessed.get("support_status") == "PASS"
                and assessed.get("non_applicability") == "DOCUMENTED"
                and assessed.get("refutation_status") == "DOCUMENTED"
                and assessed.get("refutation_code")
                    == "DOCUMENTED_BOUNDED_ABSENCE"
                and type(assessed.get("refutation_receipt_digest")) is str
                and assessed["refutation_receipt_digest"].startswith("sha256:")
                and assessed.get("semantic_classification_status")
                    == "NOT_ESTABLISHED"
            )
        if reason_only and not documented_refutation:
            return None
        if not (documented_refutation or retention_only or nonstructural_retention):
            return None
        allowed_statuses = (
            {"APPLIES"}
            if nonstructural_retention else
            {"DOES_NOT_APPLY"}
            if documented_refutation else
            {"UNRESOLVED", "DOES_NOT_APPLY"}
        )
        if (
            type(actual) is not dict
            or actual.get("status") not in allowed_statuses
            or type(actual.get("reason")) is not str
            or not actual["reason"].strip()
        ):
            return None
        evidence = actual.get("evidence")
        expected_paths = {
            row.get("path") for row in evidence
        } if type(evidence) is list else set()
        selected_scope = _unique_strings(
            review.get("classification_scope_paths", review.get("owned_paths"))
        )
        classification_scope = set(selected_scope or ())
        if not classification_scope or not classification_scope <= paths:
            return None
        if documented_refutation and (
            not expected_paths
            or not expected_paths <= classification_scope
            or not _evidence_matches(evidence, expected_paths, self.files)
        ):
            return None
        decision = {
            "object_id": item.object_id,
            "object_digest": item.digest,
            "kind": kind,
            "status": actual["status"],
            "reason": actual["reason"],
            "evidence": evidence,
            "requirement_basis": basis,
            "classification_assessment": assessed,
            "decision_type": (
                "DOCUMENTED_DOES_NOT_APPLY"
                if documented_refutation
                else "NONSTRUCTURAL_ROLE_RETENTION"
                if nonstructural_retention
                else "DOCUMENTED_APPLIES_RETENTION"
            ),
            "source_census_digest": self.kinds.report["source_census_digest"],
        }
        return {
            **decision,
            "decision_digest": value_digest(decision),
        }

    def _kind_facets(self, declaration: Mapping[str, Any], review: Mapping[str, Any],
                     paths: set[str], kind: str, errors: list[str]) -> list[str]:
        covered: list[str] = []
        if kind not in _ADDED:
            if kind != "OBJECT" and declaration.get("kind") != kind:
                selected = declaration.get("classification", {}).get(kind)
                selected_paths = {
                    row.get("path") for row in selected.get("evidence", [])
                } if type(selected) is dict else set()
                if (type(selected) is not dict
                        or selected.get("status") != "APPLIES"
                        or type(selected.get("reason")) is not str
                        or not selected["reason"].strip()
                        or not selected_paths
                        or not selected_paths <= paths
                        or not _evidence_matches(
                            selected.get("evidence"), selected_paths, self.files
                        )):
                    errors.append(
                        "legacy cross-root source classification is not current and owned"
                    )
            # Legacy namespace contracts intentionally have no native 0.x
            # obligations.  Their source routes instead cover the explicit,
            # adapter-owned SOURCE-0.1 proposition; this is source admission,
            # never repository-wide Tier 0 credit.
            covered.extend(_validate_admission_ledger(_admission_contract(kind)))
            return covered
        expected = review.get("classification", {}).get(kind)
        actual = declaration.get("classification", {}).get(kind)
        if type(expected) is not dict or expected.get("status") != "APPLIES":
            errors.append("installed review does not make this added kind applicable")
            return covered
        expected_paths = set(expected.get("evidence_paths", []))
        expected_reason = namespace_consequences.compiled_classification_reason(
            expected.get("status"), expected.get("reason")
        )
        if (type(actual) is not dict or actual.get("status") != "APPLIES"
                or actual.get("reason") != expected_reason
                or not _evidence_matches(actual.get("evidence"), expected_paths, self.files)):
            errors.append("selected applicability decision differs from the installed review")
        if not expected_paths or not expected_paths <= paths:
            errors.append("kind evidence is outside the reviewed source owner")
        declarations = review.get("declarations", {})
        obligations = declaration.get("obligations", {})
        contract = namespace_registry()[kind]
        for obligation in contract.obligations:
            covered.append(obligation.id)
            expected_declaration = declarations.get(obligation.id)
            selected = obligations.get(obligation.id)
            if (type(expected_declaration) is not dict or type(selected) is not dict
                    or selected.get("declaration") != expected_declaration
                    or type(selected.get("reason")) is not str
                    or not selected["reason"].strip()
                    or not _evidence_matches(selected.get("evidence"), expected_paths, self.files)):
                errors.append("reviewed obligation differs: " + obligation.id)
        return covered

    def _reviewed_owned_paths(self) -> frozenset[str]:
        """Return every path owned by an installed object review, computed once."""
        if self._closure_owned is None:
            self._closure_owned = frozenset(
                path
                for review in self.reviews.values() if type(review) is dict
                for path in (_unique_strings(review.get("owned_paths")) or ())
            )
        return self._closure_owned

    def _interfaces(self, declaration: Mapping[str, Any], paths: set[str],
                    errors: list[str]) -> dict[str, int]:
        expected = _expected_declared_surfaces(
            self.discovered, paths, index=self._surface_paths) or set()
        selected_values = _unique_strings(declaration.get("surfaces"))
        selected = set(selected_values or ())
        if not _declared_surface_denominator_matches(
                declaration.get("surfaces"), self.discovered, paths,
                index=self._surface_paths):
            errors.append("discovered source-interface denominator differs")
        owned_gaps = [gap for path in paths for gap in self.gaps_by_path.get(path, [])]
        if owned_gaps:
            errors.append(_OWNED_GAPS_UNRESOLVED)
        imports = [row for path in paths for row in self.imports_by_path.get(path, [])]
        exports = [row for path in paths for row in self.exports_by_path.get(path, [])]
        for row in imports + exports:
            target = self.discovered.get(row["target_surface_id"])
            if (row["surface_id"] not in selected
                    or row["target_surface_id"] not in self.all_declared_surfaces
                    or target is None
                    or row["target_source_digest"] != self.files.get(target["path"])):
                errors.append("source import/export binding differs")
                break
        return {"surface_count": len(expected), "import_count": len(imports),
                "export_count": len(exports), "owned_gap_count": len(owned_gaps)}

    def _statics(self, declaration: Mapping[str, Any], review: Mapping[str, Any],
                 paths: set[str], kind: str, errors: list[str]) -> dict[str, Any]:
        decisions = declaration.get("classification", {})
        expected_decisions = review.get("classification", {})
        compiled_consequence_kinds = _compiled_consequence_kinds(declaration)
        object_id = declaration.get("object_id")
        documented_retention_kinds = {
            retained_kind
            for retained_object, retained_kind in
            self.documented_obligation_retention_keys
            if retained_object == object_id
        }
        nonlocal_role_kinds = (
            compiled_consequence_kinds | documented_retention_kinds
        )
        scope_values = review.get(
            "classification_scope_paths", review.get("owned_paths")
        )
        selected_scope = _unique_strings(scope_values)
        classification_scope = set(selected_scope or ())
        if not classification_scope or not classification_scope <= paths:
            errors.append("reviewed classification scope differs")
        for reviewed_kind, expected in expected_decisions.items():
            if reviewed_kind in nonlocal_role_kinds:
                continue
            actual = decisions.get(reviewed_kind)
            expected_paths = set(expected.get("evidence_paths", []))
            expected_reason = namespace_consequences.compiled_classification_reason(
                expected.get("status"), expected.get("reason")
            )
            if not expected_paths <= classification_scope:
                errors.append(
                    "classification evidence is outside the reviewed semantic scope: "
                    + reviewed_kind
                )
            if _is_open_cell(actual) and (
                    expected.get("status") != "UNRESOLVED"
                    or actual.get("reason") != expected_reason):
                # Either the review answered a question the manifest still holds open,
                # or both sides are unanswered and only the review words it afresh.
                errors.append(_UNADOPTED_ANSWER + reviewed_kind)
            elif (type(actual) is not dict or actual.get("status") != expected.get("status")
                    or actual.get("reason") != expected_reason
                    or not _evidence_matches(actual.get("evidence"), expected_paths, self.files)):
                errors.append("complete installed classification review differs: " + reviewed_kind)
        expected_specializations = sorted(
            name for name, row in expected_decisions.items()
            if row.get("status") == "APPLIES"
            and name != declaration.get("kind")
            and name not in nonlocal_role_kinds
        )
        selected_specializations = declaration.get("specializations")
        if (type(selected_specializations) is not list
                or any(type(name) is not str for name in selected_specializations)
                or len(selected_specializations) != len(set(selected_specializations))):
            errors.append("reviewed specialization set differs")
        else:
            # A label the review does not support is only unadopted while its own cell
            # is still open; a missing reviewed label or a label whose cell answers
            # otherwise is a contradiction.
            selected_local_specializations = (
                set(selected_specializations) - nonlocal_role_kinds
            )
            extra = sorted(
                selected_local_specializations - set(expected_specializations)
            )
            unadopted = [name for name in extra if _is_open_cell(decisions.get(name))]
            missing = set(expected_specializations) - selected_local_specializations
            if missing or len(unadopted) != len(extra):
                errors.append("reviewed specialization set differs")
            errors.extend(_UNADOPTED_LABEL + name for name in unadopted)

        # Execute mutations through the same predicates used by _base and
        # _interfaces. Typed evidence records both the accepted baseline and
        # every refused candidate; a missing or malformed denominator therefore
        # fails the control instead of making a tautological boolean true.
        controls = {
            "missing_owned_source_refused": _owned_path_negative_control(
                review.get("owned_paths"), declaration.get("surfaces"), self.files),
            "omitted_surface_refused": _declared_surface_negative_control(
                declaration.get("surfaces"), self.discovered, paths,
                index=self._surface_paths),
        }
        if any(row["status"] != "PASS" for row in controls.values()):
            errors.append("source-contract negative control unavailable")
        return {
            "negative_controls": controls,
            "reviewed_kind_count": len(expected_decisions),
            "reviewed_path_count": len(paths),
            "classification_scope_path_count": len(classification_scope),
            "compiled_consequence_roles": sorted(compiled_consequence_kinds),
            "documented_obligation_retention_roles": sorted(
                documented_retention_kinds
            ),
        }

    def _evaluate_cached(
        self, item: NamespaceObject, route: Mapping[str, Any],
    ) -> tuple[dict[str, Any], str]:
        if not is_route(route):
            raise ValueError("PACKAGE_SOURCE_CONTRACT_ROUTE_DIFFERS")
        key = item.object_id, route["object_kind"], route["tier"]
        cached = self._cache.get(key)
        if cached is not None:
            digest = self._digest_cache.get(key)
            if digest is None:
                digest = value_digest(cached)
                self._digest_cache[key] = digest
            return cached, digest
        declaration, review, paths, errors = self._base_cached(item)
        covered = self._kind_facets(declaration, review, paths, route["object_kind"], errors)
        route_covered = _validate_admission_ledger(
            route["covered_admission_obligations"]
        )
        # JSON Schema owns row shape. Runtime owns the semantic equality to the
        # installed catalog: an extra otherwise-complete row is still refused.
        if covered != route_covered:
            errors.append("source-route admission denominator differs")
        observations: dict[str, Any] = {
            "owned_path_count": len(paths),
            "source_census_digest": self.kinds.report["source_census_digest"],
        }
        object_key = (item.object_id, item.digest)
        if route["tier"] >= 2:
            cached_iface = self._interfaces_cache.get(object_key)
            if cached_iface is None:
                iface_errors: list[str] = []
                iface_obs = self._interfaces(declaration, paths, iface_errors)
                cached_iface = (iface_obs, tuple(iface_errors))
                self._interfaces_cache[object_key] = cached_iface
            observations.update(cached_iface[0])
            errors.extend(cached_iface[1])
        if route["tier"] >= 3:
            cached_statics = self._statics_cache.get(object_key)
            if cached_statics is None:
                statics_errors: list[str] = []
                statics_obs = self._statics(
                    declaration, review, paths, route["object_kind"], statics_errors,
                )
                cached_statics = (statics_obs, tuple(statics_errors))
                self._statics_cache[object_key] = cached_statics
            observations.update(deepcopy(cached_statics[0]))
            errors.extend(cached_statics[1])
        if route["tier"] >= 4:
            observations.update(_import_closure(
                self.root, paths, self.files, self._reviewed_owned_paths(), errors,
                self._closure_memo))
        # An unresolved discovery gap means the census cannot enumerate what
        # dynamic construction might expose: the claim is unestablished, not
        # refuted. It stays UNKNOWN unless a different error actually refutes
        # the route, so it never hides a real refutation and never stops the
        # higher package gates the way a contradicted lower gate does.
        refuted = any(not _is_unestablished(error) for error in errors)
        result = {
            "status": "FAIL" if refuted else "UNKNOWN" if errors else "PASS",
            "evidence_origin": "INSTALLED_SOURCE_REVIEW_AND_FRESH_DISCOVERY",
            "object_id": item.object_id,
            "object_digest": item.digest,
            "collection_digest": self.collection_digest,
            "reason": "; ".join(errors) if errors else route["exact_claim"],
            "applicability_established": not errors,
            "applicability_reason": (
                "The exact installed review classifies this object/kind variant as a "
                "source-owned package representation and binds its complete current "
                "owned-source denominator."
            ),
            "adapter": ADAPTER,
            "coordinate": route["coordinate"],
            "covered_admission_obligations": deepcopy(
                route["covered_admission_obligations"]
            ),
            "review_digest": value_digest(review) if review else None,
            "observations": observations,
            "claim_boundary": (
                "Exact Verifier source-representation conformance at the selected tier, "
                "bounded to the installed review and current source. It does not establish "
                "typed composition (checked separately at the package graph gate), Facets, "
                "Dynamics, or Statics behavioral conformance, kind semantics, a retained "
                "runtime-domain instance, physical or financial effect, external "
                "authority, release, or deployment."
            ),
        }
        result["result_digest"] = value_digest(result)
        digest = value_digest(result)
        self._cache[key] = result
        self._digest_cache[key] = digest
        return result, digest

    def evaluate(self, item: NamespaceObject, route: Mapping[str, Any]) -> dict[str, Any]:
        result, _ = self._evaluate_cached(item, route)
        return deepcopy(result)

    def refute_native_runtime_variant(
        self,
        item: NamespaceObject,
        route: Mapping[str, Any],
        *,
        object_kind: str | None = None,
        tier: int | None = None,
    ) -> dict[str, Any] | None:
        """Prove a non-source variant condition false only after adaptation PASS.

        Native retained records and implementation-specific execution routes
        have different triggers.  The former requires a runtime-domain subject;
        the latter requires ownership of one exact installed implementation.
        Both refutations remain explicit, digest-bound applicability evidence.
        """
        # A source adaptation may refute only a route whose installed
        # declaration actually admits a conditional variant.  Valid-looking
        # caller prose and a self-consistent digest do not create that
        # authority, and a NECESSARY route can never be converted into a
        # non-trigger here.
        try:
            if is_route(route) or route.get("scope") == (
                "generic_canonical_representation_and_address"
            ):
                return None
            route_applicability = validate_applicability_binding(route)
            if route_applicability["mode"] != "CONDITIONAL":
                return None
        except (TypeError, ValueError):
            return None

        # Core preflight deliberately keeps family identity on the enclosing
        # cell, while the public catalog repeats it on each readable route.
        # Accept either representation only after binding the selected cell to
        # the exact installed route.  An embedded kind/tier may confirm that
        # binding, but it may never override it.
        selected_kind = (
            object_kind if type(object_kind) is str else route.get("object_kind")
        )
        selected_tier = tier if type(tier) is int else route.get("tier")
        if type(selected_kind) is not str or type(selected_tier) is not int:
            return None
        if (
            ("object_kind" in route and route.get("object_kind") != selected_kind)
            or ("tier" in route and route.get("tier") != selected_tier)
        ):
            return None

        from verifier.runtime import (
            package_execution,
            token_asset_execution,
        )
        if token_asset_execution.disallows_source_nontrigger(item, route):
            return None
        execution = None
        try:
            execution = package_execution.route_mechanism(dict(route))
        except ValueError:
            return None
        added, expected = False, None
        if execution is None:
            select_variant = (_read_behavioral_variant if self._behavioral_variants is None
                              else self._behavioral_variants.select)
            added, expected = select_variant(route)
        if added:
            if expected is None or dict(route) != expected:
                return None
        elif execution is None:
            core_routes, core_declarations = self._installed_core_runtime_routes()
            key = selected_kind, selected_tier, route.get("coordinate")
            candidates = core_routes.get(key, [])
            if len(candidates) != 1:
                return None
            cell, canonical_route = candidates[0]
            canonical_declaration = core_declarations.get(key)
            if type(canonical_declaration) is not dict:
                return None
            production_route = {**canonical_route, **canonical_declaration}
            if dict(route) != production_route:
                # The public manifest catalog is a readable, fully enriched
                # view of this same installed route.  Its additional name and
                # exact-claim fields are accepted only by whole-row equality;
                # arbitrary extra keys or count-preserving field swaps are not.
                public_candidates = (
                    self._core_runtime_public_routes or {}
                ).get(key, [])
                if len(public_candidates) != 1 or dict(route) != public_candidates[0]:
                    return None
        declaration = self.declarations[item.object_id]
        classification_refutation = None
        if execution is not None:
            # Execution routes select one exact installed implementation, not
            # every implementation of their broad role.  Establish this
            # object's reviewed source identity through its primary kind, then
            # decide the route trigger directly from exact file ownership.  A
            # real MEASUREMENT or TRANSACTION role therefore remains real while
            # a different implementation-specific proposition is NOT_TRIGGERED.
            source_route = _CATALOG.get((declaration.get("kind"), selected_tier))
            if (
                source_route is None
                or not applies_to(item, declaration, source_route, self.kinds)
            ):
                return None
        else:
            source_route = _CATALOG.get((selected_kind, selected_tier))
            if source_route is None or not applies_to(
                    item, declaration, source_route, self.kinds):
                classification_refutation = (
                    self._reviewed_conditional_kind_refutation(
                        item, selected_kind, route["coordinate"],
                    )
                )
                source_route = _CATALOG.get(
                    (declaration.get("kind"), selected_tier)
                )
                if (
                    classification_refutation is None
                    or source_route is None
                    or not applies_to(
                        item, declaration, source_route, self.kinds
                    )
                ):
                    return None
        adapted, adapted_digest = self._evaluate_cached(item, source_route)
        if adapted["status"] != "PASS":
            return None
        if classification_refutation is not None:
            if (
                classification_refutation["decision_type"]
                == "DOCUMENTED_DOES_NOT_APPLY"
            ):
                decision_reason = (
                    "its current source-bound DOES_NOT_APPLY decision proves that "
                    "it is not"
                )
            elif (
                classification_refutation["decision_type"]
                == "NONSTRUCTURAL_ROLE_RETENTION"
            ):
                decision_reason = (
                    "its exact compiled demand-retention decision keeps the role's "
                    "obligations without structural role evidence, so it does not "
                    "select"
                )
            else:
                decision_reason = (
                    "the sole reasons ledger retains assessment without adopting "
                    "that source role, so it does not select"
                )
            reason = (
                "The exact reviewed source representation retains this "
                f"{selected_kind} obligation in the denominator, but "
                + decision_reason
                + " the conditional retained runtime-domain subject required by "
                  "this native route. Its declared-kind source adaptation passed at "
                + source_route["obligation_id"] + ". This is a route-specific "
                  "non-trigger, not a claim that source discovery or reasons erased "
                  "the obligation."
            )
        elif execution is not None:
            object_declaration = declaration
            if package_execution.owns_route_implementation(
                object_declaration, dict(route)
            ):
                return None
            reason = (
                "The exact reviewed source representation does not own the installed "
                f"{execution.IMPLEMENTATION} implementation required by this finite "
                "execution route. Its necessary source adaptation passed at "
                + source_route["obligation_id"] + ". This refutes only the named "
                  "implementation-specific route; it does not discharge the applicable "
                  "obligation family for another implementation variant."
            )
        else:
            reason = (
                "The selected package object is the exact reviewed source representation, "
                "not the retained runtime-domain record required by this native route. "
                "Its necessary adaptation passed at " + source_route["obligation_id"] + "."
            )
        result = {
            "status": "PASS",
            "evidence_origin": "INSTALLED_SOURCE_VARIANT_APPLICABILITY_REVIEW",
            "object_id": item.object_id,
            "object_digest": item.digest,
            "collection_digest": self.collection_digest,
            "reason": reason,
            "applicability_established": True,
            "applicability_classification": "CONDITION_NOT_MET",
            "fulfillment_required": False,
            "native_coordinate": route["coordinate"],
            "conditional_coordinate": route["coordinate"],
            "adaptation_obligation_id": source_route["obligation_id"],
            # Bind the complete source assessment, including its own result
            # digest.  Projection already retains this exact value as the
            # companion source row's ``full_check_digest``, so publication can
            # cross-check conditional provenance without another per-row field.
            "adaptation_result_digest": adapted_digest,
            "condition": route_applicability["condition"],
            "applicability_digest": route["applicability_digest"],
            "condition_status": "NOT_TRIGGERED",
        }
        if classification_refutation is not None:
            digest_field = (
                "classification_decision_digest"
                if classification_refutation["decision_type"]
                    == "DOCUMENTED_DOES_NOT_APPLY"
                else "applicability_retention_digest"
            )
            result[digest_field] = classification_refutation["decision_digest"]
        return {**result, "result_digest": value_digest(result)}


def source_prefix_satisfies(kind: str, tier: int, clauses: list[dict[str, Any]]) -> bool:
    """Require every cumulative source route; never imply behavioral closure."""
    expected = {_CATALOG[(kind, depth)]["obligation_id"] for depth in range(1, tier + 1)
                if (kind, depth) in _CATALOG}
    selected = {row["obligation_id"] for row in clauses
                if row["obligation_id"] in expected and row["status"] == "PASS"}
    return bool(expected) and selected == expected


# Retain the historical helper name for callers that only ask about the source
# prefix.  Package normative coverage no longer consumes it as whole-contract
# evidence; the installed package-variant profile owns that stronger question.
coverage_satisfies = source_prefix_satisfies


__all__ = [
    "ADAPTER", "SEMANTIC_VERSION", "SourceContractAssessment", "applies_to",
    "can_refute_native_runtime_variant", "catalog", "coverage_satisfies",
    "source_prefix_satisfies", "source_route_for_obligation", "is_route",
]


# Tier 4 source-representation closure.  The route asks one bounded question of
# the exact current bytes an installed object review owns: does every static
# import resolve inside the reviewed package, to the Python standard library,
# or to a distribution the repository declares or locks?  It parses source; it
# never imports or executes it, and it does not claim that a resolved target is
# correct, that an installed distribution matches its declaration, or that a
# dynamic import (which Tier 2 reports as a discovery gap) is closed.

_CLOSURE_UNRESOLVED_PREFIX = "import _import_closure unresolved: "
_CLOSURE_CHANGED = "import _import_closure source bytes differ from the census"
_CLOSURE_STDLIB = frozenset(sys.stdlib_module_names) | {"__future__"}
_CLOSURE_REQUIREMENT_NAME = re.compile(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
# A distribution's import name differs from its normalized project name only in
# these reviewed cases.  Every other declared distribution imports under its
# normalized name; an undeclared mapping stays unresolved rather than guessed.
_CLOSURE_IMPORT_ALIASES = {
    "pyyaml": ("yaml",),
    "python_sat": ("pysat",),
    "scitt_cose": ("scitt_cose", "pycose"),
}


def _closure_normalized(name: str) -> str:
    return re.sub(r"[-_.]+", "_", name).lower()


def _closure_requirement_names(lines: Iterable[str]) -> set[str]:
    names: set[str] = set()
    for raw in lines:
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http:", "https:")):
            continue
        match = _CLOSURE_REQUIREMENT_NAME.match(line)
        if match:
            names.add(_closure_normalized(match.group(1)))
    return names


def _closure_pyproject_names(raw: bytes) -> set[str]:
    try:
        import tomllib
    except ModuleNotFoundError:  # Python 3.10: _import_closure needs a TOML reader.
        return set()
    try:
        document = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError):
        return set()
    project = document.get("project")
    entries: list[str] = []
    if type(project) is dict:
        dependencies = project.get("dependencies")
        if type(dependencies) is list:
            entries.extend(item for item in dependencies if type(item) is str)
        optional = project.get("optional-dependencies")
        if type(optional) is dict:
            for values in optional.values():
                if type(values) is list:
                    entries.extend(item for item in values if type(item) is str)
    groups = document.get("dependency-groups")
    if type(groups) is dict:
        for values in groups.values():
            if type(values) is list:
                entries.extend(item for item in values if type(item) is str)
    return _closure_requirement_names(entries)


def _closure_lock_names(raw: bytes) -> set[str]:
    """Every distribution a tracked uv.lock resolves for this project."""
    try:
        import tomllib
    except ModuleNotFoundError:
        return set()
    try:
        document = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError):
        return set()
    packages = document.get("package")
    if type(packages) is not list:
        return set()
    return {_closure_normalized(row["name"]) for row in packages
            if type(row) is dict and type(row.get("name")) is str}


def _closure_digest(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


# A package that a reviewed test writes at run time cannot resolve from the
# census, because it does not exist until the test generates it.  One such
# package is registered.  Its import closes as package-internal only when the
# importing file is its reviewed consumer, the consumer asserts the package
# absent before importing it, every imported member is one the generator
# writes from a reviewed reference module, and the generator and those
# references are reviewed census source with the generator at its reviewed
# digest.  The generated bytes differ by host, so the generator source is
# pinned instead: any edit to it leaves the import unresolved (UNKNOWN) until
# it is reviewed again.  The consumer test itself checks each generated member
# against its reviewed reference before importing it.
_CLOSURE_GENERATED_PACKAGES: dict[str, dict[str, Any]] = {
    "vstd_test_qualified_native": {
        "consumer": "tests/test_build_self_polish_native_cases.py",
        "generator": "scripts/build_self_polish_native_cases.py",
        # The reviewed generator bytes; any edit needs a new review first.
        "generator_digest": "sha256:41b50e726b1c2b30f119d7a2d7c7846b9a2f68561bba3f9adb555e14ae00c758",
        "generator_call": "write_qualified_host_sources",
        "members": {
            "self_polish_native_cases": "src/verifier/runtime/self_polish_native_cases.py",
            "self_polish_native_sim_case_patch": "src/verifier/runtime/self_polish_native_sim_case_patch.py",
        },
    },
}


def _closure_absent_first(tree: ast.AST, node: ast.ImportFrom, package: str,
                          call: str) -> bool:
    """Whether the consumer proves ``package`` absent before ``node`` imports it.

    The import must sit in a function that calls the reviewed generator on a
    target named ``package`` and, before the import, asserts that
    ``importlib.util.find_spec(package)`` is None.
    """
    for function in ast.walk(tree):
        if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if not any(inner is node for inner in ast.walk(function)):
            continue
        generated = any(
            isinstance(inner, ast.Call) and isinstance(inner.func, ast.Attribute)
            and inner.func.attr == call
            for inner in ast.walk(function)
        )
        named = any(
            isinstance(inner, ast.BinOp) and isinstance(inner.op, ast.Div)
            and isinstance(inner.right, ast.Constant) and inner.right.value == package
            for inner in ast.walk(function)
        )
        absent = any(
            isinstance(inner, ast.Assert) and inner.lineno < node.lineno
            and isinstance(inner.test, ast.Compare) and len(inner.test.ops) == 1
            and isinstance(inner.test.ops[0], ast.Is)
            and isinstance(inner.test.comparators[0], ast.Constant)
            and inner.test.comparators[0].value is None
            and isinstance(inner.test.left, ast.Call)
            and ast.unparse(inner.test.left.func) == "importlib.util.find_spec"
            and len(inner.test.left.args) == 1
            and isinstance(inner.test.left.args[0], ast.Constant)
            and inner.test.left.args[0].value == package
            for inner in ast.walk(function)
        )
        return generated and named and absent
    return False


def _closure_generated(root: Path, path: str, tree: ast.AST, node: ast.ImportFrom,
                       module: str, names: list[str], files: Mapping[str, str],
                       owned: frozenset[str]) -> str | None:
    """Close one import of the registered generated package, or say why not."""
    package = module.split(".", 1)[0]
    declaration = _CLOSURE_GENERATED_PACKAGES[package]
    if path != declaration["consumer"]:
        return "generated package imported outside its reviewed consumer"
    imported = module.split(".")[1:] + ([] if module != package else list(names))
    if len(module.split(".")) > 2 or not imported or any(
            name not in declaration["members"] for name in imported):
        return "import names a module the generator does not write"
    if not _closure_absent_first(tree, node, package, declaration["generator_call"]):
        return "no absent-first check before the import"
    generator = declaration["generator"]
    for source in (generator, *declaration["members"].values()):
        if source not in owned:
            return f"{source} is not reviewed source"
        if source not in files or _closure_digest((root / source).read_bytes()) != files[source]:
            return f"{source} differs from the census"
    if files[generator] != declaration["generator_digest"]:
        return f"{generator} differs from its reviewed generator digest"
    return None


# A Polish 4 run builds one closure index per selected row, and every index
# parses the same few declaration files again.  The names a file declares are a
# pure function of its kind and bytes, so they are kept per exact content
# digest, which ``_ClosureIndex`` has already matched against the bytes it just
# read.  A changed byte is a different digest and is parsed afresh.
_CLOSURE_DECLARED_MEMO: dict[tuple[str, str], frozenset[str]] = {}
_CLOSURE_DECLARED_MEMO_LIMIT = 256


def _closure_declared_names(name: str, raw: bytes, digest: str) -> frozenset[str]:
    kind = ("pyproject" if name == "pyproject.toml"
            else "lock" if name == "uv.lock" else "requirements")
    key = (kind, digest)
    cached = _CLOSURE_DECLARED_MEMO.get(key)
    if cached is not None:
        return cached
    names = frozenset(
        _closure_pyproject_names(raw) if kind == "pyproject"
        else _closure_lock_names(raw) if kind == "lock"
        else _closure_requirement_names(raw.decode("utf-8", "replace").splitlines()))
    if len(_CLOSURE_DECLARED_MEMO) >= _CLOSURE_DECLARED_MEMO_LIMIT:
        _CLOSURE_DECLARED_MEMO.clear()
    _CLOSURE_DECLARED_MEMO[key] = names
    return names


def _closure_layout(files: Mapping[str, str]) -> tuple[
        tuple[str, ...], tuple[str, ...], frozenset[str]]:
    """The declaration files, extension roots and directories of one census path set.

    These depend only on the census paths, not on any bytes, so one assessment
    computes them once for its fixed census instead of once per selected row.
    """
    declarations = tuple(
        path for path in sorted(files)
        if (name := PurePosixPath(path).name) in {"pyproject.toml", "uv.lock"}
        or (name.startswith("requirements") and name.endswith(".txt"))
    )
    extension_roots = tuple(sorted(
        str(PurePosixPath(path).parent / "src")
        for path in files
        if PurePosixPath(path).name == "pyproject.toml" and "/" in path
    ))
    directories = frozenset(
        str(parent) for path in files
        for parent in PurePosixPath(path).parents if str(parent) != "."
    )
    return declarations, extension_roots, directories


class _ClosureIndex:
    """Census-bound declarations and module paths, read once per assessment."""

    def __init__(self, root: Path, files: Mapping[str, str],
                 layout: tuple[tuple[str, ...], tuple[str, ...], frozenset[str]] | None = None,
                 ) -> None:
        self.files = files
        self.errors: list[str] = []
        declarations, self.extension_roots, self.directories = (
            layout if layout is not None else _closure_layout(files))
        declared: set[str] = set()
        # Declaration bytes are read and matched against the census on every build.
        for path in declarations:
            name = PurePosixPath(path).name
            raw = (root / path).read_bytes()
            if _closure_digest(raw) != files[path]:
                self.errors.append(_CLOSURE_CHANGED)
                continue
            declared |= _closure_declared_names(name, raw, files[path])
        self.distributions = frozenset(sorted(declared))
        imports: set[str] = set()
        for name in declared:
            imports.update(_CLOSURE_IMPORT_ALIASES.get(name, (name,)))
        self.import_names = frozenset(imports)

    def roots(self, importer: str) -> tuple[str, ...]:
        """The search roots a static import may name, nearest ancestor first."""
        ancestors = [str(parent) for parent in PurePosixPath(importer).parents
                     if str(parent) != "."]
        return tuple(dict.fromkeys([*ancestors, "src", "scripts",
                                    *self.extension_roots, ""]))

    def module(self, root: str, parts: list[str]) -> str | None:
        joined = "/".join(parts)
        base = f"{root}/{joined}" if root and joined else (root or joined)
        for candidate in (f"{base}.py", f"{base}/__init__.py"):
            if candidate in self.files:
                return candidate
        return f"{base}/" if base in self.directories else None


def _closure_stat_stamp(path: Path) -> tuple[int, ...] | None:
    """Return a single-link regular-file lstat stamp, or None to force re-reading."""
    try:
        info = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        return None
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _closure_guarded(tree: ast.AST) -> set[int]:
    """Imports inside a try body whose handler names ImportError or its subclass."""
    guarded: set[int] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Try):
            continue
        handles = any(
            handler.type is not None and any(
                isinstance(name, ast.Name)
                and name.id in {"ImportError", "ModuleNotFoundError"}
                for name in ast.walk(handler.type)
            )
            for handler in node.handlers
        )
        if handles:
            for statement in node.body:
                for inner in ast.walk(statement):
                    if isinstance(inner, (ast.Import, ast.ImportFrom)):
                        guarded.add(id(inner))
    return guarded


def _closure_resolve(index: _ClosureIndex, importer: str, module: str,
             names: list[str], owned: frozenset[str]) -> tuple[str, str]:
    parts = module.split(".")
    for root in index.roots(importer):
        for length in range(len(parts), 0, -1):
            target = index.module(root, parts[:length])
            if target is None:
                continue
            if length < len(parts) and not target.endswith("/__init__.py"):
                break  # a module file cannot contain the remaining dotted name
            if target.endswith("/"):
                members = [index.module(root, parts + [name]) for name in names]
                if not names or any(member is None for member in members):
                    if length == len(parts) and not names:
                        return "internal", target
                    break
                target = next(member for member in members if member is not None)
            if not target.endswith("/") and target not in owned:
                return "unowned", target
            return "internal", target
    top = parts[0]
    if top in _CLOSURE_STDLIB:
        return "stdlib", top
    if top in index.import_names:
        return "declared", top
    return "unresolved", module


def _import_closure(root: Path, paths: Iterable[str], files: Mapping[str, str],
            owned: frozenset[str], errors: list[str],
            memo: dict[str, Any] | None = None) -> dict[str, Any]:
    """Check every static import of the owned Python files; append bounded errors.

    ``memo`` belongs to one assessment and its fixed census.  It keeps the census
    path layout, validated declaration index, extracted import nodes, and
    single-link regular-file lstat stamps for files whose bytes already matched
    the census digest.  Any changed, missing, linked, or multi-linked file is
    re-read and checked against the census digest.
    """
    if memo is None:
        memo = {}
    root_key = str(root)
    layout = memo.get("layout")
    if layout is None:
        layout = memo["layout"] = _closure_layout(files)
    parsed: dict[tuple[str, str], tuple[ast.AST, set[int], tuple[ast.AST, ...]]] = memo.setdefault("parsed", {})
    verified_py: dict[tuple[str, str, str], tuple[int, ...]] = memo.setdefault("verified_py", {})
    decl_stamps = tuple((path, files[path], _closure_stat_stamp(root / path)) for path in layout[0])
    index_key = (root_key, decl_stamps)
    stamps_usable = all(stamp is not None for _, _, stamp in decl_stamps)
    index = memo.get("index")
    if not (stamps_usable and index is not None and memo.get("index_key") == index_key and not index.errors):
        index = _ClosureIndex(root, files, layout)
        if stamps_usable and not index.errors:
            memo["index"] = index
            memo["index_key"] = index_key
    errors.extend(index.errors)
    counts = {"internal": 0, "stdlib": 0, "declared": 0, "guarded_optional": 0}
    unresolved: list[str] = []
    python = sorted(path for path in paths if path.endswith(".py"))
    for path in python:
        digest = files.get(path)
        if digest is None:
            errors.append(_CLOSURE_CHANGED)
            continue
        cached = parsed.get((path, digest))
        stamp = _closure_stat_stamp(root / path)
        verify_key = (root_key, path, digest)
        if cached is not None and stamp is not None and verified_py.get(verify_key) == stamp:
            tree, guarded, import_nodes = cached
        else:
            raw = (root / path).read_bytes()
            if _closure_digest(raw) != digest:
                errors.append(_CLOSURE_CHANGED)
                continue
            if cached is None:
                try:
                    tree = ast.parse(raw, filename=path)
                except (SyntaxError, ValueError):
                    errors.append(_CLOSURE_UNRESOLVED_PREFIX + path + " does not parse")
                    continue
                import_nodes = tuple(
                    node for node in ast.walk(tree)
                    if isinstance(node, (ast.Import, ast.ImportFrom))
                )
                cached = parsed[(path, digest)] = (tree, _closure_guarded(tree), import_nodes)
            if stamp is not None:
                verified_py[verify_key] = stamp
            tree, guarded, import_nodes = cached
        for node in import_nodes:
            if isinstance(node, ast.Import):
                requests = [(alias.name, []) for alias in node.names]
            else:
                if node.level:
                    base = PurePosixPath(path).parent
                    for _ in range(node.level - 1):
                        base = base.parent
                    parts = node.module.split(".") if node.module else []
                    names = [alias.name for alias in node.names]
                    if parts:
                        target = index.module(str(base), parts)
                    else:
                        # ``from . import name`` names a sibling module or an
                        # attribute of the enclosing package's __init__.
                        package = f"{base}/__init__.py"
                        members = [index.module(str(base), [name]) for name in names]
                        target = next((member for member in members
                                       if member is not None and not member.endswith("/")),
                                      package if package in files else None)
                    if target is None:
                        unresolved.append(f"{path}: relative {'.' * node.level}{node.module or ''}")
                    elif not target.endswith("/") and target not in owned:
                        unresolved.append(f"{path}: {target} is not reviewed source")
                    else:
                        counts["internal"] += 1
                    continue
                requests = [(node.module or "", [alias.name for alias in node.names])]
            for module, names in requests:
                status, target = _closure_resolve(index, path, module, names, owned)
                package = module.split(".", 1)[0]
                if (status == "unresolved" and isinstance(node, ast.ImportFrom)
                        and package in _CLOSURE_GENERATED_PACKAGES):
                    failure = _closure_generated(root, path, tree, node, module, names,
                                                 files, owned)
                    if failure is None:
                        counts["internal"] += 1
                    else:
                        unresolved.append(f"{path}: {module} ({failure})")
                    continue
                if status in {"unresolved", "unowned"} and id(node) in guarded:
                    counts["guarded_optional"] += 1
                elif status == "unresolved":
                    unresolved.append(f"{path}: {module}")
                elif status == "unowned":
                    unresolved.append(f"{path}: {target} is not reviewed source")
                else:
                    counts[status] += 1
    for item in sorted(set(unresolved)):
        errors.append(_CLOSURE_UNRESOLVED_PREFIX + item)
    return {
        "closure_python_file_count": len(python),
        "closure_internal_import_count": counts["internal"],
        "closure_stdlib_import_count": counts["stdlib"],
        "closure_declared_import_count": counts["declared"],
        "closure_guarded_optional_import_count": counts["guarded_optional"],
        "closure_unresolved_import_count": len(set(unresolved)),
        "closure_declared_distributions": sorted(index.distributions),
    }

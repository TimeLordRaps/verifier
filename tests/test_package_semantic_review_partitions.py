# Terminology: pull request (PR).
# Terminology: abstract syntax tree (AST).
from __future__ import annotations

import ast
from copy import deepcopy
from dataclasses import replace
import hashlib
from pathlib import Path
import re

import pytest

from verifier.runtime.namespace_contracts import namespace_registry, requirements_for
from verifier.runtime import package_semantic_ownership as ownership
from verifier.runtime import package_semantic_review_partitions as review
from verifier.runtime import package_semantic_review_verifier as verifier_review


ROOT = Path(__file__).parents[1]
SELF_PATH = "tests/test_package_semantic_review_partitions.py"
DERIVED_INVENTORY_PATHS = {
    SELF_PATH,
    "tests/test_package_semantic_ownership_tests_fixtures.py",
}
EXPECTED_COUNTS = {'objects': 320, 'paths': 1570, 'decisions': 3840, 'applies': 870, 'refuted': 2944, 'unresolved': 26, 'declarations': 2610, 'declaration_fields': 10576}
STATUS_LITERALS = {"APPLIES", "DOES_NOT_APPLY", "UNRESOLVED"}


def test_migration_controller_declares_the_local_transition_history() -> None:
    object_id = "vstd-package-manifest-migration-controller"
    item = review.review_document()[object_id]
    decision = item["classification"]["LEDGER"]
    assert decision["status"] == "APPLIES"
    assert "prepared receipt" in decision["reason"]
    assert "interrupted transition" in decision["reason"]
    assert decision["evidence_paths"] == item["owned_paths"]
    declarations = item["declarations"]
    assert set(_requirements()["LEDGER"]) == {name for name in declarations if name.startswith("LEDGER-")}
    assert "no monetary unit" in declarations["LEDGER-0.2-accounting-invariants"]["units"]
    assert "general crash recovery remain UNKNOWN" in declarations["LEDGER-0.3-correction-and-recovery"]["recovery"]
    assert all(item["classification"][kind]["status"] == "DOES_NOT_APPLY"
               for kind in ("ASSET", "MARKET", "ROBOT", "FINBOT"))


def test_migration_controller_ledger_cannot_inherit_or_reintroduce_refutation() -> None:
    object_id = "vstd-package-manifest-migration-controller"
    old = {"status": "DOES_NOT_APPLY", "reason": "Prior refutation.", "evidence": []}
    with pytest.raises(ValueError, match="PACKAGE_SEMANTIC_REVIEW_DECISION_CONFLICT"):
        review._preserve_decision(old, "APPLIES", "Reviewed journal.", [], object_id=object_id, kind="LEDGER")
    with pytest.raises(AssertionError, match="refutation overlaps an applicable label"):
        review._validated_refutations((*review.REFUTATION_BASIS, (object_id, "LEDGER", "Forged.")))


SOURCE_AUDITED_APPLIES: set[tuple[str, str]] = {
    ("vstd-github-verification-workflow-protocols", "ACTUATOR"),
    ("vstd-github-verification-workflow-protocols", "CONTROLLER"),
    ("vstd-github-verification-workflow-protocols", "MEASUREMENT"),
    ("vstd-github-verification-workflow-protocols", "SENSOR"),
    ("vstd-github-verification-workflow-protocols", "TRANSACTION"),
    ("vstd-package-manifest-migration-controller", "LEDGER"),
    ("vstd-domain-grounding-specimen", "FINBOT"),
    ("vstd-agency-surface-crosswalk-assets", "ACTUATOR"),
    ("vstd-agency-surface-crosswalk-assets", "ASSET"),
    ("vstd-agency-surface-crosswalk-assets", "CONTROLLER"),
    ("vstd-agency-surface-crosswalk-assets", "FINBOT"),
    ("vstd-agency-surface-crosswalk-assets", "LEDGER"),
    ("vstd-agency-surface-crosswalk-assets", "MARKET"),
    ("vstd-agency-surface-crosswalk-assets", "MEASUREMENT"),
    ("vstd-agency-surface-crosswalk-assets", "ROBOT"),
    ("vstd-agency-surface-crosswalk-assets", "SENSOR"),
    ("vstd-agency-surface-crosswalk-assets", "TRANSACTION"),
}
UNCHECKED_EXTERNAL_CALLABLE_CELLS = {
    ("vstd-provider-control-plane-evidence-protocol", "ACTUATOR"),
    ("vstd-hardware-attestation-verifier", "ACTUATOR"),
    ("vstd-hardware-accounting-continuity-ledger", "ACTUATOR"),
    ("vstd-hardware-provenance-graph-attachment", "ACTUATOR"),
    ("vstd-hardware-receipt-validator", "ACTUATOR"),
    ("vstd-retained-selection-policy", "ACTUATOR"),
    ("vstd-retained-execution-measurement", "ACTUATOR"),
    ("vstd-sim-host-time-mapping-verifier", "ACTUATOR"),
}
EXPOSED_EFFECT_ROUTE_CELLS = {
    ("vstd-hardware-public-api", "ACTUATOR"),
}
OBLIGATION_RETENTION_APPLIES = (
    UNCHECKED_EXTERNAL_CALLABLE_CELLS | EXPOSED_EFFECT_ROUTE_CELLS
    | {("vstd-documentation-derived-metadata", "ACTUATOR")}
)


def _digest(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _files() -> dict[str, str]:
    return {
        path: _digest(ROOT / path)
        for spec in review.PARTITION_SPECS
        for path in spec.owned_paths
    }


def _rows() -> dict[str, dict]:
    return {
        spec.object_id: {
            "object_id": spec.object_id,
            "kind": spec.primary_kind,
            # This reviewer owns only the twelve added consequence kinds.  In
            # a migrated package row the retained-kind labels already come
            # from semantic ownership installation and must be preserved.
            "specializations": [
                kind
                for kind in spec.specializations
                if kind not in review.REVIEW_KINDS
            ],
            "operands": {
                name: list(targets) for name, targets in spec.operands
            },
            "surfaces": ["file:" + path for path in spec.owned_paths],
            "classification": {},
            "obligations": {},
        }
        for spec in review.PARTITION_SPECS
    }


def _requirements() -> dict[str, dict[str, tuple[str, ...]]]:
    registry = namespace_registry()
    return {
        kind: {
            item["id"]: tuple(item["declaration_fields"])
            for item in requirements_for(registry, (kind,))
            if item["kind"] == kind
        }
        for kind in review.REVIEW_KINDS
    }



# The earlier aggregate preimage has not been recovered.
HISTORICAL_SOURCE_INVENTORY_DIGEST_UNKNOWN = "940a64e6dd7c18dbb52d99b9813de2fa1c2f73efdf4fa79c0126bbfa05138d40"
CURRENT_SOURCE_ROWS = """
vstd-accelerator-profile-registry	src/verifier/hardware/registry.py	3662	c6e219148a47add0a85cee9544697d134cc8f8e3edb66afb2450640a2310469a
vstd-accelerator-profile-wire-schema	receipts/schema/vstd3_accelerator_profile.json	6162	b61c4fc33078d932363106e4f938e3900c56aa9a03e45d71e9afc8aef384485a
vstd-agency-surface-crosswalk-assets	src/verifier/standard/AGENCY_SURFACE.md	4405	44e9b00e3a0839d80a41aaca10f41deffe18cec4147acad936b58c1d6f29e4b4
vstd-agent-bot-ontology-architecture	src/verifier/corrigibility/ontology.py	14352	8b8d5bb5fc4cb0fe5f8e39dd466b664d19a635925edfccf9de94c2a160c80634
vstd-application-requirements-compiler	src/verifier/domains/contracts/application_requirements.py	38700	cf577a4903b6de7f961d3abcde6ef4defefd9a893dd6793688ae5ca1372dc1f5
vstd-artifact-control-assets	src/verifier/standard/ARTIFACT_CONTROL.md	11817	531f4afb9629f6322668c02fa4f0bb9e62060dcaa0bb0491c310eada2b41c16b
vstd-artifact-first-mechanism-study	experiments/artifact_first_mechanisms/README.md	2838	86ba7b5ee7b143d0b1e441717f0a4c5431da16eafbc13df91112d7fb11ec5134
vstd-artifact-first-mechanism-study	experiments/artifact_first_mechanisms/experiment.json	20875	bb839777ef4a5aa3472e08e9258bd23706a5028d5f3b69f15cf63cab8e015e1c
vstd-artifact-first-mechanism-study	experiments/artifact_first_mechanisms/reverification/ROUND2_DESIGN_NOTE.md	37249	23fa988b4136c67b256bb686953264368ddbb522a5b96cd533611f34867fd75a
vstd-artifact-network-fixture-ledger	examples/artifact-network/README.md	3901	54e590df213c2368bdbc9f1541fb0c58f9e4b584159e828dfd408423ee21b4a7
vstd-artifact-network-fixture-ledger	examples/artifact-network/canonical-proposition-transfer-fixture.json	885128	8efca183520fd2abdbf588621838b2d8efbdf69df7cf89acc367e0f8cad80843
vstd-artifact-network-fixture-ledger	examples/artifact-network/canonical-silo-composition-fixture.json	161302	a66c915fcf0c98562c7c928496f7e0375ed452c69db643370d905bc3d1578348
vstd-artifact-network-fixture-ledger	examples/artifact-network/canonical-wire-fixture.json	71911	ad483654d186a39216aa95fdd60fbf3123be73da11848bf632d12bc22bcbb290
vstd-artifact-network-fixture-ledger	examples/artifact-network/canonical-wire-negative-corpus.json	244629	072b25f72c12464ea490b7e2c676aec08b5302e8634ef2c19cb1bbd73f583e37
vstd-artifact-network-wire-assets	src/verifier/schemas/verifier-artifact-network-1.schema.json	15212	ea43623c1473490626f744fd1921a9f60ae499a69a75beca23536ab39141c78a
vstd-artifact-trace-protocol	src/verifier/hardware/tracers.py	13137	c77c071e96eaaf04183494407cbf471254cec7f034849f96a47f1c0ceb30bc9f
vstd-authority-composition-verifier	src/verifier/interoperability/authority_composition.py	24793	e58990905e54c2adacc0e114bfe90db99a3a0d399dfd47bd4dbfc6c7ea481593
vstd-benchmark-suite-verifier	src/verifier/corrigibility/benchmark.py	13109	0e2a76199854220174f073363ec720543b16e9dd2acfacf7152fbaf83076ee71
vstd-bounded-completeness-assets	src/verifier/profiles/bounded-completeness-mechanism-1.json	395	8c0dab8009847abc17852283424931fdea1d5048859b8d7fcdd1632796eeb79f
vstd-bounded-completeness-assets	src/verifier/schemas/verifier-bounded-completeness-1.schema.json	8513	d90d392bc725d3c0d1835348e8aca486139a36ffe3f872491379c19e96c6c33a
vstd-bounded-completeness-assets	src/verifier/standard/BOUNDED_COMPLETENESS.md	4131	13b90d9d91593880cbe790d05c3383ad9ba96f2ce99347aebd716f219a87028e
vstd-bounded-completeness-verifier	src/verifier/interoperability/bounded_completeness.py	37874	3fac61fa6df5f8acee7f818d3efefff046d4a978c86e444d8d40d2b4c13425de
vstd-capability-reward-lock	src/verifier/corrigibility/reward_lock.py	9777	b78c2cb487a0fd9008d599c143dc9e4dd6c10914d95033beecd55efe19422daa
vstd-certificate-dependency-assets	src/verifier/standard/CERTIFICATE_DAG.md	9877	ea6415bc162fb488252ed176b6bc6719085b227479c3f8cfe16288d5d838018e
vstd-certificate-dependency-controller	src/verifier/domains/contracts/certificate_dag.py	30087	b185b4b32c1dcc36701141b6b0853e8351ee7ed1895c9a27fe5c2e4a26b999d7
vstd-competition-evaluation-profile-assets	docs/profiles/competition-evaluation.md	5690	5bba1f1fb83812c4e9b80c6ae805da2e4e97a3abac25d7f677304e30fec61586
vstd-component-index-data-assets	src/verifier/schemas/verifier-component-index-1.schema.json	6435	6eaff0fcd8589c6ab83b1af3026b56b50da165224dddf321c2249dad7b31cd85
vstd-component-index-storage	src/verifier/interoperability/component_index.py	19743	688650d05e2cae81c811a26f688ccf4c331d89dd68b41164d72b7aed52ab79d3
vstd-consent-certificate-verifier	src/verifier/domains/contracts/consent_checks.py	21457	588c94db5f05822e7710d80e501a703816c9d42dfe303aa2e91091b07116ba94
vstd-consent-package-api	src/verifier/consent/__init__.py	537	f4d2c8f25b6bbb2179aecff2c3b94c7e42f952f9fffad5c6da54c936e59257e7
vstd-consent-protocol-assets	src/verifier/standard/CONSENT_PUBLIC_ADMISSION.md	5895	5a62401c053d489c4255e0cf3f9fa441e5b248756d6cfce9eccbe9aafb2046dd
vstd-consent-protocol-assets	src/verifier/standard/CONSENT_STAGES.md	4110	fdeafc0b99287f8fb8a26f46752914907b5dcdd29e9fd05ca37897204f6030d4
vstd-consent-protocol-assets	src/verifier/standard/CURRENT_CONSENT_CHECKS.md	3516	6910c689fdbd379f84eadc78245573bde70447457f4b039aa1d820731b175246
vstd-consent-stage-verifier	src/verifier/consent/stages.py	19494	a3438cd6599468df223258ef3a132b18980626318a22ea7d7a6af69af740f68f
vstd-core-application-release-assets	src/verifier/standard/APPLICATION_RELEASE_CONSUMER.md	7075	e44b1f3ea05de9ffe382ffcbe05a075b5855d3494072104630abc062ba991da6
vstd-core-application-release-assets	src/verifier/standard/CORE_APPLICATION_AUTHORITY.md	5498	5b61cfa8c93ad3fef58db1971f395f5f1f8db9c59ef7eafebd3b97edcbb3b263
vstd-core-application-release-assets	src/verifier/standard/CORE_FULL_GATE_REPLAY.md	2586	4d1ed3fa9e36a95269d98751146c4b5890e5cfa947e6fde4d47a0fa9f7fe7116
vstd-core-application-release-assets	src/verifier/standard/CORE_NINE_TIER_RELEASE.md	4084	f15a0eb47f34b5a01a8a1be8fe943b85c12d40b242ff6844cc7041c95951f81d
vstd-core-application-release-assets	src/verifier/standard/CORE_OBLIGATION_UNION.md	5366	a73cca2addc5c14eb53bc5af8a1c6f8bbb1cd18adc712a0c6066053591aad5be
vstd-core-application-release-assets	src/verifier/standard/CORE_SECURITY9_ACCOUNTING.md	2314	6644b5d3250dad5fed24299572e42ba0d0c9f3588285ab7f88c357a15cf52cce
vstd-core-application-release-assets	src/verifier/standard/CORE_SECURITY9_REQUIREMENTS.md	4561	3790e395824ebb397056a7ae067314615e2e4d9fd021f5dc3f0e023b27e8f58b
vstd-core-application-release-assets	src/verifier/standard/CORE_V2_RELEASE_SCOPE.md	4062	0b45c5bed4bfc4786e59ee0b078b99647aa4f4edb3182bccced8f24052da74c2
vstd-corrigibility-containment-contracts	src/verifier/corrigibility/contracts.py	13486	64f0dc78cf9af410cb6498f5b3bcf7e73ea7565124fafdbed4e6f9d0405f9c7b
vstd-corrigibility-control-assets	src/verifier/standard/CORRIGIBILITY_RESEARCH.md	4812	d3e89f80402704ee60291b569b99620a7b83badd0f5b4dd4335abe01bf28c9b9
vstd-corrigibility-control-assets	src/verifier/standard/TRAIN_CONTROL.md	10055	64b8db8329811be27be064616bfb759f7b511cd9e7dcc3cf2fcac416cb24d54b
vstd-corrigibility-environment-profile	src/verifier/corrigibility/environment.py	13077	a58111db407edb2e5f99cacb84f473bae389cbd29ec53ce8e1b9ace59a92ea11
vstd-corrigibility-package-api	src/verifier/corrigibility/__init__.py	8281	d8929f1021010f35924ebfc3469d723eda24f823a8e0eab20766af16c1ccec36
vstd-corrigibility-provenance-ledger	src/verifier/corrigibility/graph.py	14772	545ff5baee2b67249bef9aaa9167ce9cb2cabe40604904497b85852a1e6793d6
vstd-corrigibility-risk-assessor	src/verifier/corrigibility/risk_profile.py	13722	e14d404b2e346fdc0259e7b959bffccc2f1e2137ef9d87b6ffba81c392aa130a
vstd-current-actor-policy-assets	src/verifier/standard/CURRENT_ACTOR_CLOSURE.md	3947	9481babb6f0ea6b2d644e6de893e8f3cc06d1bba49a2a07094cf629260d4ca61
vstd-current-actor-policy-assets	src/verifier/standard/CURRENT_ACTOR_DECISION_RECORD.md	3695	25efcdced32a9dac72288e735e912ed7c8a5f8ac9f6b4636faf247cbcf51cb45
vstd-current-actor-policy-assets	src/verifier/standard/CURRENT_ACTOR_REPLAY.md	4808	dd3a742f3bfa1f24280b3b859ef81453bedf97125a45671048a17af725d7e43e
vstd-current-agent-policy-assets	src/verifier/standard/CURRENT_AGENT_CEILING_FIXITY.md	4184	9ef697df41bbc1460072fd1f908fb2de1853f85f54c9c8af1184138b0428d727
vstd-current-agent-policy-assets	src/verifier/standard/CURRENT_AGENT_CHECKS.md	5498	7b17f2c42e16a22b2eead25fbe29a88387d9d9e46be2e920a1962b94fcfbab9d
vstd-current-arch-policy-assets	src/verifier/standard/CURRENT_ARCH_RESOLUTION.md	7798	b2602425402e70765f335e84bd2725f3f691b1fa04d5e1e78802dbc48bdd5564
vstd-current-arch-policy-assets	src/verifier/standard/CURRENT_ARCH_SCHEDULE.md	3066	8466d8e6a2d7a05cb5c571270d4917fba234073358610287111d936d3d83953f
vstd-current-arch-policy-assets	src/verifier/standard/CURRENT_ARCH_SHAPES.md	2985	264517a3b2f584b6c0826d0f249e615c290ff7bd2e1d6797a2f9f004fa5fa4a6
vstd-current-bench-policy-assets	src/verifier/standard/CURRENT_BENCH_ATTEMPTS.md	5314	745e5e39013850cf38f931942f75d4390b53e3be722f54bd9d94c59a279a86fc
vstd-current-bench-policy-assets	src/verifier/standard/CURRENT_BENCH_CHECKS.md	5611	f920f7f0a968e3a8c7f51297d018cad1c58606fd2078e8d9059ce9c347b69623
vstd-current-bench-policy-assets	src/verifier/standard/CURRENT_BENCH_CHECK_PROJECTIONS.md	1063	de72cd650f71ed89fbc3d294974e5f1ed2a7b5ab5860da5ba8dce8f80bc7ac34
vstd-current-bot-policy-assets	src/verifier/standard/CURRENT_BOT_CHECKS.md	5563	c01dca475c4dd42a956f608d1c579d8501f7690085571e716c819630b48156ce
vstd-current-bot-policy-assets	src/verifier/standard/CURRENT_BOT_INHERITED_CEILING.md	4439	1c09a63b456230f05a2045d019e3013845a2a22d8133c2372d80d3cbbfba60e8
vstd-current-collective-protocol-assets	src/verifier/schemas/collective_closure_evidence.json	3180	235b6926a39ff6ee0d31742f5d5a33d82b32e740f3502a32dff37b0c4d1f158a
vstd-current-collective-protocol-assets	src/verifier/standard/CURRENT_COLLECTIVE_CONSTRAINTS.md	5228	d16f25f7923f359b13828efa5d1c53a449645b00033d2cf7790bab3113eb5ff1
vstd-current-collective-protocol-assets	src/verifier/standard/CURRENT_COLLECTIVE_DECISION_CLOSURE.md	8692	291141f59dcf600b1d1a6ccfef6f1d1319949a3b0215c2c61834cd79bdb38485
vstd-current-collective-protocol-assets	src/verifier/standard/CURRENT_COLLECTIVE_LIFECYCLE.md	5065	bb1a0ee975a2ff87be1ec17b18ce26ac6b63556e6cf5cec616edcc4025e351f0
vstd-current-data-policy-assets	src/verifier/standard/CURRENT_DATA_CHECKS.md	5098	8fd77330056227e969aae1277714cde55aa8a9dfaa498d76bc2a909654e9816f
vstd-current-data-policy-assets	src/verifier/standard/CURRENT_DATA_CHECK_PROJECTIONS.md	2425	514331ec16b51ce134d726d188317a8dd51b8e3511a61fc0e5b17ff7719481b9
vstd-current-data-policy-assets	src/verifier/standard/CURRENT_DATA_DISTRIBUTION.md	3994	234be41aaf682706ec13f1df6b4b6172784a3f841ead7f5bfc93d58a5def1f5a
vstd-current-env-policy-assets	src/verifier/standard/CURRENT_ENV_CHECKS.md	5188	92e7819b2d4b8157c41662f240397703d11b09d2958a3fe813a3531d8dfeff03
vstd-current-env-policy-assets	src/verifier/standard/CURRENT_ENV_CHECK_PROJECTIONS.md	1279	3436f8422d0c437500ba2266b57ff15bf7e0dcfb4829d25e37e9cf80590b6ab6
vstd-current-env-policy-assets	src/verifier/standard/CURRENT_ENV_CONFIGURATION_SURFACE.md	3394	7045c7064892d3ce92c290942fb07fe0307a6b7e8864db5d40c5390ca3e91e5f
vstd-current-env-policy-assets	src/verifier/standard/CURRENT_ENV_EXECUTABLE.md	2840	ddcd0e67ee6605b93069db3cf33186ed1a2e0c68dead851273fede829f5ebad2
vstd-current-env-policy-assets	src/verifier/standard/CURRENT_ENV_PIN_CLOSURE.md	3703	31f40071c165af58f8700b0c926dce66287efeaa82223561ef53fedd40d2326f
vstd-current-event-policy-assets	src/verifier/standard/CURRENT_EVENT_CLOSURE.md	5866	7757692bc645bb0cc84b1f1ea87d6f7521093a52b778670c4e99e87d475ca2dd
vstd-current-event-policy-assets	src/verifier/standard/CURRENT_EVENT_DISPATCH.md	3918	7ea906d30547eb9802ec6168648b127811a999da89f6ebefcccc13e3de4873a3
vstd-current-event-policy-assets	src/verifier/standard/CURRENT_EVENT_PREREQUISITES.md	3064	40a614ec198c94d4f271557fd74291c1d97748c477c9c12c2e100b2fb851f7ad
vstd-current-graph-policy-assets	src/verifier/standard/CURRENT_GRAPH_CLOSURE.md	4192	c870cc820f5b6f0ec99c9d5ac8381bc68421269345162225daedb46ebf333a5a
vstd-current-graph-policy-assets	src/verifier/standard/CURRENT_GRAPH_LINEAGE.md	8009	55c8f1fa85961184ddfae506894cb9b69c4e3294e2b78c99d149a73211729fae
vstd-current-graph-policy-assets	src/verifier/standard/CURRENT_GRAPH_ORDER.md	5319	a08a8d1a403fb1a4b764523c7a056827cd4e8f34bbf163786aa8bbb64531b392
vstd-current-graph-policy-assets	src/verifier/standard/CURRENT_GRAPH_STATICS.md	4509	b769c131c4505fdb3a061e57693e932a2a764d8c77745d79e1886b724caee3f9
vstd-current-hardware-policy-assets	src/verifier/standard/CURRENT_HARDWARE_CAPACITY.md	3121	426594d20e7e4a2bab1a7067c2e9249f626194691600e98883e99d5ffaaf3243
vstd-current-hardware-policy-assets	src/verifier/standard/CURRENT_HARDWARE_INVENTORY.md	2694	6026a18ff7f2c0fdb1233347ab328108843e62cb8e485ffbc2295f171fdf90f5
vstd-current-hardware-policy-assets	src/verifier/standard/CURRENT_HARDWARE_INVENTORY_CLOSURE.md	5903	0bcf1dda712e2edb14f1c198bbdf4a0ee343aa5ecd06a1aa66512f0da0096707
vstd-current-hardware-policy-assets	src/verifier/standard/CURRENT_HARDWARE_MEASUREMENTS.md	3027	a15ea9f2b8bdd3ccc44a9d07173d4746ddea48e1a4540341a5746a9f2049026b
vstd-current-hardware-policy-assets	src/verifier/standard/CURRENT_HARDWARE_SUBSTRATE_OBSERVATIONS.md	6708	55798dfdcdd4c316f477826ba0cd7f3dae148443ed0d2d5e73ad848c76b96587
vstd-current-hardware-policy-assets	src/verifier/standard/CURRENT_HARDWARE_TOPOLOGY.md	2806	eb212f5e56461d591064be10d10f5b3fc70a24990fd9448e5caca00cb1e46da8
vstd-current-harness-policy-assets	src/verifier/standard/CURRENT_HARNESS_CHECKS.md	5341	9bf7ff2d6dee72b394abe26bd2202672ccbb3c333072c50ae03955a00d1d6009
vstd-current-harness-policy-assets	src/verifier/standard/CURRENT_HARNESS_GAP_BOUNDARY.md	4725	097240ae87fb64b89682cb84cb2379b68fae63ffbbd3f8ceba9d9703b938f80c
vstd-current-human-policy-assets	src/verifier/standard/CURRENT_HUMAN_NO_COMPOSITION.md	4611	3bf0c5890bca6fd8ad6f5c99054852922fa74f910af89d4e1d23a713689eb5b4
vstd-current-human-policy-assets	src/verifier/standard/CURRENT_HUMAN_POPULATION_DECLARATION.md	6259	3103668b9dfb2ed5cdfb335b8f2d08fdeb9201cd6fdff84a8f752abc7c18eba1
vstd-current-human-policy-assets	src/verifier/standard/CURRENT_HUMAN_TEMPLATE_IRREVERSIBILITY.md	4571	0076e260d0d53da10cf061f58d882e6aa7543871fcf9774f7218fdfb1dce369b
vstd-current-hyper-policy-assets	src/verifier/standard/CURRENT_HYPER_CLOSURE.md	4399	7f5d987c2fa38ab67d9ad394169e21b50977382f7cc771174edd3ecaf751dcf9
vstd-current-hyper-policy-assets	src/verifier/standard/CURRENT_HYPER_COMPOSED_CEILING.md	4354	21fb5d8de0375ae5042043f8dff0608f4241564c288ed8f64ca6e4e2f6e8ab48
vstd-current-hyper-policy-assets	src/verifier/standard/CURRENT_HYPER_UNKNOWN_ABSORPTION.md	4789	b95e98ed4d25608a83ae411c75ea9040d59f2f6e5459e94d617e0b2ba6a89189
vstd-current-identity-protocol-assets	src/verifier/schemas/identity_lifecycle_evidence.json	4153	e58bec3cfb816410d92494ed3e10a6b809ee6948a27c23a6916394dc7b3732cc
vstd-current-identity-protocol-assets	src/verifier/schemas/identity_presentation_evidence.json	4088	c490a040a931b1c004d5a4fa1e2cbf989e0c9e83334414eb83e29773740927c9
vstd-current-identity-protocol-assets	src/verifier/standard/CURRENT_IDENTITY_LIFECYCLE.md	12288	b45491a7152706e83af74c41a1dd00d1988d36ccc70b5bfa11f1c61f04013209
vstd-current-identity-protocol-assets	src/verifier/standard/CURRENT_IDENTITY_PRESENTATION.md	16119	3210f4e3157e2118c1b61e1f05cb5f26caa154ed2e826b3479b010e6cc453b08
vstd-current-identity-protocol-assets	src/verifier/standard/CURRENT_IDENTITY_SCOPE.md	6096	fa09a004b24db4f735cfcd8de06a7f035835599c518ffc903393c60286fb16f7
vstd-current-independence-privacy-assets	src/verifier/standard/CURRENT_INDEPENDENCE_CHECKS.md	4775	c5f51a17826be5cd0d8a47716d04537605529ff1b7c63242f9025a10390f4abc
vstd-current-independence-privacy-assets	src/verifier/standard/CURRENT_INDEPENDENCE_PROJECTIONS.md	3127	c36d5eafdf38670b2133b55953680d53db89c31e1252e2dd35f08d0acf1857aa
vstd-current-independence-privacy-assets	src/verifier/standard/CURRENT_PRIVACY_CHECKS.md	5679	4651a4b6ede7d2a6b849eaaf767d4bd2226ef85d41ae8062badade7c5cbfcddb
vstd-current-model-policy-assets	src/verifier/standard/CURRENT_MODEL_ARTIFACT_BYTES.md	2857	cdcf1f46823d844903186d20e079146a9191f987036c83baf8a8185eaa38f436
vstd-current-model-policy-assets	src/verifier/standard/CURRENT_MODEL_CHECKS.md	5212	76429f9d215fcf0c57861cf0a487fe129597ded9b7ddd8b735908ce5ff0e18ac
vstd-current-model-policy-assets	src/verifier/standard/CURRENT_MODEL_DATA_CITATION.md	2477	67b2f7edc76ef42342dceca04a089ddf2f65ca907f23126a0ecd09ed8b9570cd
vstd-current-model-policy-assets	src/verifier/standard/CURRENT_MODEL_DATA_LINEAGE.md	3189	3e06d53e0f9b968be40920faf7b7330e8fd6d9d71e6cfdfa03b837e09a1d8cfa
vstd-current-model-policy-assets	src/verifier/standard/CURRENT_MODEL_HARDWARE_OBSERVATION.md	3452	80f8bfacbd227b371bfa8d96777d33867daa826538c1a94191bb88eb3f425cfd
vstd-current-model-policy-assets	src/verifier/standard/CURRENT_MODEL_QUANTIZATION.md	3067	a0358bcdfbd5af4b4f7ca79471102b3deadac71d6f036c2d6d8fe3f456730680
vstd-current-model-policy-assets	src/verifier/standard/CURRENT_MODEL_TRAIN_CITATION.md	2834	c648e740ed7b452f1c1827c2d00f19246bb11fdac63b01bf7e04fdab384a160b
vstd-current-object-policy-assets	src/verifier/standard/CURRENT_OBJECT_ADDRESS_CLOSURE.md	5487	ebcbffdd42d3c901191a6506f251665418570b51b918da235f7a07d908bcf291
vstd-current-object-policy-assets	src/verifier/standard/CURRENT_OBJECT_FACETS.md	5383	5c36d8816bc063c49c40d3c3787f6e2bec7db134c70165f0ec036823b420571d
vstd-current-object-policy-assets	src/verifier/standard/CURRENT_OBJECT_GOVERNANCE.md	7595	88dc4a376b135fafec3c6ad06a11afad3cac12aed54d591b412634d27a15475b
vstd-current-object-policy-assets	src/verifier/standard/CURRENT_OBJECT_GROUNDING.md	4553	05628614fb7e662fa767174a4a98afe1d986c3cd2d9cb3be929601dc54330149
vstd-current-object-policy-assets	src/verifier/standard/CURRENT_OBJECT_LINEAGE.md	5902	ada6e4474b85d7902a9fd0e2ab371a6a36afd99320bcc66c3213a184c3889f1f
vstd-current-object-policy-assets	src/verifier/standard/CURRENT_OBJECT_STATICS.md	4587	fc9e6acddbcdeb9c896ffd3e34a1827601fa5d5224d32d274188169e1f595a00
vstd-current-object-replay-router	src/verifier/domains/contracts/current_object_routes.py	53008	f3b22b1485897fb2661467be2bd44ac42f0915a4a7da3c344ba87006dd92d61d
vstd-current-owner-policy-assets	src/verifier/standard/CURRENT_OWNER_FORKS.md	4438	eb3ac1eb16f433fe3a6e6f60f6028f8653296daa4c0365b5c030552fa9cf4975
vstd-current-owner-policy-assets	src/verifier/standard/CURRENT_OWNER_HARDWARE_ELIGIBILITY.md	2872	73b80ba36d4e30b623fc8212b9b11501a3047b1a1523637155b107fcf19bf244
vstd-current-owner-policy-assets	src/verifier/standard/CURRENT_OWNER_REPLAY.md	4103	2de012cf63f68ef00344c672965a2cd4fdd669554cf86ba59365b7f30270900a
vstd-current-permission-slot-assets	src/verifier/standard/CURRENT_PERMISSION_SLOT.md	11330	a7993e56ef7eff7771bdefc9e75a562e9d7affa395651eed75cba8d715ffb239
vstd-current-receipt-policy-assets	src/verifier/standard/CURRENT_RECEIPT_AUTHENTICITY.md	4767	9d87ae114437b58dd8dd7a197694ba4b9a9cfd6caa60f2a2ae09878293b738ed
vstd-current-receipt-policy-assets	src/verifier/standard/CURRENT_RECEIPT_CHAIN.md	4470	6a8e1c5f54e1c880d7e3dd330d36e8e1c8dc1604893db58c0ded45262f59cdca
vstd-current-receipt-policy-assets	src/verifier/standard/CURRENT_RECEIPT_PREREQUISITE_CLOSURE.md	4962	96628dc554ed7d48e568d4d5af6386a93b9fc7a8eb2914b0dbd57a51c2e0b731
vstd-current-receipt-policy-assets	src/verifier/standard/CURRENT_RECEIPT_STATICS.md	4459	97351628e6fe6b2afff23af890a5ecf88e886137d18645de4c7151805b303f87
vstd-current-receipt-policy-assets	src/verifier/standard/CURRENT_RECEIPT_VALIDATION_REPLAY.md	5515	9336934176742f5c8f453a4c7ec04e3dce6a7e6759166b9a34d7235a2bda7277
vstd-current-role-protocol-assets	src/verifier/schemas/role_closure_evidence.json	3145	590e58f56d7135864f20e9568ec1451684c99826cefc1bfdeb2b06e4399c050a
vstd-current-role-protocol-assets	src/verifier/standard/CURRENT_ROLE_CONSTRAINTS.md	6010	e762f263a97e9b8f2cb0838db272471d1194451cc660625d3cd718eefdd1779d
vstd-current-role-protocol-assets	src/verifier/standard/CURRENT_ROLE_DECISION_CLOSURE.md	9453	c40e77e9f65dbf0ee6c7befdb43da65e52d42757bf01b806a7eb580aa77cc623
vstd-current-role-protocol-assets	src/verifier/standard/CURRENT_ROLE_LIFECYCLE.md	7865	e27f5afb13dc25e8b8764ed29122becffbfb7c3362ad129ac93fe32bd8169777
vstd-current-sim-policy-assets	src/verifier/standard/CURRENT_SIM_CHECKER.md	5226	6237a92b99cf1a48f787dfacc32546874ccc41e6b8ad3938ea596398a9258982
vstd-current-sim-policy-assets	src/verifier/standard/CURRENT_SIM_DYNAMICS.md	3836	32f5d3576cab0559f08293f1dbf678a476b35decc4eebe4fceca7d90b244f3fa
vstd-current-sim-policy-assets	src/verifier/standard/CURRENT_SIM_EXTERNAL_LAW.md	3446	c7d4b64a27c83b44b4631982644fb7f043d5eb61d7f39a6b0d1ced05eece04e8
vstd-current-sim-policy-assets	src/verifier/standard/CURRENT_SIM_INTERNAL_STATE.md	2980	b1da3f7ae828489300756eb1269f711a2a0dd7dbc014ea2e3b7feb9aaad98711
vstd-current-sim-policy-assets	src/verifier/standard/CURRENT_SIM_PERSPECTIVE.md	2431	49e5eed5a4b750ea04d139d71e42b2e3a719e4f5339052a74f07878552248842
vstd-current-sim-policy-assets	src/verifier/standard/CURRENT_SIM_RESOURCE.md	4726	b1b4a40b55a2e93c87d427c924590241748396aa88d10ac55af5f43c72092c27
vstd-current-sim-policy-assets	src/verifier/standard/CURRENT_SIM_RESOURCE_FRESH.md	4976	0c312d1d579814f858f34eba3e2d165e8a9ae12576ef7083990a6402dd4cf632
vstd-current-sim-policy-assets	src/verifier/standard/CURRENT_SIM_RESPONSE.md	2534	536096af5a7cb7d9b7214874d2c2442efffbae242bba79daae675022bd6878d2
vstd-current-sim-policy-assets	src/verifier/standard/CURRENT_SIM_SHARD_COVERAGE.md	2936	3fde3dcf19cd58dac207ca6c22904bc9c1d7e6357fb7351d53b65a4f3a8e820d
vstd-current-sim-policy-assets	src/verifier/standard/CURRENT_SIM_SHARD_RELATIONS.md	3139	34deb4bae1fdc571f62eaf74c4d944691961c30f270833a15652021ea02b557a
vstd-current-sim-policy-assets	src/verifier/standard/CURRENT_SIM_SHARD_SIGNATURES.md	5051	d81c5a44e5101991b38c744bc9d2b517dbdb4719005cf728652fc7433e844f66
vstd-current-sim-policy-assets	src/verifier/standard/CURRENT_SIM_SURFACE_PARTITION.md	6279	39c7c795dc53ef2d7efe63774834df4b26b72f4cfe03bd3904184ea33e0298e0
vstd-current-space-policy-assets	src/verifier/standard/CURRENT_SPACE_CLOSURE.md	2486	d95b72f8e87373d2def480403a129d0336075d9f562cc5ed1d0cabbaf7e7832c
vstd-current-space-policy-assets	src/verifier/standard/CURRENT_SPACE_LAYOUT.md	3019	20cf5fdd3b7c6a8a697bc256ecbaca4967ae461ad7a78e018fcc7fa3a2cf0090
vstd-current-space-policy-assets	src/verifier/standard/CURRENT_SPACE_MIGRATION.md	4018	5341ca4fe902cab0b976bb9bf2cdad5aaa7837fd9829d36ea2995b3f172f964a
vstd-current-subject-security-assets	src/verifier/standard/CURRENT_SUBJECT_SECURITY.md	5142	444fd015adee22fd8213112fd633dbf8e8e52e894df766cddd90227a288dc4b8
vstd-current-time-policy-assets	src/verifier/standard/CURRENT_TIME_CLOSURE.md	7583	c72f5e39ae606e416455a85fb81222e37b7a7fd4b75892a5ccbf3d0617627787
vstd-current-time-policy-assets	src/verifier/standard/CURRENT_TIME_ORDER.md	3720	582661ec79b9906fe07e5ad62b180737ace8d94a18c279e9307a45e7559cf4d5
vstd-current-time-policy-assets	src/verifier/standard/CURRENT_TIME_STRICT.md	5835	feb8a83c71e6fd95da91360cfabee59c5f8484476e3460b985d5bc26efc3512b
vstd-current-token-policy-assets	src/verifier/standard/CURRENT_TOKEN_CHECKS.md	10033	0ed6583a2f8f3174d9576d47141036f7963ce7d71b0b391da6ae94b619f2f398
vstd-current-token-policy-assets	src/verifier/standard/CURRENT_TOKEN_CHECK_PROJECTIONS.md	1226	750d8d6e8cb4ffc7e2a19b0c40e026f0751c72926f4966bde7ded49b4026baf7
vstd-current-token-policy-assets	src/verifier/standard/CURRENT_TOKEN_FACET_MAPPING.md	4574	90c5edf88f44ce4fb0587f41f198d71381831a42c9d05900cb91ffccc2f197ce
vstd-current-train-policy-assets	src/verifier/standard/CURRENT_TRAIN_ACCUMULATION.md	5517	a5a8c4a1f6a50c2651bc278cea3abc39ac44a41ca9baafea5f8a7b1984834bfb
vstd-current-train-policy-assets	src/verifier/standard/CURRENT_TRAIN_CHECKS.md	5365	5d4079b5d7002de58fcbeccc4e14363a5a57a0f2377d8e3a2d2eaaa2557e0718
vstd-current-train-policy-assets	src/verifier/standard/CURRENT_TRAIN_DATA_BRIDGE.md	2821	451802a9f5dfc9f23382bca972e7e746876e65b9bd6941a024d98ea690f0832d
vstd-current-typed-facet-assets	src/verifier/standard/CURRENT_TYPED_FACETS.md	3630	d23990c62e75cb723684f9998e4cb959b01664f20f42c568385f3cfb8f251cdd
vstd-current-typed-facet-assets	src/verifier/standard/CURRENT_TYPED_FACET_PROJECTIONS.md	2420	b12feccd27fb31f4a2677d5f28f1df1511075d3e11462b67822dd485199de2f5
vstd-current-verifier-policy-assets	src/verifier/standard/CURRENT_VERIFIER_COMPOSED_SECURITY.md	12631	8e744a8bc997a5fd6290fa17caaa295ff26ee55c34ca24dcf491398c0892cf87
vstd-current-verifier-policy-assets	src/verifier/standard/CURRENT_VERIFIER_COVERAGE_CLOSURE.md	5699	d07b3bbb0b8440807bccff9181d4d377cd223ec12e1741f4f016aa6e1160276a
vstd-current-verifier-policy-assets	src/verifier/standard/CURRENT_VERIFIER_REPLACEMENT.md	11070	29a3b367b54fc442e4a278cb3f56188b393f955b7e00d6ad8038062cdccefdcd
vstd-current-verifier-policy-assets	src/verifier/standard/CURRENT_VERIFIER_RUN_CONSTRAINTS.md	5786	e31ffd3995417d4cc328b50fcf088fb690b8b7c25875e9a58cb82e9e5d74460a
vstd-dangerous-pathway-assessor	src/verifier/domains/contracts/dangerous_pathway_security.py	93264	2e78156c3256e935a4daa25ce1ded67c9c5e6de7578b74764a59dac7df218010
vstd-dangerous-pathway-assets	src/verifier/schemas/claim-garden-dangerous-pathway-assessment-1.schema.json	11051	fb55a592073df1565f3fb618d53c6e2f983f4103aa8b8d833cf00078be3966d0
vstd-dangerous-pathway-assets	src/verifier/schemas/claim-garden-dangerous-pathway-assessment-2.schema.json	7926	464f2d5c58c71f2176a7ea23009036203d445c5f8c43b49e7096d36576172e74
vstd-dangerous-pathway-assets	src/verifier/schemas/verifier-dangerous-pathway-certificate-1.schema.json	5518	b998fd465e02ebe2abb698569a382594cdee90a9ba0afefe3d043f77057f2ff2
vstd-dangerous-pathway-assets	src/verifier/schemas/verifier-dangerous-pathway-request-1.schema.json	3770	0556ad502a928db02f557c60685a512868e5e31f3dc4a41aeff19b2d95d911dc
vstd-dangerous-pathway-assets	src/verifier/standard/DANGEROUS_PATHWAY_SECURITY.md	19881	83d0b92c18eff4d1c7956f919a36630a5b8241668401a56617239212325181d1
vstd-data-package-api	src/verifier/data/__init__.py	1911	eb324193f705579b9b241a91b39096d4c06e16d5e4d1ff74e51113b29ae9c69c
vstd-data-receipt-lifecycle	src/verifier/data/receipt.py	25710	32d05a12ce800d3f7977edaf78b0073d7ad2c0ed40e9c76761a3ca59deef216b
vstd-deriver-self-status-assets	src/verifier/profiles/deriver-self-status-checker-1.json	831	ab0398cbc82bc0a2ba9d7efdb73c5afdb64a5b75d6506785e1a683a806a7ea91
vstd-deriver-self-status-assets	src/verifier/schemas/verifier-deriver-self-status-1.schema.json	5814	d90a4a2235c57faeb99a34da335278aca5c10ce20bf068b72fc70730504cf03c
vstd-deriver-self-status-assets	src/verifier/standard/DERIVER_SELF_STATUS.md	3920	c65009e624621f8abc3766f9acd3e369b096bbd9e487824920a93fdb71568aa9
vstd-documentation-adjacent-standards-crosswalks	docs/standards/ADJACENT_STANDARDS_MATRIX.md	8733	0d5625a46fa011d75ed7e1a6a6e06ee22a50950de8c18fde2dd0d13d91bba6e2
vstd-documentation-adjacent-standards-crosswalks	docs/standards/SCITT_SEMANTIC_BOUNDARY.md	20252	9f1ca7a05088997737d4a4e4c2b3b89b682bae05329750f676546c13283b2712
vstd-documentation-adjacent-standards-crosswalks	docs/standards/VSTD_SCITT_CROSSWALK.md	29173	49a837f02f9f1994d54147602677472fb7a5ffc5844564671ffcd85976888f8a
vstd-documentation-artifact-interoperability-architecture	docs/ARTIFACT_AWARENESS.md	9139	d21bddd4b1d44a8171ad8f474012800008575ca95ae3d88fd57930c1369ac79e
vstd-documentation-artifact-interoperability-architecture	docs/ARTIFACT_NETWORK.md	19856	b9275a62b08faf6326af410c8f12af9bd3a07cfd0ffd13fa15ea831aeca5853a
vstd-documentation-artifact-interoperability-architecture	docs/COMPONENT_HUB.md	6245	d098c5c4bae371d880787f91afa78d412af937ed611f0a5e7a21a242fc2047bf
vstd-documentation-artifact-interoperability-architecture	docs/COMPONENT_PACKAGES.md	12874	5d461c41b61fc4d0af2978de1f26ccbed75200587e5533a3bcbe215e53d20b22
vstd-documentation-artifact-interoperability-architecture	docs/PLATFORM_INTEROPERABILITY.md	39011	1103536560a364c1b82fde775308558e0e080c5650d03a05554bfeece051c237
vstd-documentation-artifact-interoperability-architecture	docs/REALMS_AND_TIME_CAPSULES.md	6962	a62dabb6145491c9e489b71dd14816d076011f19af14e588da3f8fe6076fa750
vstd-documentation-claim-boundary-policy	docs/ACCOUNTABILITY_RELEASE_SCOPE.md	5920	d9a8f6ee00f123815359333f1223972c27e4d4336eeaeff960cfc6e0e50b3734
vstd-documentation-claim-boundary-policy	docs/API_STABILITY.md	38164	598b7c8a5cb5f31ea9cc9813b9b9961a9138bd31ccfaf437212151f7b6a02207
vstd-documentation-claim-boundary-policy	docs/CLAIMS_AND_LIMITS.md	37535	2987aa78ffce24f66d16a1c086fbfe1bf63c2ed7cd77ad2c4451a13abe9c7c6a
vstd-documentation-claim-boundary-policy	docs/CURRENT_CERTIFICATE_EMISSION.md	9950	5e318424f80c9b319a35daed6acefb7218987e269256e808e157056f96cdb9f4
vstd-documentation-claim-boundary-policy	docs/MAINSTAY_COVERAGE.md	8362	cf7020b8b22e5c1d1d94e50ddfe90bd37b979054addb6d775261b66f1a22f0c7
vstd-documentation-claim-boundary-policy	docs/RELEASE_FEATURE_GROUNDING.md	6166	67c827c4a9feb8ff261b5e81bcca43abcc93e224403dda5e8571a4ca9e49091d
vstd-documentation-claim-boundary-policy	docs/TEST_SKIP_RUBRIC.md	11032	94e5e63a59b33e21d8347c13094aa7446234b0728d4304f4cb368efb96bfe4e1
vstd-documentation-claim-boundary-policy	docs/V2_CANDIDATE.md	11435	816805f9b51e55fc0106a4348189f7ca331ab5a5d7982d8b4df1ed6fc39fac9f
vstd-documentation-control-domain-candidates	docs/CONSENT_LEVEL7.md	11513	ee3aebae3256477a99dd42c878fdd66c3181ee601402c3de381cc3e2f060e435
vstd-documentation-control-domain-candidates	docs/CONTROL_LEVELS.md	5955	af46fcaa111fdbee9f54551b8570025eb5c64089513c5a24ae0181b08e7c2007
vstd-documentation-control-domain-candidates	docs/CORRIGIBILITY_CONTROL.md	6435	d426b4cb4e5a7b8fe664ba066a6cbe0aa1a783b4e3479c3e923f782e53e89422
vstd-documentation-control-domain-candidates	docs/GOVERNANCE_LEVEL8.md	7666	83a1e3afe039fa997fa74f85f7a4e78a4e443462ad5e8ae69571110b2e474af7
vstd-documentation-control-domain-candidates	docs/PRIVACY_LEVEL6_REVIEW.md	7936	d039da975376beb421a9b5eef59c5974d0c02796fbe361eace4c7846c9330663
vstd-documentation-core-architecture	docs/ARCHITECTURE.md	37989	6ad5c9f5244966afca1e8c1be3a03582f6b93fa6ac0e25c3877287a92ed4422d
vstd-documentation-core-architecture	docs/GROUNDED_CERTIFICATION.md	11291	c84a9bc4dab886aa1acc0934edbfce5142eaf4d146338d19c5e968c9386b829d
vstd-documentation-core-architecture	docs/MATHEMATICAL_FOUNDATIONS.md	1248	35c05026ec466e6e6259752612fd81fd960f41a89a5247159042fccc5cf6ceb5
vstd-documentation-core-architecture	docs/VERIFICATION_DRIVEN_DEVELOPMENT.md	11449	b79b47f1ff69174616f4c87ea08ac5d334addd88b931ee30b535cb167579860d
vstd-documentation-core-architecture	docs/VERIFIER_ADMISSION.md	5749	f9c7a25dcbecbf522a6adb517fa52359e47e1ca1c38976be3c6299b691e6be8b
vstd-documentation-derived-metadata	docs/API_MEMBER_SUMMARIES.json	8543	a2ce29e63562ff671ced0ee704771674e6ca89c620a34ef43ebfd92a5bfd8198
vstd-documentation-derived-metadata	docs/PR_SOURCE_FEATURES.json	615678	6ab7543ac1bd169ec87c58a121b6c79aec155ffb035932d5dd07ba084cd7205a
vstd-documentation-derived-metadata	docs/PR_SOURCE_FEATURES.part-02.json	623362	0dd61b52d730e62c0b92dd7dfe596cf6d5bed5f5a7e81aa0e1db690519ad64a1
vstd-documentation-derived-metadata	docs/platform-component-contracts.json	40256	d01fecdf4c3cfa638d0f6a6cc36ed3bb58ca4a1f30c0fdc4d85eef95094682b9
vstd-documentation-environment-graph-architecture	docs/ENVIRONMENTS.md	15812	ac837538146965187bc3c4abf75871b922b55b49ab643e33ad6f986ef4bc0242
vstd-documentation-environment-graph-architecture	docs/ENVIRONMENT_CONTRACT.md	7873	08768ab5adeec0bd59c3efe0b36df7c08480b9d4307369736bd72278932d0ecb
vstd-documentation-environment-graph-architecture	docs/GRAPH_TOPOLOGY.md	8388	a0db61a212dc524120a078e561a0e75ecd8c44b62eb0a89cb944c9f11ce86165
vstd-documentation-hosting-protocol	docs/DOCUMENTATION_HOSTING.md	3598	6535e36a992ceee0b81485a3bfbd20818e3b4cbc5b7e0d9b10d6628d8c6a5e9c
vstd-documentation-local-tool-protocols	docs/FIRST_RECEIPT.md	3984	906aeb40667fa01a7f64116e48232490be81311d14c0a08d3dafb340cb8c9ecb
vstd-documentation-local-tool-protocols	docs/GATE_AUTOMATION.md	9855	54cf991adf7fb3c94d495139ccbdff4041be4349f638d19b0b96962cbde6b878
vstd-documentation-local-tool-protocols	docs/tutorials/SEAL_AN_ARTIFACT.md	6698	af6795a232669ff3202e1a1cd0be9e3aee1ae44d559a091cfa49347530486503
vstd-documentation-local-tool-protocols	docs/tutorials/YOUR_FIRST_VERIFIABLE_SOFTWARE.md	12039	eb779f3421a96bd24f78adfdbe3428a0c5b2e79a67688abd117dc2769b0ed7a8
vstd-documentation-reader-reference	docs/ACRONYMS.md	12031	b413bf7ed764f36c8001b0c152e3194620547e18b77d4e9784905e4cbb7bdaae
vstd-documentation-reader-reference	docs/CONCEPTS_AND_PRECEDENTS.md	18120	28cbf1948901cb93f01f4d5307396336600276366346ab3ca56359d5c06a3649
vstd-documentation-reader-reference	docs/ECOSYSTEM.md	5705	8e2cba810725b641726515128c2058a0f30224d9770b8ca4da877907bf04b83d
vstd-documentation-reader-reference	docs/USE_CASES.md	11872	d97672db1afef05c65d11d400f7201014b392841a8133ca0033a5bac543b9f19
vstd-documentation-remote-submission-protocols	docs/CLAIMGARDEN_SIM_ARTIFACT.md	2086	942b8e7cdf803a528750c5f7d1b68936a8b72538346feccbc1c6b711aa0da2e6
vstd-documentation-remote-submission-protocols	docs/GATED_PUBLISH.md	8207	a72a6033d7ede05d32ce5d90fe6f221e02e89f4bf40c87435273dd92a19df8d8
vstd-documentation-remote-submission-protocols	docs/tutorials/PUBLISH_A_CLAIM.md	3905	7a66565e3f377deaed7a24862b89d3fe5c0014dd80cec2ca252f0e69cf496dc9
vstd-documentation-remote-submission-protocols	docs/tutorials/PUBLISH_A_SILO.md	13674	3857c26452d3cd69b90eb6b2931988f24cf86219a9497712f05c7bed07c4bbc3
vstd-documentation-site-assembly	scripts/build_docs.py	29187	4e0ebe6144a48308dd83d03864b9c207655e3d33aea8bdcff89e201c48a2feab
vstd-documentation-site-assembly	scripts/build_docs_portal.py	25215	3ddf9b19b0abccbf729d1c001b1edb04dd950f2a73947ff497e9c9bd578059bc
vstd-documentation-site-assembly	scripts/build_pages.py	9486	098907aced148452fd6bef9f57ecb5c56ca3b908f84985beb037083c2e89355f
vstd-documentation-site-assembly	scripts/portal/home.html.in	4102	2d7a397b2d39ef53294865255f1e528888ca673fd8f16cc77499b93d138a4560
vstd-documentation-site-assembly	scripts/portal/portal-mark.svg	225	77613adbc774e6b12e963476c7098d7a3820ec131072d7e4b72ba6c8a4a98e43
vstd-documentation-site-assembly	scripts/portal/portal.css	18923	9eef4d6d724458ca50e589e3f1b6214903dac6798bd42daaa357180403935e97
vstd-documentation-site-assembly	scripts/portal/portal.js	7129	005ff90cbebdbb897a0b9fc6fd701bea1702c45417cf767952c542d22445f9c5
vstd-documentation-site-assembly	scripts/portal/release-home.html.in	4023	417752ec55981c8b521c69efcf4d0bb94460c5ef4afc10102e785ceaa299f915
vstd-documentation-user-navigation	docs/INSTALLATION.md	3679	3589d89e2347b7b738e23e0a83348987d494d89083ebb9305858bbca6626093c
vstd-documentation-user-navigation	docs/NEWCOMER_GUIDE.md	16182	8e5fe049523c2adfb0d80243acb82fabc812642f5e113f659de0f8c41be3d27d
vstd-documentation-user-navigation	docs/PYTHON_API_GUIDE.md	20554	a83ca460f7b720a8696634a41551eebcb700c3ce3678f8405f834250a9f90e3d
vstd-documentation-user-navigation	docs/QUICKSTART.md	8865	e4978f9504611a060754b9676f825a4f3b6662239b17e96386ab46ef49b66857
vstd-documentation-user-navigation	docs/REPOSITORY_WALKTHROUGH.md	4822	8a5c3cc4775729a08a0d4e925e9f03f37a34ceac9a07f4a83bf0b55896192f2f
vstd-domain-carrier-protocols	src/verifier/domains/carriers.py	16462	d0b6db3d6a2edba0278ac358d400949c5bbfed71b2c62a0e938d12b492173420
vstd-domain-certificate-engine	src/verifier/domains/certification.py	19674	0d3cccd855c375133548cf791f66a058d4a785e857d83e8e67061ca8bab140ce
vstd-domain-certification-assets	src/verifier/schemas/verifier-domain-certification-1.schema.json	32500	f5d2b459dec2ed4c6932326b0010360165e13b21ac76a9e9eac880ca2f8a2ad3
vstd-domain-certification-assets	src/verifier/schemas/verifier-domain-evidence-1.schema.json	19046	b776baf51c34f8ccf79d33fec3ee0b3f3abbc06c48899a4f23524008b71afe2e
vstd-domain-certification-assets	src/verifier/schemas/verifier-domain-policy-1.schema.json	1537	671895ef8e95e21d8998fd3d45351ea704a3b8f5cdac608ae74ba964359a5291
vstd-domain-certification-assets	src/verifier/schemas/verifier-domain-request-1.schema.json	5491	7045c3002a758dcbb2c31da3da94ff1492b4577a20e1dab6af1860d8e457abd9
vstd-domain-certification-assets	src/verifier/standard/DOMAIN_GROUNDING.md	23339	796f69ce21405bc9514b2547b88583ba1f0f9f1c04faefab8765ef992d0f4e4b
vstd-domain-certification-assets	src/verifier/standard/DOMAIN_OBLIGATIONS.md	192396	6d83e9a077dd76f1e132befca3f22ab96f4e8bc6dd8452c328fc572496652407
vstd-domain-checking-primitives	src/verifier/domains/common.py	11351	f753f64fa23e1615cf5c0449bf8768e3d9381e539f72516a9781e52e1a594b08
vstd-domain-contracts-package-marker	src/verifier/domains/contracts/__init__.py	104	5201c75f68b5075f6ed07013ba3a5c80882963a81749186d52ec93225cfb3c1b
vstd-domain-grounding-specimen	examples/domain_grounding.py	26828	81aaabdfeab9625a06be20dea91b7468e8496c6661ae726b0feacd123bdc4b4b
vstd-domain-specification-catalog	src/verifier/domains/catalog.py	16980	8a1d8e0d61857289c4658399ce5851767703d3dcc251d8dc9d07ba8db9ddbc0a
vstd-domains-package-marker	src/verifier/domains/__init__.py	123	0f16ca4601c54a788487ca80d26413c7fffc50fe7ff4250ba186f2ebc353d92f
vstd-environment-assessor	src/verifier/environments/assessment.py	13247	46a8ad37d5786e438901169ba6c092976236d16f247d3c0ecde1d45d3941f114
vstd-environment-integration-projection	src/verifier/environments/integration.py	10770	42fc8f9cbbac619e53a083ad77ed9ea77cf796d1dcde2627aae87d0e191b5b98
vstd-environment-record-contracts	src/verifier/environments/contracts.py	19276	40677a334f357fbc721d8641bfdadf22f08da117910d02ea437c2805f04ac003
vstd-environment-specimen-checker	src/verifier/environments/specimen_checks.py	12192	e6a7655156b25f59565409e178b4caa62462842a084b6b2661c062aa88aacbde
vstd-environment-synthetic-specimens	src/verifier/environments/specimens.py	13016	d499ea71a6f8a231994e93262a606c7e41220953fff9b1f5f23ee58b93b76046
vstd-environments-package-api	src/verifier/environments/__init__.py	1494	abe86a2d96a8c94f6a7d14f8165e587ffb6e01648d2202813c186cb4d82996b8
vstd-example-catalog-guide	examples/README.md	4531	0fd647487fa464090f2a56f34aab502d23f8ac1477546ede7bf3c9dab696f345
vstd-example-dataset-gate-verifier	examples/gate_project/check_dataset.py	2851	9fa3f52441f024195f5358e2ae160b33cd2575c07a6b3d51c95475f372d4260c
vstd-example-dataset-gate-verifier	examples/gate_project/contract.json	93	375526d81f3d8b4b894ac64f945ddf04b3b19bd47019082f193ae310d2b38e63
vstd-example-dataset-gate-verifier	examples/gate_project/dataset.json	58	291e85ece3983b6488b75ddd29187c1e115092b97586574d04c80e231ceaed03
vstd-example-gate-pipeline	examples/gate_pipeline.json	1351	799715ca110ee70febc0ebb673295783db1c634d1b90c1a43b7eee490e789b8f
vstd-experiment-catalog-records	experiments/INDEX.md	1814	81ecb3d62498a260912e823715267bf664b8b471e32676f15a85be80263fdf4c
vstd-experiment-catalog-records	experiments/README.md	2100	990dd33e7fe677e5de843a6eed05dd1407b21d5b58390b353576557b2cc177c4
vstd-experiment-index-materialization	scripts/build_experiment_index.py	4415	b78a94d304bdcbf81c44cb7d53052737e53ed689a2134add32aa6bf7a0d81f16
vstd-experimental-workflow-package-api	src/verifier/experimental_workflow/__init__.py	854	64c8cca74260dfdff96d387ddd2307f6ca4c65eb3695da74671ba18f3fdecbaf
vstd-experimental-workflow-profile	src/verifier/experimental_workflow/profile.py	28643	b589aa99a59ae8f24ba333fd363e8f13ed1bfc2e27a58ba10f41f081ef6e68d8
vstd-experimental-workflow-profile	src/verifier/experimental_workflow/schema.py	10744	bea43e83599fc772578ce7dc8a906bbc958c66ebe86d471621895cb4ec6aa353
vstd-experimental-workflow-profile-assets	docs/profiles/experimental-workflow.md	8975	b845b50f7bd52aa3cfe090244e4b63aeab2af793e5e649522141672d7c60c66d
vstd-experimental-workflow-profile-assets	docs/profiles/experimental-workflow.schema.json	21633	1188630b799b2c5a074777502edaaf1c06b5fe4db58b7e08f837c5943ecfb0dc
vstd-explanation-definition-data-assets	src/verifier/schemas/verifier-explanation-definitions-1.schema.json	2353	8bf994c3f4f66ba8afeb43d7b0e9069e05fe37855e74d8f1c40a1f09b39bb8bf
vstd-facet-obligation-compiler	src/verifier/domains/contracts/facet_coverage.py	46509	3e7dbbfece4cb59aa3ef65427ad7f96d8057a878f262097a54369d6962566e9e
vstd-finite-authority-assets	src/verifier/schemas/verifier-authority-model-1.schema.json	510	4b76adc751950b3aaca5c162cccf243850951d2a739794b2605ea36a37e91add
vstd-finite-authority-assets	src/verifier/standard/FINITE_AUTHORITY_COMPOSITION.md	11493	9e8e574bc5b3d36ee7badec8665e35b83ba1ae92bb49bcf9c7c26bfb8a4813b5
vstd-finite-record-issuance-assets	src/verifier/schemas/verifier-push-request-1.schema.json	1206	42efa1a8190c5e66fec330e13496a2d96a2ccf19e18199b2ea8380bc2cbf8ce6
vstd-finite-record-issuance-assets	src/verifier/standard/FINITE_RECORD_ISSUANCE.md	16019	4cdbc7b7cc9a0bec50748042cae6b34dbfd8bc8f36eaead20a57d60496a206a4
vstd-first-software-workflow-declarations	examples/first_verifiable_software/apply-policy.json	768	c77631ca7e8244dde9e29d3668d9c2ebca63e0987aeb4eac09312f2060a88b2b
vstd-first-software-workflow-declarations	examples/first_verifiable_software/check-policy.json	772	8f82cb9f842b333912ec89ddc8e7852a3bcadc7a2f896822387f0c7adcb5183a
vstd-first-software-workflow-declarations	examples/first_verifiable_software/definitions.json	462	41c6a9625ee6edd565c10e9021beabb9b8fd347cd86aac0614601325f31b9caa
vstd-first-software-workflow-declarations	examples/first_verifiable_software/quality-profile.json	475	d6393d6c699fe1855de571f5f44d152692000db52b0ee9fb44fdae3f0853fa6f
vstd-first-software-workflow-declarations	examples/first_verifiable_software/source/demo.py	43	833556db828032d49efc4c58a380411c53465c917da89bf613a607a10cee2ba6
vstd-flagship-adversarial-receipts	examples/flagship_demo/README.md	1744	98141f9ed0d73bf18e0daeece6095d8f79125ab6c9527c6082309c493bf5b15e
vstd-flagship-adversarial-receipts	examples/flagship_demo/specimens/honest-unknown.json	4834	ff19953a598b9236f738da52063ad49aa7e68678df6ad96b643dce99e6c89868
vstd-flagship-adversarial-receipts	examples/flagship_demo/specimens/index.json	2326	4ac4c44b00fb447ac57780ba81d7e26422b7f3719a86af2f1a55b64d2450eb18
vstd-flagship-adversarial-receipts	examples/flagship_demo/specimens/inflated-tier.json	4749	2e9cd2dc017ba9b4dd12fe6849cac8a17c9c112eed136969e0b6397cad7be93a
vstd-flagship-adversarial-receipts	examples/flagship_demo/specimens/poisoned-ancestor.json	16734	ba1ba598ad59a3b11819cca7005395d87edf4e227dca3ad34180b94691342de9
vstd-flagship-adversarial-receipts	examples/flagship_demo/specimens/wrong-artifact.json	4927	627d0ad82e4daad8ec3cd7d2e510eb411c427ab242f07039f11c883c1605dcf8
vstd-generated-distribution-metadata	src/verifier_standard.egg-info/PKG-INFO	79771	6a6ee23da1a8a4299ef5e39c37e43fde9212a738b87f160b402c22d3db3eab20
vstd-generated-distribution-metadata	src/verifier_standard.egg-info/SOURCES.txt	69049	71a171de2bed7d76531fb11549714a2771aef6156b5939f9662e62fae59e3562
vstd-generated-distribution-metadata	src/verifier_standard.egg-info/dependency_links.txt	1	01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b
vstd-generated-distribution-metadata	src/verifier_standard.egg-info/entry_points.txt	148	c71e76665f6fc46089c15ebe82cebaf3fc34b31ae940b17e71c22a1640afc4cc
vstd-generated-distribution-metadata	src/verifier_standard.egg-info/requires.txt	783	c5c082f9f202a731e6fe99625b7db672e5f2c5b49a0a1c79c72b5a267df90162
vstd-generated-distribution-metadata	src/verifier_standard.egg-info/top_level.txt	9	a21aadb52f62c1278cd755c31b50ce74d77622833332eaec3ab524198146fb6d
vstd-generic-accelerator-evidence-sensor	src/verifier/hardware/adapters/base.py	5325	75d5c45e782fb5a58bb2d1c77c1a552b05baedc048f5903f2a714b231509d2c9
vstd-generic-accelerator-evidence-sensor	src/verifier/hardware/adapters/generic.py	11660	cc89498dca2a4778268c652919c33c1d4a11a37ff83877b4ebf67ced4c9254c2
vstd-generic-accelerator-evidence-sensor	src/verifier/hardware/adapters/intel.py	1090	4ff6c522688a05a0150c9309f02fbed647e8ea54c744589a22867e5d5d9efe27
vstd-generic-run-specimen	examples/generic_run/compute.py	1770	8cb4ca6a770e1d740a5a02fb10b0637a50d9f0bec2a6cfd20fbe9c8670a50ddb
vstd-generic-run-specimen	examples/generic_run/input.txt	225	8a3cb666ae4a6e363f00dc6ae526a450ee8c913905090b4997e27abc9dac4672
vstd-generic-run-specimen	examples/generic_run/manifest.json	3532	768a455c86ddb99a1a22627c88866c805d309654c83e3ac6b8df46948bfd21ad
vstd-generic-run-specimen	examples/generic_run/metrics.json	48	a014d42fa79881900213e5b02b89fb0488f3602b95f3a4707502484fb1e98890
vstd-generic-run-specimen	examples/generic_run/output.json	741	1b3ffa13202dc0e9dba29ac04fb416cddadd5bb411d1f1e6c3f975bcfd4efc89
vstd-geometry-consistency-verifier	src/verifier/interoperability/geometry_conflicts.py	21153	12f85c9cd3fe4cf98ffb1d9344db01ab844f362c6240745a3c75b8cbd06abb03
vstd-geometry-consistency-verifier	src/verifier/interoperability/geometry_constraints.py	16157	c581895a615a4471ca5d43034058d20a2b8ee333e14c5d41168d298a3d238c46
vstd-geometry-constraint-verifier-specimen	examples/geometry_constraints/README.md	3883	b72151ae8125edb14a5b3c0f01875105af510447028d2ae1c48278b1f716f9d4
vstd-geometry-constraint-verifier-specimen	examples/geometry_constraints/demo.py	5140	9873f44b16731e2af2df456e81e19134b008b2f6165b984f8ff9b9454ef854be
vstd-github-contribution-form-policy	.github/ISSUE_TEMPLATE/config.yml	230	afe612c456b278b048833bfd6aa2ac5340ac70a08951c75bb3c55dc3f12d5528
vstd-github-contribution-form-policy	.github/ISSUE_TEMPLATE/counterexample.yml	1175	00862d1892a01a8ebc8623b6b33e4633110faa85d6be7972f2396842e1348191
vstd-github-contribution-form-policy	.github/ISSUE_TEMPLATE/implementation-report.yml	1232	dd627051d3ee0c648e9bd0178e7f1cfded9689b567f165b48e82208033036cdb
vstd-github-contribution-form-policy	.github/ISSUE_TEMPLATE/specification-ambiguity.yml	1299	3123b57cdb8ad1d42d9ab4a19a65a4b6eba34477e5d43ce5a178709daeebddbb
vstd-github-contribution-form-policy	.github/PULL_REQUEST_TEMPLATE.md	4743	e6b91f1be39061901906e3c7ee99dba576ee50382ea3dadb61f006f8dd82aa8e
vstd-github-documentation-deployment-protocol	.github/workflows/pages.yml	13230	9a6579ade39955e513cff237f5e96ea92b291b3ca40f44287d102d11b8b2cd27
vstd-github-external-link-policy	.github/external-links-allowlist.txt	745	b89f3e31a79de3af5f2d9e3cb1bc357c5140c3ddf7d2d7dce45269b78a4cbcb9
vstd-github-promotion-policy-protocols	.github/workflows/pr-policy-notification.yml	488	0f9856fae085d2f39f02c5018844c152f3aacb034fabf0ce16377fc126429df2
vstd-github-promotion-policy-protocols	.github/workflows/pr-policy.yml	24981	1187fb3bba6247c65b2adcdee19a0f49ef1727700fea71b2233c27f6f8742f62
vstd-github-release-workflow-protocol	.github/workflows/release.yml	14402	8dbc660e5ab5618ab0bfe4cc6563531a24b1f02799e5a048c767d077820cc74d
vstd-github-snapshot-event-adapter	src/verifier/experimental_workflow/github.py	8801	90ed147b74961f38d1f4d2991d7c2373cd20f3b1de53bd30fc56e1872cd3567c
vstd-github-source-description-workflow-protocol	.github/workflows/pr-description.yml	6297	a8b635dd519601155334912c435129cb33364d57960b2336d2c008cadb5beab7
vstd-github-verdict-neutrality-study-record	experiments/github_verdict_neutrality/experiment.json	6215	5c74d19264ad7e107a4003558424a429551fa9fa390df448ef5080d3d377e4e8
vstd-github-verification-workflow-protocols	.github/workflows/ci.yml	43591	5d2387a7b424801ea6425354fa761e45cd6ad08e814969a7d0aed448f7ccffe0
vstd-github-verification-workflow-protocols	.github/workflows/external-links.yml	857	a4300cd9a989ae2622d3595f9c116881824b13a6a259f717674f9ef98606253d
vstd-global-cycle-assets	src/verifier/schemas/graph-topology.schema.json	4061	7a7b4079d5258c6a085cb873236845661d81c6a4298e03b1d42e6611b2eac685
vstd-global-cycle-assets	src/verifier/schemas/verifier-global-cycle-assessment-1.schema.json	9330	3905499b3bcc590ef1d6069a79d314549d3c1cbba7918e567738ebcca16278b5
vstd-global-cycle-assets	src/verifier/standard/GLOBAL_CYCLE_ASSESSMENT.md	4112	408c8a30de0019539d972ef3776a90757bc6796b96a9234b703ad4173a476961
vstd-global-cycle-verifier	src/verifier/interoperability/global_cycle_assessment.py	45466	e3b31d061defd61b1051fb4284b49142ac164b1686fa9e40ec28ef19f386d5ab
vstd-graph-level-verifier	src/verifier/data/graph_level.py	31505	b79f9f9f21c95e7e06934be1f137d848233549f5dcbf3478c8d07b002177449d
vstd-graph-topology-specimen	examples/graph_topology/README.md	2299	62a4c0d9babd250eb6224a01d10768a0ce4746eb3a2b76b4c6538de8df59e05c
vstd-graph-topology-specimen	examples/graph_topology/demo.py	4351	fc9657bf22121f55cbfe77a8deaa8416466cba9c203f5dbd4c2a131196091444
vstd-graph-topology-verifier	src/verifier/interoperability/graph_topology.py	28787	36a6575605feda228a40cf6adaaf2ae75874a1421a2754ee3dd1e4f61cf8d1a0
vstd-grounded-certification-specimen	examples/grounded_certification.py	4227	497f306772208f58a38970efe3f8b6fcbabb749394905887e1bdbfb7fda933da
vstd-hardware-accounting-continuity-ledger	src/verifier/hardware/continuity.py	14322	487e9680151dc6c304c8a07157aa9dea65735709cb34087f47bae67ad8f33f82
vstd-hardware-attestation-verifier	src/verifier/hardware/attestation.py	3821	e6ea558ec0caa66eb95c5793ce8625e2f505170477f862a7af66687e731cd93d
vstd-hardware-claim-conformance-policy	src/verifier/hardware/claims.py	9132	0ea43d3092f2713d0e98578801f90ee2fb428e50ec072e6e8bc011d3b7b507e8
vstd-hardware-claim-conformance-policy	src/verifier/hardware/conformance.py	4943	6a1650655e963789127628aca1f04ebd9a373724a594e5c8cb30e20b0f69149e
vstd-hardware-evidence-records	src/verifier/hardware/canonical.py	14534	465b667a4ddbddf7c0b6342a43831646ce6e047b47b6c505116d6dd48cf3f10d
vstd-hardware-evidence-records	src/verifier/hardware/models.py	23605	151f93143b09a4c0f2814c901674280fe5a192c1ff736aa60f806caa2ad35967
vstd-hardware-evidence-records	src/verifier/hardware/schema.py	6306	acb45c1e2a8dd4a1ad63f9cef4ccd007990ca4a7d465cbab0ee80b25e5653db5
vstd-hardware-ownership-eligibility	src/verifier/domains/contracts/accountability.py	9261	eebf93431bf63b91df1188e7344196a27e2e1c7c24f44936fa273a88c74e63e1
vstd-hardware-provenance-graph-attachment	src/verifier/hardware/provenance.py	25062	873f89df4a27f0afd8f5ef93996e4c93553429e1c26de6c7280be343870c31e6
vstd-hardware-public-api	src/verifier/hardware/__init__.py	2755	2c0c5b1239ed639b3488dce590ea17025647be62ec43a20b49d351ce7163b04c
vstd-hardware-public-api	src/verifier/hardware/adapters/__init__.py	771	71bf3209a38efb0dbbb6685141d3aa9d34dfd3b20015fe1ab426d1c78e583bc2
vstd-hardware-receipt-validator	src/verifier/hardware/validation.py	33718	7de4b1734322454db453a1d44bdde1e0b6608d6450b310993489952964b515f0
vstd-identity-adversarial-audit	src/verifier/identity/audit.py	6334	85a49994476b36b515f82108f1a8989efe15ebfd4c7d4be5926210249d232b1f
vstd-identity-package-api	src/verifier/identity/__init__.py	1235	43d20037e43a498048dbc035b640d5a371c19eb5f7aad6ce006c2850eb490144
vstd-identity-policy-evaluator	src/verifier/identity/evaluator.py	8779	721305e06bc16f02c2fb1e79a28ea652189ec64a2b59685dadb222c24e7d91ce
vstd-identity-policy-evaluator	src/verifier/identity/invariants.py	2152	c2ba39057392ac1830fffb1b1f29ccf2f3a9845e5a4f6d28ec2888b9439c21d1
vstd-identity-token-records	src/verifier/identity/tokens.py	2964	2a559fe7e95276642f60e66517a7c1f948a4cd779d093648fb4d22f84149d2ce
vstd-independence-certificate-verifier	src/verifier/domains/contracts/independence_checks.py	27772	6786272c6d05cfb4e6c974d47a815b0909f96f8073037290ff38992e6fea1edc
vstd-independence-projection-policy	src/verifier/domains/contracts/independence_projection.py	11191	4757231ea616dfeca1701ee13a87b7ee34497a9417798bfd17276187f220d9a8
vstd-interoperability-component-catalog	src/verifier/interoperability/catalog.py	19970	6a2a56c55687f32a6719576339bc4f8f595bd0187f0583fa07ed79860280b5f5
vstd-interoperability-component-catalog	src/verifier/interoperability/reference_catalog.py	91151	971098fd85e0121f0e7b169e2020662085c19ff87f7bfe9deac255e36f2df151
vstd-interoperability-composition-harness	examples/interoperability_compositions/README.md	2630	4c8bb4fbc5dad29eb31ac91d179fa6384d4361ac38fb7a240a3df64ae5ca507a
vstd-interoperability-composition-harness	examples/interoperability_compositions/refutation_chain.py	12527	499d121bb269adb015bc3ae460dd92132944fde19286b4b87d8e54fe8c0862f6
vstd-interoperability-planning-harness	examples/interoperability_planning/README.md	1844	5b10511b1f644ff226031a15fdbf5a40a1ec09b6af2f2c9ee37dfb2d86b3bd17
vstd-interoperability-planning-harness	examples/interoperability_planning/demo.py	7212	772d27ca16906183da1928f076187c7f1f5490529c012e9c4d3fa2c89c2c55eb
vstd-interoperability-public-api	src/verifier/interoperability/__init__.py	3295	08db580387dcba06654e5e762f989310a6a4927dd70a118174ef3a39d8d53d1d
vstd-interoperability-validation-planning-policy	src/verifier/interoperability/control_surface.py	43623	16bfb4f91c9a8783b04940af4416f3765dae0e7b93e43e999d948796f42b4932
vstd-interoperability-validation-planning-policy	src/verifier/interoperability/execution_readiness.py	37759	e2b4b2270ec0cc54d50c92c9f5d24f227cdb6d1ccc0e1d7f23f71c374fde22bf
vstd-language-runner-isolation-assets	src/verifier/standard/LANGUAGE_RUNNERS.md	26473	4d5398d37449222d6fb0493768844445fa2de4a896f14fc8b8934cd1a4789bd3
vstd-language-runner-isolation-assets	src/verifier/standard/SIM_ISOLATION.md	7489	79250c23b965ffff7f6fe295e9c2cb8fd1efa96c8525db5b8e65b7eec802c045
vstd-layer4-package-api	src/verifier/layer4/__init__.py	1403	d15ff2bacf9e7d79b3ae6ddd2fdc6738c8b8e5eb5265b51b5b1d5704724efbf5
vstd-local-preflight-controller	scripts/preflight.py	34585	04631ee735248af418f758f281f165394d5996eec6f1815c3426fd8e9cf5235b
vstd-logits-constraint-harness	examples/logits_constraint_kernel/README.md	1131	00292c5a7f1f77741d03e4f12b4611a4eeeb61632e13802503e355615440d8df
vstd-logits-constraint-harness	examples/logits_constraint_kernel/demo.py	1712	bd6c6fd5b505d0ffbfcf97fd025e8e76a0dabe5cb0903171170e30339c9b2650
vstd-logits-constraint-harness	examples/logits_constraint_kernel/trace.json	8848	dd94be7d867b52dd552e39c5aef58396f11597a89cad51aabd50b6c418796afe
vstd-mainstay-admission-specimen	examples/mainstay_admission.py	6764	730310af23b7a728ea5d3c83377f365f8ccd0a72d600fee231f7e25b3868a21f
vstd-mainstay-certificate-engine	src/verifier/domains/mainstay_certification.py	10890	b9d918a3da127c822a828df07fcd972d341cf60754974f7a5f3776a134c14920
vstd-mainstay-evaluator	src/verifier/domains/mainstays.py	30100	7660be5d4b8614bdda6ac2daf57d69ba325e0d33f7ecd01d286e397c87eba119
vstd-model-reproducibility-profile	src/verifier/corrigibility/model.py	12049	e2ae7ce69cb174b2668b633942711a124aad157e72d109c3a09b4a6e520d74c8
vstd-module-cli-entrypoint	src/verifier/__main__.py	485	78f4be5fa67504159df6dd16ac47d01c6293ac40ac3e4249060c44617d1588c8
vstd-monograph-build-transaction	scripts/build_monograph.py	9017	8b5fb3570dae1722f2cd642a7dfd9bbd76ec9e5525b6407e406eafd9f15f0f95
vstd-native-child-link-assessor	src/verifier/domains/contracts/native_child_links.py	22090	0924fca6503e75510766fb868bbc82069ea6daa4efa403b889eea848ec4a535a
vstd-native-replay-metadata-assets	src/verifier/schemas/native-replay-operation-descriptor-1.schema.json	14028	21a21d463b6ae9269b92982c77d128ad820331d79cea29120af88a167929ded5
vstd-native-replay-metadata-assets	src/verifier/schemas/native-replay-operation-lookup-1.schema.json	21918	a6529938aee9ef890ad661b720fc99759fa758585bf48044217a2345c5bcec74
vstd-object-address-closure-verifier	src/verifier/domains/contracts/object_address_closure.py	18595	344a164a310e933ac5a039cc1b8c4fe0869c9949d4d12ee22096c8adf7b77a8d
vstd-object-facet-verifier	src/verifier/domains/contracts/object_facets.py	26764	ee31efbeceb35b756957a56e4b24d357263a575fc7b3c76a6bb7332c81884a1c
vstd-object-governance-protocol	src/verifier/domains/contracts/object_governance.py	35844	87d82c2d398511275cf9aacaa817f871f9561de8438d89ab8dd101a98489ad10
vstd-object-lineage-verifier	src/verifier/domains/contracts/object_lineage.py	21104	c94158b34a751a8e6702cd455d4906651efac2657fad8436238b6a3566d9d5a3
vstd-object-obligation-inventory	src/verifier/domains/inventory.py	236097	13667a264342d4e5c1ee53ba08195277c3ec06b12268fd1ffcd5a159da7a2694
vstd-object-statics-verifier	src/verifier/domains/contracts/object_statics.py	20789	86ec11b2c52c059bb499e6363e9d1e85e302c2a69a2548c39942c2f01afb295b
vstd-operator-stop-authentication	src/verifier/corrigibility/operator_stop.py	7227	67a08b623889f0333e714a207c7a132fc85cfda66b97a402e0fe6740ec3decb9
vstd-package-manifest-migration-controller	scripts/migrate_package_manifest.py	527	aecddd20326ee6207f3907e9073588658dc54848712e43a8c815c1d5aa4f2562
vstd-package-manifest-migration-controller	src/verifier/runtime/package_git_clean_transport.py	26106	0120afa0c1173f01cd71d4d22ccf0b2d92f18852cff265c811ec523a981feb4f
vstd-package-manifest-migration-controller	src/verifier/runtime/package_manifest_migration.py	716916	364018d1f1c3a52f18dd828a10bd922576af6fc7b018458d80a12416fa865ad5
vstd-package-manifest-migration-controller	src/verifier/runtime/package_manifest_refresh.py	419415	f81014a371474ec1d7b3f4d348e7ed2540d5f4106539e82e36e1e022f58ffad0
vstd-package-polish-assets	src/verifier/schemas/verifier-gate-publication-1.schema.json	4928	4740f86856960321464a091f8653fbf40f9fba53b194b095119fcba4f40b85d9
vstd-package-polish-assets	src/verifier/schemas/verifier-manifest-package-polish-1.schema.json	7070	8efc4a6c5492102b8c7708af82f69be478d844046cff5e96d83c605d53dfc0e1
vstd-package-polish-assets	src/verifier/schemas/verifier-manifest-package-polish-2.schema.json	104990	2649336cfc826f636636d52bf798b32e43c21586738c7662df023e83874c5e93
vstd-package-polish-assets	src/verifier/schemas/verifier-manifest-package-polish-capacity-2.schema.json	47909	648231e80bdf4a07de885635fb6c133d3f3a8caeac170ffac42197698d8a95b5
vstd-package-polish-assets	src/verifier/schemas/verifier-manifest-package-polish-publication-rejected-1.schema.json	3528	d6024c06b462f136bae42103d4ed77386669f2430f3a04275fa099e25a836742
vstd-package-polish-assets	src/verifier/schemas/verifier-polish-manifest-refresh-blocked-1.schema.json	14164	0fd15dffb7a4b5d6bdf10f7983f66d4f30b7895746f3cc8172975962888c2c4a
vstd-package-polish-assets	src/verifier/schemas/verifier-polish-preparation-bundle-1.schema.json	3895	3d073e4217dff36b46381c5ee02d9216f2418a52f5521a47881020a620e8de6a
vstd-package-polish-assets	src/verifier/schemas/verifier-polish-workflow-policy-1.schema.json	2135	f01393396d6e2f0b6211e851fc95b3f8515f5a5ce227d2b5769e2004e964522c
vstd-package-polish-assets	src/verifier/schemas/verifier-quality-profile-1.schema.json	3694	3bd66721474d03c741060bd31e9af181243c079abf87489370b1ddf1ce1ce386
vstd-package-polish-assets	src/verifier/standard/PACKAGE_POLISH.md	71372	920ae237b0d327d177eeb70a77365470e29eeb3caaec4b6abbc0a65ebd18cb38
vstd-package-polish-assets	src/verifier/standard/POLISHED_ARTIFACTS.md	12936	d29aef2e55e7cb33ea19e57dba2337717c05e8511e575cc746b900fc0c8eea11
vstd-package-polish-assets	src/verifier/standard/POLISH_INVENTORY.md	10897	3b936cc5c11bc3e0fefaa7d248fa9bac87416dbb047f37ec285f50fe6e006a5a
vstd-package-polish-assets	src/verifier/standard/POLISH_INVENTORY_AUTHORITY.md	8130	e70bc580460ca332fce0984ce2358ba888733588ec0bae1c7727648adc050cb1
vstd-package-polish-assets	src/verifier/standard/POLISH_INVOCATION_LEDGER.md	8725	eb614a39ec98b24613e26b245b3f964d9f6e69956d8b7c698edccaf246efca25
vstd-package-polish-assets	src/verifier/standard/POLISH_PUBLIC_AUTHORITY.md	12760	4d86ab063ff29f2049d4af3773f02dbd354287a9f457f24216ccc02b292d5f20
vstd-package-polish-assets	src/verifier/standard/POLISH_REQUIREMENTS.md	14606	da60150d4effb2a2cc885667460a09811d35f0cbe1cc0b74f16c5cb66c9904ff
vstd-package-self-polish-assets	src/verifier/schemas/verifier-package-graph-self-polish-assessment-1.schema.json	47768	81cf7e37a97ee58fb4f40800fb476b5dbc917307f43d72507aea7f250f5f6f16
vstd-package-self-polish-assets	src/verifier/schemas/verifier-package-graph-self-polish-recheck-1.schema.json	2837	7e8a3fd42ba5fc48c61be14fc58e4a124e42dc22e2c47520f3511a69ec5df6f0
vstd-package-self-polish-assets	src/verifier/schemas/verifier-self-derivation-mechanism-1.schema.json	1321	58f46bac893068738cc97cde8c701c3c1415a1bac322f2cbc0a5f802b5eb9447
vstd-package-self-polish-assets	src/verifier/schemas/verifier-self-polish-native-replay-manifest-2.schema.json	1378	27afa84665704855e5157b4955383668b0f54b0ba295d28562e49d07451541b8
vstd-package-self-polish-assets	src/verifier/schemas/verifier-self-polish-native-replay-receipt-2.schema.json	1477	6a8d915d89a69933f489ff4ab0f5ef6d482f60856508384c4e12be361e9b1a5c
vstd-package-self-polish-assets	src/verifier/standard/CURRENT_TEN_TIER_PROGRESSION.md	5629	d9c568154ae6e67eb039c4c05b0c677a18a594144f0372d3397730c02a7b8c1f
vstd-package-self-polish-assets	src/verifier/standard/PACKAGE_SELF_POLISH.md	13324	d3ec843afd0a19953cd2ce1dc63a6140b8851d3b0cfa54a3e0d30b8417a9780b
vstd-package-self-polish-assets	src/verifier/standard/SELF_POLISH_ESTATE.md	7157	cf62c0b528270886553982b0a6e5d2098bf9c7797f0c5efe65375a964e867ddc
vstd-package-self-polish-assets	src/verifier/standard/SELF_POLISH_EVIDENCE.md	9602	4bd97293bb8bf90345f6079fa9cc0810743416634e2c6ac0a5a6bfdbfcb2cd71
vstd-package-self-polish-assets	src/verifier/standard/SELF_POLISH_FACET_REASONS.md	7936	03e1c09ed9ef28fe7d58e23e8e141b890716925586f76f10ecbf5e80fa776e99
vstd-package-self-polish-assets	src/verifier/standard/SELF_POLISH_STATICS.md	4235	45f2dadad1966d48213322ef785aa1b03d18f398decad7a7096157c65951a1f5
vstd-package-self-polish-assets	src/verifier/standard/SELF_POLISH_TIERS.md	25460	d141e7618a049698ba22e615d2452ffd7ac7ee9f7ab97345bed1d500d323b33e
vstd-platform-evidence-recording	scripts/build_platform_component_report.py	26124	80ffe922c158cfbac45e2e67c4aa0248f344242a62b4de37ed075f0111a4cdff
vstd-platform-evidence-recording	scripts/prepare_platform_release_evidence.py	11980	120d9eef62e2b7b2fd9eb7b3a688c81c6bbc4fd1cac3db31778d286c7fb1b489
vstd-platform-evidence-recording	scripts/pytest_public_evidence.py	1441	9ec72c6e242d3d6117b842868ddc3f2f420a30c5a45818633994074cc8484623
vstd-platform-evidence-recording	scripts/record_ci_coordinate.py	3285	6fb4b1f3f65d699299aaa291c06b86d3afe89872fa7976ec04cffa9713d684bc
vstd-platform-evidence-recording	scripts/summarize_test_skips.py	3313	879113348b516d6b51875e292e55f4997e17316b86a95428f0e9d4ff3c0f9a1b
vstd-prdel-language-assets	src/verifier/profiles/prdel-manifest-2-selection.json	3992	41a9387521882b91e736079172cc42d1570841cbb530165cb7939db237ec4875
vstd-prdel-language-assets	src/verifier/profiles/prdel-native-v2-cli-selection-1.json	4765	8294ac400defb3bf7bd5b8ded5ae95f44e29b1cd9d47e53dbe27b834dd0de9ae
vstd-prdel-language-assets	src/verifier/profiles/prdel-native-v2-cli-selection-2.json	2674	98f9b2415da6a5b32d2ddadb16ad5fd730f6f3e8ee004ccd8aa46ffd4b93769d
vstd-prdel-language-assets	src/verifier/profiles/prdel-native-v2-selection-1.json	9222	c44b538287aaf79d5f3b12d948355cbe2cb9174a7038475e576361261923b3cf
vstd-prdel-language-assets	src/verifier/profiles/prdel-native-v2-selection-2.json	7932	54edc58fbcaed10f203987eaa58e2a70efccb63fb787e981987875ef50cb3a49
vstd-prdel-language-assets	src/verifier/schemas/verifier-prdel-1.schema.json	5735	a5a968484c07fd757e34d6371df3bc1f4f9bad608f229ce81c9107da6f2a3008
vstd-prdel-language-assets	src/verifier/schemas/verifier-prdel-2.schema.json	8095	ac81b17b8c42cbd8cbfa2a285b09f9466d990967a5963fd3a4076ca5bfee58d1
vstd-prdel-language-assets	src/verifier/schemas/verifier-prdel-cli-1.schema.json	1517	563732a1634efe765b5c777301c9165398efc21ab9da681be5de3ff5d66b78b9
vstd-prdel-language-assets	src/verifier/schemas/verifier-prdel-cli-2.schema.json	3750	5aabec8efff97fa7b10450c06e71003ee8bae1ea2ea3afc3556b292ab7583355
vstd-prdel-language-assets	src/verifier/schemas/verifier-prdel-compilation-1.schema.json	4552	8e1eccb03729d4869263c07dfc105a20f3916ca2fb2591bf5214c160778f08f6
vstd-prdel-language-assets	src/verifier/schemas/verifier-prdel-compilation-shards-1.schema.json	6568	46ea7241a6f2f35c98401096b0be19d10d34f6f2ae42083dec3e65b034576536
vstd-prdel-language-assets	src/verifier/schemas/verifier-prdel-compilation-shards-2.schema.json	6872	19bc1cce0f855aa051be2cb6c9d230336d8a9f1de8e3187079434d355d5a38a7
vstd-prdel-language-assets	src/verifier/schemas/verifier-prdel-replay-plan-1.schema.json	4033	57e3a93ba9903869dab0a93773a41b2bda40221f625f40dd1a273dfd1ad572cf
vstd-prdel-language-assets	src/verifier/schemas/verifier-prdel-shard-description-1.schema.json	9313	e93b3223143e82e3528d3666a42bef55b812ad76e1d9cb2d8117d41d1908e86f
vstd-prdel-language-assets	src/verifier/schemas/verifier-prdel-v2-document-shard-1.schema.json	1420	a71bf08e46d85c5cb645ecea1b5b9f2752872f8a403c4a6409caeb753e693e33
vstd-prdel-language-assets	src/verifier/schemas/verifier-prdel-v2-release-subject-2.schema.json	3914	ff6ae310bb0fea81113d538cacb1e60c959c30309488726f2bcef68b6204854a
vstd-prdel-language-assets	src/verifier/schemas/verifier-prdel-v2-shard-manifest-1.schema.json	4374	6836d67d191981d9fd523a82c09a1007dee97d0bc6ce48b6ffe0fec2f121e087
vstd-prdel-language-assets	src/verifier/standard/PRDEL_NATIVE_V2.md	6497	8662c515155ea2107a72a65fdacc70b1d12a6b146dc533213d270eab1dc3491e
vstd-prdel-language-assets	src/verifier/standard/PRDEL_NATIVE_V2_CLI.md	5684	3a41eaa456a628e19e2fefb68e44463cc966c4ac4f218ce414b2e731fa5a7407
vstd-prdel-language-assets	src/verifier/standard/PRDEL_NATIVE_V2_COORDINATES.md	3446	9dd52e393d4fb05a881a188fb8e97b5b1d65471c2b86e86446624f5a94a57428
vstd-prdel-language-assets	src/verifier/standard/PRDEL_SHARDS.md	6412	ca43ee89bca606d06a8569ebad26768e691a1bb177761e94eca449e2fe410b5e
vstd-prdel-self-polish-declarations	examples/prdel_self_polish/definitions.json	4275	5886844139dc69366dc167aca33fbb2219816e9781e4da82db8f76a086188b6a
vstd-prdel-self-polish-declarations	examples/prdel_self_polish/format-config.json	78	0ce3338d2a2790d36405d44ba4a32ab6b648925fa18feda4ecd116914652e687
vstd-prdel-self-polish-declarations	examples/prdel_self_polish/lint-config.json	114	0f8950afc49614cdd488998321b86f601e370d119c19fd67a867bab8b893ce5e
vstd-prdel-source-selection-checks	scripts/check_prdel_v2_selection.py	14742	58f2a11755e9ad33b04cb5b7c096e411d65e8f2ef45b6bf524d50a8d8b57ad19
vstd-prdel-source-selection-checks	scripts/check_prdel_v2_selection_r2.py	34251	ecdf2335ab684780e34ed666c8d92514bfb2bc30b052fcd28bb801b9c8dae123
vstd-privacy-certificate-verifier	src/verifier/domains/contracts/privacy_checks.py	25348	f8f109aabda8d3c4d9ab62aabb69c8ddfc69a2b12cc90c6b83eec11854fda1c3
vstd-profile-architecture-assets	src/verifier/schemas/verifier-graph-assurance-1.schema.json	14656	bbb7932bcd6c2604836cb3f0e16a0297d28de6e23b4e7c48673abe1fa371815b
vstd-profile-architecture-assets	src/verifier/schemas/verifier-grounded-certification-1.schema.json	17849	0e271cff2ddd9a468fcb3d0c02e3a440ca61cca76f18f0373124cb006dfb59ec
vstd-profile-architecture-assets	src/verifier/schemas/verifier-grounded-policy-1.schema.json	3276	505bcdeba0ee634c389aa73ed3a12c04e98b78bd181081bf14f489730612be89
vstd-profile-architecture-assets	src/verifier/schemas/verifier-grounded-request-1.schema.json	7362	083d630d48b2486fef93c2f20e719f5ab8e09a93ce34b823bc645e69f020d709
vstd-profile-architecture-assets	src/verifier/standard/GRAPH-1.md	11736	3c6bb548afabd3fe4a7eb7091d6b9645f535a29b6dd639155d151f978303fc2e
vstd-profile-architecture-assets	src/verifier/standard/GRAPH-2.md	2190	e2159b70417af1c91c3319a39d69290c657daa1af76b0056f626a67348a2d008
vstd-profile-architecture-assets	src/verifier/standard/GRAPH-3.md	2081	4c697603a87f0b7b59b3874114031aa79971cb5cc5f1d904daedda6faac47e13
vstd-profile-architecture-assets	src/verifier/standard/GRAPH-4.md	2140	122eb3d9290de6d048092af425f5c958f4a03b1f0f6f0d383e53e49fabc09454
vstd-profile-architecture-assets	src/verifier/standard/GRAPH-5.md	1921	95ecd2e029a6ac691a6b530952d2539e66f08da5412924c2d578f9380af94db4
vstd-profile-architecture-assets	src/verifier/standard/GRAPH_GROUNDING.md	9913	c9dcfa2cba7de912b06b74895a613de552111f04a6846cf34ba425bd8e61d0d4
vstd-profile-architecture-assets	src/verifier/standard/GROUNDED_CERTIFICATION.md	15901	94137b497e17d131145a8dabc662c36f7a5576914f48aad8c1b6fe2c570d28af
vstd-profile-architecture-assets	src/verifier/standard/LADDER.md	36009	3827c6c3ed84ad1a314cc2fb630dbe0b4db5bca4d101945cb837642ee2cd3910
vstd-profile-architecture-assets	src/verifier/standard/META_TIERS.md	95831	2eba7e79862fc7d898a93830bbb9350cb706203217903dbb0041878262bd4d83
vstd-profile-architecture-assets	src/verifier/standard/VSTD-1.md	11555	a95c9d62d79ff426092b6d32c073a757abd193cffb7d7e7e3f01d4d9563eb820
vstd-profile-architecture-assets	src/verifier/standard/VSTD-2.md	16094	662644483b16c8f327cb4cc92017beb1c5037e178dfbc725ee30e634e819dcc5
vstd-profile-architecture-assets	src/verifier/standard/VSTD-3.md	20981	e00066fab5f5bb187b638425cd21e479fcb62c65785c13cbfbe76797ea85b44f
vstd-profile-architecture-assets	src/verifier/standard/VSTD-4.md	15493	c12df81669102f8a254025645e7dae5d6712b392066ea361f402eb5ed50ed835
vstd-profile-architecture-assets	src/verifier/standard/VSTD-5.md	7632	fa705b42c1f56d0751747a879f6cc9d39551cce5e2d62309f2c72ba3e1576e13
vstd-profile-architecture-assets	src/verifier/standard/WIRE_IDENTIFIERS.md	12883	c49a9b97ff51e500d973cdac3d993eadbdb78af870664303323c565d6c2d1e0d
vstd-proposition-transfer-assets	src/verifier/profiles/proposition-transfer-rule-1.json	412	b4cf102904ff248c048d947b093ae3d89deb4ca16582a8f3744ac7f7f3d1a58c
vstd-proposition-transfer-assets	src/verifier/schemas/verifier-proposition-transfer-1.schema.json	11651	003ce96f7d5f0ffff55954e2ee757fc71529223794fbdc4074594e0b2561453a
vstd-proposition-transfer-assets	src/verifier/standard/PROPOSITION_TRANSFER.md	14272	8184f60c6dd09ffbc4687f175c9a922563eebce86e63b640e5b6716af2fefd4d
vstd-proposition-transfer-verifier	src/verifier/interoperability/proposition_transfer.py	18590	97ca69992ec6f6de21697211758893d304db431556d366a6c9abd6606d2cc4ab
vstd-provenance-hypergraph-ledger	src/verifier/data/models.py	26452	9c0b542a6df0ffac8f707b8542ec8c0c8fc76366b4de64da2fe5d98ebd18b47e
vstd-provider-control-plane-evidence-protocol	src/verifier/hardware/adapters/provider.py	6331	40f37778ed82a206cede015fdf0c0dcd92d4e0c3d9b0eb9e85133265cc4521d2
vstd-provider-control-plane-evidence-protocol	src/verifier/hardware/provider_evidence.py	2552	754afc46c271423d3f8b958d8e7bf1bc753b19ff114306512fc6be5faa0e7137
vstd-public-checkability-assets	src/verifier/standard/PUBLIC_CHECKABILITY.md	20771	f9b6741bbe69ac1ebaeb3a946229deb86a0fb8bee6306cb6d038d0aee9be2d29
vstd-public-cli-dispatch	src/verifier/runtime/public_cli.py	61653	1b5989d1fe5bf5d17cd97fda4bd971e126dcf832ac94381ff8c7808260b834cd
vstd-public-reference-generation	scripts/build_component_index.py	30145	568df945b9e997ab9c19a862ba4cbfc03317c39682fa432504c6fe1466e69ac7
vstd-public-reference-generation	scripts/build_reference.py	34452	433778cf21db74c19351f17cac691be9c6e3873bf302b47d1a1a45fd980eac7b
vstd-public-source-policy-gates	scripts/check_acronyms.py	5533	656fc4afcd518d25a63e2f1c0e560c9d4fb6b3a082e07cad188a7baf83f8536c
vstd-public-source-policy-gates	scripts/check_namespace_closure.py	45541	85726b85a70f107053b69c4f5e4659f527223fe1b2d622e6f515125af1c6e4c9
vstd-public-source-policy-gates	scripts/check_presentation.py	32720	9793d4e474acc9c639c44df3ce42680b630c96acc8caca8aff637cbcac02c85e
vstd-public-source-policy-gates	scripts/check_terminology.py	4212	497077a3c9ca47558941dc1bccaeffa0ce6f89ba99e2f37fbe899cbcef6bd29f
vstd-public-source-policy-gates	scripts/check_time_status.py	976	0799c548af1e4449465b41b27286c318fad1700516ae8c6ce5725e3d64f38698
vstd-publication-state-observers	scripts/check_external_links.py	5864	b6effd7a03e4d19ecb159b3a91f1b58097ae44571596e60c78751e2622f8c4c8
vstd-publication-state-observers	scripts/check_pages_deployment.py	24474	c0636a8864f65d95d835b0077e376926ae244e7c7272eddeb005c099cf68ea87
vstd-publication-state-observers	scripts/check_public_estate_sync.py	21024	3866ebfab8f1512421872050c689b2d40e27cf9061bb36f233042c6d1ec11383
vstd-pull-request-promotion-policy	scripts/check_merge_group_policy.py	8768	2649d3ea95e9f77203cb8c94d11f6e9f93173b828879238a2485bded2a4939da
vstd-pull-request-promotion-policy	scripts/check_policy_notification.py	6608	b904c5cad1353f3aea953822fa3d99649b3a5a70a7d38235c675bd24d5a52868
vstd-pull-request-promotion-policy	scripts/check_pr_description.py	57698	0038f376751305145b9acd67cb63fbbd06e2c16870709e73b2c14cc40872007b
vstd-pull-request-promotion-policy	scripts/check_pr_description_changed.py	16223	85b11dae82a4744afc95f092b325f6565af84572cf1e35bf17f68bef5a91d198
vstd-pull-request-promotion-policy	scripts/check_pr_description_revision.py	13540	a1a423dceeb95c1b9f69e8602db73c8d811081c0044b0e59e94a3d88f66c7184
vstd-pull-request-promotion-policy	scripts/check_pr_policy.py	39661	d6ec9d9ad66639a6b10ffcf7332d72a6f6622ae17cceef1e2b193e5cdf1fa937
vstd-python-public-api	src/verifier/__init__.py	12736	791e8b10f24de0aed7b43e55cbad926dcd80e0047d76fe3ce1426dedd60df576
vstd-receipt-wire-schema-catalog	receipts/schema/vstd1_generic_run_receipt.json	11621	9acf163a6b381043ddeb64e642e9171e010afa87c92bd8a33d53b19b75aa9f82
vstd-receipt-wire-schema-catalog	receipts/schema/vstd1_receipt.json	5742	83f7aba8bc3a41d920a5878d3c43d0e107ac2619ac1b42ffa3207756288fbe4c
vstd-receipt-wire-schema-catalog	receipts/schema/vstd2_receipt.json	10478	bd5cbcc09f12bfcb0f8e07d95d06416ca75afce492b98ac753abb2edb80024ef
vstd-receipt-wire-schema-catalog	receipts/schema/vstd3_receipt.json	40293	8d4231d6e9fe5f6b72cff32bfa5fb1a06a723d32f6974e6b167a185020a25b8e
vstd-receipt-wire-schema-catalog	receipts/schema/vstd4_certificate.json	6320	9ea3814b05ab17be13e21a94a32d239b258ff751f063e991612ec788d34c4009
vstd-receipt-wire-schema-catalog	receipts/schema/vstd4_receipt.json	8925	f703100e19c5bbf0a2046c42f627a4f3667e3d7112e355e80b5fff58c646b710
vstd-receipt-wire-schema-catalog	receipts/schema/vstd5_receipt.json	8434	19ff1c8f9a7941a7aae9dbb5e8c03546d07679692029198971e357fdcb803ec3
vstd-receipt-wire-schema-catalog	receipts/schema/vstd_graph_receipt.json	9256	383f2eca86ed49f2c8274a7e8c8c6774766b9481fdda2eefbdfac8b4f4afd3ba
vstd-refutability-closure-verifier	src/verifier/layer4/closure.py	8984	1a5a2da1492ff4c96709523ecd3fbc00df801902a8cebc716241324af31d17e1
vstd-refutation-surface-policy	src/verifier/layer4/surface.py	7679	5605b0e594c901a27a2a7bc7abfdba0e6d61a9472e712af2487caa81595bbe1e
vstd-relation-boundary-assets	src/verifier/profiles/relation-boundary-mechanism-1.json	354	1c127027d5c007216904918586fa1a447c8e8996bb2b6326f523df31a61f9e5b
vstd-relation-boundary-assets	src/verifier/schemas/verifier-relation-boundary-1.schema.json	8334	8e349eaf33cadd1f9f1f83fcf3e2a1ccb8868546d7afdcdff21c0d168106b66d
vstd-relation-boundary-assets	src/verifier/standard/RELATION_BOUNDARY.md	3745	499933835cdfa4b4d426afff94863819d653a033024e253ebf5a35cc9118c45b
vstd-relation-boundary-verifier	src/verifier/interoperability/relation_boundary.py	27713	75266489ffe8de4d80dcc5b64e6f84c140791f3c35b89523181741cc6dc1374d
vstd-release-admission-utilities	scripts/check_release_boundary.py	9550	0325c7ad47db6d65f3811e99ab7d0f11645dbf3e8f59c9a8b75f46eb44f66349
vstd-release-admission-utilities	scripts/check_release_metadata.py	4396	40ec1c8f29e8f4c18bb1f5de0184151b90f59aa9b0f63f7ed2613a46bb99bc2d
vstd-release-admission-utilities	scripts/classify_release_version.py	1068	4f403fffc686876a1f5eaadf6dc6979099df4c7b783aa88e54b8b92279cf3d9f
vstd-release-admission-utilities	scripts/extract_release_notes.py	2127	95a6e4d54ad2916d5d46af13b671824b125822c1ec481a579bd05a79338ae5c6
vstd-release-artifact-controller	scripts/release_artifacts.py	54945	804a8d7b98402678b620ecb3b54159585de561ae5398be18607f55eff489715e
vstd-repository-admission-assets	src/verifier/schemas/verifier-manifest-object-gate-1.schema.json	3550	86318ac86d12cf18a5472b0bae7bb8b8fc4ba56383aa084ed0d94b0fef0e2716
vstd-repository-admission-assets	src/verifier/schemas/verifier-namespace-manifest-3.schema.json	5563	cb42d3d2e18d56af126f286298373b064369750f8e0fd6320a5e9362ea078b1f
vstd-repository-admission-assets	src/verifier/schemas/verifier-objects-manifest-1.schema.json	3684	cb0989aba753be8ceb3136cfd566a5c3bda50ae14a2801efa3a2e5b8667a4512
vstd-repository-admission-assets	src/verifier/schemas/verifier-objects-manifest-2.schema.json	8601	cbd0323749312ca5cd4fe22baddc9e6e9ced884cea184fecdef510e99ddd74bb
vstd-repository-admission-assets	src/verifier/schemas/verifier-objects-manifest-3.schema.json	5095	167fa94493a227f4238d46b165b7c7b4309a544d81d92f785426ead742fd6c18
vstd-repository-admission-assets	src/verifier/schemas/verifier-objects-manifest-4.schema.json	2910	28015cc55e5c1a2000ce1fc8b3aa731430e623244c71b5df5280008b0f0e8b71
vstd-repository-admission-assets	src/verifier/schemas/verifier-objects-manifest-5.schema.json	2010	f5f0d48eec12c88ad495f8abdacc7e8f99927b9fbf3bbe04f2796d340b1ac525
vstd-repository-admission-assets	src/verifier/schemas/verifier-objects-manifest-6.schema.json	1957	56182a972570893f45327bcafccd723de64fdb4c0afcc0da5ac9cae4d9288d31
vstd-repository-admission-assets	src/verifier/schemas/verifier-package-contract-coverage-1.schema.json	5402	83a754f05dc92764d17ce09b07ce9237f1a2f8cf3e55b055ef17b7bdf30b4d74
vstd-repository-admission-assets	src/verifier/schemas/verifier-package-contract-coverage-2.schema.json	8404	8af877b87f7469b54a05040a1f85b4eb9e4a44b79cbf9d1569bed8c63fdaee83
vstd-repository-admission-assets	src/verifier/schemas/verifier-package-obligation-candidate-selection-1.schema.json	14519	c7ea11f7079f1caad0c4c2cadcf4b8fb5eb07a93664e95cc5beea3e15dcdff7e
vstd-repository-admission-assets	src/verifier/standard/CURRENT_APPLICATION_REQUIREMENTS.md	10766	3d20ac29ee8299305c92578eba7f8e75d02fa79d2043a106e8bf49376db7218c
vstd-repository-admission-assets	src/verifier/standard/CURRENT_NATIVE_OPERATION_CONTRACTS.md	6357	4473106ebe84907edca1a69332689e4500a30f0376105174e64129e0f9112146
vstd-repository-admission-assets	src/verifier/standard/CURRENT_REVIEWED_CONFLICT_LANE_REFUSALS.md	5848	58754a6995a636975f546669e2a85f638e92d2af0faade5f2322f9a1109dca31
vstd-repository-admission-assets	src/verifier/standard/CURRENT_REVIEWED_SINGLETON_PROJECTIONS.md	2111	c96528003473bb7faffde12c15ec337e6956462ca1494fd87cdcb933943c1a3f
vstd-repository-admission-assets	src/verifier/standard/CURRENT_REVIEWED_SINGLETON_PROJECTIONS_BATCH04_06.md	2627	ec32c8c5c041935411bab9e5db357fbd2bd33c9030d1b7aaeb4e1d2b3d5268cd
vstd-repository-admission-assets	src/verifier/standard/CURRENT_SELECTED_NATIVE_CONTEXTS.md	6360	3b1e26da4b2a181c60452ba66508f2dd241c4a1bb9e54b7e5830586c6bcbb307
vstd-repository-admission-assets	src/verifier/standard/EXTENSIBLE_NAMESPACE.md	39812	8bd4afb82c675b582c02b592490a182762037a95150c95d0af70c7690ef55516
vstd-repository-admission-assets	src/verifier/standard/FACET_OBLIGATION_DERIVATION.md	12602	6e7bf2961d56dbc15e0228307ad626c92b660e400d61a6e3e52cac567be9a99f
vstd-repository-admission-assets	src/verifier/standard/NAMESPACE_OBJECTS.md	18126	d9ac55edfb09554d4c37da2f6059b01b3570816d68f1c6cf1109781ad3a57960
vstd-repository-admission-assets	src/verifier/standard/NATIVE_CHILD_LINKS.md	5292	0bf25d6f16c5f01f93016938375e9e5a23edf1087c90c217120ee4c5a57072f8
vstd-repository-admission-assets	src/verifier/standard/OBJECT_CONTEXT_CLOSURE.md	3953	c93f69c0fee4fee801796885a4d7156b82c6985eab8747d050038e717c3734b8
vstd-repository-admission-assets	src/verifier/standard/PACKAGE_OWNER_DECISIONS.md	1205	272dc1e51a93c308bb2156051ce2e485c129067f95ed55151df438c43087acde
vstd-repository-admission-assets	src/verifier/standard/SEMANTIC_CONTRACT_SELECTION.md	4638	5a70619214d9748f83b7b7ef5dd692d6d52efb402715ed10b575f73f061760c6
vstd-repository-admission-assets	src/verifier/standard/TIER_ZERO.md	6774	d7b4563c5ca7838df66f8ee28799a472be174f4caf188e25ddb86d6b24b77bf1
vstd-repository-agent-operating-policy	AGENTS.md	28174	bd5a0db9947b8d31546b5689a13afac22c248f6218cf0cb6a2ba613892f50a88
vstd-repository-agent-operating-policy	CLAUDE.md	188	1a774b8ae530664199f76ea2ca7d7a298a311fd00a6b0a185292b1c3984bb663
vstd-repository-agent-operating-policy	HUMANS.md	10403	02109ae6d7e57595b164c2f045b81b38f2722768cccbdd5b69af2a5a1645f59c
vstd-repository-citation-metadata	.zenodo.json	866	cf81a2cc411d26c4d03c636eaaefa73bef2c5bd5ca9883eece2295e464556877
vstd-repository-citation-metadata	CITATION.cff	600	059918f64b9269481a9f9d39f18be36569b42a930f435f0a7cac615244837ba6
vstd-repository-community-governance-policy	CODE_OF_CONDUCT.md	1408	a797b0deea5218ad747d5b1a8de49954a71c487c15b3d3731a43141368dc8f97
vstd-repository-community-governance-policy	CONTRIBUTING.md	15268	0c8caf0b9d7c5eeaeb9a341935c8b8313b431cdafed583cbc53edfb8074417b6
vstd-repository-community-governance-policy	GOVERNANCE.md	3626	b97028ff1ab49795420b3d228d230f825300bfe04b9301d877d40ad1e86552d4
vstd-repository-community-governance-policy	SECURITY.md	3194	1ca6ad19fcb05324a6502505174ed7ea4dd8ce9fa1688d8aac76f061c1a48dca
vstd-repository-file-and-package-policy	.gitattributes	699	af115bcdee4f4b73856b5187153cd558a1968c0e319f1f113828d9320c687f81
vstd-repository-file-and-package-policy	.gitignore	745	ba38c119f6bb13bf6c262dc6f2052b7b0b574ba594a6c0202b4de74812e70a96
vstd-repository-file-and-package-policy	MANIFEST.in	222	264775ca3dd75ae2b4f93119b24de0be6a73b6bf3aaafeddf748f8a09f23b148
vstd-repository-history-and-roadmap	CHANGELOG.md	73459	5f41a106e407476bd6f802bb936c88e73e7cf8bfb57847e47d2e3a3690aeade0
vstd-repository-history-and-roadmap	ROADMAP.md	50615	864a75a42348d2444e17c47fe878f2fe4e146e33cc6affb4f05b69b165bcdcb7
vstd-repository-legal-notices	LICENSE	11357	c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4
vstd-repository-legal-notices	NOTICE	52	4843948d0633de82e770f75bed6866e90adf20b0abb1e69fd82a38c98437147d
vstd-repository-overview	README.md	76400	3c60faee394a8ff6b62921f0b88fe76f6aadb79547b75fa1babb23fb51a06b92
vstd-repository-release-procedure-policy	RELEASING.md	12378	46eb8c47e8d2c7582df3ecc3de9481d16373c09f4dbcb884532ccd9b7c3ce815
vstd-repository-release-procedure-policy	TIME.md	5517	8d0d8591af13db471249f3ab5a800403e70bcbf937e672ca691d0085579e51df
vstd-repository-source-admission-designs	ADMITTED_ROOT_BINDING_DESIGN.md	7028	321a68033e4c49aa5d56f2416d421524cb1e3a53be855dd187a1737c35405131
vstd-repository-source-admission-designs	EXACT_MATERIALIZED_MEMBER_ADAPTER_DESIGN.md	3337	28f5ca8b810875be8bf3809d29a1f0e482db6bd9ebf1889c2fc89ce3b8449c82
vstd-repository-source-admission-designs	EXACT_SOURCE_SCOPE_READER_DESIGN.md	2701	da88ada6417dbd367c41d9659f940f8f3f6cc819fbf576c197fd1a559e63b575
vstd-repository-source-admission-designs	WINDOWS_ANCHORED_MEMBER_OPENER_DESIGN.md	5944	e2ae36c167be8a9eaffe099053ed7ae37d2a0a37c0ce8490c59d9355514f40f6
vstd-retained-execution-measurement	src/verifier/domains/contracts/spacetime_execution.py	14043	704ccb530eae8a6a8a427994b0c302bf3235f7f3c8cc6bebd4b735724febdacb
vstd-retained-facet-policy-inputs	.vstd/instance-evidence/bounded-structural-20261013/generic-policy.json	309	79c5ff8f8573840aaa43b6e53b16a69789e7dd2b616494dacd958e4ff797e21c
vstd-retained-facet-policy-inputs	.vstd/instance-evidence/bounded-structural-20261013/typed-policy.json	316	0533ba211af658d3afd43b920ef8f1c6ac272411d0dccf08b75c31ee643dd497
vstd-retained-facet-policy-inputs	.vstd/instance-evidence/current-representations-20261013/policy-0.json	316	0533ba211af658d3afd43b920ef8f1c6ac272411d0dccf08b75c31ee643dd497
vstd-retained-facet-policy-inputs	.vstd/instance-evidence/current-representations-20261013/policy-1.json	309	79c5ff8f8573840aaa43b6e53b16a69789e7dd2b616494dacd958e4ff797e21c
vstd-retained-graph-statics-certificate	.vstd/instance-evidence/current-representations-20261013/graph-statics-certificate.json	173665	af478713d5286c9b7b1ce555f9b80608d5b0568b21bbccfc80146ec782f32f7b
vstd-retained-graph-statics-policy-input	.vstd/instance-evidence/current-representations-20261013/graph-statics-policy.json	315	75b3e41e8380ec46bab2606c8f232f481d3447fd93fd3b92141b3882dc0592a5
vstd-retained-graph-statics-request	.vstd/instance-evidence/current-representations-20261013/graph-statics-request.json	1067	25c41efb02020df8601ad713f10dff245e19765c9fd4350615199477c627c537
vstd-retained-model-training-arithmetic	src/verifier/domains/numerical.py	7221	ea6f105e65b2d4d6de530e2ae840c5ffaa4f8ae892a114855554eef70a089981
vstd-retained-object-facet-certificates	.vstd/instance-evidence/bounded-structural-20261013/vstd-invocation-ledger-OBJECT-1.1.certificate.json	3245	08d992006a69aa02d8841d24e6a1fcad6cd35191a6d57dca0c0dda67f1665d31
vstd-retained-object-facet-certificates	.vstd/instance-evidence/bounded-structural-20261013/vstd-manifest-write-OBJECT-1.1.certificate.json	3223	080d82373b6a59ba6c926919f5f9f9f06603d601e41d8a1eba1047efad68f110
vstd-retained-object-facet-certificates	.vstd/instance-evidence/bounded-structural-20261013/vstd-package-object-OBJECT-1.1.certificate.json	3191	c977c797e23e2fc6e79f32977630b901b8f6bf6a13f0fb88470ea40a7a36a3ab
vstd-retained-object-facet-certificates	.vstd/instance-evidence/current-representations-20261013/vstd-invocation-ledger-OBJECT-1.1-certificate.json	3245	08d992006a69aa02d8841d24e6a1fcad6cd35191a6d57dca0c0dda67f1665d31
vstd-retained-object-facet-certificates	.vstd/instance-evidence/current-representations-20261013/vstd-manifest-write-OBJECT-1.1-certificate.json	3223	080d82373b6a59ba6c926919f5f9f9f06603d601e41d8a1eba1047efad68f110
vstd-retained-object-facet-certificates	.vstd/instance-evidence/current-representations-20261013/vstd-package-object-OBJECT-1.1-certificate.json	3191	c977c797e23e2fc6e79f32977630b901b8f6bf6a13f0fb88470ea40a7a36a3ab
vstd-retained-object-facet-requests	.vstd/instance-evidence/bounded-structural-20261013/vstd-invocation-ledger-OBJECT-1.1.request.json	964	518f7441dfc215edfafa33842c12346c8ff1a9e6525cf0868be528d62eea57ff
vstd-retained-object-facet-requests	.vstd/instance-evidence/bounded-structural-20261013/vstd-manifest-write-OBJECT-1.1.request.json	961	087dc7b406672531ecca9182f5064d3a51183d73d8803aef314d5034f6578d4f
vstd-retained-object-facet-requests	.vstd/instance-evidence/bounded-structural-20261013/vstd-package-object-OBJECT-1.1.request.json	961	447f152a595fe3c8e6f1a8a1810657b3ac2c9aab9386187ad0ab9a10ae50d85a
vstd-retained-object-facet-requests	.vstd/instance-evidence/current-representations-20261013/vstd-invocation-ledger-OBJECT-1.1-request.json	964	518f7441dfc215edfafa33842c12346c8ff1a9e6525cf0868be528d62eea57ff
vstd-retained-object-facet-requests	.vstd/instance-evidence/current-representations-20261013/vstd-manifest-write-OBJECT-1.1-request.json	961	087dc7b406672531ecca9182f5064d3a51183d73d8803aef314d5034f6578d4f
vstd-retained-object-facet-requests	.vstd/instance-evidence/current-representations-20261013/vstd-package-object-OBJECT-1.1-request.json	961	447f152a595fe3c8e6f1a8a1810657b3ac2c9aab9386187ad0ab9a10ae50d85a
vstd-retained-selection-policy	src/verifier/domains/contracts/retained_selection.py	3628	a6d4fbbebe7dec3d69b3eab0cc9a8110661fea0087ee20edbe285075608cd77a
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/bounded-structural-20261013/verifier-core-self-VERIFIER-1.1.certificate.json	8844	fbdce95f101633e678f16d88caaae9b09da9c2de0163c9b4283e01ab66422df2
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/bounded-structural-20261013/vstd-actor-ACTOR-1.1.certificate.json	8824	4fc3504a894099343d1633d5c5f79dd8eb2a804a5cdbb9335d5457c6aab2d0ca
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/bounded-structural-20261013/vstd-agent-AGENT-1.1.certificate.json	8824	04714f51fd907b84e59828d81fb82d1fa787c086948a632da3037f7392d5fd54
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/bounded-structural-20261013/vstd-architecture-ARCH-1.1.certificate.json	8827	ea70986c440366fa843fe8e65376fb75f5afe5adbea438f5cb1ada346f68da26
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/bounded-structural-20261013/vstd-benchmark-BENCH-1.1.certificate.json	8828	5d21f7d30dcb41595e939fc7c8a6b6400f2cb5c0dcdb22998c4b83d5cdaa48f7
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/bounded-structural-20261013/vstd-bot-BOT-1.1.certificate.json	8814	1c2b7ecba74396d8dacf7776b54796cad29f6ce9db8fe7fe9da20f4c775beb15
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/bounded-structural-20261013/vstd-collective-COLLECTIVE-1.1.certificate.json	8849	05683dd815643462738b89a516434c03cf98d44acc51f2433486e41d8a951744
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/bounded-structural-20261013/vstd-data-DATA-1.1.certificate.json	8819	1cec328391d2756b80e931d3d315dadd01c3083c61c83c390356e43fa669bc14
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/bounded-structural-20261013/vstd-environment-ENV-1.1.certificate.json	8822	ae6150837956fd6fd1d0de62923678b7d4d7566f7cecdd08381ec42d315e47b2
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/bounded-structural-20261013/vstd-event-EVENT-1.1.certificate.json	8824	a4dedb51f6d8147e494133fb41c0b9eb63db526a9b3ae27a2351a6d61e5a47a5
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/bounded-structural-20261013/vstd-hardware-HARDWARE-1.1.certificate.json	8839	03449013539e688184f06ddaccadaa329919a4b5f907bc322d57f16cea2ee1bc
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/bounded-structural-20261013/vstd-harness-HARNESS-1.1.certificate.json	8834	de321005fb048df36e3f49b278d9f3d848cbae8aa266187243406b373bac2896
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/bounded-structural-20261013/vstd-human-HUMAN-1.1.certificate.json	8824	582dc230625c96c74e5f97d964b330062e61a0dc19bf3501dc2f425785cc2be7
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/bounded-structural-20261013/vstd-hypergraph-HYPER-1.1.certificate.json	8829	5a84017cb200007ccd0e390bf7fa172a4bc782bd7c971d01019e9b1bc5e0ba0d
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/bounded-structural-20261013/vstd-identity-IDENTITY-1.1.certificate.json	8839	5e1160eac8370c4c34522e1ef0a98946a8b156c9d53812ededefa7adaa4546c4
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/bounded-structural-20261013/vstd-invocation-ledger-OBJECT-1.2.certificate.json	8840	14c924b9e39b67b2117193ebd215cb3a2e81534b0f31394fda30d11769f3972f
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/bounded-structural-20261013/vstd-manifest-write-OBJECT-1.2.certificate.json	8837	344416700b47e636b0007c8da0378f9be6e8d45fb79d9ed90384b4e53531678d
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/bounded-structural-20261013/vstd-model-MODEL-1.1.certificate.json	8824	aca8023088e9902ec3061d5fa2eee86d8a2f08f0191d0ad0672ee0928d8e969e
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/bounded-structural-20261013/vstd-owner-OWNER-1.1.certificate.json	8824	f7ca9624508641985c2087aa2f5f0948aa79f5490f2d2db99c68ef4614d90024
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/bounded-structural-20261013/vstd-package-graph-GRAPH-1.1.certificate.json	8832	703a60c36341a97c6557f1d1d6000438da2a9f0ade6e9a1bf79d2c20f4f7239a
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/bounded-structural-20261013/vstd-package-object-OBJECT-1.2.certificate.json	8837	29cb9806c052bd4e60743b2843abac7df43f95885297715522fd012e2fe3880d
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/bounded-structural-20261013/vstd-receipt-RECEIPT-1.1.certificate.json	8834	94d15b6f4865a9db6a7f94388abfb73f55e51d4b111a70a7398fad54ad3cab38
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/bounded-structural-20261013/vstd-role-ROLE-1.1.certificate.json	8819	a9e817e632f32011ae10cd93dda6aa4e86f55968c32b25d055451f4b260b8b8b
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/bounded-structural-20261013/vstd-simulation-SIM-1.1.certificate.json	8821	2e34b94fbcaf59f14c0d70da4444af5f881972150b692520e74f7a153448ec7d
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/bounded-structural-20261013/vstd-space-SPACE-1.1.certificate.json	8824	8cbde8e76167fea6b32efde08a79ce12301e42cf6035a324bc91e3adb2079f89
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/bounded-structural-20261013/vstd-time-TIME-1.1.certificate.json	8819	b35aaed5c08ffccbad18c11f00f0adda244b623e9c4bf9abc9d14ffb64291cdf
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/bounded-structural-20261013/vstd-token-TOKEN-1.1.certificate.json	8824	07510a92dc95508572dda717b5f2f1cef0e98a863ddda2dc04b63d7d15c34e46
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/bounded-structural-20261013/vstd-training-TRAIN-1.1.certificate.json	8827	54836aa3270b3ae7c31b5807977b83c04405938bf468563319f683a01226e8a3
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/current-representations-20261013/verifier-core-self-VERIFIER-1.1-certificate.json	9044	606553025f9b985441136fbaaefba7d16d03e7211c3ced8e8cd4e48117feaeed
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/current-representations-20261013/vstd-actor-ACTOR-1.1-certificate.json	9024	168e5099019e3b9c38a6f7b58c7bf3fddf176be76025be6fbf444d17bcd33714
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/current-representations-20261013/vstd-agent-AGENT-1.1-certificate.json	9024	67035245f3ee387f2b78a7fcf6773555bda2c4c6583343392130504bbf805c35
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/current-representations-20261013/vstd-architecture-ARCH-1.1-certificate.json	9027	2a393b3c4d4f457fbdc3bca48b7c787f067ab4e6e698bf1d6ca90f50034e12b8
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/current-representations-20261013/vstd-benchmark-BENCH-1.1-certificate.json	9028	0f2c4f2166704ccf580b4ef07d17baf8778fb8366663a949cb5a7638a868f735
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/current-representations-20261013/vstd-bot-BOT-1.1-certificate.json	9014	052112e34ed81c3ca79d0c1c7c504cffb16c8ae83247dd671ee3159f64eb89b3
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/current-representations-20261013/vstd-collective-COLLECTIVE-1.1-certificate.json	9049	486475efad720739287647c6d4cbd57f9ee698669684573bc056183760dcf1a3
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/current-representations-20261013/vstd-data-DATA-1.1-certificate.json	9019	b87dad482cdf4b44394cdcd96f56fc70bbcfc2de7e0cf8f9ad3cd3417166857a
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/current-representations-20261013/vstd-environment-ENV-1.1-certificate.json	9022	8dc87f385f3999c1e10a9fa8dc335cbfddacf8d8a4d82a9c6e74976e0fbc6204
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/current-representations-20261013/vstd-event-EVENT-1.1-certificate.json	9024	94510a51f0b8a61b2128fd6a4030fd6438f9589359fb638988f50e6ca68158ac
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/current-representations-20261013/vstd-hardware-HARDWARE-1.1-certificate.json	9039	d7cc28e05c051c236d8f9a1efa60f0653058fb846b08c3bb6925ebc9d00ad8c0
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/current-representations-20261013/vstd-harness-HARNESS-1.1-certificate.json	9034	ab485f53c7168574099ec410f43b41b428efd9fa586658813b8568454a094fba
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/current-representations-20261013/vstd-human-HUMAN-1.1-certificate.json	9024	840fb81d42a72e05495094952673ad23553730010dff1f833e1fb7980d0da0f4
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/current-representations-20261013/vstd-hypergraph-HYPER-1.1-certificate.json	9029	622ad534e39b3641d1eb5b5d98922ea3f3406cd8fddb977d79f04851b2a83142
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/current-representations-20261013/vstd-identity-IDENTITY-1.1-certificate.json	9039	6621beb8a0363dccafb54e4ea9a22316fdac998f33710a46fc9ece430de13c56
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/current-representations-20261013/vstd-invocation-ledger-OBJECT-1.2-certificate.json	9040	69b28eee24ef8b5e20a28a8e3704a96ddf75898dfea4ae745e573a73f685bdb0
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/current-representations-20261013/vstd-manifest-write-OBJECT-1.2-certificate.json	9037	3d923c2e820c7aaa989c0c0041fe5132bb0737b4e21a28f1cafab9201d210496
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/current-representations-20261013/vstd-model-MODEL-1.1-certificate.json	9024	3edc028f5bedc07db9ec5c0584066a58896b9133b2648760027a608e89d2a7ee
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/current-representations-20261013/vstd-owner-OWNER-1.1-certificate.json	9024	2d51c81b101a987e9acbc3b5d37fa198393c2998a1a70a18efca168bbd419f70
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/current-representations-20261013/vstd-package-graph-GRAPH-1.1-certificate.json	9032	f7bcd301fb80a05ebc4398f6f3c2422c87e50fe8ab85ba9be0566e13113abb20
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/current-representations-20261013/vstd-package-object-OBJECT-1.2-certificate.json	9037	9ada0250868cf2cd076e78fb188e5ea1bea84086c144ca2a4ffec5ade7a21a9b
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/current-representations-20261013/vstd-receipt-RECEIPT-1.1-certificate.json	9034	461d9b9a13cd4f5f9eaefa2e3f445d657dd784c798abe138a0cb38dd5f0d6a8c
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/current-representations-20261013/vstd-role-ROLE-1.1-certificate.json	9019	2940434b1d958c6f52f911f50e341d3cc9397b53faf0e33bd2814a1a9117f0a3
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/current-representations-20261013/vstd-simulation-SIM-1.1-certificate.json	9021	884c49a9a03133f401a62cabbed497a600052f555657475f8cfa855ca0494309
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/current-representations-20261013/vstd-space-SPACE-1.1-certificate.json	9024	cc0d86c11a74e8e5d9cffdc188d300d0eef090c1d04def86c65e3c945e0d65a8
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/current-representations-20261013/vstd-time-TIME-1.1-certificate.json	9019	7fa8dc6d8c2c85e8cb3e558859439d61dd54beae9ddb0b6bc19e0d662b7fd27b
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/current-representations-20261013/vstd-token-TOKEN-1.1-certificate.json	9024	80e0003cdd69880cc310d8b91230555194b63d6a32d5f9dee1412dc9e603afde
vstd-retained-typed-facet-certificates	.vstd/instance-evidence/current-representations-20261013/vstd-training-TRAIN-1.1-certificate.json	9027	bcc36edf8db78400dc76000f8ebed07ac80d9c9995b43956592d1ff3e234c3db
vstd-retained-typed-facet-requests	.vstd/instance-evidence/bounded-structural-20261013/verifier-core-self-VERIFIER-1.1.request.json	804	e504dbd1158630c747025b9c6c144d98673f4315d8cc5ebe6f3a9188e10a00aa
vstd-retained-typed-facet-requests	.vstd/instance-evidence/bounded-structural-20261013/vstd-actor-ACTOR-1.1.request.json	790	bfe394bcb8e4a4fe260bcc2e0a312754a54bc1428cdfe1c95125768ee40d54dc
vstd-retained-typed-facet-requests	.vstd/instance-evidence/bounded-structural-20261013/vstd-agent-AGENT-1.1.request.json	790	3f713e7816110d48553d0cb16107caa0e29dbe502eebf5f526298bf5c10c8d71
vstd-retained-typed-facet-requests	.vstd/instance-evidence/bounded-structural-20261013/vstd-architecture-ARCH-1.1.request.json	795	dd915b22600d3db5b64e05c346cc53194a4a49bbadb95881084f2faea1931e1f
vstd-retained-typed-facet-requests	.vstd/instance-evidence/bounded-structural-20261013/vstd-benchmark-BENCH-1.1.request.json	794	857cb0ec5fa1bf8aaa864b4cb1f0fb83e860fd5adbcf6fc99793c797ecf22291
vstd-retained-typed-facet-requests	.vstd/instance-evidence/bounded-structural-20261013/vstd-bot-BOT-1.1.request.json	784	71544a43038eb30b6ffba234350aeb3961d526cf519b2ea98638933be9e454df
vstd-retained-typed-facet-requests	.vstd/instance-evidence/bounded-structural-20261013/vstd-collective-COLLECTIVE-1.1.request.json	805	981d63fbe7d5b5648ab976e4b5e3d4b73922fcd5b33ece71773cede35e248316
vstd-retained-typed-facet-requests	.vstd/instance-evidence/bounded-structural-20261013/vstd-data-DATA-1.1.request.json	787	0cac6caec5b779bf43fdafe98c6a5464d75c89d5ed99c69934c2233f470bcccb
vstd-retained-typed-facet-requests	.vstd/instance-evidence/bounded-structural-20261013/vstd-environment-ENV-1.1.request.json	792	5d5eb16400afb06055adc57735f2c7d21688265876c528c712c56d137a72e520
vstd-retained-typed-facet-requests	.vstd/instance-evidence/bounded-structural-20261013/vstd-event-EVENT-1.1.request.json	790	a307c48eb03d1674f05dfe6fd884f3f6d8a3d1c8c0aa010aa3f47b5b9398f3db
vstd-retained-typed-facet-requests	.vstd/instance-evidence/bounded-structural-20261013/vstd-hardware-HARDWARE-1.1.request.json	799	4654159905336cde96f1505a152edb13a35df8365613b07d7f16c279884a689d
vstd-retained-typed-facet-requests	.vstd/instance-evidence/bounded-structural-20261013/vstd-harness-HARNESS-1.1.request.json	796	7e3af6ac188dbaafa8133019783276c1c74b7efdd8c2c694e6e2b62dbf3dc701
vstd-retained-typed-facet-requests	.vstd/instance-evidence/bounded-structural-20261013/vstd-human-HUMAN-1.1.request.json	790	1a2b65dc72f376331f7ea1c01e85bfc05ebb88c28e7da7f05f149d6b5c24fc0e
vstd-retained-typed-facet-requests	.vstd/instance-evidence/bounded-structural-20261013/vstd-hypergraph-HYPER-1.1.request.json	795	9e37000e20d218c8c10ca2f9d988fbb4ec1e10306aa9beaa006b3b95c30f8fa0
vstd-retained-typed-facet-requests	.vstd/instance-evidence/bounded-structural-20261013/vstd-identity-IDENTITY-1.1.request.json	799	6fcfb771217f1e5940da5403342db98d107b476c524be2165525d94687a7efaa
vstd-retained-typed-facet-requests	.vstd/instance-evidence/bounded-structural-20261013/vstd-invocation-ledger-OBJECT-1.2.request.json	804	c120b236ed285ceceaf2d668102962f115cea4e57cacf81a84e6fdaee022db3d
vstd-retained-typed-facet-requests	.vstd/instance-evidence/bounded-structural-20261013/vstd-manifest-write-OBJECT-1.2.request.json	801	29b22d1e71eb552f6be588607ead4a23800167ba61af9db096bbbb8a3b459b72
vstd-retained-typed-facet-requests	.vstd/instance-evidence/bounded-structural-20261013/vstd-model-MODEL-1.1.request.json	790	cd339d089c3ce4ce2b53da9b7289612bd4a3272be009f1447d16703abc3dccf9
vstd-retained-typed-facet-requests	.vstd/instance-evidence/bounded-structural-20261013/vstd-owner-OWNER-1.1.request.json	790	5b67dc9175d3efc04c26470da76544dcd2ea5f575ada16d296c7656cd185bcf3
vstd-retained-typed-facet-requests	.vstd/instance-evidence/bounded-structural-20261013/vstd-package-graph-GRAPH-1.1.request.json	798	1aebac3866d7275273386ece5b1c061415e078c87b06f3c6cb81e88e8b5e4466
vstd-retained-typed-facet-requests	.vstd/instance-evidence/bounded-structural-20261013/vstd-package-object-OBJECT-1.2.request.json	801	f449d0854a171f62412c5caa5ad34f3b0e79d045e949120c24be567c6868b131
vstd-retained-typed-facet-requests	.vstd/instance-evidence/bounded-structural-20261013/vstd-receipt-RECEIPT-1.1.request.json	796	81bdf011a62a92796865b3e39a5099e0e4422f13f07638cbe34506ab7e31af04
vstd-retained-typed-facet-requests	.vstd/instance-evidence/bounded-structural-20261013/vstd-role-ROLE-1.1.request.json	787	4eb31e05f3b4ce710996510e8dc0b951ba1327d4972bc64167f855e012dbae3f
vstd-retained-typed-facet-requests	.vstd/instance-evidence/bounded-structural-20261013/vstd-simulation-SIM-1.1.request.json	791	4eaa3c8b2781b70df3ed026c8f5024a5863076b1a725efc0f57b1b9fa1776f6c
vstd-retained-typed-facet-requests	.vstd/instance-evidence/bounded-structural-20261013/vstd-space-SPACE-1.1.request.json	790	899dc8bbef71a0d0a66f3ec1d27cec23769b52b015948ae667ecd9119ac22728
vstd-retained-typed-facet-requests	.vstd/instance-evidence/bounded-structural-20261013/vstd-time-TIME-1.1.request.json	787	48f3742ded4840beea25b3f657559e6d510b693a2f462eefa12c09c26d5f3b24
vstd-retained-typed-facet-requests	.vstd/instance-evidence/bounded-structural-20261013/vstd-token-TOKEN-1.1.request.json	790	c6406846c61b6fd84262133609b35868c6046974a19b24ca7c602ee78e6b7f4e
vstd-retained-typed-facet-requests	.vstd/instance-evidence/bounded-structural-20261013/vstd-training-TRAIN-1.1.request.json	793	90f4e3b418aa47c2adae7de8f24d0e68f22da97b5fb9616d028e537684adecbd
vstd-retained-typed-facet-requests	.vstd/instance-evidence/current-representations-20261013/verifier-core-self-VERIFIER-1.1-request.json	804	a9bf64a5363a52cd85e81a44c26f7d961b95c81b36cf9203e4e3d913e0018996
vstd-retained-typed-facet-requests	.vstd/instance-evidence/current-representations-20261013/vstd-actor-ACTOR-1.1-request.json	790	d3f771079c2ab3282cebabd2aa1e8009fda8cdba62fc2b966bde5b1be26315f2
vstd-retained-typed-facet-requests	.vstd/instance-evidence/current-representations-20261013/vstd-agent-AGENT-1.1-request.json	790	ae3c255a9b5d0f2d889142f3a81ff5f9c97716442b72c4249e6edeb62af246b6
vstd-retained-typed-facet-requests	.vstd/instance-evidence/current-representations-20261013/vstd-architecture-ARCH-1.1-request.json	795	e1025d0ad0cb4dd0a6072b4fce6ba64a52d5e7ac4cba3a09def09c9625e29f48
vstd-retained-typed-facet-requests	.vstd/instance-evidence/current-representations-20261013/vstd-benchmark-BENCH-1.1-request.json	794	78d33fa568054b3d5b52b24ce154bf2e6fbca6d6ca5831123c15e02d2a15125f
vstd-retained-typed-facet-requests	.vstd/instance-evidence/current-representations-20261013/vstd-bot-BOT-1.1-request.json	784	38323d398147ea37a3624d85e424eb180920d7f3deeb972f5d1c6f26b0436c07
vstd-retained-typed-facet-requests	.vstd/instance-evidence/current-representations-20261013/vstd-collective-COLLECTIVE-1.1-request.json	805	4726b1d85c82184617c644ad345f434c039313f749f829df2b6f1063280e7cd3
vstd-retained-typed-facet-requests	.vstd/instance-evidence/current-representations-20261013/vstd-data-DATA-1.1-request.json	787	af177239817c2112f1846a8c7b6994258d1470ec53bc693099e0dc985cba054a
vstd-retained-typed-facet-requests	.vstd/instance-evidence/current-representations-20261013/vstd-environment-ENV-1.1-request.json	792	e5802abb21753b54580e9656211ff646732695291aae73d5202d42171d0b07f4
vstd-retained-typed-facet-requests	.vstd/instance-evidence/current-representations-20261013/vstd-event-EVENT-1.1-request.json	790	2245ae697cbd86d3c25da40370f25f03dbbcfb4af9bb3eec96158854a5bad0d4
vstd-retained-typed-facet-requests	.vstd/instance-evidence/current-representations-20261013/vstd-hardware-HARDWARE-1.1-request.json	799	e9c73663381c77e19f51e32878788a37a66d6fa999626f01914818e8bbdba136
vstd-retained-typed-facet-requests	.vstd/instance-evidence/current-representations-20261013/vstd-harness-HARNESS-1.1-request.json	796	4f7738ce0371b17dca17298f0a6d3cab2a237fc8fada4d4eb2965b0b43b95d31
vstd-retained-typed-facet-requests	.vstd/instance-evidence/current-representations-20261013/vstd-human-HUMAN-1.1-request.json	790	da2a64d806a710db9f504f84c809ce08332be5d649ea124d6e2cda69670a6916
vstd-retained-typed-facet-requests	.vstd/instance-evidence/current-representations-20261013/vstd-hypergraph-HYPER-1.1-request.json	795	dcd6f520fac27f40a0369ff33d6af89c527aecc99c6d798fa9a7741ab7278cbf
vstd-retained-typed-facet-requests	.vstd/instance-evidence/current-representations-20261013/vstd-identity-IDENTITY-1.1-request.json	799	a0c3ac212d9beaed1d41f26d1bb33abd114b8ce77277449a1a9b08fe951df21e
vstd-retained-typed-facet-requests	.vstd/instance-evidence/current-representations-20261013/vstd-invocation-ledger-OBJECT-1.2-request.json	804	83c544f54a6ea1d24d41362a8ef497416231220b4b6f6ecf022c363efbd8bd1c
vstd-retained-typed-facet-requests	.vstd/instance-evidence/current-representations-20261013/vstd-manifest-write-OBJECT-1.2-request.json	801	43493c1187c83edeba7a086ae4d5fd4e5c645610300048381865fb897cabf251
vstd-retained-typed-facet-requests	.vstd/instance-evidence/current-representations-20261013/vstd-model-MODEL-1.1-request.json	790	6aa832e98074afdd771538c46cea31653cfacb56d80eba19a9a1c2eb67280cbe
vstd-retained-typed-facet-requests	.vstd/instance-evidence/current-representations-20261013/vstd-owner-OWNER-1.1-request.json	790	e1220a3b90a762fbc4aebfb198424e713b49bf8430fcdf6e87686f9bd3f8dcd7
vstd-retained-typed-facet-requests	.vstd/instance-evidence/current-representations-20261013/vstd-package-graph-GRAPH-1.1-request.json	798	0045753beaef551448d0f6a0e498771283e7959cd47d658bee7e9d9595152c2c
vstd-retained-typed-facet-requests	.vstd/instance-evidence/current-representations-20261013/vstd-package-object-OBJECT-1.2-request.json	801	abb26036b7588e741b5ce7a35001f1e1ad47bda07241b5f45ae9247f1292830f
vstd-retained-typed-facet-requests	.vstd/instance-evidence/current-representations-20261013/vstd-receipt-RECEIPT-1.1-request.json	796	6e5ef824e95ade86b82b153687d3508c5e4c873fd51540e019fabf6162cbcf98
vstd-retained-typed-facet-requests	.vstd/instance-evidence/current-representations-20261013/vstd-role-ROLE-1.1-request.json	787	b58cd9445ffb34fb279af54716086b3c9107771d96535d62cc1ef9625c3afd12
vstd-retained-typed-facet-requests	.vstd/instance-evidence/current-representations-20261013/vstd-simulation-SIM-1.1-request.json	791	bd85f792f4c3da6a9579ab4132f04b5569714a07f5f9f59869b64d77706c7381
vstd-retained-typed-facet-requests	.vstd/instance-evidence/current-representations-20261013/vstd-space-SPACE-1.1-request.json	790	ecd7baded3369287a88ce32917549f323890908966553e026946df71bd1edec6
vstd-retained-typed-facet-requests	.vstd/instance-evidence/current-representations-20261013/vstd-time-TIME-1.1-request.json	787	c9fcceaec96abb93950dbddc88a2b3c2cff51acc86851093018cab6862e579c9
vstd-retained-typed-facet-requests	.vstd/instance-evidence/current-representations-20261013/vstd-token-TOKEN-1.1-request.json	790	a91cecbeaeb5d544088fd70265ce9a36b3dac0b84e770470703b2954e0e48f1a
vstd-retained-typed-facet-requests	.vstd/instance-evidence/current-representations-20261013/vstd-training-TRAIN-1.1-request.json	793	e6bd10fce8be5193f0ab94f6ad52cdf6c9a128e9ce2a037f189488a529d3dc81
vstd-reviewed-conflict-refusal-policy	src/verifier/domains/contracts/reviewed_conflict_lane_refusals.py	87704	797af75ca40059bc841f142924bc8a6b30c4e23f78e0764801ee6ec4596ebbc9
vstd-reviewed-singleton-projection-policy	src/verifier/domains/contracts/reviewed_singleton_projections.py	35835	8bae476a9b1be52aad88bec041f375f43b35e796d5deabe26171d858aac24995
vstd-reviewed-singleton-projection-policy	src/verifier/domains/contracts/reviewed_singleton_projections_batch04_06.py	27123	1c806915594a113fcd2292a43a5947110c42f16da935b2f7333b5286f946a826
vstd-risc0-proof-boundary	examples/zizk_artifact_first/risc0/CLAIM_BOUNDARY.md	3265	677456bc8d01c33b5a73b722e98e6d887f3c5b30880b9e939ae909e8513790a8
vstd-risc0-proof-boundary	examples/zizk_artifact_first/risc0/README.md	9273	717db559638dab8f155d08062472cfc8ef8f8053882da01e733625be87a1abde
vstd-risc0-proof-boundary	examples/zizk_artifact_first/risc0/ROUND1_ZERO_KNOWLEDGE_REPORT.md	9901	a3b0cdc18e81216cedd3adcaaa65119d20cd755eaa530e2a5d9219d26eda1758
vstd-risc0-proof-boundary	examples/zizk_artifact_first/risc0/THREAT_MODEL.md	5932	2b7facc6abb584dbea6bf8aa87a24aa148e2c7a6e5e3711c2e43fcd77c59445f
vstd-risc0-proof-boundary	examples/zizk_artifact_first/risc0/fixtures/README.md	1076	b8d3987ae9efbaaf7fb1eaf46b5d63435e5005651ec38317ea5b27977c02fa54
vstd-risc0-proof-environment	examples/zizk_artifact_first/risc0/.gitignore	61	63a42021ab4fac2d6a374bedbf5786a4c6e0633c04791dc3f0da66feb2f27df0
vstd-risc0-proof-environment	examples/zizk_artifact_first/risc0/Cargo.lock	89841	22649aec332451586fe23d31a451082e875151f128cc8794593d1be4b0e3821d
vstd-risc0-proof-environment	examples/zizk_artifact_first/risc0/Cargo.toml	205	8586f3d73910b6a4a3f4bb9fc673930fb9ecef3e82982a6d3d69f570342f0aba
vstd-risc0-proof-environment	examples/zizk_artifact_first/risc0/host/Cargo.toml	380	f7f2736bf4d019a07a4c06f9270fa6723ab1a68564000de30cc11deb82968949
vstd-risc0-proof-environment	examples/zizk_artifact_first/risc0/methods/Cargo.toml	191	32752108f0bada9ed263c0f2fba9b4bf0c6883ef9891dc240aa4e1247925ee3e
vstd-risc0-proof-environment	examples/zizk_artifact_first/risc0/methods/guest/Cargo.lock	36612	1c1ef45133eb24090dfc136a479c1e007b0d2a6bab9b9ae0954a25f03dea27e9
vstd-risc0-proof-environment	examples/zizk_artifact_first/risc0/methods/guest/Cargo.toml	236	6991f064c33f0e6a322333eeddad7833078f0b87395749f8b11aee0a7c188b66
vstd-risc0-proof-environment	examples/zizk_artifact_first/risc0/rust-toolchain.toml	75	fc334ef0a9281c6739a9324d864eee1b603630f2b40e20e24bd8085dddce76f9
vstd-risc0-proof-environment	examples/zizk_artifact_first/risc0/types/Cargo.toml	156	381dc1505a77f455d54a55728613a6425cf3b59fe116df902995d55ed57b3152
vstd-risc0-proof-host-controller	examples/zizk_artifact_first/risc0/host/src/main.rs	16112	968b8dc95b87f5ffe39f12a00107f72189b4b34d327eacf83a9aec0fb297141b
vstd-risc0-proof-host-controller	examples/zizk_artifact_first/risc0/scripts/run_real_proof.sh	529	fdf416d91a40b33982cfaa645f3775a2da1816114f71300825d63a7bd619de90
vstd-risc0-proof-host-controller	examples/zizk_artifact_first/risc0/scripts/verify_recorded_proof.sh	988	d059e7057cd02bf8e214e6fdd31fe9d80e69447b421d72972eba64ba2ca9df68
vstd-risc0-proof-program	examples/zizk_artifact_first/risc0/methods/build.rs	48	d3d0aa4add6d6294b4cd9199c9b7162187b7383980cda986051fe94497334f75
vstd-risc0-proof-program	examples/zizk_artifact_first/risc0/methods/guest/src/main.rs	2455	c341c67016deafa7b744481d34031542f9e3b395ab904f2173d97c10a72be935
vstd-risc0-proof-program	examples/zizk_artifact_first/risc0/methods/src/lib.rs	51	902d56d952004dd42e65c148a4b537710f869054556528b25ed3e67d050bb255
vstd-risc0-proof-program	examples/zizk_artifact_first/risc0/types/src/lib.rs	2038	69f9b66c60bee93e85349e07af9a5f6724d372e5da0107a2d4aeae4c8b7991f8
vstd-risc0-recorded-proof	examples/zizk_artifact_first/risc0/recorded-proof/public.json	2590	188098e6ba1ac940475f15e0a4304ff08d678d98a9ed708dbe41dc6dde596b76
vstd-risc0-recorded-proof	examples/zizk_artifact_first/risc0/recorded-proof/receipt.msgpack	301835	04813c4757ba4efbdad9d51d50d7402f3a98f6c23e53b9b58cce8af12ef9caa2
vstd-risc0-recorded-proof	examples/zizk_artifact_first/risc0/recorded-proof/self-test-results.json	377	e4c1bff21fb6161221276157fa96af6661af8635da35970ba12e462881f2c6fe
vstd-root-uv-dependency-resolution	uv.lock	571035	bdcc3dc0714806b473182f1eb81b20be9cc45cbd9889d829aadc47c1a4a55447
vstd-runtime-authority-correspondence	src/verifier/interoperability/runtime_authority_correspondence.py	53552	6171c50bdb77aa56978bd336d776cebddfe8d30745801f9d8c5b2c2c33a5c092
vstd-runtime-authority-correspondence-assets	src/verifier/profiles/runtime-authority-correspondence-profile-1.json	1710	182b39577d507d72a583a4e1dbba21418fc1e480aac48037c01dc3a7bfbe8d25
vstd-runtime-authority-correspondence-assets	src/verifier/standard/RUNTIME_AUTHORITY_CORRESPONDENCE.md	4515	a599d2381cd231defcc178fadb208c43b024bd65b38996f4372fac816b00a57a
vstd-schema-package-marker	src/verifier/schemas/__init__.py	79	246ad4978d8c0e335372a544b91022879c9801f247bb2df1c5cf3be2f835607e
vstd-scitt-comparison-catalog-entry	examples/scitt_native_interop/catalog_entry.py	13129	2ad8a7698ca1b8ae3b02946e884d6ca71af5b89e713d38e05cd01268d0f6a981
vstd-scitt-distribution-fetch-controller	examples/scitt_native_interop/fetch_distribution.py	12087	abd44ede92fd51afa6a82d360f71b8da7fbae885fcce5dffe1c12458f7981216
vstd-scitt-distribution-staging	examples/scitt_native_interop/stage_distribution.py	6999	fac9f4de6e132719d2a64ce3718e61280b534c01c78aa6bf4aa204eb42057adf
vstd-scitt-local-log-specimen	examples/scitt_interop/README.md	8751	7ca011b0c32cd41cd727530c75b4351b1549bdab62658c9762f2741a5c8d5993
vstd-scitt-local-log-specimen	examples/scitt_interop/artifact.txt	51	39c442988b425a1e4cc7c6bb41d4fb35046dea61a5be3cdf39a582b054eae341
vstd-scitt-local-log-specimen	examples/scitt_interop/demo.py	28846	029792973e032cb88d848e409440c6e1daf625038e6e8c6acd51f25226b6d6d9
vstd-scitt-local-log-specimen	examples/scitt_interop/generated/boundary_demo_result.json	2349	03a7108c68a31a99a6b198d4df39774f1a4113a7bb944a552febb6de967635e8
vstd-scitt-local-log-specimen	examples/scitt_interop/generated/issuer_public.pem	113	45b82e3528f834817db06868146f1a565badc739aeeeba864894778a7cd46db7
vstd-scitt-local-log-specimen	examples/scitt_interop/generated/log_public.pem	113	e3272849658664b4b237ad6028d900584a7719c505af526a3c5a2b6e795f5d79
vstd-scitt-local-log-specimen	examples/scitt_interop/generated/receipt.cose	250	700df05d3c99098f8dbabb0757bf24fbe46073aa3823e1f5612bb373f426cfea
vstd-scitt-local-log-specimen	examples/scitt_interop/generated/registration_template.json	7081	17fd199e17bfcac30865f28b001a7e269f68da1c595dab4a47f3201ae9f667b8
vstd-scitt-local-log-specimen	examples/scitt_interop/generated/signed_statement.cose	5105	3e6f2a928abc6162511d648305a91b7fa242803f4b607c4beb91a0d8ab8391b5
vstd-scitt-local-log-specimen	examples/scitt_interop/generated/transparent_statement.cose	5361	c75ff44dcc7b9630a05ad5c0040bc4c5dbb89651d47f345a18fdb4ddcb1bca7b
vstd-scitt-local-log-specimen	examples/scitt_interop/generated/verification_result.json	4816	9d5fe58d5ae277fdbff4daa3ca6481c2ef2c0ace33a2ba6740130cab70bf80ea
vstd-scitt-local-log-specimen	examples/scitt_interop/generated/vstd_receipt.json	4766	a2b1f51b417b518cccbc58e849b1596695c68706f57426e73c826ac05c20b737
vstd-scitt-local-log-specimen	examples/scitt_interop/generated/vstd_scitt_payload.json	4772	35e2e6d2e15c983ba777fb91532bcad6680926905842ebcc3cc8540a7950d821
vstd-scitt-native-comparison-plan	examples/scitt_native_interop/README.md	26493	65946d824eddbbc472d3c02ad509e9be6ffd92acb82e4f137d7d839c97974a2e
vstd-scitt-native-comparison-plan	examples/scitt_native_interop/planning_geometry.json	6037	356e98f536a3c9a5becfac439205d610dead1cde4d1913da0fceb4cba2cf27cd
vstd-scitt-native-execution-harness	examples/scitt_native_interop/native_runner.py	22774	4d5d994602107e2d1ad7737c720abf9bfa8a19f65830809a9773bf9f8a2c435b
vstd-scitt-native-execution-harness	examples/scitt_native_interop/statement_mechanism.py	12402	a3dde2c69af62bfb5581f102a6aac60f9b7a6c6ef76ffbb81d83c16d5c175c33
vstd-scitt-native-package-marker	examples/scitt_native_interop/__init__.py	83	a4097ffde98cd408c39e43284bea692ae7deef819e9fe5c09dac60f954a4d2a4
vstd-scitt-recorded-comparison-verifier	examples/scitt_native_interop/package_comparison.py	23661	a83c95b58722647f4520177c98e63e82e421ebaa77423677cd045b05009d87dd
vstd-scitt-requirement-consistency-verifier	examples/scitt_native_interop/python_requirements.py	22128	7ec7696438c9bad9c9adecf2485e92d194d30c5a81b5012ccf0f23d459599853
vstd-scitt-source-freeze-transaction	examples/scitt_native_interop/freeze_reconstruction.py	9105	548aa2365572b9d81effc447499a71195de302b4af276df1dfa1707be5d15d24
vstd-selected-digest-verifier	src/verifier/interoperability/selected_execution.py	18567	313d2bbd01392c7b2792b37f8c82454e117a17436e496cd246997dfd275e7920
vstd-selected-native-context-assessor	src/verifier/domains/contracts/selected_native_contexts.py	19087	90d280bbd1a4579b249e50a41533db65bbd306fddf80a4327f920b05f88dd4d6
vstd-selected-secret-gate-assets	src/verifier/standard/SELECTED_SECRET_GATE.md	2968	a0f72b41330dc0f1a2607bced6b12afcb49105087af35d811c16791eca01e430
vstd-selected-validation-guide	examples/selected_validation/README.md	9891	22fcff31caea8de669574d39c37cf98bf78634b6e10ffcf86fa78101847d357d
vstd-selected-validation-subjects	examples/selected_validation/artifact.txt	17	51528c18af66b4150ebb77dd2392a1db2a4d1b55f182e7626ac4830b5ba951a8
vstd-selected-validation-subjects	examples/selected_validation/pantry.txt	11	7fc4fd6f9214ff1a2f0e0f1f83b977dae43db13fc30208d6590236fc51433915
vstd-silo-composition-qualification	src/verifier/interoperability/composition_qualification.py	8298	7254751513b7967e0377dcd122368843ff0073ed08081d955a253be513c562c9
vstd-silo-protocol-assets	src/verifier/schemas/verifier-silo-assessment-1.schema.json	1441	809e15c3340a6ec5e2d445f90d8b53f980cff318cd093e0438643f72fff4c49f
vstd-silo-protocol-assets	src/verifier/schemas/verifier-silo-assessment-receipt-1.schema.json	810	374ee0de92a98d2724da89299bc47f29a9be29bb4067d985ba191548581db21f
vstd-silo-protocol-assets	src/verifier/schemas/verifier-silo-composition-1.schema.json	970	1e469dde0b1a29859d9f7b09ddfc3760acbefdafe3b36b77cb23d6b2dbde09a4
vstd-silo-protocol-assets	src/verifier/schemas/verifier-silo-composition-assessment-1.schema.json	1737	0b35bf1bf76cf0e4a7d9ac59db3815421f121edbf4141b4d6c31ceaa2b69c54e
vstd-silo-protocol-assets	src/verifier/schemas/verifier-silo-composition-assessment-receipt-1.schema.json	1371	ade8744f5fa01fd5ebdc23fb55bcbf2dfe09edfb35bbe1ce91fa8d2e950178ff
vstd-silo-protocol-assets	src/verifier/schemas/verifier-silo-formation-receipt-1.schema.json	43443	d9fd6243e79d46b2a99145c2e20aa9c97fea3e64a6280a3da4be2fb0b632c27b
vstd-silo-protocol-assets	src/verifier/schemas/verifier-silo-transfer-1.schema.json	2285	a573853e8b230aeff801aa56b6170e364c6619cf94d5c4b3f13d94c48773fd90
vstd-sim-grounding-verifier	src/verifier/domains/contracts/object_grounding.py	28377	0d4c7fac5f4e1c004b9a92dc41a25e0623188ab86ad67f8a75fad7cce4d71d5a
vstd-sim-host-time-mapping-verifier	src/verifier/domains/contracts/spacetime_mapping.py	11047	bc4c8a911c69c4f915ef1e509cb5d1be55ff1f3751d186a711f69e59a6d303c8
vstd-sim-trace-assessor	src/verifier/corrigibility/simulation.py	35591	56883fcbf742194f9278bb12984b76a349cb30f4d3c7ca4a4ee14f295dc2cd6b
vstd-simulation-risk-receipt-assets	src/verifier/schemas/verifier-risk-profile-2.schema.json	2316	333e59ddcae38fd802fe9376c4ee6ff37fd8a0c527dee16bbb9d78c261130201
vstd-simulation-risk-receipt-assets	src/verifier/schemas/verifier-simulation-receipt-1.schema.json	2240	6df4c5da86b44d519dfc944d6697d48d4e546da17749616160e883572528ad8c
vstd-source-grounding-assets	src/verifier/profiles/source-grounding-mechanism-1.json	391	337a71d92fd79d297a22f7577c2de45f23f8cae6470f7e375819d12dcbeb9f75
vstd-source-grounding-assets	src/verifier/schemas/verifier-source-grounding-1.schema.json	8249	e6e1cbca4fad1a72858ce4864202f5b8cfcfb84505c5c01771f906183bd0b356
vstd-source-grounding-assets	src/verifier/standard/SOURCE_GROUNDING.md	4049	dd874c890ad675fe43cb36d5e63d11b829d8b371d0866e7d7bfdcc6a8c0e778a
vstd-source-grounding-verifier	src/verifier/interoperability/source_grounding.py	28009	6a1864abbfbcc7cf8c7143da938f3feb1f7ba1feb810d61e7e1915bbda2e53ad
vstd-spacetime-capability-measurement	src/verifier/domains/contracts/spacetime_profiles.py	17159	b203e6e8a17fa014a6e0ea3810976eefb6005f995698334c05f3f06e6103dc47
vstd-spacetime-context-assets	src/verifier/standard/SPACETIME_CONTEXT_EXTENSION.md	7600	fb6a0366ac6db341de2aa16f11dc5f32d92870470accfbda7f424d7c851dd1d1
vstd-stored-component-export	examples/stored_components/README.md	10417	f12f59b12ff8424200de2042ba2398a48ae3389797cdbae504fef9366465436a
vstd-stored-component-export	examples/stored_components/build_reference_package.py	13248	3409fd8b2b386501975084b1c340329aec9b2f7c5a51fdf48542082c65f652b5
vstd-subject-security-chain-verifier	src/verifier/domains/contracts/subject_security.py	22187	5e2d95f9277fd0fa8987645adb38fd29e8dd7bdd6c5ad9de39327b7d7eb9abf3
vstd-temporal-comb-measurement	src/verifier/hardware/time_comb.py	14020	2ccafde61c4ce8573541d168d116dea5d2ef33270f24f694aa60720a0972136f
vstd-tesla-cage-contract	src/verifier/corrigibility/tesla_cage.py	15235	8a4c0c9efd05dae32ea6c42794b916136d02eccdaa2a6c126c3d2223a04a15fd
vstd-test-artifact-evidence-regressions	tests/test_artifact_control.py	71410	0c191ee60be9780dc0e8ef49b0d16ebd863f8dce54a0984e3200c7f77734ce25
vstd-test-artifact-evidence-regressions	tests/test_artifact_network.py	97088	6077b0bf66352d50a86cbbe6cd016b66a0ea1af055fcac820d89f6861cbb4c14
vstd-test-artifact-evidence-regressions	tests/test_artifact_network_wire_corpus.py	8637	bd355d9815e487bcf85f2b7334f688670b9f795ddba98138698d7a4d78b49a3e
vstd-test-artifact-evidence-regressions	tests/test_artifact_publish.py	8282	5c0d0660c933b2af19dc03782905c5f87a9716dae6d475292e39f89a481b2177
vstd-test-artifact-evidence-regressions	tests/test_assurance_compound_group_refusal.py	6130	8ca0e6b0851aa65af2223098c104a22203e48c17d8b5c904de35674d64e0f609
vstd-test-artifact-evidence-regressions	tests/test_assurance_flow_invariants.py	2550	a19f1ef56c0969060451ed772d4ff661152b3c5e4ddfd02136a56a2963c2f5d4
vstd-test-artifact-evidence-regressions	tests/test_assurance_graph_mutation_boundaries.py	14606	e9278e44f179d947a825d6b32ae8ff52953edf6bfff6f476c48bd100affd9fb5
vstd-test-artifact-evidence-regressions	tests/test_certificate_dag_missing_support_precedence.py	8013	61379ab6fe1c65890e065e24cdb1054596eeb0950348cfabb3b25271b88e327c
vstd-test-artifact-evidence-regressions	tests/test_certificate_dag_native_subjects.py	6406	c70918528c3f2a8b0f89e6ff7853736c6ec905881dd21891e66b01c435a68f2f
vstd-test-artifact-evidence-regressions	tests/test_certifier_descriptor_contract.py	9082	83931665219fadabe8cfd74e76e4763fc1db4eced5bd3beade45602809c941ed
vstd-test-artifact-evidence-regressions	tests/test_claim_garden_publish.py	13302	79fe99932cde8707210c063c2df6768bca278f0c7f67cf27824c281f5190079a
vstd-test-artifact-evidence-regressions	tests/test_claim_garden_publish_contract.py	7045	48b956db00232a34d52d53765acd8995276f668b10ef835fd1592257ee3fd253
vstd-test-artifact-evidence-regressions	tests/test_component_index.py	12304	4bda8c9e9b2e2763e736df23404111c7dd4d0fef1f9551e60fd89297ecd631af
vstd-test-artifact-evidence-regressions	tests/test_component_index_build.py	15024	da96b79e88191718aadcf9f476b38357e6c7c7d3354131f619c6e1a2fb783222
vstd-test-artifact-evidence-regressions	tests/test_component_index_r31_inventory.py	7140	9a8cba81980201e2816261b9828eedc2686188a3aad44c8248f9f2864d89fb27
vstd-test-artifact-evidence-regressions	tests/test_component_index_reviewed_increment.py	6644	748b2f2476b4545de55e37bc078ee69a2c3164539dcbab9b5779fe89cb781e72
vstd-test-artifact-evidence-regressions	tests/test_component_package_schema.py	10616	75eef0e38e3489b8661fa3ec61e96ac335f7e51a378d1e0845a49ec8cf672515
vstd-test-artifact-evidence-regressions	tests/test_component_package_storage.py	16318	6c2b52578929a39535563b1902568a2827b1f416489e5804db6de184dc938f81
vstd-test-artifact-evidence-regressions	tests/test_component_package_versions.py	4125	e4a469b00d32dca7e047152a451ac830d553cc66f3a94db2d7a49c06ace9ddd0
vstd-test-artifact-evidence-regressions	tests/test_core_receipt_integrity.py	4098	a8fb98d848c204d378910e57fbaebe38fb6d340713e1f6cea520d9d8aa426237
vstd-test-artifact-evidence-regressions	tests/test_domain_bound_certificate_guards.py	4052	fa770bb7d33dd80d7c01df18eb3cc107d236e868b0befa67c23132eb8c2d4f05
vstd-test-artifact-evidence-regressions	tests/test_evidence_bound_assurance.py	76322	bbb78d3ce9a39e2409bce9e6e6f650ae9895254fc18bbe952422608c49e0906c
vstd-test-artifact-evidence-regressions	tests/test_finite_issuer_receipt_replay_binding.py	3278	aacc88d63cd3adb89d5ccf13b7f6233aa7e2b89c0c80b3a72bd70e389328b063
vstd-test-artifact-evidence-regressions	tests/test_finite_issuer_retained_bindings.py	14966	ccbcce74259f834439f697b6e844457f605a7a3e6432b30534e45fb34fe0fdea
vstd-test-artifact-evidence-regressions	tests/test_finite_record_issuance.py	11150	98cae9525e673d9aa00d2fddace8b6332884c732344b2ba092ebb91d46fbcf52
vstd-test-artifact-evidence-regressions	tests/test_flagship_demo.py	2486	55fbccd9a470238bc8fb4a57c2f7f3c423ab782c9330e6a47b88bc2787a30aac
vstd-test-artifact-evidence-regressions	tests/test_formation_catalog.py	17192	fb9e229e5bbe470bbf10610c4d7f4510b65e5ba23702ef00ac85c0168573131a
vstd-test-artifact-evidence-regressions	tests/test_formation_cross_language_corpus.py	11896	b2dd8269bb9854cb190a2fecada8c122256b570a2582c39b48e3d957b9615cf6
vstd-test-artifact-evidence-regressions	tests/test_formation_mechanism.py	17498	9071398658a7819d6423ac953cfc962cb877014cf467fcd9399ae9544c209353
vstd-test-artifact-evidence-regressions	tests/test_formation_receipt.py	20626	7ca8b784944391c8938bf70a5a237426c6c8b11aa0229fd65c739665bfe2aa8e
vstd-test-artifact-evidence-regressions	tests/test_formation_receipt_resources.py	4283	049263e527323928a1c1b746cdcb527f4da504d20bf1a876fee68f667d267c32
vstd-test-artifact-evidence-regressions	tests/test_formation_resources.py	4333	3fff642cc595f4c84e06c8617b3ea89a553d2d67d5746446feb6a558a8f109cb
vstd-test-artifact-evidence-regressions	tests/test_formation_storage.py	23466	8ff07a1d850486b2d3cf7ad364d004d80b7658bfbc26403f3127fd26eb953b11
vstd-test-artifact-evidence-regressions	tests/test_gdc_certificate.py	32071	4c2f6eeb65c445b7ce66bc9e83d702419480e2be867ebd7480d71852974d657e
vstd-test-artifact-evidence-regressions	tests/test_issuer_prerequisite_refutations.py	11534	210743dba5c675a9f750b5f80782ab6c9b6efdbab602448bf910dde93beb0188
vstd-test-artifact-evidence-regressions	tests/test_proposition_transfer.py	27473	455cd5662fd9da661743ae3beb6779bac30ed956e43397ab5aaf31c2b5e2cc1e
vstd-test-artifact-evidence-regressions	tests/test_proposition_transfer_catalog.py	11382	25ec8f84d0bafab317472a36949903b8845b9c2b0d5cbf6f61aef15ebf6c70d4
vstd-test-artifact-evidence-regressions	tests/test_proposition_transfer_fixture.py	3474	b15562faa206b69473035ec83c730b3d1b74b9239258873b0056cc4b033979a1
vstd-test-artifact-evidence-regressions	tests/test_reference_component_catalog.py	39761	808f1b31a759685ce6534a0c1c8173c81446333e5c397363131899c8ab6a6f29
vstd-test-artifact-evidence-regressions	tests/test_reference_package_capacity.py	6861	6eb2e23e48a401423c5e8941644cec81b1953b9ea4adb7f35381ce8a6cf63d5c
vstd-test-artifact-evidence-regressions	tests/test_refutation_certificate.py	8817	8f5cbbcd90d07dc46fba8d5eb373ed87c0b074e9c33e8f8009b13c941085cc85
vstd-test-artifact-evidence-regressions	tests/test_retained_selection.py	5421	9867a6e130689609055b8cf240783a671133ddc55a0de6e276286c0c4516865c
vstd-test-artifact-evidence-regressions	tests/test_scitt_catalog_entry.py	16008	1e4c599ba74becec1ea18bf7af643c06668de28f56e0d8915b7e7b81cb3f2c74
vstd-test-artifact-evidence-regressions	tests/test_scitt_crypto_example.py	12196	de68d610be8cd2a3a2358a303b5f223ef3f14eb58a77ddcc87f227961fc1c973
vstd-test-artifact-evidence-regressions	tests/test_scitt_derived_subjects.py	13737	d0d9b7d92ceb39ef74a63dd78255b6d8940299f3e0ab4f186f6a78aafa97901f
vstd-test-artifact-evidence-regressions	tests/test_scitt_distribution.py	11247	b02c1af5b3c0633e102c74cf96546a54b7e261678e3ec00359812041db6fd0c8
vstd-test-artifact-evidence-regressions	tests/test_scitt_entry_planning.py	10588	045233d892d690aeedd92c57032c9b5cbb0a70aefe7a7ce301cefa27e7b7e1bc
vstd-test-artifact-evidence-regressions	tests/test_scitt_evidence_profiles.py	8972	eeafb11f767145a2286188517eca90220a609d00f6f1feeabcbc0a6e5324046a
vstd-test-artifact-evidence-regressions	tests/test_scitt_fetch.py	17416	e203925d86dfc723f9960db71aa7f2ad7ed1b6065e370b7b642de2d06af348e6
vstd-test-artifact-evidence-regressions	tests/test_scitt_interop.py	15173	bec9e9048bf928a01320297d782f45c9718ff15e0649597c8d291ca77bac1dfe
vstd-test-artifact-evidence-regressions	tests/test_scitt_package_comparison.py	16336	6be3adddb71194f0907c4f35709c1a56811576321d9a169b0af539ca90115205
vstd-test-artifact-evidence-regressions	tests/test_scitt_python_requirements.py	20192	40be0bc8577e2ccf84739b30b3a0ad7236f110828f4959a3c179787fef2d9a6f
vstd-test-artifact-evidence-regressions	tests/test_scitt_reconstruction.py	15312	19680a34b2e99c8d8bf4851108aa53182ed9367c3acb963dc2b0203085e7f6f2
vstd-test-artifact-evidence-regressions	tests/test_scitt_statement_mechanism.py	17718	2290ef52d5c928e6b013927a40358131a4fa4fe6008eb5cf99052ffc4de025fc
vstd-test-artifact-evidence-regressions	tests/test_session_binding_snapshots.py	9618	c70f594732de1d3c0e8e0fc5322a18380e68551b7f363527b4581f056b6f6103
vstd-test-artifact-evidence-regressions	tests/test_silo_composition_fixture.py	6956	43637f0328862ac8f3a1936635f2b4362994a5bd2718337daaccdf35afa2e8d6
vstd-test-artifact-evidence-regressions	tests/test_silo_composition_receipt.py	12857	9714ca1e73287f938575a9879ffe69b6c8aeaf056d54300d8c590fcd34ef75ac
vstd-test-artifact-evidence-regressions	tests/test_stored_component_index_cli.py	7050	67be1e37c3fb20040682cf8c3bb0fe84df1562ae26ed6f2b739a7edc9566ca35
vstd-test-artifact-evidence-regressions	tests/test_stored_package_cli.py	11999	871d0f7dd5f554ad28f8932f5ee6d5668c6586dd2403b473db06ad5b3abcc771
vstd-test-artifact-evidence-regressions	tests/test_stored_package_example.py	7224	ea9038d91ed45baf2de285518a7f24824220d7d16bd47c6ee9de54fb27bb5ea1
vstd-test-artifact-evidence-regressions	tests/test_typed_formation.py	24786	b3dfc54077e37041c1fba4aa2e4fc8ab8500d2ddb364b5cdb26776aa5dde3a7d
vstd-test-artifact-evidence-regressions	tests/test_vstd3_artifact_tracers.py	13789	c1bfa29b5a9beaa30cdde2694ca2c5579407cf899f15fdaf1bf7c0fb76c19bde
vstd-test-artifact-evidence-regressions	tests/test_vstd3_provenance.py	6194	216ebe31d439d99adcc19ad3ed3de846dcd070f95de3389cb8be64f4886345d3
vstd-test-artifact-evidence-regressions	tests/test_zizk_artifact_first.py	6860	2399ee24ce6d7fe9ba6816d8fd2f2e1abe5ae4588d28fbd42ee9df4eb4692436
vstd-test-artifact-evidence-regressions	tests/test_zizk_tokens.py	5269	f9e5a00faf0b7db5828ea1d47220a370f4971f7a79d23ef874d710a24f14585a
vstd-test-current-object-regressions	tests/test_agency_surface.py	16209	1a03d20e9e8f9dd093ae65e3415d29fea759886185ee192263029bcef13d9aea
vstd-test-current-object-regressions	tests/test_current_actor_closure.py	16747	15d1790aa5fe57a3a3faa2e9a2d0087bdc477449e21436ae2b85e3a9269c644b
vstd-test-current-object-regressions	tests/test_current_actor_decision_record.py	15011	9ae9593cb9f9a3517c627c3f4e7c0e81b8b9af60161753ca3dcd274e41a5f10d
vstd-test-current-object-regressions	tests/test_current_actor_replay.py	19229	d3b5d318945557300fabe1a4514a2ac2114cff49bba9cd9876b606395b65a8de
vstd-test-current-object-regressions	tests/test_current_agent_ceiling_fixity.py	15922	a25551dd3c1ada65f14ec3671c3a4f0a93ba48c075c474f2d735e0696a1622ff
vstd-test-current-object-regressions	tests/test_current_agent_checks.py	24292	9bd23d92e963c43ab93eb916fc5cf9fc501022d69af6ff6cc6b8896a81cd9256
vstd-test-current-object-regressions	tests/test_current_arch_resolution.py	20397	22af931796353cba7ffe603c248982c156e1fc84ec9b14ee7c39639b81001cee
vstd-test-current-object-regressions	tests/test_current_arch_schedule.py	13827	83d13a458d5db6b59afdf4861e96ec17c03a3e1a577faa60a5266ea36ad7eba9
vstd-test-current-object-regressions	tests/test_current_arch_shapes.py	11772	5022416bf31e6ed4920af030200644a4007f2203d96ad1e8daa81c6c6c7dd642
vstd-test-current-object-regressions	tests/test_current_bench_attempts.py	18582	e659d36c7b480d51e246b7d396774e3d99bf4b014c4f55dae85bce96123ea594
vstd-test-current-object-regressions	tests/test_current_bench_checks.py	21219	70a74eae9d69da3e61d731537a241c8758c787ef59c8b31b6a2ecdd6978ed30a
vstd-test-current-object-regressions	tests/test_current_bot_checks.py	21245	72d5137ea6df72d5fb04882004e367f09b031b0d00f7bcc09cfaeae9ea8d2ee0
vstd-test-current-object-regressions	tests/test_current_bot_inherited_ceiling.py	17433	a408af3602e690bac683984ee877255b77a6d117b382100e84266922ff37532c
vstd-test-current-object-regressions	tests/test_current_certificate_batch_2_integration.py	5590	f5a124951144b78e17541a100750ac03e44596f5d197bf309d7aaab5bf126728
vstd-test-current-object-regressions	tests/test_current_certificate_batch_integration.py	6636	f0b5d8b59bbdfbe969f5009faa12d17e788fbe6f53a319f7f01e99af7447d918
vstd-test-current-object-regressions	tests/test_current_certificate_emission.py	24973	7e012627b9dfcddcc6f66cd7aaf4a50fe56a7cc8418879bde2a15e7260d8c16c
vstd-test-current-object-regressions	tests/test_current_collective_closure.py	17182	2f58909c9a4ec85eda1debcb499dc3333062c30ae41e9a25b2f44f37c8a71b03
vstd-test-current-object-regressions	tests/test_current_collective_constraints.py	16583	4f9eab2b552f120c6cc2f165a40af955346e44cb2cb5126a261d00eb39560439
vstd-test-current-object-regressions	tests/test_current_collective_lifecycle.py	20513	4bf65108137da7c89a0eb38a133824b36b4ce253ea0748f7d2753d98dd793807
vstd-test-current-object-regressions	tests/test_current_consent_checks.py	13686	81bb574679625bb21c490357b38cdd76feb4202b8e6db618b035ed115ac15ffb
vstd-test-current-object-regressions	tests/test_current_data_checks.py	17165	d3b8c8e71b1f371a74c6ed71bbeec47820804f7cb1496b9625fb3a84dc0c4a19
vstd-test-current-object-regressions	tests/test_current_data_distribution.py	14845	bd52a90c568cbb26f6033db628e094c23ef0f44f63957e8096be4f412e1e170b
vstd-test-current-object-regressions	tests/test_current_dependency_bindings.py	1719	66569e19824aafa4f180b028cb358e3ac041c11313a8c7a67978a6279a4b4fbf
vstd-test-current-object-regressions	tests/test_current_env_checks.py	19220	52455bd42c3c5f114f08a011a2c7cf1b951c3f5981ce37359828b6c8c8c4a6f4
vstd-test-current-object-regressions	tests/test_current_env_configuration_surface.py	11241	31d693f7f58bb5c23dc24cb43b66e7f0004f86dfa74f85f50a2e273f7cabd6c0
vstd-test-current-object-regressions	tests/test_current_env_executable.py	9480	27b6894a8f43e63e7fc531176b83d0ec8b1fdcbf71a6fb817891c3b4ef4c6590
vstd-test-current-object-regressions	tests/test_current_env_pin_boundaries.py	2519	1be1298b7fc6b463c0466a38de2215d461e06a5e8fe76c0d1fee6b7c0ff13293
vstd-test-current-object-regressions	tests/test_current_env_pin_closure.py	14188	9371f62cd2c44022e80da6fdfd8f2681f96cb757e56171c60a612fc9d58fd4ef
vstd-test-current-object-regressions	tests/test_current_env_pin_trace_oracles.py	6747	d587d7de0fb9e66ab9f134ca3aa60162f758a43ab234d08cb443af067a405bcc
vstd-test-current-object-regressions	tests/test_current_event_closure.py	31008	eda0989cee6cb0cb47c5ae703e77d10402af7f4e80d86a9755d26854785d7a49
vstd-test-current-object-regressions	tests/test_current_event_closure_oracle.py	17144	6cc91cc0ec79a1e29eb049fbd2f581ec585e79efa13a0d437dbcb525b972dd20
vstd-test-current-object-regressions	tests/test_current_event_closure_registration.py	12481	92625cadfe95aced73e45e320b26614b2f3ba09ecf52bfebd4b7bf2642a98a73
vstd-test-current-object-regressions	tests/test_current_event_dispatch.py	18834	d828cefbf335e7b320e8851f32fe93a257d71417bda75c542d135307544f9980
vstd-test-current-object-regressions	tests/test_current_event_prerequisites.py	12971	cb505ad714ba822bf5c3a1fe873e02bd3133e4f70391cea7471fe70b2d5c7482
vstd-test-current-object-regressions	tests/test_current_graph_closure.py	19244	6dd3452442d2bc0081a1131255424941e134105527d75da3971a98e7a3486ae8
vstd-test-current-object-regressions	tests/test_current_graph_lineage.py	15753	50242f84c613ad30a7e63714b7057017f50cf8477387fe988450a415d030135c
vstd-test-current-object-regressions	tests/test_current_graph_order.py	28939	003eefad4535c88530b03a6ee1d66301f454b38d0112df1cc0dccbf5c75493fc
vstd-test-current-object-regressions	tests/test_current_graph_order_addendum.py	6516	d3b4f26a4eafb4dab21655bcc0ab2fe0fac71035b684bc538bbb96278468ebc2
vstd-test-current-object-regressions	tests/test_current_graph_statics.py	10734	329ff81f04978d397cda73ca14b6671c93e4221f0d3fe8f165207ebdf6f3759a
vstd-test-current-object-regressions	tests/test_current_hardware_capacity.py	12409	b5085a2403e82e799747d2b2a59f8a988c134d8d364af3f4ea272ffd3b46ed16
vstd-test-current-object-regressions	tests/test_current_hardware_inventory.py	12659	20390989b1208ffad4a90bb295cae9909e5e44fc1c86f3747c3c62c794c569b3
vstd-test-current-object-regressions	tests/test_current_hardware_inventory_closure.py	16312	e4758673a3dcd0fb39da96ed212b7158db92a29a7e93131d55f93054cecd9065
vstd-test-current-object-regressions	tests/test_current_hardware_measurements.py	12701	d79b96087528dbc663e21193bb73330805c1f0d01d30ab5b6a40676b4b7b071b
vstd-test-current-object-regressions	tests/test_current_hardware_oracles.py	5251	ff689e7e2e518463cb8247accce3b309d9f82717049df46bb4605591b23c046f
vstd-test-current-object-regressions	tests/test_current_hardware_substrate_observations.py	22193	264edb288b19a7795f3883012e2301419986e8d1c899d1806a22732fd33e5270
vstd-test-current-object-regressions	tests/test_current_hardware_topology.py	13586	0006faea197ba024a88afdf787f12d4e27edd2efdc95944de1192b5ad88df84c
vstd-test-current-object-regressions	tests/test_current_harness_checks.py	20489	65631f6d407292e65a47cb536cc69c55a97bde226ecfd6f9c63b2e84794a329f
vstd-test-current-object-regressions	tests/test_current_harness_gap_boundary.py	17309	1d580758d0244e56b75a3652a467925448c7250fb518d9ee73c7e3e6bacc0886
vstd-test-current-object-regressions	tests/test_current_human_no_composition.py	17996	29b7ac245a26214905b172c09144690abc581371b4e8244160c332cf5518f375
vstd-test-current-object-regressions	tests/test_current_human_population_declaration.py	19869	0f8c7e4e48df34831caaf2657a462e772964411ebd4c37648be2ba31f6273857
vstd-test-current-object-regressions	tests/test_current_human_template_irreversibility.py	16704	2cb2e78477d9d856f7c72221febd887dbecaa1ab20a0017d4287510dfa685bc0
vstd-test-current-object-regressions	tests/test_current_hyper_closure.py	19995	a5ca25d5921fd05c0e603c347895032c090902a7dacb62917ee19e78313de72c
vstd-test-current-object-regressions	tests/test_current_hyper_composed_ceiling.py	16574	4d0893c57b8c14cb8065efb70e7e33a752960488e89c64d50fbe55ce2d57d2bf
vstd-test-current-object-regressions	tests/test_current_hyper_unknown_absorption.py	15815	f7afc7cf7a85af65c1fa1eb357fc7774a8527f917214f25562715fcd14e2b2e3
vstd-test-current-object-regressions	tests/test_current_identity_lifecycle.py	29985	59b37559b5ef0bd21f1f072b51f7118c0ca08cc0a534ad0422f9e005d00ed9f9
vstd-test-current-object-regressions	tests/test_current_identity_presentation.py	43386	d248722f2ab86d6a39db289ef96ac1a2956b92af378df606cd16ace7a755f30d
vstd-test-current-object-regressions	tests/test_current_identity_scope.py	18172	6802934061e4142e6861cb45bf03cb4dcac33809e77bd0f3b5ef4b7b49284ff5
vstd-test-current-object-regressions	tests/test_current_independence_checks.py	24049	da8eafab88c565ad98ff2f7f277f5a79f25a717651df1120f12e9d68739ca31c
vstd-test-current-object-regressions	tests/test_current_independence_route_integration.py	4966	95692533f0bf22bd545cac62af534d03cba3a9d4d7c6b650a85db8b28749526d
vstd-test-current-object-regressions	tests/test_current_kind_governance.py	11591	ad68c97d5f9ba496ea0e3d173945d5f3cac08cb226495a3284f0e8ff1aa8f941
vstd-test-current-object-regressions	tests/test_current_kind_governance_routes.py	5965	10c80e9841752e52c6838921b0e6100834f2365a38c6ea8da089f7b2a48a6dcc
vstd-test-current-object-regressions	tests/test_current_model_artifact_bytes.py	11959	bc8f938dddf5c71a1c034186481239292ef781f10d671700b5c9764fa8362292
vstd-test-current-object-regressions	tests/test_current_model_checks.py	25505	82ea3e4334fbbe902a73cb4629d406c03f8f7f4776887a8f0db7d2a0105973c2
vstd-test-current-object-regressions	tests/test_current_model_data_citation.py	11565	4ed4aed2edc149d7a56610dd7178cdbf31ebf8313f56ac89e3b30eef7c317512
vstd-test-current-object-regressions	tests/test_current_model_data_lineage.py	14417	bbbc38420db868cb98d477f6eca08f2ace5413cf20b000aeb6226143d7a1ad32
vstd-test-current-object-regressions	tests/test_current_model_hardware_observation.py	18138	b2636e41fe0ea18620ac1688f4667d019426cbc34b439f8bb9a9262d4bf516e9
vstd-test-current-object-regressions	tests/test_current_model_oracles.py	3232	19551b3a17716f0eba906ec4da6b9f884c89c842d2c1fcc1a5ba5ec2440ceac6
vstd-test-current-object-regressions	tests/test_current_model_quantization.py	11979	3a48dd71a5c87b7f71342f0625343f92d96034e088091993e2f8ae72e8acda1d
vstd-test-current-object-regressions	tests/test_current_model_train_citation.py	14156	7c31c02d3e5e091ead9e97c89c0cb0d46a41d669e236e81b4f0314d24ac28046
vstd-test-current-object-regressions	tests/test_current_object_address_closure.py	22336	c2692b61653ad2d1c42a65878f116113a0e979d7e77ab49903ce54132b3b2dc2
vstd-test-current-object-regressions	tests/test_current_object_catalog_order.py	3254	1df2c9c3520a38d6b526253358432e57782dab3a410a6f3493024c4d23a2a2f4
vstd-test-current-object-regressions	tests/test_current_object_cli_memory.py	1902	b24bc67bd2d18da7d0395bc62a2501d278717fb43ba9ba7af16e58446cce2bf6
vstd-test-current-object-regressions	tests/test_current_object_facets.py	23255	bad977b06d3a2b4f67135af709a6ca4c8cd45336491256d717d1ad52041537c4
vstd-test-current-object-regressions	tests/test_current_object_governance.py	25222	2c1b62be60d27d4e97c5ed2aef38c73d3efe3289d53e68151cacd3f6416b0b52
vstd-test-current-object-regressions	tests/test_current_object_grounding.py	20988	ab06cae6efa762f331ff189a4490cd5536bdcaca03c2c474fcc6d870692b089f
vstd-test-current-object-regressions	tests/test_current_object_grounding_siblings.py	6068	6484b3ff22c073fc7c715889c6b580b62ac6e017360cfcf1caa694dc069fa74f
vstd-test-current-object-regressions	tests/test_current_object_lineage.py	22591	39ee8184fb823c002d9f1972c34f91bb948310a146077977cffd235e406abc50
vstd-test-current-object-regressions	tests/test_current_object_routes.py	29440	468574257b621d9b71ebc0f99100b4b3f5a3a50bca50466e9f59aaf7abdff333
vstd-test-current-object-regressions	tests/test_current_object_statics.py	19121	f59661f0800b787faf1dd2ad25e62a02a7e6cee9dcb291dee71e3247cf54dcea
vstd-test-current-object-regressions	tests/test_current_object_unavailability.py	11250	048ceef304b5bce903dffd6bcaa1fabc9bee25e1f16c564addcf423113ea9730
vstd-test-current-object-regressions	tests/test_current_owner_eligibility.py	9602	21f16d810c60a16c4f96d688fe6a1cc08a9d125c6f3a5cd3f264ce04be73734e
vstd-test-current-object-regressions	tests/test_current_owner_forks.py	21820	459b0bc9d2837ed5c815433c57c23501d6cac0ff433ffb714880a91cf59eda66
vstd-test-current-object-regressions	tests/test_current_owner_replay.py	25188	defe4a55b9b2757260ef79de332eff8f4e9b8f86f5d83ff45f9517117dfa2a28
vstd-test-current-object-regressions	tests/test_current_privacy_checks.py	18001	2582088f3d6f2fb329f550babddb20f64042cb5093814d9218087768e76292e6
vstd-test-current-object-regressions	tests/test_current_receipt_authenticity.py	19784	8ff2a0fa83cab465d6785f88cc403d149b0bcef8f517f68724efb86cbd320e7a
vstd-test-current-object-regressions	tests/test_current_receipt_chain.py	11637	1ecd3f14a47054e97f71d77179a673484fcf611b448c66a07ab595ada438b64a
vstd-test-current-object-regressions	tests/test_current_receipt_integration.py	7374	8cbf5eaebbc74b9c3d67991de3839db67b32eedede7cbbcfeb530c1e545153e0
vstd-test-current-object-regressions	tests/test_current_receipt_prerequisite_closure.py	15888	5acfdf54d8b6e1d5740ac83f3f211c628dbad0eaaf7d41f9112fffe74da62124
vstd-test-current-object-regressions	tests/test_current_receipt_statics.py	14511	881cf4e18a91fe183714afae101f1f05f54c2fd1a88b6210c3c0188a356cc713
vstd-test-current-object-regressions	tests/test_current_receipt_validation_replay.py	16207	38b62629e5fcd180e088877df3f3f1f3bc478f86f3d0ee50e8508f42fc3a149d
vstd-test-current-object-regressions	tests/test_current_role_closure.py	16447	3af94eed8595ef30c0a8217e915d5f16c518b09fc068281323c680f48c545e2f
vstd-test-current-object-regressions	tests/test_current_role_constraints.py	13149	49f34da1aa0f4c30da0575a8e2ed8f96858b4948534cb50c747246d94ab23054
vstd-test-current-object-regressions	tests/test_current_role_lifecycle.py	21664	b2f67fb09a06529710efa206e39acbe5a868d2f1f89bf1b11efc56248b4ba22a
vstd-test-current-object-regressions	tests/test_current_sim_checker.py	20082	a10ee512e27194c5637146828445c14b8e0769dbdb676032a2dae9f0df37a3fb
vstd-test-current-object-regressions	tests/test_current_sim_cross_route_scope.py	14225	30faa04e897c44d6d14230e40a2e2b286e19d586a4bcca66519dc2adf9fe7df7
vstd-test-current-object-regressions	tests/test_current_sim_dynamics.py	9222	ff1be45e21b2ca47750b123bed32a7d10a7cdeb2750153ec98acbe3aa18b63c6
vstd-test-current-object-regressions	tests/test_current_sim_external_law.py	9178	73d8a0250bec1433ed35ed5143646e47f0f23fb08ae028783aa408ae1fbc10b1
vstd-test-current-object-regressions	tests/test_current_sim_internal_state.py	21473	c6760bb1947352a7d740ca0522bb52fd6709686b22e78fadeee56045fe990d50
vstd-test-current-object-regressions	tests/test_current_sim_perspective.py	14591	dd41e214734be57dd25f22689043dbf60ebfb965a89e1d0c1c28919223899847
vstd-test-current-object-regressions	tests/test_current_sim_resource.py	19360	040969a9482cd0676f32ebfb8e96be6ce7fbfe79a153ae990ed1634abc411bfe
vstd-test-current-object-regressions	tests/test_current_sim_response.py	18331	7f60bf99e80c5496c8ca5a599be53a4f6b047ca0383a8a8eab75a29ed304279a
vstd-test-current-object-regressions	tests/test_current_sim_shard_coverage.py	11298	8a19b81b9569021bd77959460395f28984fe075c106f42e1775e2cdb4a076836
vstd-test-current-object-regressions	tests/test_current_sim_shard_relations.py	11102	cebbd6d6308c72f5e3cd957039ed5e8ece1593d2332adc72db9c794e335ffe4b
vstd-test-current-object-regressions	tests/test_current_sim_shard_signatures.py	20690	909b6a6bcf45e2a20fcba28aba48a21bd3960405cb9c3a0eec6e9cfe2ca51a82
vstd-test-current-object-regressions	tests/test_current_sim_surface_partition.py	26201	44bda38ab547064ba24ac57e47a539ea17963b2378cef69fe734f7be9da95e8c
vstd-test-current-object-regressions	tests/test_current_space_closure.py	12195	2227f4c32b40fbf04a8ffafdf484ffac6a729a3b506cd01e2f93a4faf2481c0d
vstd-test-current-object-regressions	tests/test_current_space_layout.py	12042	815f757a126492d16c82005a41d273aeec9ab7e9f746752f2ec71c75d3df176a
vstd-test-current-object-regressions	tests/test_current_space_migration.py	19938	52a5908802fd160828ce843cb010917c64ff7d87a60e0dd78a853695da24fbed
vstd-test-current-object-regressions	tests/test_current_subject_security.py	15492	1dd66ba832361ca9c132f4e0086380b4eeec478ee934b612c8de2d4ee84aa662
vstd-test-current-object-regressions	tests/test_current_subject_security_routes.py	13807	67a5dd6ed4480cb42f914fc5eb971c17a64455fb5bc7525e5fc0cb9d2c7f0faa
vstd-test-current-object-regressions	tests/test_current_time_closure.py	19102	bd2461a7212a1d0f3155f91629e2db3738908c68401be33a78f958afa4fba00b
vstd-test-current-object-regressions	tests/test_current_time_order.py	10242	b7aaed552e4fee26d3dd2bbe6e87cad3854336635ddee93641e1b71a3d616d3a
vstd-test-current-object-regressions	tests/test_current_time_strict.py	27758	25f86e362dae4f8a2cfb1af36ea4a705dda3fe68af1686d1387206fc56910c14
vstd-test-current-object-regressions	tests/test_current_time_strict_oracle.py	8236	38dc317325af6ccf0b628265305fcada63896c96b2d4ed77a85a4a295246a7ae
vstd-test-current-object-regressions	tests/test_current_time_strict_registration.py	16046	085e75a6d4a66d6883eba103aaba3ce29972a75ec87fd4f6f517523612951b60
vstd-test-current-object-regressions	tests/test_current_token_checks.py	12999	16140799c5c09cb36133bad32d55aa2e5ddb27f874107f9c6a927603b6632749
vstd-test-current-object-regressions	tests/test_current_token_integration.py	14561	48880d03052f258b4014ea3791cca521d463e57b98ba92e47157e3e7ddd856ad
vstd-test-current-object-regressions	tests/test_current_train_accumulation.py	18070	860f269a7b3c384345269521e5212536d22fcd4a86d09207b3374478581ddb43
vstd-test-current-object-regressions	tests/test_current_train_checks.py	21035	3c26d95cb116c6127c74867294e7cd238c9536c7479161d1d6b983b17caf3aa1
vstd-test-current-object-regressions	tests/test_current_train_data_bridge.py	9422	b61603bed3283ea787d9d18661e50f9400dddaffbd7be75c53050da263b42fcd
vstd-test-current-object-regressions	tests/test_current_typed_facets.py	13671	4376030e92fb26a84129d8c4a3b2c3afde45dbcffe5cc92cb5dc5ec89bd39724
vstd-test-current-object-regressions	tests/test_current_verifier_composed_security.py	35967	488de45884ebc04735716d5b003872e2fae949d287675a1b3763db0bc9116eac
vstd-test-current-object-regressions	tests/test_current_verifier_coverage_closure.py	23049	653715babcd9bcf164579339a0ca4eb2204b7b7e1fbed99512e15bb677b8b8fd
vstd-test-current-object-regressions	tests/test_current_verifier_run_constraints.py	18498	8b1841e3f483052fbb88f861bf6c4f6629fd32f2b37791ee5ae20d9cb1155565
vstd-test-fixture-harness	tests/conftest.py	6913	1d4bdb24a2916b45d169c0deb2fb6269a4e623755723fe6d0ca281108a5bc7e1
vstd-test-fixture-harness	tests/current_token_dependency_fixture.py	2059	73e03c2a2014077fdbc5c990dcf0a4059f37dfeab5c725dd77e12366576b7c81
vstd-test-fixture-harness	tests/finite_record_fixture.py	17098	b53e032ef8543d3312ee8e2eb3d02fa3b7e82f638a16ea5d78cecd82815802bc
vstd-test-fixture-harness	tests/installed_composition_workflow.py	14764	1356efb7d6cc23295350e53ab12bc3b65bc66aa2c45cc1b641193571fb59d2ba
vstd-test-formation-fixture-corpus	tests/fixtures/formation-interoperability-corpus.json	618038	05c5ee6d9abdc45e329ec4f2ad0a692c36ad6c6c65677edaedd247aea9d8dce1
vstd-test-formation-fixture-corpus	tests/fixtures/formation-receipt-corpus.json	505743	eafa7352ab2fb32d37a535c0fabd93076c1f25ada6a360a5daf0812f45df81e7
vstd-test-governance-authority-regressions	tests/test_accountability_adapter_integration.py	12298	f88462a0b4164829bbb2091fc462e5bc5630943568888312eb3e45f6d85b3d9b
vstd-test-governance-authority-regressions	tests/test_actor_adversarial_slippage.py	5049	3fccecf146f1d6e739ebc26d13f2365eb478e5798f784c750c850b1a0740e388
vstd-test-governance-authority-regressions	tests/test_application_authority_binding.py	23137	418071cd55f6247c7800070792eaef5bca99aa6c395f82825df1b66ea4a34ce6
vstd-test-governance-authority-regressions	tests/test_application_context_capacity.py	5020	405202d722ca98ec38b3cba7015ddfe3c9bae55b19b82988653e98fae63aa520
vstd-test-governance-authority-regressions	tests/test_application_dependency_inventory.py	8347	c86e368c9ea6019156f2bcf7eec09eec44f454073a71744599b68eee97427977
vstd-test-governance-authority-regressions	tests/test_application_requirements.py	16545	308780eb23bcd4ee80ba1bb5ce8a2518b0cfbae06b1c4a5f888343ac1c4cc798
vstd-test-governance-authority-regressions	tests/test_artifact_delegation.py	3676	9d0706fc20a9114f86b1f9eb62720875f9a4cff6a2a50d77af465efe269e73b4
vstd-test-governance-authority-regressions	tests/test_authority_binding_corrections.py	8879	e79ea2aaf2d587adcf52e95fb65591d71b6cd310456e72c2967b54486a22ea0c
vstd-test-governance-authority-regressions	tests/test_authority_binding_review_repaired.py	10071	ad3fe54c4271c8e5184bc3efa5ffcc8a4fa3e2aebb22ae299b04c1d78f049f41
vstd-test-governance-authority-regressions	tests/test_authority_composition.py	26846	cefe72afe4757781a5a6b432bb5102902901fa14322e1c02641daef6b6896980
vstd-test-governance-authority-regressions	tests/test_authority_composition_catalog.py	5848	6dcbfeec4f5be1a9f84d6b7468094cc2927c1167fa07c1e023cfcfa1d5dbd3f9
vstd-test-governance-authority-regressions	tests/test_authority_pure_claim_preflight.py	7346	4b8b3cf59977796e12a043b68617873326676ada4929b9dceeb1c198884c9309
vstd-test-governance-authority-regressions	tests/test_consent_capabilities.py	6264	44450ef849d34ffeeda093f42e8d5e41b7f19b83c57d590023d4431e9c5b31a3
vstd-test-governance-authority-regressions	tests/test_consent_level7.py	22420	fff926d7047e354b8158ca4ed99751fcdf1767b4210c815a942d396e2d60d30a
vstd-test-governance-authority-regressions	tests/test_consent_stages.py	13195	fad79e893e730282a1ab7d49d0ef9de144df0af7fc2cdc9e32f2358e28026a71
vstd-test-governance-authority-regressions	tests/test_controlled_current_emission.py	21505	9af7f9400e255d5c65f7167979fdcfd3bd3023f43be9986807205db80123fc56
vstd-test-governance-authority-regressions	tests/test_controlled_emission.py	17821	859327b09bf4ed499f779cde9ddb161c64c8dd9126c2064dbc8532efcda937fb
vstd-test-governance-authority-regressions	tests/test_core_application_scope_receipts.py	12969	d1582c5cfeff1bee1a79b09ee39916fc252f9556b11e481b5d90ce08c23bfe4e
vstd-test-governance-authority-regressions	tests/test_governance_integration_counterexamples.py	5799	43abbf65b1c3190958c60e778469ea52c864a88816293deeebda8ec3c97fb903
vstd-test-governance-authority-regressions	tests/test_governance_level8.py	20016	779df7e746f1627433b9824bd884d28735dba45fc5613c678a4636188cf4c25e
vstd-test-governance-authority-regressions	tests/test_guilt_composition.py	22300	8da841fec948d1986584eb504cdb71d7fd48fa479aa27286d030ab6e61de1149
vstd-test-governance-authority-regressions	tests/test_human_identity_domains.py	8264	6116db4576e19e7f916bfaf3d732176061506bfc5eec92bec59e770c7cc1aec1
vstd-test-governance-authority-regressions	tests/test_identity_lifecycle_replay.py	18173	ba14d3b05e7e4fda1b91eb485d7a781b1fc1ab0cd66a4f027e63501d3defc907
vstd-test-governance-authority-regressions	tests/test_identity_occupancy_contract.py	12518	210aba073c5ee7f1e674d93b7c1908edff78192ebb79bfe7dc224087f7b87a12
vstd-test-governance-authority-regressions	tests/test_identity_scope_internal_capacity.py	4157	9f1aaa578dfd2c2b53350b5264ff9f32c3acfbc91d46d40ee0832e6c6a8a5af9
vstd-test-governance-authority-regressions	tests/test_independence_projection.py	5521	a73f32b64865b8ceafe482285f5a53bf67a26f16dbc0859e04f24dd715893966
vstd-test-governance-authority-regressions	tests/test_issuer_authority_cancellation.py	10015	41b0e629e7a658922f2185b16b4bc9028e8f8f3b37712e45170b8f0c2bd0452a
vstd-test-governance-authority-regressions	tests/test_package_policy_enforcement_execution.py	63232	012c360003ccac2b41f104010d2260e5e37e2b9a15ed3452341145251c9b0673
vstd-test-governance-authority-regressions	tests/test_package_policy_enforcement_routes.py	19642	abab87e950d2b4f2e5fbb55f83303295c5ae84b18142c0ab6b4ed90d9021b043
vstd-test-governance-authority-regressions	tests/test_package_policy_route_integration.py	20786	8344ee11b13f7afe3a7a107217f2ed0c275fbf539661b967dd83e369de49ae90
vstd-test-governance-authority-regressions	tests/test_permission_slot.py	33332	49aa713776b6af07350bab12f2b4a41c55aced639ed1fff7abc3ccc268f5efb4
vstd-test-governance-authority-regressions	tests/test_policy_decision_evidence.py	9911	0838a57d1599381e16ea2140d18fadad625f91f951bcb9dbe970bbf40aa86448
vstd-test-governance-authority-regressions	tests/test_policy_notification.py	5229	c42775b9675858a64d8f1d6ef1090596775feceaf5127b2f49876321e4423879
vstd-test-governance-authority-regressions	tests/test_privacy_admission.py	13029	5bdb7d4440360c419d08af5ac51f1344e4344efb74c7543669db21ef971bca68
vstd-test-governance-authority-regressions	tests/test_privacy_boundaries.py	6621	b3323eeced01413ea5cc5318cf6d1a67ebe8b8f7d36e1732c429d3f1291c3bdd
vstd-test-governance-authority-regressions	tests/test_privacy_engine.py	16826	a9acac133755e5b3e105bbd0c20a2956ce0a3229fdbd247c2c8f54ad8358586d
vstd-test-governance-authority-regressions	tests/test_privacy_native_outcome_preservation.py	8182	48e8d9d1f52f1430f530bea8eb88d34ddd58bac5b05d5a7d1c9b6bbeb3258424
vstd-test-governance-authority-regressions	tests/test_privacy_replay.py	7778	22d9e4e9c215672b9d2f2776f466c8237bf31a765d693b3996adc4ec2cd42c4f
vstd-test-governance-authority-regressions	tests/test_provenance_privacy.py	5788	5bc3eeb18c25d01a604b475ff709ec6ba22a6a7efecd9514c3ba1e10928618aa
vstd-test-governance-authority-regressions	tests/test_role_collective_domains.py	9705	bd4656f246b36f4c02ed63496e9c9d736771f3dfc87ff93941509c0777c62ecc
vstd-test-governance-authority-regressions	tests/test_runtime_authority_correspondence.py	25888	1bd8b550e5b42701f5827e7336aab1f209142966216d228beca768e5310f820c
vstd-test-graph-composition-regressions	tests/test_arch_shape_oracles.py	5301	47948b47ebaae80f563a34b19f428b5414fe912abbeb3d28d00a2007d227f227
vstd-test-graph-composition-regressions	tests/test_bench_checks_projection.py	3006	1c7150e46f2b0b702ca479ead80718218bd1796815c56ea8c3889b0e0423253d
vstd-test-graph-composition-regressions	tests/test_bounded_completeness.py	18333	c90378a9ccfe6eb27e6f527c63281c291288f329845cfd78d931931de5628bb1
vstd-test-graph-composition-regressions	tests/test_build_monograph.py	1293	7192c9b84202dcb27baee669ebaa700629b0b85027b0104ba8d7005ce8533bc1
vstd-test-graph-composition-regressions	tests/test_composition_qualification.py	18535	5ae218e63927d38002706cd508e8073988f794ef86d74f817be4cf36065b7819
vstd-test-graph-composition-regressions	tests/test_composition_qualification_catalog.py	11966	a9ef04c9e2566ffcf22bce4a61e6d1ab1d3c9de86886b1d01ddcbc4c75c04056
vstd-test-graph-composition-regressions	tests/test_concepts_precedent_map.py	4211	b35f54a2f3cca4275af9c47bdcc866652bf9dbf509e11672d0eca15ebbcc40ec
vstd-test-graph-composition-regressions	tests/test_core_obligation_union.py	34564	f8bc9adc5845856fd5023e8b5721370768d9055dcdb4a262c207150841ed7896
vstd-test-graph-composition-regressions	tests/test_data_checks_projection.py	6260	3bfbda54629b55b75e68ad65660dbf335b705f78d4fad0d32c8d171db7d49881
vstd-test-graph-composition-regressions	tests/test_data_graph_facet_derivation.py	19832	310f26fe3a8b072bd31ec83f7bee7b6b4d8ee10b0cff47d58171d7f96b899e8e
vstd-test-graph-composition-regressions	tests/test_domain_actor.py	17958	a3f32e2c17bfdd48d87e785dd58b085d0a71697f2b5e3d9a6bf46357949952a5
vstd-test-graph-composition-regressions	tests/test_domain_grounding.py	46443	13b2200efeac5e0f0f406a3659f19d25c2e8e7c469b96f781500cdf5016c6c78
vstd-test-graph-composition-regressions	tests/test_domain_implementation_binding.py	4080	a3bfdfaf9eb2f650933fe502ea762ff2547a59fdfd75f1b7701220443b99be00
vstd-test-graph-composition-regressions	tests/test_domain_nested_recheck.py	11978	17b4bca348e866cec86e1b2359c32d845869b67c40693c93f9b7451c1c015fa6
vstd-test-graph-composition-regressions	tests/test_domain_obligations.py	25642	bed8b7a7fd2292669cd0c3b5d91f5d27284051c0c33ee6ecd1908ee75948bf52
vstd-test-graph-composition-regressions	tests/test_domain_owner.py	12801	12e908e7cecb3d71581a8102f0c475a5980cea10161a67ef8ee3135d7996b925
vstd-test-graph-composition-regressions	tests/test_domain_statics_and_mainstays.py	12080	3d19ac1963fed09f8b0ce5c7c1232a1f15a38d4a64040b3a5084bfc97447df3e
vstd-test-graph-composition-regressions	tests/test_explanation_projection.py	26107	d718c7ccd52fa8b7e0224caaee509e98234b4a62279e7dea3dca944470187545
vstd-test-graph-composition-regressions	tests/test_geometry_conflicts.py	14729	67771e811d0f24f261c2afe585b24d971b98c3d1defb92ef932d7aa8340d4f1c
vstd-test-graph-composition-regressions	tests/test_geometry_constraints.py	19099	b297b9d8ae113bf8b3361c843ab6e5376959d8fee9ec19377bba397eff4647c6
vstd-test-graph-composition-regressions	tests/test_geometry_constraints_example.py	1640	b4e7abb6a1b9e8cb3b3b8e5e9d78b72294ce63a41023f8f8b7a5ce837eca25f4
vstd-test-graph-composition-regressions	tests/test_geometry_io.py	5523	b24ead7f74fa86a00a34c824681869d9f038df4a8f1a5d1d8c19786766bc2391
vstd-test-graph-composition-regressions	tests/test_global_cycle_assessment.py	37788	99dee60b8a0b1be0813cc8069ceb3781b0f5500cba38d4a20a32f50ca5cf9bb9
vstd-test-graph-composition-regressions	tests/test_graph_closure_oracles.py	8259	024e38edfc2de30d028d243e03d183f27ad02bef21107bb81a2f780bb4959623
vstd-test-graph-composition-regressions	tests/test_graph_level.py	16742	19d0c9153943168128830dcfe1ef92fe8d5b53456b56d1c8eb725f6963e3d103
vstd-test-graph-composition-regressions	tests/test_graph_lineage_relation_oracle.py	4488	ee8981d8fce8b1eb93f77f92cee34bd1fd2e439e5f58c876c73d008ed055d06e
vstd-test-graph-composition-regressions	tests/test_graph_obligations.py	3446	35ca2ac368a322fc0b0adc093f246a856edcdc7050ed03aa64cff3471cf9af12
vstd-test-graph-composition-regressions	tests/test_graph_order_oracles.py	12437	9b748b2712cc7666e97c2e858596e22a7de15c0719db938cdf9356a5b3582f57
vstd-test-graph-composition-regressions	tests/test_graph_statics_oracles.py	5534	7e3d362fe790e8af27cf3f3fa96e3f205e5a894f40e306e9d42481aba0630946
vstd-test-graph-composition-regressions	tests/test_graph_topology.py	19331	cc0c39c424330588e274107dee603d65ac8e4a6391b941c1dde572f4608ba72f
vstd-test-graph-composition-regressions	tests/test_graph_topology_integration.py	10625	4e893041f76d6c3587d68dc173dbc49113d531f7ad4d3edf9d36d7b88d07f3f3
vstd-test-graph-composition-regressions	tests/test_grounded_certification.py	18459	898e0e081b938fc5d91ed59eb59f25e7b6cbb2a43e36c6bc49efff80e337d919
vstd-test-graph-composition-regressions	tests/test_interoperability_catalog.py	12548	89d958b0c4ff26f196266ec2ec9bc69d8d3197d40f7d9ec73ae616541a38246b
vstd-test-graph-composition-regressions	tests/test_interoperability_compositions.py	8796	e6f8e10e5f3b5a261c1cad5c27cb5b7bb6f9519e5621676678d34e41063e0eca
vstd-test-graph-composition-regressions	tests/test_interoperability_planning_example.py	6031	a4c79a96747f57091495d85bdf40adec6157ce8ef9fbe56b68ccd7bdbfcc7925
vstd-test-graph-composition-regressions	tests/test_mainstay_carriers.py	13311	73cdc851ca48ca50bb22f2909fd24684f3bc52130b9f545866d5c3e7013d1d00
vstd-test-graph-composition-regressions	tests/test_mainstay_certification.py	12937	abd732a0ce23b028825ea94efdbaad38476f32faa747b4e92fba6960f26e31eb
vstd-test-graph-composition-regressions	tests/test_mechanism_catalog.py	15295	2b53755d241c73b9d138a240ed1b0164216db675dcc55b0b81d13f970d6cc0b4
vstd-test-graph-composition-regressions	tests/test_obligation_topological_order.py	4272	39c78c719c994b91b58c41727474c8a76273c00b738a73728ee67373a079f664
vstd-test-graph-composition-regressions	tests/test_package_protocol_dependency_relation.py	8336	a8ed36965bc7a899af65a64251b4ac86ffcf5ca8e26d4602579da73000d8dd62
vstd-test-graph-composition-regressions	tests/test_relation_boundary.py	11098	beea6fe93d805470d7de0c0725d6a300b1efee769c65d15a51b3eeb218e36d51
vstd-test-graph-composition-regressions	tests/test_reviewed_conflict_lane_refusals.py	15311	9d09d4b312e3e4774bba8c95468ac3fcb4828cc61fd16df93c99318c092c746a
vstd-test-graph-composition-regressions	tests/test_reviewed_singleton_projections.py	7738	3358f1443ef30ba0ee46e49c0a741251eec5186bf5e20bed5a33d68b2ae9f614
vstd-test-graph-composition-regressions	tests/test_reviewed_singleton_projections_batch04_06.py	6855	01e7c54160afc559b35bed87c3b7e0f30603b8a592494e69b7d076e40f6eddb4
vstd-test-graph-composition-regressions	tests/test_spacetime_context_extension.py	27938	71846d283799e15452e3042773cdf021be3cf608d4248ce3e7fa962cae42512d
vstd-test-graph-composition-regressions	tests/test_token_checks_projection.py	3044	af6dbddb3ba5f6a409a90fb4523c333a4fffb68969e3b7092085522233203c81
vstd-test-graph-composition-regressions	tests/test_token_statics.py	8886	b76358ebc7d18d052f9466665c08d71b1dae4c494b918fee657e486517c8c766
vstd-test-graph-composition-regressions	tests/test_typed_facets_projection.py	6164	c50ea124a4034a9bdd02f30701dd916364725f61dab188e3c21f336428347642
vstd-test-graph-composition-regressions	tests/test_union_composition_repair.py	6930	ea334204cf8d23b09539dc9c001fb49186d9ae371947c7ba79846f9ce062e965
vstd-test-graph-composition-regressions	tests/test_verification_geometry.py	13192	1d883770c1ea65b089bee5b74f44b11811b41a920a723e120449016f6e8bba4a
vstd-test-graph-composition-regressions	tests/test_verifier_bootstrap.py	4991	b142ad7717ddc42c574ddb0a91882d8f0417676e3bdaa84f0506ba23b02e0508
vstd-test-graph-composition-regressions	tests/test_verifier_catalog_admission.py	498	4202af8d480dd66de8a3b0897919c8483e690f29d815c18f1f13cc3833f147f2
vstd-test-graph-composition-regressions	tests/test_verifier_domain.py	12011	c4ce1ae5f96b3f1916059004bef90a9f8d83b57de47f0ba1eda01fe4deefd84a
vstd-test-graph-composition-regressions	tests/test_verifier_execution.py	11957	e228ec529bca24ac32888a6891638f733fb09641ce91748174dd42fa242c1e5a
vstd-test-graph-composition-regressions	tests/test_verifier_grounding.py	10301	6864ebc09cf285221aac19e6ef5acf387cb99fac129da168e5e4764636385194
vstd-test-graph-composition-regressions	tests/test_verifier_replacement.py	32002	23ed193a357d0307e0cbd04b37858044c7880eddc34adfff0eb032b7b9d8fc18
vstd-test-hardware-environment-regressions	tests/test_diode_emulator.py	5717	2d170a4eb505c04a7aeafdfde50f4f019fee6ad6bf240d2ce0bf2c73bb611f7d
vstd-test-hardware-environment-regressions	tests/test_domain_hardware.py	5931	c1e1aa4ad6152b4ff9a3bff3748bf263185182c6fcc2db4d1e68e853f30b38df
vstd-test-hardware-environment-regressions	tests/test_env_checks_projection.py	3106	fa32e042ed5dd2a71df9983ce36abc12eb2b5149549d3d04b9a503346e0f45ef
vstd-test-hardware-environment-regressions	tests/test_env_resource_counts.py	4388	318f8c728a5e33d256a50da0c4a2e9c1790d3d552a8b5627e269b5b4e30bc5eb
vstd-test-hardware-environment-regressions	tests/test_env_selection_oracles.py	14268	322369bc7a5454b88e03dac5996c0edecfde769c5831455a097ecd5932e98159
vstd-test-hardware-environment-regressions	tests/test_environment_completion.py	5188	2af2aa91af1b2a8ab48835b30cf9a33f2db961d50697bd55f44e0d532b9c5a14
vstd-test-hardware-environment-regressions	tests/test_environment_contracts.py	18494	5a29ec8ca38a073cfaa0e2d4fb48d44ee11ae6e45f47ef301f590a7752e3061d
vstd-test-hardware-environment-regressions	tests/test_environment_specimens.py	4699	11b89e8e0346476e59f9d23039e8fc0dba64ae03a1972a41ba6aab092aa951a1
vstd-test-hardware-environment-regressions	tests/test_hardware_cli_extraction.py	4920	e8c0e7de5c9741466f3998c40f157f33d5a9ecb74c0f7ae4ce94baca96a40909
vstd-test-hardware-environment-regressions	tests/test_language_runner_extension_outcomes.py	11268	a01f47a8160a10c85c997d1c46d304daaf4de642ee13c7d689a5846cf58d702c
vstd-test-hardware-environment-regressions	tests/test_language_runners.py	34086	1d010ab505a12f348b08db8a8b57281e86037619ff76a05c3fc14a7375a88e74
vstd-test-hardware-environment-regressions	tests/test_native_language_extensions.py	7074	244876f46f6e116af5313bbeacf6618a36af98b14bc03fdcbb5600f16e4146f1
vstd-test-hardware-environment-regressions	tests/test_native_language_extensions_batch_three.py	42095	48cb865515ce6f1f1eadb54c5ea922e5a488e69ef0ffa7236583fbecf743d268
vstd-test-hardware-environment-regressions	tests/test_native_language_extensions_batch_two.py	22833	55e8bb84f67b86d042446cd105acd758bb0510d0d4f99b75e86b7c7ad39b3039
vstd-test-hardware-environment-regressions	tests/test_native_language_package_dispatch_batch_three.py	17608	7c4abfb917f00e474242ef5e52081e38e8c012c794c909b87d7c2903e5f24d87
vstd-test-hardware-environment-regressions	tests/test_native_language_package_dispatch_batch_two.py	10014	ac9ae17a6419287e7708e6539fa423dc114eb754d7bf5fc97fcfbaa04d398520
vstd-test-hardware-environment-regressions	tests/test_native_language_top24_adapters.py	16382	4f506293f42b5db4d8a6a82204495cfcbfadbe26943074d6851fe9f4958129d9
vstd-test-hardware-environment-regressions	tests/test_native_reader_resource_availability.py	6523	4ec725c9cef5423d23f11523ad4ceb1023844a65f317cf80f42cdb0a6014e309
vstd-test-hardware-environment-regressions	tests/test_openshell_extension.py	19957	68d2a2ad71bce601dce8ae2a9304126e001e49b2948ada82f28f5b0cad526529
vstd-test-hardware-environment-regressions	tests/test_runner_adversarial.py	54100	05741c1384403651f0f9eb2f5913c45ebb69628f777b728d5a34f7aa93c52c6f
vstd-test-hardware-environment-regressions	tests/test_runner_extensions.py	5589	fc1ab1c0644647bee5e877c707739f9703a644764c2474f8927407eba0d5355b
vstd-test-hardware-environment-regressions	tests/test_scitt_native_runner.py	13583	51ff1051cf5f48f62b00974f11b12b4289459837f0fd8b27dba96986be5042e6
vstd-test-hardware-environment-regressions	tests/test_windows_job_termination.py	17598	6a3c2f473dd6bfd229e5febb8095db42e259887ddd12b8aa4c55629499f93466
vstd-test-namespace-admission-regressions	tests/test_admitted_root_binding.py	34939	fce95a0097cb90759d4183a0fbd99c4bec64921011da216225707299b5d84995
vstd-test-namespace-admission-regressions	tests/test_applicability_declaration_contract.py	8154	9270fec7391e404dda76ccb2534e1959731ff54969c5bd81bb758173ef88586f
vstd-test-namespace-admission-regressions	tests/test_exact_materialized_member.py	12659	d4a5b06121ee2a9e43cc5eada060519f1c2030c82ac8b4ffe2e0b660d62b9f85
vstd-test-namespace-admission-regressions	tests/test_exact_materialized_member_parent_swap.py	3055	b83a867467789510b0634b310e62a1c361cfb0cfda0401d429001b6b45737951
vstd-test-namespace-admission-regressions	tests/test_exact_source_scope.py	11859	01ca1cd358f6cc9d8ec6600efa042623fd9d64719d0764d09c456da3915858ac
vstd-test-namespace-admission-regressions	tests/test_manifest_gate.py	38891	44dacd1b8b00e9afdc8d24506169a2dff9f0a09a03ee89fedfd271cde289eb67
vstd-test-namespace-admission-regressions	tests/test_namespace_admission.py	77860	07d22bcf08096aecdb4a7560e47a3f8e376324c475a8f38c75749b279939a259
vstd-test-namespace-admission-regressions	tests/test_namespace_agency_paths.py	9871	bf580cfdcf059d5c1c1a1ed0b9b247283e673622883ca9d124b7453feae4a9bf
vstd-test-namespace-admission-regressions	tests/test_namespace_closure.py	33171	4f5a15fe3bc31850722acf6f2c5253570ae93ba24457bd0a8ccf49a345cb8d9a
vstd-test-namespace-admission-regressions	tests/test_namespace_closure_current.py	3004	89250ea9edb3fef31d0a8be5060e5fc916e37d5f74f8431700e596d9f55fb59a
vstd-test-namespace-admission-regressions	tests/test_namespace_consequence_graph.py	81448	2742e6dbbfcb4a4f62e62b2507550a60a855ad261ff76f04daf5d392db8ff095
vstd-test-namespace-admission-regressions	tests/test_namespace_consequential_kinds.py	7127	8ae06b1572e94dd8f56b61355538db4571e8daef789f8def6f3db7a2fad19f54
vstd-test-namespace-admission-regressions	tests/test_namespace_documents.py	30828	2a45c9486b2687ce9144dfdd76c8e9c73bea60dc214af96c10997f9288216077
vstd-test-namespace-admission-regressions	tests/test_namespace_dominance.py	3369	bbffc4d455f1a2be839af7510c21c800af1667118f9266684f29f666ac13bb30
vstd-test-namespace-admission-regressions	tests/test_namespace_dynamic.py	14797	19dee37aeb917325e9fd4026b92eff6b7a584a3db5afb38612b53ff87287d6c6
vstd-test-namespace-admission-regressions	tests/test_namespace_exports.py	11244	e0f8775c7eafbae707db7fe21e9aa850d757e8633d5e0a53b2d4dbef374c65ad
vstd-test-namespace-admission-regressions	tests/test_namespace_html.py	17033	8f7930e815aa7eadee4d81e54715332c825499fe929c08ab3b4f90cd229a77e0
vstd-test-namespace-admission-regressions	tests/test_namespace_javascript.py	8215	a8ebb7efa3c52440264cb383dca460ada3463a77da23045a2c883f28abe41ede
vstd-test-namespace-admission-regressions	tests/test_namespace_manifest_compact.py	17541	4c92f4cb20f065d726d2630973832466314746711c807930e92ffe49dab5aff3
vstd-test-namespace-admission-regressions	tests/test_namespace_metadata_discovery.py	9763	3376eec69f0d945fcd0b9c5e87833189af3f87c0a750b55f63b7699bc9f28639
vstd-test-namespace-admission-regressions	tests/test_namespace_metadata_inventory.py	10591	40a4ccea15d66ad81932c5791e91d8e149cbe706c98c78c8cd6e7ffcb878b67d
vstd-test-namespace-admission-regressions	tests/test_namespace_objects.py	17616	554320e1daa54af075fb5f23a6a4295443374b9faf6de902b2de06718b91c5bc
vstd-test-namespace-admission-regressions	tests/test_namespace_reconciliation_capacity_v5.py	28305	f1dfa69a27878252620e60972e2573e9d21956cae7add24ac8ba1d545e6319fd
vstd-test-namespace-admission-regressions	tests/test_namespace_refutation.py	67770	2e3eadc9aa65b28cfc800f8c18ae816e4d76190e06646583a0bb88cf225c0a9b
vstd-test-namespace-admission-regressions	tests/test_namespace_refutation_admission.py	65950	8f730216ba2eb8a68dfc3be46d4238d6e32f744ac7a51cfb4b2b1bd525a2ab42
vstd-test-namespace-admission-regressions	tests/test_namespace_source_imports.py	31116	9d137fde08ab67bde2fb7aa73542af5b0c6d718efc338e95da0d575d8448ec71
vstd-test-namespace-admission-regressions	tests/test_namespace_systems.py	22315	6fd29422072a2b5d027654d28edfc4d3cb8ee7d7ff208a315b62710d0d6a30bb
vstd-test-namespace-admission-regressions	tests/test_object_context_closure.py	17022	eb148c48255f04a5182c84c4266fff5819bf640f52f40bc715260c04aa4d8a29
vstd-test-namespace-admission-regressions	tests/test_package_admission_semantic_review_replay.py	29115	779901a58578f87f7f8f3726607934c5209310b8229de5749fe4e7a71b1252e5
vstd-test-namespace-admission-regressions	tests/test_package_contract_coverage.py	68629	3664d63c6c4e839fb42fce2b1175f6694e525e888f05f12b206f7109154a51ef
vstd-test-namespace-admission-regressions	tests/test_package_contract_profiles.py	103306	413da6e19bc3fcd08b67492175ca82899105af9896278025e929ded99e56c702
vstd-test-namespace-admission-regressions	tests/test_package_harness_applicability.py	62650	a4b68dc9970790745c313632d49a9f863a9f7056ca821520c5410133a2929d9a
vstd-test-namespace-admission-regressions	tests/test_package_instance_evidence.py	15192	211fd4dac5da3bc01d39df5d4f4925799bc5ecbe35fc73f22570be3947d7b78e
vstd-test-namespace-admission-regressions	tests/test_package_kind_requirements.py	178428	55ef6ad7809787ce7690d902efdd153284d114d8dca03dfebbc9f5545f450575
vstd-test-namespace-admission-regressions	tests/test_package_manifest_execution.py	14121	c56cfee34c1a67b33cbf442ad2f208669b74c6d04b51ba4223fa0ed1fc4b3abf
vstd-test-namespace-admission-regressions	tests/test_package_manifest_migration_added_execution.py	12443	191281a8bda1e8bbdbd07eadadc106c2babd772128731a8c4ea2ff174731debe
vstd-test-namespace-admission-regressions	tests/test_package_manifest_migration_harness_ownership.py	150472	8bc0c17a887b9681237e1d8f546e9e0800a70e080785e28d03fcc88c5632168e
vstd-test-namespace-admission-regressions	tests/test_package_manifest_refresh.py	104182	5e6cbd4b5da6465d8ec31bff54a11d0adabb8376ed1aad7ab98a04dbb3545f13
vstd-test-namespace-admission-regressions	tests/test_package_manifest_refresh_recovery.py	20572	df18dfd2c14ba9705b70697ca15af572f1bc0de6658b37c3df49a0038704565e
vstd-test-namespace-admission-regressions	tests/test_package_manifest_refresh_v6.py	17924	5bb1e114f030e6298e64b4324f08b48f14acf30061813abb9085e4e8bd4e7c21
vstd-test-namespace-admission-regressions	tests/test_package_namespace_migration.py	223270	7d8d06b573b6fb70e6b642f17fb28c5e2877c57dc0b0b19d004afbf55d91d242
vstd-test-namespace-admission-regressions	tests/test_package_namespace_review.py	49756	5adbc8f62a1d70e9e8b4a94efebd8d6335ecdf63dc97864f287bf1fe20535396
vstd-test-namespace-admission-regressions	tests/test_package_obligation_candidate.py	32638	8910bcc6e66432a059c65343a1362610e69a1bf8cf8a09bf68451e0375dec937
vstd-test-namespace-admission-regressions	tests/test_package_original_kind_catalog.py	79240	a5e1d20f79c4e307a9e04564d2ce75ba2ae8a2ed88b4a11de67be195b1eabaed
vstd-test-namespace-admission-regressions	tests/test_package_original_kind_catalog_domains.py	41785	64aea0cadf7552709cbf06eab888fb0cf39de2bf996dd4dd553c72f097d3931c
vstd-test-namespace-admission-regressions	tests/test_package_original_kind_catalog_experiments_hardware.py	52303	7339b3eb37a55ce2127ee4c0868f14c927fab557c958dcde231ace669eab6587
vstd-test-namespace-admission-regressions	tests/test_package_original_kind_catalog_python_apps_public_cli.py	41654	57b1403483d7f68149d2c3bf53bafa3538a85bf5f3a8bb35ae586d1dc081e38d
vstd-test-namespace-admission-regressions	tests/test_package_original_kind_catalog_repository_assets.py	97263	58874889492d029a68c96398a4bb949e246405028ff97b5429416b0f9ea5a0bd
vstd-test-namespace-admission-regressions	tests/test_package_original_kind_catalog_retained.py	29821	42ab466f3a3c42d7525a0dca1bd30aa81a30f08aed8626579d016e55f7b85faa
vstd-test-namespace-admission-regressions	tests/test_package_original_kind_catalog_runtime.py	79647	8f09a2fe3c20de4761ed2a398bde08134d97a335ecb78170278dc937124314ed
vstd-test-namespace-admission-regressions	tests/test_package_original_kind_catalog_scripts_examples.py	58174	1a94ebe89cd28e8d1e3008418a11c0ca38f466f5b554c93a67caa47fc6f7b272
vstd-test-namespace-admission-regressions	tests/test_package_original_kind_catalog_tests_normative.py	66516	694b43cb75c73821a7ea2df3983b8bdf05c4c52235d81575938b4cf9029731da
vstd-test-namespace-admission-regressions	tests/test_package_original_kind_review.py	39319	69c0f6916e1c4085ce9e1de63c9c2ce5fad2c650c9df21e8222e0554fe373cb0
vstd-test-namespace-admission-regressions	tests/test_package_original_review_computation.py	39304	b01a80817216151264fa30988115790dfa0e93feb456e1c827584928f92842ba
vstd-test-namespace-admission-regressions	tests/test_package_original_review_people.py	32218	9c82dfb83b6949f58e9544245017f1511cf931fda2929f0e7b37e3a6ea8ef2ae
vstd-test-namespace-admission-regressions	tests/test_package_original_review_systems.py	32679	168386f1f52ab6786df6a9a57104787efec3f8a122c404032d1e0b571c121caa
vstd-test-namespace-admission-regressions	tests/test_package_owner_decision.py	15734	d7b8cd4e18b894b6d7c82a50b73cf0bd7737aec0fa24fe82afa49fb5f693a0a0
vstd-test-namespace-admission-regressions	tests/test_package_polish_asset_source_review.py	61739	4519183e6b44b953df8cb223de3ba1d83252a17334844976dec9621dab23432f
vstd-test-namespace-admission-regressions	tests/test_package_report_capacity.py	62003	e92150f2116481fb1ff1c6cfc811b4ea81e313e5a24cbf10c017e1640aa6d901
vstd-test-namespace-admission-regressions	tests/test_package_representations.py	23507	e0623f861f1afc6f637ad04533940a3a07c3a279852c7f9c5c587374285e5a53
vstd-test-namespace-admission-regressions	tests/test_package_semantic_ownership.py	72585	b79a7fba70db8c89cf73b0d66dc6d9bbde1e4e700487b5f8a31a94f2ac80eb18
vstd-test-namespace-admission-regressions	tests/test_package_semantic_ownership_added_kind_behavioral.py	3118	cb7f1e1d2ac8b78d1ea870fc2b69a299084cb734cda473c61654fb51fc923bdf
vstd-test-namespace-admission-regressions	tests/test_package_semantic_ownership_domains.py	20764	482eeb739967131b8ad33c800a1754cf983c8906bbc78ec999a1911f1e2655a2
vstd-test-namespace-admission-regressions	tests/test_package_semantic_ownership_experiments.py	15112	837920a77c649cb9dee2e9f83403c457002487adf679448df3a6a724c6cd5bfc
vstd-test-namespace-admission-regressions	tests/test_package_semantic_ownership_hardware_interop.py	9090	a47c024830603e84608973c1bd5509b3892fbec0b4ab69f3ff904c323ac94b3f
vstd-test-namespace-admission-regressions	tests/test_package_semantic_ownership_normative_assets.py	10017	34dd1090f1f9a65a1c9b901cc91d621ed92e689f9c6ee834f1f835214a7aedbe
vstd-test-namespace-admission-regressions	tests/test_package_semantic_ownership_public_cli.py	1259	04823152e0b02344749c97e6b4a8b8d849a90975262cdbd518aad8a44a6296a8
vstd-test-namespace-admission-regressions	tests/test_package_semantic_ownership_python_apps.py	13181	6276c81ac9b0b7670113ff30d318cb8cb021744ffe4d114a6a03bc8ec1e9cdf0
vstd-test-namespace-admission-regressions	tests/test_package_semantic_ownership_repository_assets.py	25596	ae890e3cc43174ea291c3f94a7dd2fd8abeead97702253e8a52166371e131863
vstd-test-namespace-admission-regressions	tests/test_package_semantic_ownership_scripts_examples.py	51589	424b79b3e231ba7f96f9190d0696036c3ad8027535c1767a824d139220aca75e
vstd-test-namespace-admission-regressions	tests/test_package_semantic_ownership_tests_fixtures.py	31678	026503f1e0ec287ba83297f716276109c4813e8ccd449b4ab0e487fdf7c24748
vstd-test-namespace-admission-regressions	tests/test_package_semantic_review_admission.py	71063	722f6c52e748459fbac0e14bd92008162323a032e232c309ea6356d2329c0e3f
vstd-test-namespace-admission-regressions	tests/test_package_semantic_review_commands.py	50393	0da63b32df71b2ac0ec0f8c8b9a203db84eeac25104b32b9562ec85a61cec553
vstd-test-namespace-admission-regressions	tests/test_package_semantic_review_core.py	27786	db8d652a10f9daad2922f00478338295c358e39981521370e30f4b4cb01794c0
vstd-test-namespace-admission-regressions	tests/test_package_semantic_review_hardware_cli.py	42488	e145fa8a5cbb41dfaac675218b5ec0ea033b3c73009e4d5359c25663e3c4729c
vstd-test-namespace-admission-regressions	tests/test_package_semantic_review_operations.py	72780	312722ce7c4f49f2539540014b59409c8b93f194876f34728b8deef2b1d90050
vstd-test-namespace-admission-regressions	tests/test_package_semantic_review_package_object.py	40776	00e7aa54ecee42e9be3614ed1abda287b0c04c25a7a71f25561c5ae8c5c5f849
vstd-test-namespace-admission-regressions	tests/test_package_semantic_review_partitions.py	63777	b5674bf66164d6e5f0110b382c0a61f22a6d4a45fb62d522151d3a7189848ab1
vstd-test-namespace-admission-regressions	tests/test_package_semantic_review_records.py	56447	0420f9ab9f74a6b43f90c773df3fa9e4fe329ff06a88450db13eebee2bdb71d7
vstd-test-namespace-admission-regressions	tests/test_package_semantic_review_scripts.py	36425	1d9f14015110f7ff19496e018da54fec81b71f0ef810d1f2a90362d6927a83f3
vstd-test-namespace-admission-regressions	tests/test_package_semantic_review_subjects.py	34225	1f0a7ef592fbf6113cf817aaa6d329648f6120cf999fb75ff0b03dc1c89d6583
vstd-test-namespace-admission-regressions	tests/test_package_semantic_review_verifier.py	78206	c251cd89bc0134b418d8338599ff6dc2297ec3081734a2c04af2c05e015998c9
vstd-test-namespace-admission-regressions	tests/test_package_source_contracts.py	100801	12654a8a8f43eb79e71020d6668cf02bd5fd579fb9ed7721c9b18f254e0b7f96
vstd-test-namespace-admission-regressions	tests/test_package_source_profile_pending.py	910227	dd7079bfe78dc1f2d5b8b1c1012049e24a7d53435365cfbb094bf2b9b6813761
vstd-test-namespace-admission-regressions	tests/test_packaging_current_owner_source_review.py	34533	db000e6bbf240475b2492f49eb594bdf1c098499486b2f3a8b0737413ef95b57
vstd-test-namespace-admission-regressions	tests/test_pending_coordinate_cli.py	7846	c67968c5d0d7a4703d49402e52f9e3c0e87856cf00f5a98a13d2a9bf71d413d2
vstd-test-namespace-admission-regressions	tests/test_pending_coordinate_view.py	10966	bcfb2677e5153492aa487ab8622a31416522d878f54ad8a698254761e75df12e
vstd-test-namespace-admission-regressions	tests/test_pending_profile_route.py	13045	c3915f6ad9fd69bf2673a7f133924ca143f2bb2e2706972b042b798a380d075d
vstd-test-namespace-admission-regressions	tests/test_polish0_interface_adversary.py	30411	87829bb5c4e40fa32f0e33c08c67c5601405bdf095beed7c438ca0e89e79b833
vstd-test-namespace-admission-regressions	tests/test_source_import_resolution.py	7171	a059c14d0dd40769acaeff17f897d361e4c4bb22b18e4661b4b87e4470d96779
vstd-test-namespace-admission-regressions	tests/test_specification_digest_resolution.py	2896	1199afc461b9606b8f0530ebebe7c18e90c5cf3183eb84ed9fc4f987764045d3
vstd-test-namespace-admission-regressions	tests/test_untraversable.py	44171	9d147a76e2aa20a8bdcb22d9ca53d02c10fe30fa85e1b02dc2d8231ee825743e
vstd-test-namespace-admission-regressions	tests/test_untraversable_graph_binding.py	15085	0e67f46364a6702c4755987df3ed291e5b2389a9b3521184a52d5347a9d9dc63
vstd-test-namespace-admission-regressions	tests/test_v6_package_admission_polish.py	16872	f377a39ef463f1635560ff52ca0b882ad109e50fa28221575c8ea58a0e7945ac
vstd-test-namespace-admission-regressions	tests/test_v6_package_distribution_and_admission.py	10099	c9a44fc511639338e158ec04b5cb680a0c0e73896b4258be261746a3637bdfdf
vstd-test-namespace-admission-regressions	tests/test_windows_anchored_adapter_integration.py	8997	db36ee038d763bec7bd75b6e67126040e9639eaee9aba6aca2fe5ddf552437a2
vstd-test-namespace-admission-regressions	tests/test_windows_anchored_member.py	15008	b8f26ffdb9d335034f967efbd98c5237287b1ab68382ae677165b7efec8fff4a
vstd-test-owner-source-review-corpus	tests/fixtures/package_polish_asset_source_review/before-owner.json	100276	9dc10b9f3a873b27b1e1159945e3db4516daadea90f9c6de8d03c769d09b20d7
vstd-test-owner-source-review-corpus	tests/fixtures/package_polish_asset_source_review/provenance.json	3666	cfd49a3ebf3be6f9190a126969c3b2adcfb6748f8e537b4d4418d202d4407bf1
vstd-test-owner-source-review-corpus	tests/fixtures/packaging_current_owner_review/before-owner.json	294439	e3da3175b08da35c45c061f9ef1df1fd6e286f3a7584156f248a19afb71f3af8
vstd-test-owner-source-review-corpus	tests/fixtures/packaging_current_owner_review/provenance.json	3683	050f11544d8b554b2b38004c7e45495089ce0014b8ae2336af428bfeefa5dd2f
vstd-test-packaging-compatibility-regressions	tests/test_ci_backend_prerequisites.py	3163	4087d859e3e743bb13189db0990c0893cb3b1d46fd1455d40e3d5c76af26b517
vstd-test-packaging-compatibility-regressions	tests/test_data_distribution_alias.py	1927	cda348c6942d78d80044c4b8c63ed5bed54e61dc907643455d37322bf17a5b93
vstd-test-packaging-compatibility-regressions	tests/test_distribution_declaration_required.py	10066	b871527f027d8d6f0e1c9d01dd745eb514fc38690a371b303faa21b31f40a352
vstd-test-packaging-compatibility-regressions	tests/test_distribution_source_spec_binding.py	4861	b44ffb4140cb32f27a21a84c8a3f6c1261ecc46cf96faa4e08768b3cfe72fb85
vstd-test-packaging-compatibility-regressions	tests/test_distribution_spec_path_safety.py	11573	d8f0fb9690d9e0e6905f10baa2526071e55925462fdbb15155bb51e6144efc59
vstd-test-packaging-compatibility-regressions	tests/test_mandatory_test_dependencies.py	7981	b061dc1c91c3f56a6a90084ef7c81650eea3c83cb5862da88e59b7473d6950ee
vstd-test-packaging-compatibility-regressions	tests/test_native_generator_optional_backend.py	5391	d5e488c5b413e7de490474b12ed9e430461427f0656559fa6f69aea552c7b879
vstd-test-packaging-compatibility-regressions	tests/test_optional_dependency_collection.py	24479	2e329d4dd97a664b2ca4c740041ea53d478499e51c178361d952d3d77601df8a
vstd-test-packaging-compatibility-regressions	tests/test_package_planning_readiness_contract.py	14828	aaa4ce6c90235992a2ebadfebbfb20b767b66977b548cc692aad57897a2eb6f4
vstd-test-packaging-compatibility-regressions	tests/test_packaged_schema_key_uniqueness.py	801	18a789f3760cc94e7ef066adaa576e7e5efe87df8e1bcf0a36e0d0e9bd6a3cb6
vstd-test-packaging-compatibility-regressions	tests/test_packaged_specifications.py	1437	613dedbf10d107104b7a892b9a2c31aac58a017ea8946e671dd242bb6cabe83b
vstd-test-packaging-compatibility-regressions	tests/test_portable_assessment_binding.py	5012	3ac868a6db1de3fe3fb1b9ab48286bb1e016c486859e7c32cda3b9369c1ca388
vstd-test-packaging-compatibility-regressions	tests/test_pr_source_grounding.py	14452	7263086df3d5e5295c61ab3454288148fc8c0951a2c1903e61f9d95837da0c6a
vstd-test-packaging-compatibility-regressions	tests/test_python_floor_syntax.py	5086	938ddb4f65676331fb6a25113410f22c07db9d627b0f1506eeae727cf910ffa9
vstd-test-packaging-compatibility-regressions	tests/test_registry_census_characterization.py	14022	5314b2b2554dda25081b7b1fae55bff678039eaa2994ec54470ce2aa375f3491
vstd-test-packaging-compatibility-regressions	tests/test_registry_iteration_order.py	1327	a25f3ff99a8f7ff158aaedeb8332513806477acaf403e34d7ff8f5a8fd39af47
vstd-test-packaging-compatibility-regressions	tests/test_source_grounding.py	9738	bee8c71fa384ca94df3d9acf032a7a77a759d29b57e8ee89adac2537b972f5d1
vstd-test-packaging-compatibility-regressions	tests/test_translation_boundary.py	7851	1218cab1da5ed559216faf79e51803f4ccb1bd0b9a1e02fa6ae360a156c0872c
vstd-test-packaging-compatibility-regressions	tests/test_v5_package_distribution_and_admission.py	12065	74781c4d7af686f8540d8e32434e71a914621f84b35ac4f2b1efe46cdbddcafc
vstd-test-packaging-compatibility-regressions	tests/test_vstd3_backward_compatibility.py	1546	80a7082a9f38215ce1679fe0ba6a2565831873ae4fd5e1d135ba6f2605aa48c6
vstd-test-packaging-compatibility-regressions	tests/test_vstd3_capabilities.py	21188	5f25568c0344cda99a8262a1cdd248f90589addcb27125326b3ac26d7e41edf1
vstd-test-packaging-compatibility-regressions	tests/test_vstd3_emulator.py	17983	b61bb817b6e359c5dab610a5e2112e8c99f193214a2ae68ae0f7d329c7ef376c
vstd-test-packaging-compatibility-regressions	tests/test_vstd3_schema.py	4594	315104821a63b8a820b15662408207598a4603460dff31bfd57ea4d3106fd9f7
vstd-test-packaging-compatibility-regressions	tests/test_vstd_schemas.py	7646	b40dbc58e2603fd39080a0c4f65e027ea3ec3175d5b2e114b806aeec575dfbf6
vstd-test-polish-regressions	tests/test_build_self_polish_native_cases.py	24616	4eb2e61e4f10277ad9205b33a7bd8e55eafa7b97ad1a87dfd1c460f5813fd46a
vstd-test-polish-regressions	tests/test_build_self_polish_tier1_ledger.py	22802	bf9afd821dc3f2e8155ad8f3813af43ac0d7c93569ab9502c538d63627e6482a
vstd-test-polish-regressions	tests/test_layer4.py	23312	f6067958bdaa43ba6769edd70f567fcb49cecaf6573a3bc3f78a94d492776032
vstd-test-polish-regressions	tests/test_meta_tier_architecture.py	2753	e68ca4ca7e9c4fe4c29844ca43860caa15ec2cb11f4b054423659af2a3e2d9e0
vstd-test-polish-regressions	tests/test_meta_tier_cardinality.py	17607	68b4281c6defc0d75e770881e51a1d36d9c1b63a3a24620092c3fe30de53f335
vstd-test-polish-regressions	tests/test_meta_tier_notation.py	2212	7f419a85d46d704502757dfbb8bbf27482a84041b1f2d4d7e8d45857814a892b
vstd-test-polish-regressions	tests/test_package_exact_required_selection.py	14238	b1645dac239b06266a473f634cf6ca25f9820eb64130b2bd2800560ca82ff368
vstd-test-polish-regressions	tests/test_package_graph_fresh_adapter_adversarial.py	16421	66d2d395c8f0a09e8ad5f6ee214547d2c662acdc125e71c6642f184b1bdaf680
vstd-test-polish-regressions	tests/test_package_polish.py	123916	957a0387cba14391067314cafa1b547bd40027f05c509fcad764d648790f77bd
vstd-test-polish-regressions	tests/test_package_polish_capacity_invariants.py	122127	340025ef9da0e5c0b95aaa43fffddf373549157755ad51620c8681eac8de940c
vstd-test-polish-regressions	tests/test_package_polish_coordinate_commitments.py	3635	4c9943e5825bff57c444642bde5ad68e2322ad648514b6fb19f90d8797f437ca
vstd-test-polish-regressions	tests/test_package_polish_cumulative_graph.py	20161	c64a7b74e1378f269dee59418a65081e45ef127c726ab1e0a2630e012a8b6d1c
vstd-test-polish-regressions	tests/test_package_polish_cumulative_schema.py	120841	96cd6ef6c71847f5291d3d4f8342938d043c28f685205cc88eceb4935239f513
vstd-test-polish-regressions	tests/test_package_polish_human_output.py	27564	fb3203a5bd31e6e1f566e04af67140866b380d0f3a5b4f00d630dde90caac102
vstd-test-polish-regressions	tests/test_package_polish_refresh_binding.py	14119	c47fefdd3f01f12ecf9190b688f4981ba21ff2f549d923fd97da1e17b1929f89
vstd-test-polish-regressions	tests/test_package_self_polish.py	57849	e0f61a5e3d23ecd5874d7e416d6f47e4018076fe89372a2cea8626f89547ec0a
vstd-test-polish-regressions	tests/test_package_self_polish_recheck.py	97088	8cf8741f568e8caf8ae36eba463226eaf5360bf986ba170b770c08953a35a567
vstd-test-polish-regressions	tests/test_package_semantic_review_polish.py	42933	8e714eb978e93968e961982c652773c287d4b4bb94d9578ed54a12d39d22dd96
vstd-test-polish-regressions	tests/test_package_semantic_review_self_polish.py	39797	ee6c1b2d6c7a7090a519ee2fc431957b8f4b73f7abadf735bb9f52a13d317e44
vstd-test-polish-regressions	tests/test_polish.py	10425	56a2db83035c483dafa7272abd599682f637a833bd367911ff43497fa28f6980
vstd-test-polish-regressions	tests/test_polish_authority_recheck_availability.py	6914	8e8a9ec678e37885f72cb82f4426652d114edc26f955d5596efebc8a9ce369df
vstd-test-polish-regressions	tests/test_polish_capacity.py	18656	cb480327ae6915570002b834fe280882b6bf3a9ec41c0722ed224345f7428f3a
vstd-test-polish-regressions	tests/test_polish_cli_extraction.py	3106	d0f2dce19d3327eb7779f16b28e424c04246db7722c5a69a510b10dad210c4f4
vstd-test-polish-regressions	tests/test_polish_digest_binds_executed_code.py	7240	b8b63a5ce23c765243239fb42c4a5457e7881ef8d1ef1f77cd4e71742fd46304
vstd-test-polish-regressions	tests/test_polish_findings.py	30219	af41477c78ac8be165add9d14cca6c0d526f18499fbf98b6b4d62164073ef483
vstd-test-polish-regressions	tests/test_polish_inventory.py	29448	36a6d533af93a8519da5890e03084de8aacddfde2302fb4f35c8f41fd95cf5a6
vstd-test-polish-regressions	tests/test_polish_inventory_authority.py	23015	4677c44076a447a109584116e941581828729f2fe2900723ce4a5bba3745f0dd
vstd-test-polish-regressions	tests/test_polish_invocation_ledger.py	13646	e5ec3cf1eebc99bd147a7d68e1068fa97d1e67ba4a5e9bf0567830da3d3cae90
vstd-test-polish-regressions	tests/test_polish_preparation_cli.py	11920	0b1b9caf7e5c44fa625564e0c459d0a15a515a2d26d61d495e5eb4569a72a26e
vstd-test-polish-regressions	tests/test_polish_prepare_input_reader.py	6258	9589a876b9847f21f2c5eef336e675d253a128a710c459f827079f17d1561725
vstd-test-polish-regressions	tests/test_polish_public_authority.py	14378	d3372316b6d459f1b6eb875e1a768c0064d95b385ad5def282cb022aa3583174
vstd-test-polish-regressions	tests/test_polish_public_authority_precrypto.py	11617	15ee143dd68fcc4ad4ad3c9e84b34abd4e76415c12a85c06a41daee57cb1d47b
vstd-test-polish-regressions	tests/test_polish_requirements.py	29034	e1e21743d0c099c5c606522f60fbed8f48508a5d1058f24f031190c4f7339681
vstd-test-polish-regressions	tests/test_polish_requirements_admission_order.py	9928	b4079c482cc153fb40fb464c5b2c4a59a312fc1da5ae3ae809c07ec9a21c3278
vstd-test-polish-regressions	tests/test_polish_requirements_capacity_precedence.py	5027	c3bac0852eed822afe9bb09c9f723d1a76859877c874cbec882fce3b8a1a6bb7
vstd-test-polish-regressions	tests/test_polish_requirements_cli.py	1763	545d92e6cb5060a1b80105ae776a36ef626bbc3777bf4522c54f65feca51eba6
vstd-test-polish-regressions	tests/test_polish_workflow.py	24927	18930079944a427d319c0212ad97ef30e2de02600155a3cfdee84ba796592db7
vstd-test-polish-regressions	tests/test_polish_workflow_replay.py	8628	cffe2039c699eeb78fa4344e940905002ed02b5110b65f8c7086d28455b6d5b7
vstd-test-polish-regressions	tests/test_self_polish_application_authority.py	6983	1158c878d9874fd91c70e29477da8377f9179383451482764efd3167b51f13d8
vstd-test-polish-regressions	tests/test_self_polish_cli_surface.py	78165	b82948e4411c19ddfd7970dba7dbb0f65f1c2a9b02d13eb23d446bc07a3bf24e
vstd-test-polish-regressions	tests/test_self_polish_complete_denominator.py	21914	537b3e138d68c2e8496faf1e9deb91fd655bbf5ff0d22e7ace0b80ae4ea65f8c
vstd-test-polish-regressions	tests/test_self_polish_dynamics.py	6830	f7867b7a39d55618214f9f1c6da51335c6889fb1be09e63921ff94f7978627f1
vstd-test-polish-regressions	tests/test_self_polish_estate.py	21612	726f1040d8cfd3bc7ef99a58f9167f3a6345344852c568a5e3e9c9c427d88ea1
vstd-test-polish-regressions	tests/test_self_polish_estate_authority.py	10889	f54cf15009eb343f341bc6a6c0ae7a39d6db61d289e297e3614bf289129f9576
vstd-test-polish-regressions	tests/test_self_polish_estate_evidence.py	32335	7a79063b35c8b2fd06371bf218fbe3c8614c186460f2dc54906469194ba718fb
vstd-test-polish-regressions	tests/test_self_polish_estate_git_isolation.py	4897	1a34543a8a1229a8c6889b25dc3199cb15d1844892ce329c48be8154dd06a523
vstd-test-polish-regressions	tests/test_self_polish_evidence.py	21839	9ca6d1be6ee09f35b9416c299b3eebee5b0b307b93de36251f456b22067a5cff
vstd-test-polish-regressions	tests/test_self_polish_facet_reasons.py	32074	3f28c8f28dfd04e0cf02590d106872cd4ee2ddf6ecfe18c525db706fc6fbfcd4
vstd-test-polish-regressions	tests/test_self_polish_installed_binding.py	2647	527f83af829e5ed5564e844d86b25f9b87529cc0c1df54d1d7b0d29806d214f7
vstd-test-polish-regressions	tests/test_self_polish_native_extension_replay.py	4103	46da48233e074c6c41b127cbe3ea4f50796b5c6ed252cfd1dbb6b895abeb97eb
vstd-test-polish-regressions	tests/test_self_polish_native_extensions.py	3548	655f8bf1664ee96d7e3ad4a1e291f072da91d40a58d91c8152ee9565ea5bf963
vstd-test-polish-regressions	tests/test_self_polish_native_full_candidate.py	2701	02c91c7a2fb68e90d1bbb49a6a8e094779bcbb080aba6cc5c46248853cdec3d1
vstd-test-polish-regressions	tests/test_self_polish_native_hyper_adapter.py	3719	cf6893f191d340f9c2afe97f63a2618818107e22cd8ad2e2fbbae629a934e6e6
vstd-test-polish-regressions	tests/test_self_polish_native_replay.py	36948	3d707859df33a5e3deb52993aa6b2be3ce490405c4f39964ae41d4f8f805c87b
vstd-test-polish-regressions	tests/test_self_polish_native_tier3_cases.py	37641	977047781cbd97ae834c514e67d8ded614ba73970f86de513f25c209a82bc4a8
vstd-test-polish-regressions	tests/test_self_polish_native_tier4_cases.py	12166	f140a8ea30e3bc3f1ae0f817deb252a40cd8d361ab7eaad2123f082eb239702b
vstd-test-polish-regressions	tests/test_self_polish_native_tier5_cases.py	5435	f3c987119ef552fb5281503ebb456fb94ea3953100402bb2f7cff5c14ea30c29
vstd-test-polish-regressions	tests/test_self_polish_native_tier6_cases.py	4669	74c2c74e86043d4b3fbbd87b611b1bf7ba78803d489bb8ffbde3430deeb97b55
vstd-test-polish-regressions	tests/test_self_polish_native_tier7_cases.py	4679	7da19cfcc3a5e9e3926e6043a62424f4878b22a3a9df72837a94074fe5c20e79
vstd-test-polish-regressions	tests/test_self_polish_native_tier8_cases.py	4683	c6aabfc16b35dea487328b0de21779d683207d3edf589f466fda72e6c49466a3
vstd-test-polish-regressions	tests/test_self_polish_native_tier9_cases.py	5807	7a785211f615e86968ac09b97c1094c5ab0462f915f065906b6b5de2a50b1061
vstd-test-polish-regressions	tests/test_self_polish_statics.py	63428	91cfffca0b1f26e965d3c6c8eafb037b43092c35d254f0061f3aca71f59aa51e
vstd-test-polish-regressions	tests/test_self_polish_tiers.py	134270	3c8d5d07751b00704e49c5861d6d004f807e9ec103bf050dddbb42448750975e
vstd-test-polish-regressions	tests/test_ten_tier_native_selection.py	12644	393677ff5c238e334c595c407aed6e4cdb0494cb2e39a20494202adc82139175
vstd-test-polish-regressions	tests/test_tier_progression.py	23194	79366007e40f718694ffa1001160d07c742f63d443e2ac04089951f2d8fde569
vstd-test-polish-regressions	tests/test_tier_zero.py	42725	90b9e807f557829f73225c6561b143cc96154ae5cf9aaf9dba1a3f3e0812ed96
vstd-test-polish-regressions	tests/test_tier_zero_manifest.py	14876	baaca64f479e496f9a8e234224a67b2718a3f2b75feff413eaf73a2954c9d0b8
vstd-test-polish-regressions	tests/test_tier_zero_profile.py	6373	cc381ab2ccc119e974afe677a18d600407024bba50d2d1c176570e311728f907
vstd-test-polish-regressions	tests/test_tier_zero_reasons.py	3027	da9a870de0fc81d790c553408e2eb93c8f256196bd383e399964c0ec353c6658
vstd-test-polish-regressions	tests/test_vstd4_depth.py	7307	8dd002280c813baf9eec4cae2a0dc6f6a136e66f1d818e4651596bff6d2dde40
vstd-test-polish-regressions	tests/test_vstd_gate.py	17423	d249b278deb2bd15689eddcd08339302aab7aed44557188cc5aad3d25373386a
vstd-test-prdel-regressions	tests/test_prdel.py	29830	d076d3032efdeca92cc18151716b12105f6d5c743e79762b5b003860438d2935
vstd-test-prdel-regressions	tests/test_prdel_changed_reachability.py	15601	6b604f4173eb37dd13ac05248854668b2f8138ec0b4a5fe5be1511205362a99a
vstd-test-prdel-regressions	tests/test_prdel_cli.py	48515	d2c09a4ad233afe50a12d2740e579d7235e3a64522c01826811f34eddfcccec0
vstd-test-prdel-regressions	tests/test_prdel_coverage.py	25403	2eff33adfc41aa9364cf55af934f37108dd4b2e9d649a6e83bb66461167ae414
vstd-test-prdel-regressions	tests/test_prdel_frontier_redefinition.py	1743	f3d4fe5a3161f00f8f0f66f1c74f002d36fe3772e3ae2a06b64cfa349e9d3cbd
vstd-test-prdel-regressions	tests/test_prdel_graph.py	18961	43de32c588adeda9a0528207a96e84e4791c5cceba8944a6ebff09e27aba6f89
vstd-test-prdel-regressions	tests/test_prdel_graph_budget.py	5848	58d3b5737800666220e4b350372fbe811335dfb1adb7b71ded476d50a4d705d6
vstd-test-prdel-regressions	tests/test_prdel_graph_source_bound.py	9462	f037598c81c96a1c546be6a449fcb5d0cbe44e936dffe5e3b90918570b63bfa8
vstd-test-prdel-regressions	tests/test_prdel_graph_variadic_annotations.py	3500	872f600a359647b22f62dd01b7633431fb8f267437381199122ab4e9a023f7b4
vstd-test-prdel-regressions	tests/test_prdel_large_window.py	7846	bc2fd4f4a071810bc22383f828b722d90b482d0628406a895c06afada370c53f
vstd-test-prdel-regressions	tests/test_prdel_r2_sdist_contents.py	2261	c378dc527424b824ceb7a15b4cbeebda88d53b28415b938d9aefd90103c5d193
vstd-test-prdel-regressions	tests/test_prdel_rules.py	21376	7f1b1415e9643eb0818c8f4e388127fda7a6eec1f7586c21f776de4b88e1d976
vstd-test-prdel-regressions	tests/test_prdel_shard_index.py	14623	0346da68449825b98228fb4dfcf661f85800f63233d9497e75cba51bc5a2b5b5
vstd-test-prdel-regressions	tests/test_prdel_shards.py	24722	1185422ebeadd1be0570eb0c756253cd10f5a2bff967b187528ed777d1471663
vstd-test-prdel-regressions	tests/test_prdel_v2_cli_overlay.py	16135	35d371c7d10d64ec58545b01168c804352d1b231b8faffb3834685327064b2f0
vstd-test-prdel-regressions	tests/test_prdel_v2_evidence_replay.py	20800	15ac2c917d0446256f0875b347eedc1807b2326a3633b4246b0cc5a1492ea6e3
vstd-test-prdel-regressions	tests/test_prdel_v2_native.py	18519	4aefbf68a5c4b73bf5ba8b79814c978c855a0efc01c159a60297ea2b981712a5
vstd-test-prdel-regressions	tests/test_prdel_v2_selection.py	5807	2c4177a5ba6254040288366b72aead50b9f2f1818ad67d7ebd69e488e01ed2ce
vstd-test-prdel-regressions	tests/test_prdel_v2_selection_r2.py	21596	4a1d816aea3956126ef6aaca6df94fadf14f68700ef2d0c0b598412cbeaba716
vstd-test-prdel-regressions	tests/test_prdel_v2_shards.py	15417	c84e69999d4c7164bfd7e1d2c0782e749252805bd067978ed203f94c30878bbe
vstd-test-prdel-regressions	tests/test_private_prdel_schema_admission.py	10645	cad375816680b447085587b777c1bbecc0ddce94c6efa5b33df4bff5bce48b12
vstd-test-release-publication-regressions	tests/test_agents_release_checks.py	9642	7cf8929280806f901b6551f733d2175f5968538e2f77085377096ec1352b3589
vstd-test-release-publication-regressions	tests/test_application_release.py	23125	ec5748ed89d8ef12f8d8b4e5e3b3db88fc99cf0cb25704ab4a53c9286beb2ba8
vstd-test-release-publication-regressions	tests/test_checkout_cleanliness.py	11452	2f488c593cf904f93f24f6706707d78e448483b20905e59ba78be4da0c5273aa
vstd-test-release-publication-regressions	tests/test_ci_coordinate.py	2333	4d68667c84293704c323fa117de5874c63d85c8a94c888c252c332b1fab80334
vstd-test-release-publication-regressions	tests/test_clearance_publish_native_forwarding.py	16646	adbf8e7e389d127d2b01a14f62d1132537c1d344ef693b1250b6965c15683488
vstd-test-release-publication-regressions	tests/test_clearance_publish_preparation_selection.py	6400	a2dfb00fe4a98ef07255943df4fc80b41e7e95a4d74b182594cd3602d55809f8
vstd-test-release-publication-regressions	tests/test_collected_test_ids_public_safe.py	5747	a914e9bfc16110845889077b9469639613ceddfa6f0a70bdc0d0c8dd210a53c1
vstd-test-release-publication-regressions	tests/test_core_release_private.py	16300	207051409c88755afd2f55c6437622e2b149ee1153f54e095df2f435ed8e448c
vstd-test-release-publication-regressions	tests/test_docs_portal.py	14696	eb2de1f017e651759b8422e89ccacb0352cab12152282049d6421f42da13f5b1
vstd-test-release-publication-regressions	tests/test_external_links.py	2077	18f69cd1c75e075ede64e035469e69b9a3ec9d2871f4415800e9ef066f140e2f
vstd-test-release-publication-regressions	tests/test_gate_public_paths_contract.py	7772	2e22557e0ae143bbfba6532a6d672e00af2971bc011eba5583a1b71bf0bd4047
vstd-test-release-publication-regressions	tests/test_gated_publish.py	23633	72b363f7824de9520be99f6a7a7d46f54406dd93dc90096629ed6f0ebd8e0faf
vstd-test-release-publication-regressions	tests/test_merge_group_policy.py	4982	9ac4b7804dbe824800f340b1ed1b7e7cbc7591b0df58a23e90c6506af761474c
vstd-test-release-publication-regressions	tests/test_pages_deployment.py	24395	efd3739506943b7fe88681e58c3fc8f308e9fb342ad95c1e931520576911859e
vstd-test-release-publication-regressions	tests/test_platform_comparison.py	30726	b2afb582f337e183fe393cfdf839bf674d85785dbcf9c7e1feb2ce356a73475a
vstd-test-release-publication-regressions	tests/test_platform_component_contracts.py	26199	a3411a2d6f6c4c6d8446c888782710b3cdb149a084cb821bcff79c5044b8cd82
vstd-test-release-publication-regressions	tests/test_platform_release_evidence.py	17070	e6ff163e21bcb5847497ffb9922bf04f1eb3258ab46c75714150c851bf1541c1
vstd-test-release-publication-regressions	tests/test_pr_description_adversarial.py	6363	cefabfc0e4735918e97f30fc249f7f781b9210b65a2a07f59768b26b90076eaa
vstd-test-release-publication-regressions	tests/test_pr_description_changed.py	9681	24f9bcc81d6fb6e8098ba310b5d2dcee2aeb5e89d689e423133e7c489c26ff06
vstd-test-release-publication-regressions	tests/test_pr_description_gate.py	8331	9b666a353b26483c6836b22bb880db3974220b7fa174d12815a1508fdc63b713
vstd-test-release-publication-regressions	tests/test_pr_description_protected_head.py	9644	247ef00597e55534b92f06b77c2ad8cc4d96feb26f13f752821b2220e58c33f0
vstd-test-release-publication-regressions	tests/test_pr_description_push_revision.py	15685	2a8f2b268667336d2a56bcfe4475d379b9d96ed4620411330b26c53ed61fd78e
vstd-test-release-publication-regressions	tests/test_pr_description_working_tree_gate.py	20999	01aaa52e1841c6475e95d63bfbe0c215a5ba5502f3c9ceecf9fc359859b3bf03
vstd-test-release-publication-regressions	tests/test_pr_lifecycle_workflows.py	25384	6db2de900b46ef1ed8d82a38fd963f2df13f45fc781afc382086f4124514b74e
vstd-test-release-publication-regressions	tests/test_pr_policy.py	34060	32b3121919ee6c4706ff72135e9b5451fca64ac6e2362bb36696dae3384416a6
vstd-test-release-publication-regressions	tests/test_presentation_surface.py	56235	d1577ea1e439b1deba7d0d5fcc737f92e4130207f30222366f9d80a470c976f3
vstd-test-release-publication-regressions	tests/test_public_api.py	4039	23491bb5f31d18ea881cbd53b14f43ef6b6e0caa31c62aa68fe65da292c879f7
vstd-test-release-publication-regressions	tests/test_public_boundary_short_drive.py	1353	e3f1232c7e54ce412fed7bcd1db65e128f94c233e0629bc90939c1f08ea96260
vstd-test-release-publication-regressions	tests/test_public_checkability.py	21737	8f565b225c077c300b46c3260f634e8aa483caca4ddcdf90e55c7bdf15671544
vstd-test-release-publication-regressions	tests/test_public_cli.py	16937	98765012bdc2a1bc05a3337acefe7c5f4dae0025b4161d07e497d360a30d7e2c
vstd-test-release-publication-regressions	tests/test_public_consent.py	19271	5711de5021d5fa36e7e22b443af0ba4f3e3376b7fac451d64bbe03e0002c3c73
vstd-test-release-publication-regressions	tests/test_public_data.py	17565	b417611e22082906f255ba3ea3d0897dbe89cf8bf1169e190eba2921ff8d9f59
vstd-test-release-publication-regressions	tests/test_public_estate_sync.py	13653	4ef485c1b64376171565b25470a4abf29c9e7523a48853e201a0ae383bd4347e
vstd-test-release-publication-regressions	tests/test_public_scan_boundaries.py	2768	1cfbe3200825c6c22446b4a0d69dd24727fda181b4cc650d819c273e4f756aad
vstd-test-release-publication-regressions	tests/test_public_test_evidence.py	6080	5b5ae9b74ec0fafa3d228a699b539b0d3cd326872d87a2dc99d9b994671cd7ba
vstd-test-release-publication-regressions	tests/test_release_artifacts.py	43288	f96168875dcaad75f51c50a10a8b5851363b3a1b15784f8f8d366390e8f6543d
vstd-test-release-publication-regressions	tests/test_release_boundary_exception_contract.py	2279	23b3af1a25fb3a7d981fe5b0a126f4edfb9883ba8e6a70e07ce0db702046aab6
vstd-test-release-publication-regressions	tests/test_release_boundary_path_forms.py	12502	a60ae415086e5918c52115e39d23f1a0bca14e9a4f7cdd1f82f3912b5c7a100b
vstd-test-release-publication-regressions	tests/test_release_selected_text_contract.py	2084	0814249b16785c7f18c98f7614bdbb7735cbfeb3d5c2d53f41bf874de2c1fed9
vstd-test-release-publication-regressions	tests/test_release_source_binding.py	12130	abe65206a645f532b09ee9b4db145faf98653b6f65e2a41e93fc7749c3c3d291
vstd-test-runtime-execution-regressions	tests/test_accessibility_cli.py	20303	944906e693e6262cbb6dbcc5003459f851488c3637cdbd58c122bc3461f2b8e2
vstd-test-runtime-execution-regressions	tests/test_added_kind_behavioral_mechanisms.py	49584	9ecb0ac8a42394291512027482f8c16501fba7cdf4b157a8c410b7bc08d8308e
vstd-test-runtime-execution-regressions	tests/test_added_kind_instance_evidence.py	25862	1e66ff7872b5d5ff5532531f368094c3ea0f13f3cf50c774e7d28e13667d7c36
vstd-test-runtime-execution-regressions	tests/test_added_kind_package_route_integration.py	15982	f76659104797684c082b6975c901908773b572758e3ff2b65a81801cc618900d
vstd-test-runtime-execution-regressions	tests/test_certification_native_cli.py	8776	64e540e6ace18306936f3dcba77c450684c61af73342f06edb9693d8a310c220
vstd-test-runtime-execution-regressions	tests/test_cli_clearance_wiring.py	4687	aa0e77ebbbbba40cdf40c64633526e1c5465e67113304fe5f19b138aa039ec08
vstd-test-runtime-execution-regressions	tests/test_cli_clearance_workflow.py	17434	79d44a8053dc157c8c61480362e4d97e1b64f1c12cd39040541e08b943053a66
vstd-test-runtime-execution-regressions	tests/test_control_surface.py	22533	a22fb16b8753e4a68802d80f8d518bea9870aea69d6d7dfa1959966cfdc5f109
vstd-test-runtime-execution-regressions	tests/test_core_full_gate_replay.py	5830	0ebafa50b4073a441bc40a1fdd6b93d84975123c87e09ac91a505ec7c350c35e
vstd-test-runtime-execution-regressions	tests/test_delegated_worker_exchange.py	29543	ffbb945c4b4bb3e4168a1a67f14695e4976ad87141933a84be5d45e0f1465744
vstd-test-runtime-execution-regressions	tests/test_deriver_self_status.py	9451	8946f04b262145663b7cfcc32f720fa5ce6e73854afabffdfd3663e306fb92e4
vstd-test-runtime-execution-regressions	tests/test_execution_readiness.py	33695	0b0b1bf9918bcc0f26ee9b0db5e9a220e78281feffbfeeb8644a78e2957cfb75
vstd-test-runtime-execution-regressions	tests/test_experimental_workflow_cli.py	2688	e333cb43b8475440995f0f9ee68c05c5a67dc487c8026fad19e55fffd16dafcd
vstd-test-runtime-execution-regressions	tests/test_experimental_workflow_profile.py	12472	9ca7b0c1241c5a03316117a0f95ca5ef12e02b26bc155f757ed5d5c6ba1b01ae
vstd-test-runtime-execution-regressions	tests/test_gate_fail_closed.py	6788	c28c62dedbcfa838865a7f6fee53970b120f46d0aef4c56d4eee5f8aa30014a4
vstd-test-runtime-execution-regressions	tests/test_gate_memory_fail_closed.py	4679	78631c7f608f9aa055652fee65265e430b97dabce78ab12d53e162eb934c7056
vstd-test-runtime-execution-regressions	tests/test_gate_paths_link_target.py	2469	861e52b27da68ef739980b94631a37f7a00c1664b9c9d889b718a8e574b45898
vstd-test-runtime-execution-regressions	tests/test_gate_pipeline.py	12758	ca9bb7e91d4450feca375b062a0f448c783749b8f00822da1e0e3228d05f7af6
vstd-test-runtime-execution-regressions	tests/test_gate_selector_siblings.py	3935	7997ff0681c334e05cbc84207c152b8c4550908a55672f5e4d34693bbc1c970c
vstd-test-runtime-execution-regressions	tests/test_gate_text_coverage.py	1194	5187b5dcc7c3d8b14a4bcc8a5aab71e9ff79d01004627a3be503aa39e72b76f6
vstd-test-runtime-execution-regressions	tests/test_gate_workflows.py	11007	f114086c9abf2c1798f4db24253f4f97df37b765fddd70a1d8aaaa24d6e72394
vstd-test-runtime-execution-regressions	tests/test_generic_run.py	37282	22d22e5b7cafe6f80263b0888c4e307c6651b094f3684a4952a0f8f2baa41966
vstd-test-runtime-execution-regressions	tests/test_harness_capture_integrity.py	9710	ca32d62135e752a9396d998d52cd9822126b60e624b9e4f4ece0e64f579119ac
vstd-test-runtime-execution-regressions	tests/test_independent_checker.py	5070	1681cb464a3f8878add5181a14e74c99fadbeed4e18388c76cfbf98076cf5532
vstd-test-runtime-execution-regressions	tests/test_inventory.py	11832	f7c69170d44ac979f1b3e8a48d8bf5b63d95568f15612ed48ccc5b81ab85d3fa
vstd-test-runtime-execution-regressions	tests/test_local_ledger_contract_controls.py	12954	7b138143442e7004616b11e97576b832b481a8b6d486fbfd597d9d5ba69f1e71
vstd-test-runtime-execution-regressions	tests/test_native10_replacement_selection.py	12034	d35ca4361406a824fc91d9df2d845df3845aa82b1a6f95e3d8acda288a52e91e
vstd-test-runtime-execution-regressions	tests/test_native_child_capacity_fail_precedence.py	3155	a756830573efe2e5075306eda5cee5fac98d32a9054500045e8187c59ced9bdc
vstd-test-runtime-execution-regressions	tests/test_native_child_link_precedence.py	3035	9ba70bbfec5b503ca9fb1848a451b220ede3d11e8d88dbb6e6c62a7339000a59
vstd-test-runtime-execution-regressions	tests/test_native_child_links.py	13225	dd207ec6855b6bc46b41788a1a159a59ac4acae1c9250ca4c6e1131c488d7115
vstd-test-runtime-execution-regressions	tests/test_native_operation_cli.py	3335	41d34b3b13fb761b203a5ac1393e2b1cd380144ae0ab399860c2b7119fbc9b8f
vstd-test-runtime-execution-regressions	tests/test_native_operation_contracts.py	17578	a90f41f2efe0a6edc6d40aae093520f24c33ad663a5f799a21d35baa22737cf8
vstd-test-runtime-execution-regressions	tests/test_package_asset_execution.py	22393	a6656328503ab1ebbcd7973fd455edcda60b3e436617f2aebdfd41a57fe22451
vstd-test-runtime-execution-regressions	tests/test_package_asset_tier0_execution.py	32491	da2dfd59fda1babc37f8b3206c38d5cfb81edc4506f45f5d729d58051205011f
vstd-test-runtime-execution-regressions	tests/test_package_checker_source_binding.py	22027	1d082eb49ba244c543b9ec3e234ef27a16a91b74aa75e14af8016002b2bd4c9f
vstd-test-runtime-execution-regressions	tests/test_package_emulator_control_execution.py	70938	d69cbc79f7b03fc1425cdb8c4fd21dafb93d71e29b5c1088ef499fe76b042209
vstd-test-runtime-execution-regressions	tests/test_package_execution_observation.py	18363	1834107f1bd6e1af77266f382407f2567d0adb288c5fc3c807558fc5efe05508
vstd-test-runtime-execution-regressions	tests/test_package_execution_owned_process_tree.py	11897	d5ee646c5451749329a7f65425160116bcb1bdc9e4eee1ec2db109b3bfb00ead
vstd-test-runtime-execution-regressions	tests/test_package_execution_roles.py	15452	a2b508c166edf81f9e0608816a1aef96851c2979d3f7243171ec685aada2c802
vstd-test-runtime-execution-regressions	tests/test_package_ledger_execution.py	48127	61251d4490e5c115a5e7728159a23b50aa63bf7e209fa1f3843109503cebe53b
vstd-test-runtime-execution-regressions	tests/test_package_measurement_execution.py	42208	8bd6b78a53eca3184d51c97cb95f3d5e8dec97138db75adea5b67f73ed07fed2
vstd-test-runtime-execution-regressions	tests/test_package_policy_execution.py	18730	a926941a792b5e0976839554a0b2a4df30e5061dbed42908ad0c27d8b8c5fbfc
vstd-test-runtime-execution-regressions	tests/test_package_protocol_execution.py	27690	70930487586cd1aa63fbd74c60ec295bd3bab8890f56b719ea709798279244a3
vstd-test-runtime-execution-regressions	tests/test_package_subject_binding.py	6809	21c37c57b871e6ca162cc1d0d892c2deb946a4505c0265a39268c84e0f262291
vstd-test-runtime-execution-regressions	tests/test_package_transaction_execution.py	45928	dd00fa6231deef271f83737fb9693c22ebfcebfc9d76e4ff6d0d40a11568c064
vstd-test-runtime-execution-regressions	tests/test_preflight.py	24820	421340edb7f20d4b1209131b092a74fdc402bf36a8f6b102229e34833a265ccb
vstd-test-runtime-execution-regressions	tests/test_preflight_fail_closed.py	6702	e08f60dfdff2262cc8e76ac4562fb29399dc5c6128a58622a56534587954bec1
vstd-test-runtime-execution-regressions	tests/test_preflight_outcomes.py	4088	71f94b68097a49ca2398a7aa914ddedc96dfa229931e277776469b9484020838
vstd-test-runtime-execution-regressions	tests/test_quality_checks.py	26623	14f407201587459540e692dbef1c68d0e0c00ca226950e1cac88fed658364612
vstd-test-runtime-execution-regressions	tests/test_registration_bookkeeping_controls.py	13550	35c800b744ee5cd23f987a2f21ac6b0ddf04e1b8e89595b3b3daeadcabc99c69
vstd-test-runtime-execution-regressions	tests/test_run_owned_process_tree.py	17526	15d3f06cff562119fe8d43aca77713c4e6916719cfca113cf08f4135d65d22a6
vstd-test-runtime-execution-regressions	tests/test_run_process_observation.py	29965	6e2a32c91e5f32f5b851d17db61a7d4e4c122ed4da0bf40fd94ffa2516dc31f2
vstd-test-runtime-execution-regressions	tests/test_selected_execution.py	20229	ab4e8020eb1aba154ebfa4c09c6c8280f6a89ce0b89073ad662be84b0b279e3b
vstd-test-runtime-execution-regressions	tests/test_selected_native_contexts.py	14791	223c5d61067ab25e8ab97a0838ca7fa0ad6404035c6bdf91d8b6511f889ce72b
vstd-test-runtime-execution-regressions	tests/test_selected_package_execution.py	19111	daffe39a74b5a5bb868352d7792dee85ae5869f3b1e932242d44aa17378916d7
vstd-test-runtime-execution-regressions	tests/test_selected_validation_example.py	4423	2e7f0ea8f8e95dabfd9911df1e776b6c3a6c4ec3c3cdc6cbe5c7dc93bed9a650
vstd-test-runtime-execution-regressions	tests/test_test_observation.py	7368	eae5c24b542d750e48b75bc69763c709a25c81e7bf7e0325b8314a785cb46e6f
vstd-test-runtime-execution-regressions	tests/test_test_skip_summary.py	3385	1387e566e2e284abbdfa4401bb37162f0d1b6fa25de0ebebfad846d59ffbf138
vstd-test-runtime-execution-regressions	tests/test_validation_loop.py	17143	66ca89bd38e15468db57589b5fce223fb6d01aed224a4e9b696cd85c2069c270
vstd-test-runtime-execution-regressions	tests/test_validation_loop_example.py	3760	222b28ee5e9161340b14bcfc3e8143508e538c289f6e013aea44595ce0be92a4
vstd-test-runtime-execution-regressions	tests/test_vstd3_cli.py	5709	1bd09668c8b43c1c8293492fb5e853fb8cd6a038cf180a805f3b41a57370d32f
vstd-test-security-privacy-regressions	tests/test_core_security9_accounting.py	15674	a5354916ee5ce7882502c2e8bc2a299a10cd15605ee90dfe0bf4f8748f4b0f5d
vstd-test-security-privacy-regressions	tests/test_dangerous_pathway_security.py	60329	30ae4b99b33c7de049a464521cf10b1d11d533b0802ad9c2db129fc5c57a01ab
vstd-test-security-privacy-regressions	tests/test_ed25519_admission.py	11669	71d9e4f3ef786616c60835f71d276c440990419f28ba615400fbf79f6f457373
vstd-test-security-privacy-regressions	tests/test_secret_gate.py	17087	381d7511cc535473bce1d50845c3a90f8d9a91d28bb582e51fbd5ac86fdd76a0
vstd-test-security-privacy-regressions	tests/test_secret_gate_falsifiers.py	8342	a76f48e95d771c28bfa8aff0288f4d50f44c6e8f7723046aeecb1dfdbbe54af1
vstd-test-security-privacy-regressions	tests/test_security_cli.py	16160	81830e233b4f0ce6f5c5bbafeaf5426a42921a79553e5ecd711dd699a62141d6
vstd-test-security-privacy-regressions	tests/test_subject_security_disclosure_guard.py	4177	90ae88ad11fc1df7b45ba90226be84e5f884c89729c37c99bf20cf75dd778f42
vstd-test-security-privacy-regressions	tests/test_subject_security_native_kind_guard.py	2002	d0c7ab673fb32963923d4fa94e889a8b678d5584217144342850f02545cdf05d
vstd-test-simulation-model-regressions	tests/test_authenticated_corrigibility_stop.py	11429	fe7d59d94164fffde4761dd4b1b2ba3b7b03a0f05d0eb5594a6a08803089a237
vstd-test-simulation-model-regressions	tests/test_bot_check_selection.py	4339	55370c6ea2f8232c63b4cb346c3605bb81c06900b8d61d0af6b8ec5bc2a1684c
vstd-test-simulation-model-regressions	tests/test_corrigibility_contracts.py	10668	b0de46ff58511ee6afda4e5e798515926bcd4465ce10095d00dfdc20aea7846e
vstd-test-simulation-model-regressions	tests/test_corrigibility_control_boundaries.py	2916	a7e0c4a5aec318bf8ea673b604f09698bc251df61659e6fd9cca3a1618312fb7
vstd-test-simulation-model-regressions	tests/test_corrigibility_ontology.py	7825	e00f239ada2307de652a00ef1bfdd0b9ec3454ad4529d194abcb58fdfdf49950
vstd-test-simulation-model-regressions	tests/test_corrigible_emission_session.py	14995	611e1fe1cce7b90abf283c90fa898199f21fd5067eb7a700e4da975bc2e7f11d
vstd-test-simulation-model-regressions	tests/test_fresh_sim_resource.py	9854	541b98b01067474993eb8f3e5bae01213273ea842597155e792e3b57e59c8e24
vstd-test-simulation-model-regressions	tests/test_logits_constraint_kernel.py	8624	97ecf8598dbce2088953ca63dd0d5cee8915a476deb2fadc2a78f380c978d9a3
vstd-test-simulation-model-regressions	tests/test_model_data_lineage_selection.py	3883	168d9dc09cf0fec0fcf0a2bd1eb063b68b8a21f57332d224173b9fe7fc45d6e9
vstd-test-simulation-model-regressions	tests/test_sim_check_selection.py	4334	dcc52fefce26a10c582db118895f35c9d80caae7e37cce47e3486fa648fccac6
vstd-test-simulation-model-regressions	tests/test_sim_dynamics_boundaries.py	4960	342f988094e7eba54cb6bfd1892e45432d9903eabf3bbaf368560a8b5f53cf02
vstd-test-simulation-model-regressions	tests/test_sim_dynamics_oracles.py	5951	6bb674b58a083e1daf13b8a62b163bbe7d4e427f8e60eddacbaf8c5620c98168
vstd-test-simulation-model-regressions	tests/test_sim_internal_core_oracles.py	2963	3ba3d6f8e9c26929aa7833a8565c1bf65d16bfcef3226ede6c0e23ed115da3c7
vstd-test-simulation-model-regressions	tests/test_sim_internal_polynomial_oracles.py	5867	991cda3fa5dab8e89bc95ddcdc522759be43600f444d9fd8a669ef97d9e1fd71
vstd-test-simulation-model-regressions	tests/test_sim_internal_selection_oracles.py	5967	8bb04467dddc27728ba7a175946715f671ffd3f64d1f83e6bd68fc9592e124e9
vstd-test-simulation-model-regressions	tests/test_sim_isolation.py	12585	6ff74e32909850826df225f5eaf623446878526941cc31271ca6c8eebc5941cf
vstd-test-simulation-model-regressions	tests/test_sim_isolation_unknown_refutations.py	5999	d0b6dd61948a2f045a4569be8930e9a63e564f210957e2443f90dd64f7d289c3
vstd-test-simulation-model-regressions	tests/test_sim_response_boundaries.py	5396	94bb8de3359f6bd9196b5c74047b2e09f21effc0d75e4bda1e768f6d90c26b8c
vstd-test-simulation-model-regressions	tests/test_sim_response_oracles.py	10680	a851fd9230019f5388a197fb7f9109dbe574dad2482f54d1318908bb2738366d
vstd-test-simulation-model-regressions	tests/test_simulation_constructor_guards.py	5201	871602e94527af4d2b14ccbf31a600dbe2d88a2934c1b0ebd96015bdc166ae14
vstd-test-simulation-model-regressions	tests/test_train_control.py	35487	bc0eba5f2e0365e71d09e95aad959ad43388f0cfb41ca88f0faa56913fe247dc
vstd-test-simulation-model-regressions	tests/test_train_data_bridge_relations.py	4519	88f0cfe1c6960d94e68abe100b9de06fd30e2847557adfa79df6cd9be82fa172
vstd-test-simulation-model-regressions	tests/test_vstd200_benchmark.py	8769	ae1ed4e286a21b8f63c5d8a86cf5d10e1aefdfcf89001c4be647ee8bdcc66905
vstd-test-simulation-model-regressions	tests/test_vstd200_data.py	7178	5cb076b8fef3a58b9818a430cedcc0d7b44c068db1d1e6ca08adc7e347db6135
vstd-test-simulation-model-regressions	tests/test_vstd200_environment.py	10257	307912dd94cb4e2b00b1d45c3382e5a17187a48fa85354d4fb84efc0073fb9cb
vstd-test-simulation-model-regressions	tests/test_vstd200_graph.py	12633	bf465856e8a8cf63a2ee72801eeccf1a754f3e0416c4f6e53283af9500573407
vstd-test-simulation-model-regressions	tests/test_vstd200_hyperparameters.py	6286	ba60ed7b122976fab1b8c3b3d3f2733e51a877ba9fe005fe0c3558f90ee57441
vstd-test-simulation-model-regressions	tests/test_vstd200_model.py	10267	4b4eb559c7203cb2c931200ef260bd6466ecb6c2e239444ec4c1526e66431a04
vstd-test-simulation-model-regressions	tests/test_vstd200_release_boundaries.py	4668	6c82ecf50b376db8935fbb6e653c0c835e9d99b9ddee6d8aca210b06c2b5748c
vstd-test-simulation-model-regressions	tests/test_vstd200_reward_lock.py	9651	2f4fde54a80f4ba96b9f87df08fbdc9c7bde6dacededcc367fc50ac7ab2977d2
vstd-test-simulation-model-regressions	tests/test_vstd200_simulation.py	14388	ea0b6a09c8edaf97f00c97b0c30cdf9fdbe737858ec0d1cd8cc1533bda06bc22
vstd-test-simulation-model-regressions	tests/test_vstd200_tesla_cage.py	22871	5df72c569baae0380cc1d852729b6f085b6067017582ced1c3bb99e60869ee90
vstd-test-simulation-model-regressions	tests/test_vstd200_time_comb.py	6622	872f1c22932bffdd1769f19f6822a6e05f2bbee67c60d250ce5b56c32af28131
vstd-test-spacetime-extension-schema	tests/spacetime-context-extension-1.schema.json	20430	97345bb1997b9abeaae4b5048de4f748cc5ab24a303638cbd1f38412c056b9b6
vstd-three-hardware-integration-profile-assets	docs/profiles/vstd-3/artifact-tracing.md	4833	f52b62df923ae7efd9f87664482a1abebbe48e0f42f648a6d257a3133ecf7176
vstd-three-hardware-integration-profile-assets	docs/profiles/vstd-3/compatibility.md	2764	768e07898fb6efb8cbf2698974c7ce5baaf3f9efd00d984c0c39867c410aaca4
vstd-three-hardware-integration-profile-assets	docs/profiles/vstd-3/references.md	4529	05b8c4aa5ec3e7a596a0740523d62b81768434d72f846a9a7385174bcbeeeac8
vstd-three-hardware-integration-profile-assets	docs/profiles/vstd-3/threat-model.md	9719	b89fd52539e458d6678f78e9d71b0a10bf21abcdffd30f341ed651d5e490ef69
vstd-three-hardware-integration-profile-assets	docs/profiles/vstd-3/vendor-integration.md	5912	206b7b6dafc5aa68a0b707244c5763fc12ddd0dd092accb5e26094d276c15986
vstd-tier3-statics-evaluator	src/verifier/domains/statics.py	44710	2ccbd77194ade8316ec64d0cf5c41ac94534082cbfa8e5ad54b05352787b03da
vstd-training-checkpoint-ledger	src/verifier/corrigibility/hyperparameters.py	12489	3317d3439dde648a004d69e8a61d19df0a2f69ba6b0b2914caeeb00155c37a77
vstd-training-control-profile	src/verifier/corrigibility/train_profile.py	12019	af2877048e2ddc61598136cf37e0bb5fee3c8ff087178269cb67f1610a3410a3
vstd-training-data-contamination-assessor	src/verifier/corrigibility/data.py	9715	878486a829f8cd74214f3feff9c64ef1df9dc980d5143df862eaef88dc7f82d9
vstd-typed-facet-projection-policy	src/verifier/domains/contracts/typed_facets_projection.py	19242	7817969a1d1322f30442b0d5a342af3afb2d6df1a8409236e01e347ed593c36c
vstd-typed-facet-verifier	src/verifier/domains/contracts/typed_facets.py	18645	9a90258e2ca02271bf4aa980709d595e338ceff095657401a65d14b29bd8c516
vstd-typed-formation-assets	src/verifier/profiles/typed-formation-1.json	1504	770f948d29900a63a6ba55f2bbc61bdd18fec1a73769c8e1e524d664c40f6e06
vstd-typed-formation-assets	src/verifier/schemas/verifier-typed-formation-1.schema.json	6315	262bd1c209714f82f06c0ac13c2f5ed0dbc3c60888dac62c89f6d87922168933
vstd-typed-formation-assets	src/verifier/standard/FORMATION_RECEIPT.md	11756	01b20a73e67c67aa0b5d9967c5e1bad8941dd435fb3286a7b175f9d8df355b31
vstd-typed-formation-assets	src/verifier/standard/TYPED_FORMATION.md	17269	94b3210fbab358a7c1279ede9946176060714822074d62dd18f1ad30e625f563
vstd-typed-formation-certificate-producer	src/verifier/interoperability/formation_producer.py	4620	eb1812305973e9d2e7072f851ab26da3f008d67139740c64a17841bd98185163
vstd-typed-formation-checker	src/verifier/interoperability/formation_checker.py	9479	9e095404449ae4b68bc268982fcb0c561df9db4a549df88104c727ce22b721bf
vstd-typed-formation-checker	src/verifier/interoperability/formation_mechanism.py	8222	c7a2f2fbb1505798fbd963e5b1da73b3c608aafefa1a341adf436d97ccf975a2
vstd-typed-formation-receipt	src/verifier/interoperability/formation_receipt.py	13989	ee1662021758add0a4eeacde74d6d4001485a000244e71350bb97da661446d30
vstd-typed-formation-receipt	src/verifier/interoperability/formation_storage.py	12391	cc12e8a4b4cc38111e936b90c13433845ff30ce7ca683604e44b7137bce953c6
vstd-typed-formation-wire-protocol	src/verifier/interoperability/formation_wire.py	8882	cf9aabe61feb0f3207107361ff49266f73de03e00435cda1de1d3a84c0635f41
vstd-untraversability-verifier	src/verifier/interoperability/untraversable.py	54206	a07586e0281267b58e5d7aa70b1302698e1420620304b3d8d7e5154c2258b395
vstd-verification-geometry-residual	examples/verification_geometry_residual/README.md	2754	d976c62b003758f3ac4a30dbed2dc3e977a6f3e09ab704c181002f2a3483bc6a
vstd-verification-geometry-residual	examples/verification_geometry_residual/geometry.json	8147	ba528e6ca63dc760699ac55a21bf95385540db8d583869b5b13799d8866141b3
vstd-verifier-bootstrap-admission-specimen	examples/verifier_admission.py	3855	37197e3a8dffee4536e78f4ac3b72373edebda7ae53c193e7e34575c629b3bdc
vstd-vgsat-architecture-documents	experiments/verifier_guided_sat/ARCHITECTURE.md	5246	d8f7bc54c220dbaf451c8629aa11ca05be30818be5157d9057b56feb1f3376c0
vstd-vgsat-architecture-documents	experiments/verifier_guided_sat/README.md	5960	984afce1cec5866602f3f3055cf166353081a639392d05ba072c2d975fde64a3
vstd-vgsat-architecture-documents	experiments/verifier_guided_sat/VERIFIER_OBJECT_CONTRACT.md	5030	8d81aaab94c3a0f91eef866e8eb81d61c43451c0f0f80f0e7d730aaddb3e4988
vstd-vgsat-artifact-audit	experiments/verifier_guided_sat/artifact-manifest.json	6650	8edea99e0a801b6ddaad2c32a1aad40cec0f0e141862d5526dd11d2fe23cd7f0
vstd-vgsat-artifact-audit	experiments/verifier_guided_sat/engineering-surface.json	959	73f6838ab91b6a3fc84324843b0f3a10f588ff22fa58b952e9387039db8a2d4e
vstd-vgsat-artifact-audit	experiments/verifier_guided_sat/verifier_guided_sat/audit.py	5317	3bd745b11a2c44a19cd3706adbbb6d6cad8ef800649fc5409e974cf7297a64d6
vstd-vgsat-baseline-encoding-policy	experiments/verifier_guided_sat/verifier_guided_sat/baselines.py	5586	b361a3dad813d7e4c2f94c7db18d448d26f97bbf127ac21a0dcefa286a13218c
vstd-vgsat-benchmark-controller	experiments/verifier_guided_sat/verifier_guided_sat/benchmark.py	6686	c2676ee3a61ded6fd18475fee769077289cb6ddff2efeeabb7328baadbf12048
vstd-vgsat-canonical-artifact-io	experiments/verifier_guided_sat/verifier_guided_sat/canonical.py	1682	241fdd1d836046383521d1ce868d9753687df1aa42745a80de1f60ff12fc7186
vstd-vgsat-environment-declarations	experiments/verifier_guided_sat/.gitignore	7	035be897b00b2e4df85234618e91ae2c91213ba53b2bf492fc890efec505f2ae
vstd-vgsat-environment-declarations	experiments/verifier_guided_sat/requirements-experiment.txt	93	a15feeb32b718b95225a18fa5d5b8044bf4bacf636e29915376ea0e9654f2da4
vstd-vgsat-environment-declarations	experiments/verifier_guided_sat/selected-tools.lock	3851	c6ff85f3d65f06cf82d72812b0599dcb554c4a7715be45c3bad76bce1d276489
vstd-vgsat-freeze-ledger	experiments/verifier_guided_sat/freeze-lineage.json	10761	39db9907b4128b8a382abfa2a968439f1e84ca4e4b392ce8689a164cbdf241bf
vstd-vgsat-freeze-ledger	experiments/verifier_guided_sat/freeze-manifest.json	5001	285750dc96e4d0e34b6cdd7f050c94b16c27f0b9af742598a33b220876bef758
vstd-vgsat-freeze-ledger	experiments/verifier_guided_sat/verifier_guided_sat/freeze.py	4578	51bee8cfbfa7e5c4ec7ff0356f02df5a7b59c433061e7397773afa2afcc1a4a3
vstd-vgsat-independent-record-validator	experiments/verifier_guided_sat/verifier_guided_sat/independent_validation.py	9678	d56bb8fd4bcc9041f59020a705dd9dd36532403e7e470cb990245992e92957a3
vstd-vgsat-instance-corpus	experiments/verifier_guided_sat/instances/manifest.json	70492	8c263da9b2e9618728d3e09abd69379cac84f008a9b9de855be5341683327ad6
vstd-vgsat-instance-corpus	experiments/verifier_guided_sat/verifier_guided_sat/instances.py	2412	77b6ecddc7b2988233b45d7be0cb8c91fa93ccd814c7581edd9262ccbdeaebec
vstd-vgsat-metric-contract	experiments/verifier_guided_sat/metrics.schema.json	2203	b6df7c6413ea1c68cdb731a53381dba1e723c0f16be0e52c0414aa39bfbb7767
vstd-vgsat-metric-contract	experiments/verifier_guided_sat/verifier_guided_sat/metrics.py	4357	51e9dfac10a9071a356c96a4ccf25ba7462b07d14bff409ba5c8a4b167e0ce3c
vstd-vgsat-model-endpoint-harness	experiments/verifier_guided_sat/verifier_guided_sat/lm_backend.py	5477	65fc54faf518e40eb1a0ec817189a396acd68c6699e8462f3f03f3eaace71eb4
vstd-vgsat-model-prompt-policy	experiments/verifier_guided_sat/prompts/arm_b.txt	250	ce3ab64ca10264bebd21ec74e46dfee78b9e708c9e9823e47465031000714c6c
vstd-vgsat-model-prompt-policy	experiments/verifier_guided_sat/prompts/arm_c.txt	901	cb8d35be1479a67194aea1a3b1ce1cf69c5d89b074ec86086c854d1e0789c302
vstd-vgsat-model-prompt-policy	experiments/verifier_guided_sat/prompts/system.txt	315	c971c8a98780fe79194001fd0a9ad0b291d1f4c2cb1f23afb879c3fc7e791f58
vstd-vgsat-model-prompt-policy	experiments/verifier_guided_sat/verifier_guided_sat/prompts.py	839	3d08ccb15da9c72b267899069afa356fae82736b9de25bd022ad51436611600a
vstd-vgsat-native-verifier-adapters	experiments/verifier_guided_sat/AlgoTuneTasks/__init__.py	79	d1a44f20bce0a4db0964124013f887d8d1bf97453f6a5087f893d7b7429c0441
vstd-vgsat-native-verifier-adapters	experiments/verifier_guided_sat/AlgoTuneTasks/base.py	756	67dd27baff0ce7e215886c7be12b00f3b17f8d051114ad35409ae03236ce9775
vstd-vgsat-native-verifier-adapters	experiments/verifier_guided_sat/vendor/algotune/graph_isomorphism/graph_isomorphism.py	8259	1d4f87f6d77388aeed776aa7eef78e870d81cfc1b4367ae98e3d2c763f080e50
vstd-vgsat-native-verifier-adapters	experiments/verifier_guided_sat/vendor/algotune/integer_factorization/integer_factorization.py	6699	278590723d48b09edc02766e7fc8453d167ec74ea998f2b1ac038c0e494000d5
vstd-vgsat-native-verifier-adapters	experiments/verifier_guided_sat/vendor/algotune/stable_matching/stable_matching.py	4267	57ff7206757f355bbd9bf4541cbccfd4fc20e5d30fe03ed6246b6849e4eab524
vstd-vgsat-native-verifier-adapters	experiments/verifier_guided_sat/verifier_guided_sat/external_verifiers.py	6879	7b3e9a95713a698c63654e2197fa6709c1d748611ef104bc6c1f94fedc0df460
vstd-vgsat-noise-measurement	experiments/verifier_guided_sat/development-noise.json	5698	b8299ba370673f29523c7b58401d80201a434fbe5162e7ce7acb66783ab84632
vstd-vgsat-noise-measurement	experiments/verifier_guided_sat/verifier_guided_sat/noise.py	2284	04e455f533c77565b5922aac1578290af0e9e76b9fb39ff6dbe27955840810f3
vstd-vgsat-package-marker	experiments/verifier_guided_sat/verifier_guided_sat/__init__.py	287	4f73a45c0c5a5cc060d6d74c8d084083a4f388cefba0c62f2f83d7d12b90020e
vstd-vgsat-provenance-record-binding	experiments/verifier_guided_sat/verifier_guided_sat/vstd_binding.py	14179	b0484a2bc039be55560247bd88ab51cb72d228d1b0aae4453ae17c16769b92a3
vstd-vgsat-public-result-records	experiments/verifier_guided_sat/PUBLIC_AUDIT.md	3849	83fc95bfc099a22d3f5f217332a4bfcff5e6397aa44d43006afb3994c294700d
vstd-vgsat-public-result-records	experiments/verifier_guided_sat/PUBLIC_RESULT.md	12031	0203199dbffd915fef6c2b628984d7760e091a60a002ca71cdd2f6cab7f2cf42
vstd-vgsat-public-result-records	experiments/verifier_guided_sat/results/baseline.json.gz	1592114	0d6035b6e1bb1d219a57bd6465735dbbbd62b183888c331cfa79539d528dbeb9
vstd-vgsat-public-result-records	experiments/verifier_guided_sat/results/live-blocked.json	2207	ac1b4745819b8824562c779d47b350c82203fab30b079de1f564b1d74422cae4
vstd-vgsat-regression-harness	experiments/verifier_guided_sat/tests/conftest.py	263	3d24c8ac2febd3fe42e84e8cc447a35aa42c173daaf2d38c7b9c5b86e79cba7a
vstd-vgsat-regression-harness	experiments/verifier_guided_sat/tests/test_analysis.py	1908	057e5a16ef2b2c831a2089a33abbe6547dbe3b02f067629ad0824d479e6ef6fa
vstd-vgsat-regression-harness	experiments/verifier_guided_sat/tests/test_freeze.py	1939	7db93ce149e969a2126b01d02304533ffbe013c6e4d78ac350a2192fe0d4e6ab
vstd-vgsat-regression-harness	experiments/verifier_guided_sat/tests/test_independent_validation.py	1840	3265291bfd0561486b33d0e9528a4d44a44abea6ae1ea0835524078fe157dc87
vstd-vgsat-regression-harness	experiments/verifier_guided_sat/tests/test_lm_boundary.py	5458	f622d1dd208a5cc176ddac61ec7e3f6b634028c50606785104cb8c387ae27267
vstd-vgsat-regression-harness	experiments/verifier_guided_sat/tests/test_manifests_and_audit.py	2359	ce166b7bb121094e4998343e681bfb21b1b977dbe0fb74357389833f1f62ff8c
vstd-vgsat-regression-harness	experiments/verifier_guided_sat/tests/test_result_validator.py	4120	95afbfb494194c706a37711b5e41af58a2e614a2b4bbea74355bc6397b57fdfa
vstd-vgsat-regression-harness	experiments/verifier_guided_sat/tests/test_route.py	2316	048eda30d765491858c26ef7a0e0d6b640eb4d9a44ec81afe2c6054395ab3a28
vstd-vgsat-regression-harness	experiments/verifier_guided_sat/tests/test_verifiers.py	2240	8388fab214d6ed66e1b4ee99b9acef38803bb8ed06da766c19f4efcaf14ce535
vstd-vgsat-regression-harness	experiments/verifier_guided_sat/tests/test_vstd_binding.py	4203	b89dca05a5f5676433ccaa28f2b3497902730ba9a5ef9a8e852e9b318896a05a
vstd-vgsat-reserve-verifiers	experiments/verifier_guided_sat/verifier_guided_sat/reserve_verifiers.py	3585	5e61cd6157b660632af425928d7c2371e27bdb7a50595b43e09a1f3dce796358
vstd-vgsat-result-classification-policy	experiments/verifier_guided_sat/verifier_guided_sat/analysis.py	7578	1dc64d7565c0323c4647e63863f50465056c3102f54ea3319adf6f93685fd28a
vstd-vgsat-result-validator	experiments/verifier_guided_sat/verifier_guided_sat/result_validator.py	6735	54539fb0caad6a8ee218e9e05ed12795a70ca25c4159aa6177edb6f237cba3ad
vstd-vgsat-route-compiler	experiments/verifier_guided_sat/verifier_guided_sat/route.py	15880	c877ce889baed24c1b676d99a997660d00c24a0828ad39eb9a44115f20f0851d
vstd-vgsat-sat-backend	experiments/verifier_guided_sat/verifier_guided_sat/sat_backend.py	4683	96ec2984917af36e85783f7e0a738e116a5cc751f70de7ed947fc68de33684ae
vstd-vgsat-study-governance	experiments/verifier_guided_sat/CLAIM_BOUNDARY.md	2490	095c68387fdee55f4373799d7226bc677adebba64442a6bfeb10fedfebaad8b8
vstd-vgsat-study-governance	experiments/verifier_guided_sat/PREREGISTRATION.md	4986	df70019c80f267a49c964aeb7fde460e3424e49e26f65afc13f9fbb25267c0a4
vstd-vgsat-study-governance	experiments/verifier_guided_sat/RESEARCH.md	4290	2f38e0169d5d307c46e744ecb139871c6c8b9145b0806ef9eeef6fe53b9d9078
vstd-vgsat-study-governance	experiments/verifier_guided_sat/THREAT_MODEL.md	3568	20569a93e7a71e7e19e552b310590950b72cc273ff223709d59239a0118c6080
vstd-vgsat-trial-harness	experiments/verifier_guided_sat/verifier_guided_sat/harness.py	18512	0e0fd2bc6055a80e85cc2f8d9279962168e7850661b7142cda78ec47901d7677
vstd-vgsat-vendored-license-policy	experiments/verifier_guided_sat/vendor/algotune/LICENSE	1117	466da4df62706a2da07f63aa037da8245e625bbb0349e676cb008c77084bf3e4
vstd-vgsat-verifier-contract-protocol	experiments/verifier_guided_sat/verifier_guided_sat/contracts.py	2993	dd106dfcce0ea0c9a7e86393e4c21dacc4df02c191d189fef65e794f36f72928
vstd-workflow-verdict-neutrality-specimen	examples/experimental_workflow/README.md	868	1f1b10b44bb4e3e16905af33d7f1606351cb6b5c4d5b014a1deddff1be912d4f
vstd-workflow-verdict-neutrality-specimen	examples/experimental_workflow/demo.py	1258	74e03226e44c418201b300b7213d3023ee3c0cd0bd05406adebfbf4bb54e380a
vstd-workflow-verdict-neutrality-specimen	examples/experimental_workflow/github_snapshot.json	1150	385ca2606e628631062e2440e31eaa8e48bc05ab5bef816d7ffbda56c52e68ac
vstd-zero-identity-fixture-corpus	examples/zizk_artifact_first/zero_identity/fixtures/conflicted_authorship_degree_vs_chain.json	2719	304fb452e87260fa33fb690d2708876197f71c9f3c69ed70611f2f992ee50b08
vstd-zero-identity-fixture-corpus	examples/zizk_artifact_first/zero_identity/fixtures/conflicted_identity_evidence.json	2599	5d7fe06752389c125d02e311dea3e5a08fa49d2904d83bfc61b0d21aa5235402
vstd-zero-identity-fixture-corpus	examples/zizk_artifact_first/zero_identity/fixtures/positive_bounded_authorization.json	2423	b2198fd9f7d4b04c9b138038880d014be3171dd01523e0daa1d17d3010623fbc
vstd-zero-identity-fixture-corpus	examples/zizk_artifact_first/zero_identity/fixtures/positive_minimized_boundary_narrowed.json	2828	ec9b91f0ff09b024efc3188623bea52f4b237c88797ae56a918f30a9f8a08d0a
vstd-zero-identity-fixture-corpus	examples/zizk_artifact_first/zero_identity/fixtures/rejected_delegation_widens_scope.json	2727	911d008bbf88c9dcfd00bcc0cde7106e47292326a3da0bcc4c03e8e5b96242cf
vstd-zero-identity-fixture-corpus	examples/zizk_artifact_first/zero_identity/fixtures/rejected_expired_authority.json	2360	87a38e5d1b97015d4cd8f5822c1569d3e82d077fbeef4fa42f9f3d5e87f8b979
vstd-zero-identity-fixture-corpus	examples/zizk_artifact_first/zero_identity/fixtures/rejected_key_compromise.json	2430	0ceb50e5ea7a3c13a4612a4cc318ae6caaa03c5627cd0c88588e5f970cbb0c76
vstd-zero-identity-fixture-corpus	examples/zizk_artifact_first/zero_identity/fixtures/rejected_minimization_erases_key_binding.json	2799	2db1fd19e5d1e40026af374dcd8c6617989f91b98bc8b865bec61f52e2263310
vstd-zero-identity-fixture-corpus	examples/zizk_artifact_first/zero_identity/fixtures/rejected_minimization_widens_boundary.json	2795	abe6d1f08cf5966b33c65f48881a665aeee24f91cb4426166336951cccd8dde4
vstd-zero-identity-fixture-corpus	examples/zizk_artifact_first/zero_identity/fixtures/rejected_missing_challenge.json	2280	10b07d421cfcfb5a4b3df565e73b60bd4d362f5d7f7117c4cbc3fa78fd55b343
vstd-zero-identity-fixture-corpus	examples/zizk_artifact_first/zero_identity/fixtures/rejected_relay_claims_origination.json	2651	6f884b6a88d18e7dc40b17a651c9f32afda08fa794d0cbd76d71f941257c35e6
vstd-zero-identity-fixture-corpus	examples/zizk_artifact_first/zero_identity/fixtures/rejected_replayed_challenge.json	2392	54d252a4888cc63da098d01fd2736595d18081fe792c864ad0f88496ac333bf5
vstd-zero-identity-fixture-corpus	examples/zizk_artifact_first/zero_identity/fixtures/rejected_revoked_ancestor.json	2712	a96df72c95cb8e948146fd47ce437e4c1ec77d9728e8bcd5f8f337e4a6bbf500
vstd-zero-identity-fixture-corpus	examples/zizk_artifact_first/zero_identity/fixtures/rejected_revoked_authority.json	2351	77fdc4458137d4a746981bab520388e89c26a627906f685f25ffdb1a495aa712
vstd-zero-identity-fixture-corpus	examples/zizk_artifact_first/zero_identity/fixtures/rejected_unlinkability_erases_trust_root.json	2778	464fc36801fade936d9ebac73359f4ecbed5a59310919345a142b32ef278729a
vstd-zero-identity-fixture-corpus	examples/zizk_artifact_first/zero_identity/fixtures/unknown_absent_authorship.json	2242	f3f4c566a5584a6b3c643eb54cb85ff3ee4224b695b00f5f59bcaa64e961f2e4
vstd-zero-identity-fixture-corpus	examples/zizk_artifact_first/zero_identity/fixtures/unknown_distinct_pseudonyms.json	2462	8d6bc8a4a271b2c6397dc2e88445e3654282190612d89b48bbfb7ce2336693d5
vstd-zero-identity-fixture-corpus	examples/zizk_artifact_first/zero_identity/fixtures/unknown_missing_authorization.json	2131	28dbdc525c30702be22fb084d979ce72102dfd379b758fbf87037c0204a65b40
vstd-zero-identity-fixture-corpus	examples/zizk_artifact_first/zero_identity/fixtures/unknown_shared_pseudonym_independence.json	2546	8577d4ea0dd4b9a10fa5357affb0a9c90f2fd98bfa821895858306a02872c1fd
vstd-zero-identity-fixture-corpus	examples/zizk_artifact_first/zero_identity/fixtures/unknown_unattested_ancestry_link.json	2660	f068b12cb7987a320eaa2a69082c8da33b9eabddfda37825b5387ed0add23182
vstd-zero-identity-fixture-corpus	examples/zizk_artifact_first/zero_identity/fixtures/unknown_unattested_rotation.json	2549	5e2a755ccdff0f8ad49c79b2634eeef757de7a3bcd183ada0b8be917bad18170
vstd-zero-identity-fixture-corpus	examples/zizk_artifact_first/zero_identity/fixtures/unknown_uniqueness_absent.json	2362	d60d8d837d71293124dc994f87fc40b90ffe648bf5998194d17cc1654674bf28
vstd-zero-identity-policy	examples/zizk_artifact_first/zero_identity/README.md	3540	3e8ada0c6964c2f0ae974aae1099a64127137f56b29ee4aa4d238c1ced142313
vstd-zero-identity-policy	examples/zizk_artifact_first/zero_identity/ROUND1_ZERO_IDENTITY_REPORT.md	18885	fdff8d9ce732c4111baebca8a787dc502f85f2a1463f73fa8c9c3804b7fed64b
vstd-zero-identity-policy	examples/zizk_artifact_first/zero_identity/SEMANTIC_MODEL.md	7806	d31dd00f4cafcb0275fabf7aaced3fb76fd8ada1a0d0d3e31896c771f574d449
vstd-zero-identity-policy	examples/zizk_artifact_first/zero_identity/THREAT_MODEL.md	6459	13245fa72460029b8078a5e8ff45c42960df564be3830c6220fb8eaaf0483be2
vstd-zero-identity-reference-verifier	examples/zizk_artifact_first/zero_identity/evaluate.py	21538	b5d6540efdd6bbecca8c814e3ad5d21a66702709b936a8f7bfe2104e9062d95f
vstd-zero-identity-reference-verifier	examples/zizk_artifact_first/zero_identity/run_validation.py	1554	559ebef6f5f797eb57f93b37ea037018178d314ebbcf258ead9c4231b22832a5
vstd-zero-identity-reference-verifier	examples/zizk_artifact_first/zero_identity/tests/test_zero_identity.py	11711	556c54fd2ad1e8e5850b22b661824830c4b32f6a9879b968d95928b716585e75
vstd-zero-identity-status-model	examples/zizk_artifact_first/zero_identity/model/zero_identity_model.json	10096	fb8c9f85fcfe806276edae668cfe42464279d9e295d9e1865e5e102b47cd93e2
vstd-zero-identity-token-assets	src/verifier/schemas/verifier-aging-token-1.schema.json	1815	e8bb5a10f332db0ba5b52380b3b2e102b2bfc914ec96ee9ef9ce0cde47003e59
vstd-zero-identity-token-assets	src/verifier/schemas/verifier-birth-token-1.schema.json	1288	ccb7eb96dc925661e019d759119a6c029c1f29326ddd1df2666481378f45bd03
vstd-zero-identity-token-assets	src/verifier/schemas/verifier-lifetime-token-1.schema.json	2136	24016afe1cc3ba10cd11db81f63f2849862447ab6336276ba0c26bad94f82506
vstd-zero-identity-token-assets	src/verifier/standard/IDENTITY_OCCUPANCY.md	3673	67ab75a2114f559761a83d5179ca88bf5b40654121f60e55fa605fa723c6059e
vstd-zero-identity-token-assets	src/verifier/standard/ZIZK_TOKENS.md	6574	49da23c6180264f1a0dead59988d6a728e41b468b8187097d034b00fd26d1e6a
vstd-zizk-reference-guide	examples/zizk_artifact_first/README.md	1999	e8dbd910b6627ce407cbe3c189d6a2211ea08d5cdea7f0e52f4f554ac59e1a58
"""
CURRENT_SOURCE_ROWS_SHA256 = "ff3f9392e6ed9e2f5c7909edc9c6eb8fd38cbb5ce277364200db87b10f59d1c2"

def _check_current_source_rows(table: str, expected_digest: str, actual: str) -> None:
    assert hashlib.sha256(table.encode("utf-8")).hexdigest() == expected_digest
    assert table == actual


def _current_source_rows(specs, *, reader=None) -> str:
    if reader is None:
        reader = _normalized_source
    rows = []
    for spec in specs:
        for path in spec.owned_paths:
            content = reader(path)
            rows.append(f"{spec.object_id}\t{path}\t{len(content)}\t{hashlib.sha256(content).hexdigest()}")
    assert len(rows) == len({row.split("\t")[1] for row in rows})
    return "\n" + "\n".join(sorted(rows)) + "\n"


def test_current_source_rows_falsify_owner_path_bytes_and_normalized_spans() -> None:
    actual = CURRENT_SOURCE_ROWS
    _check_current_source_rows(actual, CURRENT_SOURCE_ROWS_SHA256, actual)
    lines = actual.strip("\n").split("\n")
    assert lines and len(lines[0].split("\t")) == 4
    for field, change in ((0, "false-owner"), (1, "false-path"), (2, "0"), (3, "0" * 64)):
        parts = lines[0].split("\t")
        parts[field] = change
        changed = "\n" + "\n".join(["\t".join(parts), *lines[1:]]) + "\n"
        with pytest.raises(AssertionError):
            _check_current_source_rows(changed, CURRENT_SOURCE_ROWS_SHA256, actual)
        with pytest.raises(AssertionError):
            _check_current_source_rows(changed, hashlib.sha256(changed.encode()).hexdigest(), actual)
    missing = "\n" + "\n".join(lines[1:]) + "\n"
    with pytest.raises(AssertionError):
        _check_current_source_rows(missing, hashlib.sha256(missing.encode()).hexdigest(), actual)
    with pytest.raises(AssertionError):
        _check_current_source_rows(actual, "0" * 64, actual)
    for path in DERIVED_INVENTORY_PATHS:
        data = (ROOT / path).read_bytes()
        invalid = data.replace(b'CURRENT_SOURCE_ROWS = """\n',
                               b'CURRENT_SOURCE_ROWS = """\n"""\nINJECTED = 1\n"""\n', 1)
        assert invalid != data
        assert _normalize_current_source(path, invalid) != _normalize_current_source(path, data)
        invalid_digest = re.sub(rb'(?m)^CURRENT_SOURCE_ROWS_SHA256 = "[0-9a-f]{64}"$',
                                b'CURRENT_SOURCE_ROWS_SHA256 = "invalid"', data, count=1)
        assert invalid_digest != data
        with pytest.raises(AssertionError):
            _normalize_current_source(path, invalid_digest)



def test_coordinated_inventory_rewrite_is_consistency_not_authority(monkeypatch) -> None:
    specs = review.PARTITION_SPECS
    original = _current_source_rows(specs)
    source_reader = _normalized_source
    lines = original.strip("\n").split("\n")
    nonself = next(row.split("\t")[1] for row in lines if row.split("\t")[1] not in DERIVED_INVENTORY_PATHS)
    self_path = next(row.split("\t")[1] for row in lines if row.split("\t")[1] in DERIVED_INVENTORY_PATHS)
    def pin(table):
        items = [row.split("\t") for row in table.strip("\n").split("\n")]
        return _sha256([f"{path}\t{length}\t{digest}" for _, path, length, digest in items])
    for target in (nonself, self_path):
        def changed_reader(path, target=target):
            content = source_reader(path)
            return content + b"X" if path == target else content
        changed = _current_source_rows(specs, reader=changed_reader)
        assert changed != original and pin(changed) != pin(original)
        with pytest.raises(AssertionError):
            _check_current_source_rows(changed, CURRENT_SOURCE_ROWS_SHA256, original)
        # A coordinated rewrite of source, table, table digest and aggregate
        # is consistent with itself; no unkeyed test authenticates its author.
        _check_current_source_rows(changed, hashlib.sha256(changed.encode()).hexdigest(), changed)
        updated_pin = pin(changed)
        assert updated_pin == pin(_current_source_rows(specs, reader=changed_reader))


def _sha256(lines: list[str]) -> str:
    return hashlib.sha256("\n".join(sorted(lines)).encode("utf-8")).hexdigest()


def _normalize_current_source(path: str, content: bytes) -> bytes:
    """Normalize only the three fixed-point literals for the two test files."""
    if path in DERIVED_INVENTORY_PATHS:
        patterns = (
            (rb'EXPECTED_SOURCE_INVENTORY_DIGEST = "[0-9a-f]{64}"',
             b'EXPECTED_SOURCE_INVENTORY_DIGEST = "<self-normalized>"'),
            (rb'(?m)^CURRENT_SOURCE_ROWS = """\n(?:[^"\\\r\n]+\n)*"""$',
             b'CURRENT_SOURCE_ROWS = """\n<self-normalized>\n"""'),
            (rb'(?m)^CURRENT_SOURCE_ROWS_SHA256 = "[0-9a-f]{64}"$',
             b'CURRENT_SOURCE_ROWS_SHA256 = "<self-normalized>"'),
        )
        for pattern, replacement in patterns:
            content, count = re.subn(pattern, replacement, content)
            assert count == 1
    return content


def _normalized_source(path: str) -> bytes:
    return _normalize_current_source(path, (ROOT / path).read_bytes())


def _applicable_kinds(spec) -> set[str]:
    """Explicit labels and source-bound APPLIES root decisions only."""
    return {
        kind
        for kind in review.REVIEW_KINDS
        if kind == spec.primary_kind
        or kind in spec.specializations
        or any(
            decision.kind == kind and decision.status == "APPLIES"
            for decision in spec.root_role_decisions
        )
        or (spec.object_id, kind) in SOURCE_AUDITED_APPLIES
        or (spec.object_id, kind) in OBLIGATION_RETENTION_APPLIES
    }


def _expected_status(spec, kind: str) -> str:
    """Independent oracle: label first, then literal refutation, else UNRESOLVED."""
    if kind in _applicable_kinds(spec):
        return "APPLIES"
    if (spec.object_id, kind) in review._REFUTATIONS:
        return "DOES_NOT_APPLY"
    return "UNRESOLVED"


def _evidence(spec, files: dict[str, str]) -> list[dict[str, str]]:
    return [{"path": path, "sha256": files[path]} for path in spec.owned_paths]


def _violations(source: str) -> list[str]:
    """Flag status ternaries and set/membership complements over applicability."""
    found = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.IfExp):
            branches = {_literal(node.body), _literal(node.orelse)}
            if "APPLIES" in branches and branches & {"DOES_NOT_APPLY", "UNRESOLVED"}:
                found.append(f"line {node.lineno}: status ternary")
        if isinstance(node, ast.Compare) and any(
            isinstance(op, ast.NotIn) for op in node.ops
        ):
            if any("applicable" in ast.unparse(item) for item in node.comparators):
                found.append(f"line {node.lineno}: not-in applicable complement")
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            operand = node.operand
            if (
                isinstance(operand, ast.Compare)
                and any(isinstance(op, ast.In) for op in operand.ops)
                and any("applicable" in ast.unparse(item) for item in operand.comparators)
            ):
                found.append(f"line {node.lineno}: negated applicable membership")
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Sub):
            text = ast.unparse(node)
            if "applicable" in text or "REVIEW_KINDS" in text:
                found.append(f"line {node.lineno}: set complement over kinds")
        if isinstance(node, ast.If) and "applicable" in ast.unparse(node.test):
            body = _status_literals(node.body)
            orelse = _status_literals(node.orelse)
            if body and orelse and len(body | orelse) > 1:
                found.append(f"line {node.lineno}: statement complement")
    return found


def _literal(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _status_literals(statements: list[ast.stmt]) -> set[str]:
    found: set[str] = set()
    for statement in statements:
        for node in ast.walk(statement):
            value = _literal(node)
            if value in STATUS_LITERALS:
                found.add(value)
    return found


def test_review_document_closes_the_exact_partition_denominator() -> None:
    first = review.review_document()
    second = review.review_document()
    assert first == second
    assert first is not second
    assert review.review_counts() == EXPECTED_COUNTS
    assert len(review.PARTITION_OBJECT_IDS) == 320 == len(set(review.PARTITION_OBJECT_IDS))
    assert tuple(first) == review.PARTITION_OBJECT_IDS

    contracts = _requirements()
    for spec in review.PARTITION_SPECS:
        item = first[spec.object_id]
        assert item["primary_kind"] == spec.primary_kind
        assert item["owned_paths"] == list(spec.owned_paths)
        assert set(item["classification"]) == set(review.REVIEW_KINDS)
        applicable = _applicable_kinds(spec)
        assert {
            kind
            for kind, decision in item["classification"].items()
            if decision["status"] == "APPLIES"
        } == applicable
        for kind, decision in item["classification"].items():
            expected = _expected_status(spec, kind)
            assert decision["status"] == expected
            assert decision["reason"].strip()
            assert spec.object_id in decision["reason"]
            if expected == "UNRESOLVED":
                assert decision["evidence_paths"] == []
            else:
                assert decision["evidence_paths"] == list(spec.owned_paths)
            if expected == "DOES_NOT_APPLY":
                assert review._source_denominator(spec) in decision["reason"]
                assert spec.representation_role in decision["reason"]
                assert spec.necessity_reason in decision["reason"]
                assert spec.consequence_boundary in decision["reason"]
                assert review._KIND_SPECIFIC_ABSENCE[kind] in decision["reason"]

        expected = {
            obligation_id: fields
            for kind in applicable
            for obligation_id, fields in contracts[kind].items()
        }
        assert set(item["declarations"]) == set(expected)
        for obligation_id, declaration in item["declarations"].items():
            assert set(declaration) == set(expected[obligation_id])
            for value in declaration.values():
                assert value.strip()
                assert len(value) <= 8192
                assert spec.object_id in value
                assert review._declaration_basis(spec) in value
                assert review._declaration_basis_digest(spec) in value
                assert review._source_denominator(spec) in value

    large = next(
        spec
        for spec in review.PARTITION_SPECS
        if spec.object_id == "vstd-retained-typed-facet-requests"
    )
    summary = review._source_denominator(large)
    assert summary.startswith(str(len(large.owned_paths)) + " exact paths bound by sha256:")
    assert "complete current path/digest denominator is carried by evidence" in summary

    first[review.PARTITION_OBJECT_IDS[0]]["declarations"].clear()
    assert review.review_document() == second


def test_inline_source_denominator_is_short_and_longer_lists_are_digest_bound() -> None:
    """Keep the receipt inside its 32 MiB invariant without dropping any path.

    Every reason and declaration repeats the denominator text, so a long inline path list
    is multiplied by the object's hundreds of fields.  Lists above the short threshold use
    the digest form; the exact path and digest list stays carried by each cell's evidence.
    """

    assert review.MAX_INLINE_SOURCE_DENOMINATOR_CHARS == 512
    short = medium = None
    for spec in review.PARTITION_SPECS:
        joined = ", ".join(spec.owned_paths)
        if len(joined) <= 512 and short is None:
            short = spec
        if 512 < len(joined) <= 2_048 and medium is None:
            medium = spec
    assert short is not None and medium is not None
    assert review._source_denominator(short) == ", ".join(short.owned_paths)
    digest = hashlib.sha256(
        "\n".join(medium.owned_paths).encode("utf-8")
    ).hexdigest()
    assert review._source_denominator(medium) == (
        str(len(medium.owned_paths)) + " exact paths bound by sha256:" + digest
        + "; the complete current path/digest denominator is carried by evidence"
    )


def test_compact_declaration_basis_binds_every_full_semantic_dimension() -> None:
    spec = review._SPECS["vstd-agency-surface-crosswalk-assets"]
    variants = (
        spec,
        replace(spec, representation_role=spec.representation_role + " changed"),
        replace(spec, necessity_reason=spec.necessity_reason + " changed"),
        replace(spec, consequence_boundary=spec.consequence_boundary + " changed"),
        replace(spec, owned_paths=("src/verifier/standard/VSTD-1.md",)),
        replace(spec, operands=(("subject", ("vstd-package-object",)),)),
    )
    digests = {review._declaration_basis_digest(item) for item in variants}
    assert len(digests) == len(variants)
    assert all(re.fullmatch(r"sha256:[0-9a-f]{64}", digest) for digest in digests)

    document = review.review_document()[spec.object_id]
    assert len(str(document).encode("utf-8")) < 85_000
    for declaration in document["declarations"].values():
        assert all(
            review._declaration_basis(spec) in value
            for value in declaration.values()
        )


def test_test_owners_leave_challenged_ledger_and_market_roles_unresolved() -> None:
    namespace = "vstd-test-namespace-admission-regressions"
    polish = "vstd-test-polish-regressions"
    document = review.review_document()
    for owner, kind, reason in (
        (namespace, "LEDGER", "journal"),
        (namespace, "MARKET", "settlement"),
        (namespace, "ASSET", "custody"),
        (namespace, "ROBOT", "physical"),
        (namespace, "FINBOT", "financial"),
        (polish, "LEDGER", "read-only recovery"),
        (polish, "ASSET", "custody"),
        (polish, "MARKET", "settlement"),
        (polish, "ROBOT", "physical authority"),
        (polish, "FINBOT", "financial decision"),
    ):
        decision = document[owner]["classification"][kind]
        assert decision["status"] == "UNRESOLVED"
        assert decision["evidence_paths"] == []
        assert reason in decision["reason"].lower()
        assert review._protected_from_refutation(owner, kind)
        assert not any(key.startswith(kind + "-") for key in document[owner]["declarations"])
    transaction = document[namespace]["declarations"]["TRANSACTION-0.1-effects-and-authority"]
    assert "environment" in transaction["preconditions"].lower()
    measurement = document[namespace]["declarations"]["MEASUREMENT-0.1-phenomenon-and-method"]
    policy = document[namespace]["declarations"]["POLICY-0.1-rules-and-precedence"]
    assert "environment variables" in measurement["source"]
    assert "environment-selected fixture coordinates" in policy["decision_inputs"]
    assert "copy the parent environment to children" in policy["decision_inputs"]
    assert "complete environment and input validity remain UNKNOWN" in policy["decision_inputs"]
    polish_transaction = document[polish]["declarations"]["TRANSACTION-0.1-effects-and-authority"]
    assert "inherit ambient process state" in polish_transaction["preconditions"]


def test_verification_workflow_declares_runner_feedback_and_partial_completion() -> None:
    object_id = "vstd-github-verification-workflow-protocols"
    item = review.review_document()[object_id]
    classification = item["classification"]
    declarations = item["declarations"]
    requirements = _requirements()
    assert item["owned_paths"] == [
        ".github/workflows/ci.yml",
        ".github/workflows/external-links.yml",
    ]
    for kind in ("ACTUATOR", "CONTROLLER", "MEASUREMENT", "SENSOR", "TRANSACTION"):
        assert classification[kind]["status"] == "APPLIES"
        assert classification[kind]["evidence_paths"] == item["owned_paths"]
        assert set(requirements[kind]) == {
            name for name in declarations if name.startswith(kind + "-")
        }
    assert "Effective credentials" in declarations["ACTUATOR-0.1-command-to-effect"]["authority"]
    assert "requires run evidence" in declarations["MEASUREMENT-0.2-units-time-and-uncertainty"]["uncertainty"]
    assert "remains UNKNOWN" in declarations["SENSOR-0.3-sampling-and-faults"]["recovery"]
    assert "platform-evidence-boundary" in declarations["CONTROLLER-0.3-intervention-and-failure"]["feedback_loss"]
    assert "no group rollback" in declarations["TRANSACTION-0.2-commit-and-failure"]["partial_failure"]
    assert "attempt coordinate" in declarations["TRANSACTION-0.3-retry-and-replay"]["idempotency"]


def test_logits_feedback_is_a_central_controller_role() -> None:
    assert {
        (object_id, kind)
        for object_id, kind, _reason in review.SOURCE_AUDITED_APPLICABILITY_BASIS
    } == SOURCE_AUDITED_APPLIES
    spec = review._SPECS["vstd-logits-constraint-harness"]
    assert "CONTROLLER" in spec.specializations
    item = review.review_document()["vstd-logits-constraint-harness"]
    decision = item["classification"]["CONTROLLER"]
    assert decision["status"] == "APPLIES"
    assert decision["evidence_paths"] == [
        "examples/logits_constraint_kernel/README.md",
        "examples/logits_constraint_kernel/demo.py",
        "examples/logits_constraint_kernel/trace.json",
    ]
    assert "mask_logits" in decision["reason"]
    assert "accept_token" in decision["reason"]
    assert {
        name for name in item["declarations"] if name.startswith("CONTROLLER-")
    } == set(_requirements()["CONTROLLER"])


def test_apply_populates_exact_current_evidence_decisions_and_declarations() -> None:
    files = _files()
    rows = _rows()
    original = deepcopy(rows)
    result = review.apply_package_semantic_review_partitions(ROOT, rows, files)
    assert rows == original
    assert result is not rows

    contracts = _requirements()
    decision_count = declaration_count = declaration_field_count = 0
    unresolved_count = 0
    for spec in review.PARTITION_SPECS:
        row = result[spec.object_id]
        applicable = _applicable_kinds(spec)
        assert set(row["classification"]) == set(review.REVIEW_KINDS)
        assert set(row["specializations"]) == set(spec.specializations) | {
            kind
            for object_id, kind in (
                SOURCE_AUDITED_APPLIES | OBLIGATION_RETENTION_APPLIES
            )
            if object_id == spec.object_id and kind != spec.primary_kind
        }
        for kind, decision in row["classification"].items():
            decision_count += 1
            expected = _expected_status(spec, kind)
            assert decision["status"] == expected
            if expected == "UNRESOLVED":
                unresolved_count += 1
                assert decision["evidence"] == []
            else:
                assert decision["evidence"] == _evidence(spec, files)

        expected = {
            obligation_id: fields
            for kind in applicable
            for obligation_id, fields in contracts[kind].items()
        }
        assert set(row["obligations"]) == set(expected)
        for obligation_id, binding in row["obligations"].items():
            declaration_count += 1
            declaration_field_count += len(binding["declaration"])
            assert set(binding["declaration"]) == set(expected[obligation_id])
            assert all(value.strip() for value in binding["declaration"].values())
            assert binding["evidence"] == _evidence(spec, files)
            assert "mechanism execution" in binding["reason"]

    assert decision_count == EXPECTED_COUNTS["decisions"]
    assert unresolved_count == EXPECTED_COUNTS["unresolved"]
    assert declaration_count == EXPECTED_COUNTS["declarations"]
    assert declaration_field_count == EXPECTED_COUNTS["declaration_fields"]


def test_unknown_future_object_and_kind_remain_canonical_unresolved() -> None:
    current = review.PARTITION_SPECS[0]
    future = replace(current, object_id="vstd-future-unreviewed-partition")
    current_review = review._REVIEWS[current.object_id]
    kind = next(
        item for item in review.REVIEW_KINDS if item not in current_review.applicable
    )

    status, reason, paths = review._cell(future, current_review, kind)
    assert status == "UNRESOLVED"
    assert paths == ()
    assert "no literal per-object refutation basis is authored" in reason
    assert future.object_id in reason

    status, reason, paths = review._cell(
        current, current_review, "FUTURE_CONSEQUENCE_KIND"
    )
    assert status == "UNRESOLVED"
    assert paths == ()
    assert "FUTURE_CONSEQUENCE_KIND" in reason


def test_unresolved_inventory_is_the_exact_missing_review_denominator() -> None:
    inventory = review.unresolved_inventory()
    assert tuple(inventory) == review.PARTITION_OBJECT_IDS
    total = 0
    for spec in review.PARTITION_SPECS:
        expected = tuple(
            kind
            for kind in review.REVIEW_KINDS
            if _expected_status(spec, kind) == "UNRESOLVED"
        )
        assert inventory[spec.object_id] == expected
        total += len(expected)
    assert total == EXPECTED_COUNTS["unresolved"]


def test_metadata_actuator_reference_retains_demand_without_role_evidence() -> None:
    from verifier.runtime import namespace_consequences
    from verifier.runtime.tier_zero_reasoning.integration import select_root_reasons

    object_id, kind = "vstd-documentation-derived-metadata", "ACTUATOR"
    decision = review.review_document()[object_id]["classification"][kind]
    assert decision["status"] == "APPLIES"
    assert "without asserting" in decision["reason"]
    assert namespace_consequences.is_nonstructural_role_decision(object_id, kind, decision)
    selected = select_root_reasons(ROOT)
    assert any(row["object_id"] == object_id and row["object_kind"] == kind
               and row["decision"] == "APPLIES" for row in selected.classification_decisions)


def test_unchecked_external_callables_retain_obligations_without_effect_contract() -> None:
    basis = {
        (object_id, kind): reason
        for object_id, kind, reason in review.UNCHECKED_EXTERNAL_CALLABLE_BASIS
    }
    assert set(basis) == UNCHECKED_EXTERNAL_CALLABLE_CELLS
    assert {
        (object_id, kind)
        for object_id, kind, _reason in (
            review.OBLIGATION_RETENTION_APPLICABILITY_BASIS
        )
    } == OBLIGATION_RETENTION_APPLIES
    document = review.review_document()

    for object_id, kind in sorted(UNCHECKED_EXTERNAL_CALLABLE_CELLS):
        assert (object_id, kind) not in review._REFUTATIONS
        decision = document[object_id]["classification"][kind]
        assert decision["status"] == "APPLIES"
        assert object_id in decision["reason"]
        assert kind in decision["reason"]
        assert basis[(object_id, kind)] in decision["reason"]
        assert "sole authored reasons.vstd" in decision["reason"]
        assert "external effect occurred" in decision["reason"]


def test_public_export_route_retains_obligation_without_claiming_reachable_effect() -> None:
    basis = {
        (object_id, kind): reason
        for object_id, kind, reason in review.EXPOSED_EFFECT_ROUTE_BASIS
    }
    assert set(basis) == EXPOSED_EFFECT_ROUTE_CELLS
    document = review.review_document()

    for object_id, kind in sorted(EXPOSED_EFFECT_ROUTE_CELLS):
        assert (object_id, kind) not in review._REFUTATIONS
        decision = document[object_id]["classification"][kind]
        assert decision["status"] == "APPLIES"
        assert basis[(object_id, kind)] in decision["reason"]
        assert "sole authored reasons.vstd" in decision["reason"]
        assert "external effect occurred" in decision["reason"]


def test_refutation_catalog_rejects_non_literal_overlapping_or_generic_entries() -> None:
    object_id = "vstd-hardware-evidence-records"
    spec = review._SPECS[object_id]
    assert "ASSET" in _applicable_kinds(spec)
    assert "FINBOT" not in _applicable_kinds(spec)
    reason = review._refutation_reason(spec, "FINBOT")
    valid = ((object_id, "FINBOT", reason),)
    assert review._validated_refutations(valid) == {(object_id, "FINBOT"): reason}
    assert review._validated_refutations(review.REFUTATION_BASIS) == review._REFUTATIONS
    assert review._expand_literal_refutations(
        ((object_id, ("FINBOT",)),)
    ) == valid

    other = next(item for item in review.PARTITION_SPECS if item.object_id != object_id)
    substituted = review._refutation_reason(other, "FINBOT")

    rejected = [
        valid + valid,
        (("missing-object", "FINBOT", "missing-object FINBOT is refuted."),),
        ((object_id, "BOT", object_id + " BOT is refuted."),),
        ((object_id, "ASSET", object_id + " ASSET is refuted."),),
        ((object_id, "FINBOT", substituted),),
        ((object_id, "FINBOT", "not applicable"),),
        ((object_id, "FINBOT"),),
        ((object_id, "FINBOT", ""),),
        (
            (
                "vstd-hardware-attestation-verifier",
                "ACTUATOR",
                review._refutation_reason(
                    review._SPECS["vstd-hardware-attestation-verifier"],
                    "ACTUATOR",
                ),
            ),
        ),
        (
            (
                "vstd-hardware-public-api",
                "ACTUATOR",
                review._refutation_reason(
                    review._SPECS["vstd-hardware-public-api"],
                    "ACTUATOR",
                ),
            ),
        ),
    ]
    for entries in rejected:
        with pytest.raises(AssertionError):
            review._validated_refutations(entries)

    rejected_assignments = [
        ((object_id, ("FINBOT",)), (object_id, ("ROBOT",))),
        (("missing-object", ("FINBOT",)),),
        ((object_id, ("FINBOT", "FINBOT")),),
        ((object_id, ("BOT",)),),
        ((object_id, ("ASSET",)),),
        ((object_id, ["FINBOT"]),),
        (("vstd-hardware-attestation-verifier", ("ACTUATOR",)),),
        (("vstd-hardware-public-api", ("ACTUATOR",)),),
    ]
    for assignments in rejected_assignments:
        with pytest.raises(AssertionError):
            review._expand_literal_refutations(assignments)


def test_only_explicit_literal_refutation_yields_does_not_apply(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    object_id = "vstd-hardware-evidence-records"
    reason = review._refutation_reason(review._SPECS[object_id], "FINBOT")
    monkeypatch.setattr(
        review,
        "_REFUTATIONS",
        review._validated_refutations(((object_id, "FINBOT", reason),)),
    )
    files = _files()
    result = review.apply_package_semantic_review_partitions(ROOT, _rows(), files)
    spec = review._SPECS[object_id]

    finbot = result[object_id]["classification"]["FINBOT"]
    assert finbot["status"] == "DOES_NOT_APPLY"
    assert finbot["reason"].startswith(reason)
    assert finbot["evidence"] == _evidence(spec, files)
    assert result[object_id]["classification"]["ROBOT"]["status"] == "UNRESOLVED"

    other = next(
        identifier
        for identifier in result
        if identifier not in {object_id, "vstd-domain-grounding-specimen"}
    )
    assert result[other]["classification"]["FINBOT"]["status"] == "UNRESOLVED"
    assert (
        result["vstd-domain-grounding-specimen"]["classification"]["FINBOT"][
            "status"
        ]
        == "APPLIES"
    )
    counts = review.review_counts()
    assert counts["refuted"] == 1
    # Removing literal refutations reopens those cells and preserves both
    # previously unresolved cells and every positive applicability decision.
    assert counts["applies"] == EXPECTED_COUNTS["applies"]
    assert counts["unresolved"] == (
        EXPECTED_COUNTS["unresolved"] + EXPECTED_COUNTS["refuted"] - 1
    )


def test_refuted_cell_rejects_nonblank_declarations_and_removes_blank_ones(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    object_id = "vstd-hardware-evidence-records"
    spec = review._SPECS[object_id]
    contracts = _requirements()
    kind = next(
        kind
        for kind in review.REVIEW_KINDS
        if kind not in _applicable_kinds(spec) and contracts[kind]
    )
    obligation_id, fields = next(iter(contracts[kind].items()))
    reason = review._refutation_reason(spec, kind)
    monkeypatch.setattr(
        review,
        "_REFUTATIONS",
        review._validated_refutations(((object_id, kind, reason),)),
    )
    files = _files()
    rows = review.apply_package_semantic_review_partitions(ROOT, _rows(), files)
    assert obligation_id not in rows[object_id]["obligations"]

    filled = deepcopy(rows)
    filled[object_id]["obligations"][obligation_id] = {
        "reason": "Prior non-blank declaration without applicability.",
        "evidence": [],
        "declaration": {field: "x" for field in fields},
    }
    with pytest.raises(
        ValueError, match="PACKAGE_SEMANTIC_REVIEW_REFUTED_DECLARATION_CONFLICT:"
    ):
        review.apply_package_semantic_review_partitions(ROOT, filled, files)

    blank = deepcopy(rows)
    blank[object_id]["obligations"][obligation_id] = {
        "reason": "",
        "evidence": [],
        "declaration": {field: "" for field in fields},
    }
    cleaned = review.apply_package_semantic_review_partitions(ROOT, blank, files)
    assert obligation_id not in cleaned[object_id]["obligations"]


def test_refuted_or_unresolved_labels_conflict_with_the_classification(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    object_id = "vstd-hardware-evidence-records"
    spec = review._SPECS[object_id]
    refuted = "FINBOT"
    monkeypatch.setattr(
        review,
        "_REFUTATIONS",
        review._validated_refutations(
            ((object_id, refuted, review._refutation_reason(spec, refuted)),)
        ),
    )
    unresolved = next(
        kind
        for kind in review.REVIEW_KINDS
        if kind not in _applicable_kinds(spec) and kind != refuted
    )
    for label in (refuted, unresolved):
        rows = _rows()
        rows[object_id]["specializations"].append(label)
        with pytest.raises(
            ValueError,
            match="PACKAGE_SEMANTIC_REVIEW_LABEL_CONFLICT:" + object_id + ":" + label,
        ):
            review.apply_package_semantic_review_partitions(ROOT, rows, _files())


@pytest.mark.parametrize(
    "failure",
    [
        "refuted_other_reason",
        "refuted_other_object_reason",
        "refuted_other_object_evidence",
        "refuted_as_applies",
        "applies_other_reason",
        "partial_evidence",
        "duplicate_evidence",
        "unowned_evidence",
        "stale_row_evidence",
    ],
)
def test_same_status_other_reason_or_evidence_is_not_preserved_authority(
    failure: str,
) -> None:
    files = _files()
    object_id = next(
        spec.object_id
        for spec in review.PARTITION_SPECS
        if len(spec.owned_paths) > 1 and _applicable_kinds(spec)
    )
    rows = review.apply_package_semantic_review_partitions(ROOT, _rows(), files)
    classification = rows[object_id]["classification"]
    applies = next(kind for kind, cell in classification.items() if cell["status"] == "APPLIES")
    refuted = next(
        kind for kind, cell in classification.items() if cell["status"] == "DOES_NOT_APPLY"
    )
    evidence = classification[applies]["evidence"]
    other = next(spec for spec in review.PARTITION_SPECS if spec.object_id != object_id)
    if failure == "refuted_other_reason":
        classification[refuted]["reason"] = "Custom same-status refutation."
    elif failure == "refuted_other_object_reason":
        classification[refuted]["reason"] = review._reason(
            other, review._REVIEWS[other.object_id], refuted
        )
    elif failure == "refuted_other_object_evidence":
        classification[refuted]["evidence"] = _evidence(other, files)
    elif failure == "refuted_as_applies":
        classification[refuted]["status"] = "APPLIES"
    elif failure == "applies_other_reason":
        classification[applies]["reason"] = "Prior custom reason for the same status."
    elif failure == "partial_evidence":
        classification[applies]["evidence"] = deepcopy(evidence[:-1])
    elif failure == "duplicate_evidence":
        classification[applies]["evidence"] = deepcopy(evidence + evidence[:1])
    elif failure == "unowned_evidence":
        changed = deepcopy(evidence)
        changed[0]["path"] = "src/verifier/unowned_source.py"
        classification[applies]["evidence"] = changed
    else:
        changed = deepcopy(evidence)
        changed[0]["sha256"] = "sha256:" + "0" * 64
        classification[applies]["evidence"] = changed
    before = deepcopy(rows)
    with pytest.raises(ValueError, match="PACKAGE_SEMANTIC_REVIEW_"):
        review.apply_package_semantic_review_partitions(ROOT, rows, files)
    assert rows == before


def test_apply_is_atomic_idempotent_and_stable_under_reapplication() -> None:
    files = _files()
    once = review.apply_package_semantic_review_partitions(ROOT, _rows(), files)
    twice = review.apply_package_semantic_review_partitions(ROOT, once, files)
    assert twice == once
    assert review.apply_package_semantic_review_partitions(ROOT, deepcopy(once), files) == once


def test_apply_preserves_exact_complete_declarations_across_reapply() -> None:
    files = _files()
    result = review.apply_package_semantic_review_partitions(ROOT, _rows(), files)
    object_id = "vstd-hardware-evidence-records"
    item = result[object_id]
    obligation_id = "ASSET-0.1-identity-and-quantity"
    custom_binding = deepcopy(item["obligations"][obligation_id])
    custom_binding["reason"] = "Prior complete compatible current-byte declaration."
    custom_binding["declaration"] = {
        field: "Prior object-specific current-byte declaration for " + field + "."
        for field in custom_binding["declaration"]
    }
    item["obligations"][obligation_id] = deepcopy(custom_binding)

    reapplied = review.apply_package_semantic_review_partitions(ROOT, result, files)
    assert reapplied[object_id]["obligations"][obligation_id] == custom_binding


def test_apply_preserves_current_cross_root_role_decisions() -> None:
    files = _files()
    rows = _rows()
    spec = next(
        item
        for item in review.PARTITION_SPECS
        if item.object_id == "vstd-vgsat-public-result-records"
    )
    evidence = [
        {"path": path, "sha256": files[path]} for path in spec.owned_paths
    ]
    expected = {}
    for decision in spec.root_role_decisions:
        binding = {
            "status": decision.status,
            "reason": decision.reason,
            "evidence": deepcopy(evidence),
        }
        rows[spec.object_id]["classification"][decision.kind] = deepcopy(binding)
        expected[decision.kind] = binding

    result = review.apply_package_semantic_review_partitions(ROOT, rows, files)
    selected = result[spec.object_id]
    assert {
        kind: selected["classification"][kind] for kind in expected
    } == expected
    assert set(expected).isdisjoint(selected["specializations"])


def test_runtime_test_asset_claim_defeats_absence_without_assigning_a_role() -> None:
    owner = "vstd-test-runtime-execution-regressions"
    kind = "ASSET"
    item = review.review_document()[owner]
    decision = item["classification"][kind]
    assert item["primary_kind"] == "VERIFIER"
    assert decision["status"] == "UNRESOLVED"
    assert decision["evidence_paths"] == []
    assert "permitted-invocation count" in decision["reason"]
    assert "authority to remain NOT_ESTABLISHED" in decision["reason"]
    assert not any(obligation.startswith("ASSET-") for obligation in item["declarations"])
    denial = review._refutation_reason(review._SPECS[owner], kind)
    with pytest.raises(AssertionError, match="explicit non-refutation source basis"):
        review._validated_refutations(((owner, kind, denial),))


def test_partition_source_and_mapping_digests_remain_exact() -> None:
    paths = [
        path for spec in review.PARTITION_SPECS for path in spec.owned_paths
    ]
    assert len(paths) == len(set(paths)) == 1570
    assert all((ROOT / path).is_file() for path in paths)
    assert _sha256(paths) == "54d0fddca475a7ad838b6e8119e9781c434486c1bd0b7f08dfb0e63c905d406b"

    mapping = [
        f"{spec.object_id}\t{path}"
        for spec in review.PARTITION_SPECS
        for path in spec.owned_paths
    ]
    assert _sha256(mapping) == "43eb76adfbfffbadc62b0351a6567301dedaca1265c1f641f80c693992bad101"

    refutations = [
        f"{object_id}\t{kind}"
        for object_id, kinds in review.REFUTED_KINDS_BY_OBJECT
        for kind in kinds
    ]
    assert len(refutations) == 2944
    assert _sha256(refutations) == "1235f603e9b57501ba38bed2092cb58b69af8ddcf975072689cf4ddc799d0b66"

    inventory = []
    for path in paths:
        content = _normalized_source(path)
        inventory.append(
            f"{path}\t{len(content)}\t{hashlib.sha256(content).hexdigest()}"
        )
    # Fresh exact-byte inventory after reviewing the integrated PR source changes;
    # the digest detects subsequent drift and is not a proof of semantic closure.
    EXPECTED_SOURCE_INVENTORY_DIGEST = "0d26b7cd372daafe9c3fbecd275fb41510f777284329b2e727851a7fc847ab89"
    assert _sha256(inventory) == EXPECTED_SOURCE_INVENTORY_DIGEST
    _check_current_source_rows(CURRENT_SOURCE_ROWS, CURRENT_SOURCE_ROWS_SHA256,
                               _current_source_rows(review.PARTITION_SPECS))


def test_apply_rejects_conflicts_and_stale_bindings_atomically_on_fixed_object() -> None:
    files = _files()
    rows = review.apply_package_semantic_review_partitions(ROOT, _rows(), files)
    object_id = "vstd-hardware-evidence-records"
    failures = {
        "partial_declaration": lambda item: item["obligations"][
            "ASSET-0.1-identity-and-quantity"
        ]["declaration"].__setitem__("identity", ""),
        "ownership": lambda item: item.__setitem__("surfaces", item["surfaces"][:-1]),
        "operand_conflict": lambda item: item["operands"].__setitem__(
            "subject", ["vstd-package-object"]
        ),
    }
    for name, mutate in failures.items():
        candidate = deepcopy(rows)
        mutate(candidate[object_id])
        before = deepcopy(candidate)
        with pytest.raises(ValueError, match="PACKAGE_SEMANTIC_REVIEW_"):
            review.apply_package_semantic_review_partitions(ROOT, candidate, files)
        assert candidate == before, name

    stale = dict(files)
    stale[review.PARTITION_SPECS[0].owned_paths[0]] = "sha256:" + "0" * 64
    before = deepcopy(rows)
    with pytest.raises(ValueError, match="PACKAGE_SEMANTIC_REVIEW_SOURCE_DIFFERS"):
        review.apply_package_semantic_review_partitions(ROOT, rows, stale)
    assert rows == before


def test_apply_rejects_source_change_during_full_preflight_atomically(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    files = _files()
    rows = _rows()
    before = deepcopy(rows)
    original = review._source_evidence
    changed = False

    def changed_source(root: Path, paths: tuple[str, ...]) -> list[dict[str, str]]:
        nonlocal changed
        evidence = original(root, paths)
        if not changed:
            changed = True
            evidence[0] = {
                "path": evidence[0]["path"],
                "sha256": "sha256:" + "f" * 64,
            }
        return evidence

    monkeypatch.setattr(review, "_source_evidence", changed_source)
    with pytest.raises(ValueError, match="PACKAGE_SEMANTIC_REVIEW_SOURCE_CHANGED"):
        review.apply_package_semantic_review_partitions(ROOT, rows, files)
    assert rows == before


def test_static_guard_rejects_applicability_complement_logic() -> None:
    module_source = Path(review.__file__).read_text(encoding="utf-8")
    assert _violations(module_source) == []

    bad = {
        "ternary_refuted": 'status = "APPLIES" if kind in applicable else "DOES_NOT_APPLY"\n',
        "ternary_unresolved": 'status = "APPLIES" if kind in applicable else "UNRESOLVED"\n',
        "complement_compare": 'status = "DOES_NOT_APPLY" if kind not in applicable else "APPLIES"\n',
        "set_difference": "refuted = set(REVIEW_KINDS) - set(applicable)\n",
        "negated_membership": 'status = "DOES_NOT_APPLY" if not (kind in applicable) else "APPLIES"\n',
        "statement_complement": (
            "if kind in applicable:\n"
            '    status = "APPLIES"\n'
            "else:\n"
            '    status = "DOES_NOT_APPLY"\n'
        ),
    }
    for name, fixture in bad.items():
        assert _violations(fixture), name

    good = (
        'status = "DOES_NOT_APPLY" if (object_id, kind) in REFUTATIONS else "UNRESOLVED"\n'
        "if kind in applicable:\n"
        '    status = "APPLIES"\n'
    )
    assert _violations(good) == []


def test_fixed_review_counts_are_the_exact_inventory() -> None:
    counts = review.review_counts()
    assert counts == EXPECTED_COUNTS
    assert counts["applies"] + counts["refuted"] + counts["unresolved"] == counts["decisions"]


ASSET_OBJECT_ID = "vstd-asset-tier0-execution-verifier"
AGENCY_OBJECT_ID = "vstd-agency-surface-crosswalk-assets"


def _central_spec(object_id: str):
    matches = [
        spec
        for spec in ownership.SEMANTIC_OWNERSHIP_SPECS
        if spec.object_id == object_id
    ]
    assert len(matches) == 1
    return matches[0]


def test_partition_union_is_exact_against_the_central_ownership_catalog() -> None:
    assert (
        review._union_failure(
            review.PARTITION_SPECS,
            review._LOCAL_OWNERSHIP_SPECS,
            ownership.SEMANTIC_OWNERSHIP_SPECS,
        )
        is None
    )
    local_ids = {spec.object_id for spec in review._LOCAL_OWNERSHIP_SPECS}
    from verifier.runtime.package_original_kind_catalog_runtime import RUNTIME_ORIGINAL_KIND_AUDITS
    local_count = len(review._LOCAL_OWNERSHIP_SPECS)
    runtime_ids = {row.object_id for row in RUNTIME_ORIGINAL_KIND_AUDITS}
    first_ids = {"vstd-event", "vstd-space", "vstd-time"}
    second_ids = {"vstd-hypergraph", "vstd-owner", "vstd-training"}
    identity_ids = {"vstd-identity"}
    finite9_ids = set(('vstd-actor', 'vstd-agent', 'vstd-architecture', 'vstd-benchmark', 'vstd-bot', 'vstd-collective', 'vstd-human', 'vstd-receipt', 'vstd-role'))
    environment_ids = {"vstd-environment"}
    graph_ids = {"vstd-package-graph"}
    harness_ids = {"vstd-harness"}
    first_local_ids = runtime_ids | first_ids
    assert len(runtime_ids) == 125 and len(first_local_ids) == 128
    assert review._CURRENT_OWNER_HANDOFF_IDS == first_ids
    assert review._SECOND_OWNER_HANDOFF_IDS == second_ids
    assert review._IDENTITY_OWNER_HANDOFF_IDS == identity_ids
    assert review._FINITE9_OWNER_HANDOFF_IDS == finite9_ids
    assert review._ENVIRONMENT_OWNER_HANDOFF_IDS == environment_ids
    assert review._GRAPH_OWNER_HANDOFF_IDS == graph_ids
    assert review._HARNESS_OWNER_HANDOFF_IDS == harness_ids
    assert review._FIRST_COHORT_LOCAL_OBJECT_IDS == first_local_ids
    assert first_local_ids.isdisjoint(second_ids)
    assert (first_local_ids | second_ids).isdisjoint(identity_ids)
    assert (first_local_ids | second_ids | identity_ids).isdisjoint(finite9_ids)
    assert (first_local_ids | second_ids | identity_ids | finite9_ids).isdisjoint(environment_ids)
    assert (first_local_ids | second_ids | identity_ids | finite9_ids | environment_ids).isdisjoint(graph_ids)
    assert (first_local_ids | second_ids | identity_ids | finite9_ids | environment_ids | graph_ids).isdisjoint(harness_ids)
    assert local_count == 144 == len(local_ids)
    assert local_ids == first_local_ids | second_ids | identity_ids | finite9_ids | environment_ids | graph_ids | harness_ids
    assert local_ids - first_local_ids == second_ids | identity_ids | finite9_ids | environment_ids | graph_ids | harness_ids
    assert len(review.PARTITION_OBJECT_IDS) == 320
    assert len(ownership.SEMANTIC_OWNERSHIP_SPECS) == 464
    from verifier.runtime.package_original_kind_catalog_retained import RETAINED_ORIGINAL_KIND_AUDITS
    assert len(RETAINED_ORIGINAL_KIND_AUDITS) == 27
    assert sum(len(row.questions) for row in RETAINED_ORIGINAL_KIND_AUDITS) == 675
    review._catalog_check()
    assert set(review.PARTITION_OBJECT_IDS).isdisjoint(local_ids)
    assert set(review.PARTITION_OBJECT_IDS) | local_ids == {
        spec.object_id for spec in ownership.SEMANTIC_OWNERSHIP_SPECS
    }


def test_partition_union_rejects_omission_duplication_and_wrong_partition() -> None:
    partition = review.PARTITION_SPECS
    local = review._LOCAL_OWNERSHIP_SPECS
    central = ownership.SEMANTIC_OWNERSHIP_SPECS
    asset = _central_spec(ASSET_OBJECT_ID)
    victim = partition[0]
    second = next(spec for spec in local if spec.object_id == "vstd-hypergraph")
    drifted_second = replace(second, necessity_reason=second.necessity_reason + " drift")
    drifted = replace(victim, necessity_reason=victim.necessity_reason + " drift")
    shared_path = replace(victim, owned_paths=(asset.owned_paths[0],))
    shared_central = tuple(
        shared_path if spec.object_id == victim.object_id else spec
        for spec in central
    )
    cases = {
        "omitted_partition_object": (partition[1:], local, central, "omit or add"),
        "duplicated_partition_object": (
            (*partition, victim),
            local,
            central,
            "duplicated",
        ),
        "asset_also_in_partition": ((*partition, asset), local, central, "duplicated"),
        "asset_omitted_from_both_catalogs": (
            partition,
            tuple(spec for spec in local if spec.object_id != ASSET_OBJECT_ID),
            central,
            "omit or add",
        ),
        "second_owner_omitted": (partition, tuple(spec for spec in local if spec.object_id != second.object_id), central, "omit or add"),
        "second_owner_value_drift": (partition, tuple(drifted_second if spec.object_id == second.object_id else spec for spec in local), central, "differs"),
        "partition_value_drift": ((drifted, *partition[1:]), local, central, "differs"),
        "two_objects_own_one_path": (
            (shared_path, *partition[1:]),
            local,
            shared_central,
            "more than one object",
        ),
    }
    for name, (candidate, candidate_local, candidate_central, keyword) in cases.items():
        failure = review._union_failure(candidate, candidate_local, candidate_central)
        assert failure is not None, name
        assert keyword in failure, name


def test_refutation_coverage_requires_exactly_one_explicit_status_per_object() -> None:
    ids = list(review.PARTITION_OBJECT_IDS)
    refuted = [object_id for object_id, _kinds in review.REFUTED_KINDS_BY_OBJECT]
    pending = list(review.PENDING_REFUTATION_AUDIT_OBJECT_IDS)
    assert review._refutation_coverage_failure(ids, refuted, pending) is None
    assert AGENCY_OBJECT_ID in pending
    cases = {
        "object_neither_refuted_nor_pending": (ids, refuted, pending[:0], "lacks"),
        "object_both_refuted_and_pending": (ids, refuted, [*pending, refuted[0]], "both"),
        "pending_duplicated": (ids, refuted, [*pending, *pending], "duplicate"),
        "refuted_duplicated": (ids, [*refuted, refuted[0]], pending, "duplicate"),
    }
    for name, (object_ids, refuted_ids, pending_ids, keyword) in cases.items():
        failure = review._refutation_coverage_failure(object_ids, refuted_ids, pending_ids)
        assert failure is not None, name
        assert keyword in failure, name


def test_pending_object_without_literal_refutation_stays_unresolved() -> None:
    assert AGENCY_OBJECT_ID not in {
        object_id for object_id, _kinds in review.REFUTED_KINDS_BY_OBJECT
    }
    assert not any(
        (AGENCY_OBJECT_ID, kind) in review._REFUTATIONS for kind in review.REVIEW_KINDS
    )
    applicable = review._REVIEWS[AGENCY_OBJECT_ID].applicable
    assert review.unresolved_inventory()[AGENCY_OBJECT_ID] == tuple(
        kind for kind in review.REVIEW_KINDS if kind not in applicable
    )


def test_asset_execution_verifier_has_one_central_record_and_one_verifier_review() -> None:
    spec = _central_spec(ASSET_OBJECT_ID)
    assert spec.primary_kind == "VERIFIER"
    assert spec.specializations == ("POLICY",)
    assert spec.owned_paths == ("src/verifier/runtime/asset_execution.py",)
    assert ASSET_OBJECT_ID not in review.PARTITION_OBJECT_IDS
    assert verifier_review.VERIFIER_OBJECT_IDS.count(ASSET_OBJECT_ID) == 1
    review_record = verifier_review._REVIEWS[ASSET_OBJECT_ID]
    assert review_record.primary_kind == spec.primary_kind
    assert review_record.applicable == spec.specializations
    assert review_record.owned_paths == spec.owned_paths


@pytest.mark.parametrize("case", (
    "missing_first_owner", "missing_second_owner", "missing_environment_owner", "missing_graph_owner", "extra_foreign_owner",
    "duplicate_reviewed_owner", "same_count_reviewed_substitution",
    "missing_first_local_owner", "missing_second_local_owner", "missing_environment_local_owner", "missing_graph_local_owner", "duplicate_local_owner",
    "same_count_local_substitution", "same_count_partition_local_transfer",
))
def test_catalog_check_rejects_nonexact_finite_owner_and_local_identity_maps(
    case: str, monkeypatch: pytest.MonkeyPatch,
) -> None:
    reviewed = ownership.REVIEWED_RETAINED_OWNER_SPECS
    local = review._LOCAL_OWNERSHIP_SPECS
    partition = review.PARTITION_SPECS
    second = next(spec for spec in local if spec.object_id == "vstd-hypergraph")
    foreign = replace(reviewed[0], object_id="vstd-unreviewed-foreign-owner")
    expected = "reviewed owner handoff identities differ"
    if case == "missing_first_owner":
        monkeypatch.setattr(ownership, "REVIEWED_RETAINED_OWNER_SPECS", tuple(spec for spec in reviewed if spec.object_id != "vstd-event"))
    elif case == "missing_second_owner":
        monkeypatch.setattr(ownership, "REVIEWED_RETAINED_OWNER_SPECS", tuple(spec for spec in reviewed if spec.object_id != "vstd-training"))
    elif case == "missing_environment_owner":
        monkeypatch.setattr(ownership, "REVIEWED_RETAINED_OWNER_SPECS", tuple(spec for spec in reviewed if spec.object_id != "vstd-environment"))
    elif case == "missing_graph_owner":
        monkeypatch.setattr(ownership, "REVIEWED_RETAINED_OWNER_SPECS", tuple(spec for spec in reviewed if spec.object_id != "vstd-package-graph"))
    elif case == "extra_foreign_owner":
        monkeypatch.setattr(ownership, "REVIEWED_RETAINED_OWNER_SPECS", (*reviewed, foreign))
    elif case == "duplicate_reviewed_owner":
        # The identity set is unchanged; duplicate multiplicity must still fail.
        monkeypatch.setattr(ownership, "REVIEWED_RETAINED_OWNER_SPECS", (*reviewed, reviewed[0]))
    elif case == "same_count_reviewed_substitution":
        monkeypatch.setattr(ownership, "REVIEWED_RETAINED_OWNER_SPECS", (foreign, *reviewed[1:]))
    else:
        expected = "local ownership denominator differs from central catalog"
        if case == "missing_first_local_owner":
            victim = next(spec for spec in local if spec.object_id in review._FIRST_COHORT_LOCAL_OBJECT_IDS)
            changed = tuple(spec for spec in local if spec.object_id != victim.object_id)
        elif case == "missing_second_local_owner":
            changed = tuple(spec for spec in local if spec.object_id != second.object_id)
        elif case == "missing_environment_local_owner":
            changed = tuple(spec for spec in local if spec.object_id != "vstd-environment")
        elif case == "missing_graph_local_owner":
            changed = tuple(spec for spec in local if spec.object_id != "vstd-package-graph")
        elif case == "duplicate_local_owner":
            changed = (*local, local[0])
        elif case == "same_count_local_substitution":
            changed = (foreign, *local[1:])
        else:
            assert case == "same_count_partition_local_transfer"
            victim = partition[0]
            changed = tuple(victim if spec.object_id == second.object_id else spec for spec in local)
            moved_partition = tuple(second if spec.object_id == victim.object_id else spec for spec in partition)
            assert len(changed) == 144 and len(moved_partition) == 320
            assert review._union_failure(moved_partition, changed, ownership.SEMANTIC_OWNERSHIP_SPECS) is None
            monkeypatch.setattr(review, "PARTITION_SPECS", moved_partition)
        monkeypatch.setattr(review, "_LOCAL_OWNERSHIP_SPECS", changed)
    with pytest.raises(AssertionError, match=re.escape(expected)):
        review._catalog_check()


FINITE9_IDS = ('vstd-actor', 'vstd-agent', 'vstd-architecture', 'vstd-benchmark', 'vstd-bot', 'vstd-collective', 'vstd-human', 'vstd-receipt', 'vstd-role')


@pytest.mark.parametrize("owner", FINITE9_IDS)
def test_catalog_check_refuses_finite9_owner_omission(owner: str, monkeypatch: pytest.MonkeyPatch) -> None:
    reviewed = ownership.REVIEWED_RETAINED_OWNER_SPECS
    with monkeypatch.context() as context:
        context.setattr(ownership, "REVIEWED_RETAINED_OWNER_SPECS", tuple(spec for spec in reviewed if spec.object_id != owner))
        with pytest.raises(AssertionError, match="reviewed owner handoff identities differ"):
            review._catalog_check()
    with monkeypatch.context() as context:
        context.setattr(review, "_LOCAL_OWNERSHIP_SPECS", tuple(spec for spec in review._LOCAL_OWNERSHIP_SPECS if spec.object_id != owner))
        with pytest.raises(AssertionError, match="local ownership denominator differs"):
            review._catalog_check()


@pytest.mark.parametrize("owner", FINITE9_IDS)
def test_partition_union_refuses_finite9_complete_spec_drift(owner: str) -> None:
    original = next(spec for spec in review._LOCAL_OWNERSHIP_SPECS if spec.object_id == owner)
    changed = replace(original, consequence_boundary=original.consequence_boundary + " Foreign approval.")
    local = tuple(changed if spec.object_id == owner else spec for spec in review._LOCAL_OWNERSHIP_SPECS)
    assert len(local) == len(review._LOCAL_OWNERSHIP_SPECS)
    assert review._union_failure(review.PARTITION_SPECS, local, ownership.SEMANTIC_OWNERSHIP_SPECS) is not None


def test_owner_source_review_corpus_preserves_all_pending_consequence_kinds() -> None:
    object_id = 'vstd-test-owner-source-review-corpus'
    item = review.review_document()[object_id]
    assert item["primary_kind"] == "DATA"
    assert len(item["owned_paths"]) == 4
    assert object_id in review.PENDING_REFUTATION_AUDIT_OBJECT_IDS
    assert object_id not in dict(review.REFUTED_KINDS_BY_OBJECT)
    assert review.unresolved_inventory()[object_id] == review.REVIEW_KINDS
    assert all(cell["status"] == "UNRESOLVED" and cell["evidence_paths"] == []
               for cell in item["classification"].values())
    assert item["declarations"] == {}


LEDGER_WITHDRAWAL_OWNERS = (
    "vstd-test-governance-authority-regressions",
    "vstd-test-artifact-evidence-regressions",
    "vstd-test-runtime-execution-regressions",
)

@pytest.mark.parametrize("object_id", LEDGER_WITHDRAWAL_OWNERS)
def test_test_owner_ledger_unresolved_and_sole_reason_retained(object_id):
    from verifier.runtime import package_semantic_review_partitions as review
    from verifier.runtime.tier_zero_reasoning.integration import select_root_reasons
    root = Path(__file__).resolve().parents[1]
    decision = review.review_document()[object_id]["classification"]["LEDGER"]
    assert decision["status"] == "UNRESOLVED" and decision["evidence_paths"] == []
    assert review._protected_from_refutation(object_id, "LEDGER")
    assert (object_id, "LEDGER") not in review._REFUTATIONS
    selected = select_root_reasons(root)
    assert any(item["object_id"] == object_id and item["object_kind"] == "LEDGER" and item["decision"] == "APPLIES" for item in selected.classification_decisions)
    required = {item["coordinate"] for item in selected.obligation_decisions if item["object_id"] == object_id and item["coordinate"].startswith("LEDGER-") and item["decision"] == "REQUIRED"}
    assert required == {"LEDGER-0.1-authoritative-history", "LEDGER-0.2-accounting-invariants", "LEDGER-0.3-correction-and-recovery", "LEDGER-1.1", "LEDGER-1.2", "LEDGER-2.1", "LEDGER-2.2", "LEDGER-3.1", "LEDGER-3.2"}
    old = {"status":"DOES_NOT_APPLY", "reason":"Prior refutation.", "evidence":[]}
    with pytest.raises(ValueError, match="PACKAGE_SEMANTIC_REVIEW_REFUTATION_UNSUPPORTED"):
        review._preserve_decision(old, "UNRESOLVED", "Open.", [], object_id=object_id, kind="LEDGER")
    with pytest.raises(AssertionError, match="explicit non-refutation source basis cannot be refuted"):
        review._validated_refutations((*review.REFUTATION_BASIS, (object_id, "LEDGER", "Forged.")))

def test_runtime_declaration_fields_bound_inherited_inputs():
    from verifier.runtime import package_semantic_review_partitions as review
    owner = "vstd-test-runtime-execution-regressions"
    declarations = review._declarations(review._SPECS[owner], review._REVIEWS[owner])
    assert "Some child launches inherit process environment" in declarations["MEASUREMENT-0.1-phenomenon-and-method"]["source"]
    assert "process-environment dependencies are inherited" in declarations["POLICY-0.1-rules-and-precedence"]["decision_inputs"]
    assert "Some subprocess calls inherit their environment" in declarations["TRANSACTION-0.1-effects-and-authority"]["preconditions"]

from __future__ import annotations

from dataclasses import asdict
import hashlib
import json
from pathlib import Path

from verifier.runtime.package_semantic_ownership import (
    SEMANTIC_OWNERSHIP_SPECS,
    validate_catalog,
)
from verifier.runtime.package_semantic_ownership_scripts_examples import (
    SCRIPT_EXAMPLE_OWNERSHIP_SPECS,
)
from verifier.runtime.namespace_contracts import namespace_registry


ROOT = Path(__file__).parents[1]
EXECUTION_ROLES = (
    "ACTUATOR",
    "MEASUREMENT",
    "POLICY",
    "PROTOCOL",
    "SENSOR",
    "TRANSACTION",
)
EXPECTED_REVIEWED_SOURCE_DRIFT = {
    "scripts/check_namespace_closure.py": (
        "85726b85a70f107053b69c4f5e4659f527223fe1b2d622e6f515125af1c6e4c9",
        "vstd-public-source-policy-gates",
        "VERIFIER",
        EXECUTION_ROLES,
        (("HARNESS", "APPLIES"),),
    ),
    "scripts/preflight.py": (
        "04631ee735248af418f758f281f165394d5996eec6f1815c3426fd8e9cf5235b",
        "vstd-local-preflight-controller",
        "CONTROLLER",
        EXECUTION_ROLES,
        (("ENV", "APPLIES"), ("HARNESS", "APPLIES"), ("VERIFIER", "APPLIES")),
    ),
    "scripts/release_artifacts.py": (
        "804a8d7b98402678b620ecb3b54159585de561ae5398be18607f55eff489715e",
        "vstd-release-artifact-controller",
        "CONTROLLER",
        EXECUTION_ROLES,
        (("ENV", "APPLIES"), ("HARNESS", "APPLIES"), ("VERIFIER", "APPLIES")),
    ),
    "src/verifier/runtime/package_manifest_migration.py": (
        "364018d1f1c3a52f18dd828a10bd922576af6fc7b018458d80a12416fa865ad5",
        "vstd-package-manifest-migration-controller",
        "CONTROLLER",
        EXECUTION_ROLES,
        (
            ("ENV", "APPLIES"),
            ("RECEIPT", "APPLIES"),
            ("VERIFIER", "APPLIES"),
        ),
    ),
    "src/verifier/runtime/package_manifest_refresh.py": (
        "f81014a371474ec1d7b3f4d348e7ed2540d5f4106539e82e36e1e022f58ffad0",
        "vstd-package-manifest-migration-controller",
        "CONTROLLER",
        EXECUTION_ROLES,
        (
            ("ENV", "APPLIES"),
            ("RECEIPT", "APPLIES"),
            ("VERIFIER", "APPLIES"),
        ),
    ),
}


def _sha256(lines: list[str]) -> str:
    return hashlib.sha256("\n".join(sorted(lines)).encode("utf-8")).hexdigest()


def test_partition_is_an_exact_real_path_partition() -> None:
    validated = validate_catalog(ROOT, SCRIPT_EXAMPLE_OWNERSHIP_SPECS)
    assert validated == tuple(
        sorted(SCRIPT_EXAMPLE_OWNERSHIP_SPECS, key=lambda item: item.object_id)
    )
    assert len(validated) == 55

    paths = [path for item in validated for path in item.owned_paths]
    assert len(paths) == 176
    assert len(paths) == len(set(paths))
    assert sum(path.startswith("scripts/") for path in paths) == 40
    assert sum(path.startswith("examples/") for path in paths) == 133
    assert sum(path.startswith("src/verifier/runtime/") for path in paths) == 3
    assert all(
        path.startswith(("scripts/", "examples/", "src/verifier/runtime/"))
        for path in paths
    )
    assert all((ROOT / path).is_file() for path in paths)


def test_partition_does_not_overlap_another_authoritative_owner() -> None:
    ids = {item.object_id for item in SCRIPT_EXAMPLE_OWNERSHIP_SPECS}
    paths = {
        path for item in SCRIPT_EXAMPLE_OWNERSHIP_SPECS for path in item.owned_paths
    }
    other_ids = {
        item.object_id for item in SEMANTIC_OWNERSHIP_SPECS if item.object_id not in ids
    }
    other_paths = {
        path
        for item in SEMANTIC_OWNERSHIP_SPECS
        if item.object_id not in ids
        for path in item.owned_paths
    }
    assert ids.isdisjoint(other_ids)
    assert paths.isdisjoint(other_paths)


def test_partition_has_reasons_and_no_generic_or_consequential_escape() -> None:
    by_id = {item.object_id: item for item in SCRIPT_EXAMPLE_OWNERSHIP_SPECS}
    for item in SCRIPT_EXAMPLE_OWNERSHIP_SPECS:
        kinds = (item.primary_kind, *item.specializations)
        assert "OBJECT" not in kinds
        assert "BOT" not in kinds
        assert "ROBOT" not in kinds
        assert "FINBOT" not in kinds
        assert "MARKET" not in kinds
        assert item.representation_role.strip()
        assert item.necessity_reason.strip()
        assert item.consequence_boundary.strip()
        assert not item.operands

    registry = namespace_registry()
    assert all(
        registry[kind].extends is not None
        for item in SCRIPT_EXAMPLE_OWNERSHIP_SPECS
        for kind in item.specializations
    )
    ledger_owners = {
        item.object_id
        for item in SCRIPT_EXAMPLE_OWNERSHIP_SPECS
        if "LEDGER" in (item.primary_kind, *item.specializations)
    }
    assert ledger_owners == {
        "vstd-artifact-network-fixture-ledger",
        "vstd-scitt-local-log-specimen",
    }
    assert by_id["vstd-logits-constraint-harness"].primary_kind == "HARNESS"
    assert by_id["vstd-zero-identity-fixture-corpus"].primary_kind == "DATA"
    assert by_id["vstd-zero-identity-policy"].primary_kind == "POLICY"
    assert by_id["vstd-zero-identity-reference-verifier"].primary_kind == "VERIFIER"
    assert by_id["vstd-zero-identity-status-model"].primary_kind == "POLICY"
    assert "trained or predictive MODEL" in by_id[
        "vstd-zero-identity-status-model"
    ].necessity_reason
    assert "no trained MODEL inference" in by_id[
        "vstd-logits-constraint-harness"
    ].consequence_boundary
    migration = by_id["vstd-package-manifest-migration-controller"]
    assert "discrete manifest transitions" in migration.consequence_boundary
    assert "no fungible balances" in migration.consequence_boundary
    assert "LEDGER" not in (migration.primary_kind, *migration.specializations)


def test_partition_pins_evidence_backed_cross_root_roles() -> None:
    decisions = {
        item.object_id: tuple(
            (decision.kind, decision.status) for decision in item.root_role_decisions
        )
        for item in SCRIPT_EXAMPLE_OWNERSHIP_SPECS
        if item.root_role_decisions
    }
    assert decisions == {
        "vstd-artifact-network-fixture-ledger": (("DATA", "APPLIES"), ("RECEIPT", "DOES_NOT_APPLY")),
        "vstd-documentation-site-assembly": (("ENV", "APPLIES"), ("HARNESS", "APPLIES")),
        "vstd-domain-grounding-specimen": (("AGENT", "APPLIES"), ("BENCH", "APPLIES"), ("BOT", "APPLIES"), ("DATA", "APPLIES"), ("ENV", "APPLIES"), ("HARDWARE", "APPLIES"), ("HARNESS", "APPLIES"), ("MODEL", "APPLIES"), ("SIM", "APPLIES"), ("TOKEN", "APPLIES"), ("TRAIN", "APPLIES")),
        "vstd-example-catalog-guide": (("HARNESS", "DOES_NOT_APPLY"),),
        "vstd-example-dataset-gate-verifier": (("DATA", "APPLIES"),),
        "vstd-example-gate-pipeline": (("DATA", "APPLIES"),),
        "vstd-experiment-index-materialization": (("VERIFIER", "APPLIES"),),
        "vstd-first-software-workflow-declarations": (("DATA", "APPLIES"),),
        "vstd-flagship-adversarial-receipts": (("RECEIPT", "DOES_NOT_APPLY"),),
        "vstd-graph-topology-specimen": (("GRAPH", "APPLIES"), ("HYPER", "APPLIES")),
        "vstd-interoperability-composition-harness": (("VERIFIER", "APPLIES"),),
        "vstd-local-preflight-controller": (("ENV", "APPLIES"), ("HARNESS", "APPLIES"), ("VERIFIER", "APPLIES")),
        "vstd-logits-constraint-harness": (("DATA", "APPLIES"), ("MODEL", "DOES_NOT_APPLY"), ("VERIFIER", "APPLIES")),
        "vstd-monograph-build-transaction": (("HARNESS", "APPLIES"),),
        "vstd-package-manifest-migration-controller": (("ENV", "APPLIES"), ("RECEIPT", "APPLIES"), ("VERIFIER", "APPLIES")),
        "vstd-platform-evidence-recording": (("ENV", "APPLIES"), ("RECEIPT", "DOES_NOT_APPLY")),
        "vstd-prdel-self-polish-declarations": (("DATA", "APPLIES"), ("HARNESS", "DOES_NOT_APPLY")),
        "vstd-prdel-source-selection-checks": (("HARNESS", "APPLIES"),),
        "vstd-public-reference-generation": (("ENV", "APPLIES"), ("HARNESS", "APPLIES"), ("VERIFIER", "APPLIES")),
        "vstd-public-source-policy-gates": (("HARNESS", "APPLIES"),),
        "vstd-publication-state-observers": (("VERIFIER", "APPLIES"),),
        "vstd-pull-request-promotion-policy": (("HARNESS", "APPLIES"),),
        "vstd-release-artifact-controller": (("ENV", "APPLIES"), ("HARNESS", "APPLIES"), ("VERIFIER", "APPLIES")),
        "vstd-risc0-proof-environment": (("DATA", "APPLIES"),),
        "vstd-risc0-proof-host-controller": (("HARNESS", "APPLIES"), ("RECEIPT", "APPLIES"), ("VERIFIER", "APPLIES")),
        "vstd-risc0-recorded-proof": (("RECEIPT", "APPLIES"),),
        "vstd-scitt-comparison-catalog-entry": (("RECEIPT", "DOES_NOT_APPLY"),),
        "vstd-scitt-distribution-fetch-controller": (("ENV", "APPLIES"), ("HARNESS", "APPLIES"), ("VERIFIER", "APPLIES")),
        "vstd-scitt-local-log-specimen": (("DATA", "APPLIES"), ("RECEIPT", "APPLIES")),
        "vstd-scitt-native-comparison-plan": (("DATA", "APPLIES"),),
        "vstd-scitt-native-execution-harness": (("ENV", "APPLIES"), ("HARNESS", "APPLIES")),
        "vstd-scitt-native-package-marker": (("HARNESS", "DOES_NOT_APPLY"), ("RECEIPT", "DOES_NOT_APPLY"), ("VERIFIER", "DOES_NOT_APPLY")),
        "vstd-scitt-requirement-consistency-verifier": (("ENV", "APPLIES"),),
        "vstd-scitt-source-freeze-transaction": (("VERIFIER", "APPLIES"),),
        "vstd-selected-validation-guide": (("HARNESS", "DOES_NOT_APPLY"), ("VERIFIER", "DOES_NOT_APPLY")),
        "vstd-stored-component-export": (("HARNESS", "APPLIES"),),
        "vstd-verification-geometry-residual": (("GRAPH", "APPLIES"),),
        "vstd-workflow-verdict-neutrality-specimen": (("DATA", "APPLIES"), ("EVENT", "APPLIES")),
        "vstd-zero-identity-policy": (("IDENTITY", "DOES_NOT_APPLY"), ("RECEIPT", "DOES_NOT_APPLY")),
        "vstd-zero-identity-status-model": (("DATA", "APPLIES"), ("IDENTITY", "DOES_NOT_APPLY"), ("MODEL", "DOES_NOT_APPLY"), ("RECEIPT", "DOES_NOT_APPLY")),
        "vstd-zizk-reference-guide": (("IDENTITY", "DOES_NOT_APPLY"), ("RECEIPT", "DOES_NOT_APPLY")),
    }
    for item in SCRIPT_EXAMPLE_OWNERSHIP_SPECS:
        for decision in item.root_role_decisions:
            assert decision.reason.strip()


def test_reviewed_source_drift_keeps_exact_bytes_owner_and_accumulated_roles() -> None:
    owners_by_path = {
        path: item
        for item in SCRIPT_EXAMPLE_OWNERSHIP_SPECS
        for path in item.owned_paths
    }
    actual = {}
    for path in EXPECTED_REVIEWED_SOURCE_DRIFT:
        owner = owners_by_path[path]
        actual[path] = (
            hashlib.sha256((ROOT / path).read_bytes()).hexdigest(),
            owner.object_id,
            owner.primary_kind,
            owner.specializations,
            tuple(
                (decision.kind, decision.status)
                for decision in owner.root_role_decisions
            ),
        )

    assert actual == EXPECTED_REVIEWED_SOURCE_DRIFT


def test_partition_pins_mapping_semantics_and_current_source_inventory() -> None:
    paths = [
        path for item in SCRIPT_EXAMPLE_OWNERSHIP_SPECS for path in item.owned_paths
    ]
    assert _sha256(paths) == (
        "a3310ea741192bfc66f956fe80002da4faa8d34f5cda7750758a7bc6faa2a7b1"
    )

    mapping = [
        f"{item.object_id}\t{path}"
        for item in SCRIPT_EXAMPLE_OWNERSHIP_SPECS
        for path in item.owned_paths
    ]
    assert _sha256(mapping) == (
        "f296686de29493923cca225ec2384444cb49398556c838ea4f7c7e56358adc8d"
    )

    semantic_bytes = json.dumps(
        [asdict(item) for item in SCRIPT_EXAMPLE_OWNERSHIP_SPECS],
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")
    assert hashlib.sha256(semantic_bytes).hexdigest() == (
        "3a1016172232b8ffdd1c676b32d2972c3c45752372673547c91262f8b370ebea"
    )

    _check_current_inventory(
        CURRENT_INVENTORY_ROWS, CURRENT_OWNER_ROLE_DIGESTS,
        [(item.object_id, path) for item in SCRIPT_EXAMPLE_OWNERSHIP_SPECS for path in item.owned_paths],
        {item.object_id: _role_digest(item) for item in SCRIPT_EXAMPLE_OWNERSHIP_SPECS},
        lambda path: (ROOT / path).read_bytes(),
    )


# Historical source-inventory aggregate: the original row preimage is UNKNOWN.
# This current baseline is prospective; it does not establish historical equivalence.
HISTORICAL_INVENTORY_AGGREGATE_UNKNOWN = "c951e7e759e98d9f88b467f1760e21e2c39a26fc22f447735ac5e112c91ee649"
CURRENT_INVENTORY_ROWS = (
    ('examples/README.md', 'vstd-example-catalog-guide', 4531, '0fd647487fa464090f2a56f34aab502d23f8ac1477546ede7bf3c9dab696f345'),
    ('examples/artifact-network/README.md', 'vstd-artifact-network-fixture-ledger', 3901, '54e590df213c2368bdbc9f1541fb0c58f9e4b584159e828dfd408423ee21b4a7'),
    ('examples/artifact-network/canonical-proposition-transfer-fixture.json', 'vstd-artifact-network-fixture-ledger', 885128, '8efca183520fd2abdbf588621838b2d8efbdf69df7cf89acc367e0f8cad80843'),
    ('examples/artifact-network/canonical-silo-composition-fixture.json', 'vstd-artifact-network-fixture-ledger', 161302, 'a66c915fcf0c98562c7c928496f7e0375ed452c69db643370d905bc3d1578348'),
    ('examples/artifact-network/canonical-wire-fixture.json', 'vstd-artifact-network-fixture-ledger', 71911, 'ad483654d186a39216aa95fdd60fbf3123be73da11848bf632d12bc22bcbb290'),
    ('examples/artifact-network/canonical-wire-negative-corpus.json', 'vstd-artifact-network-fixture-ledger', 244629, '072b25f72c12464ea490b7e2c676aec08b5302e8634ef2c19cb1bbd73f583e37'),
    ('examples/domain_grounding.py', 'vstd-domain-grounding-specimen', 26828, '81aaabdfeab9625a06be20dea91b7468e8496c6661ae726b0feacd123bdc4b4b'),
    ('examples/experimental_workflow/README.md', 'vstd-workflow-verdict-neutrality-specimen', 868, '1f1b10b44bb4e3e16905af33d7f1606351cb6b5c4d5b014a1deddff1be912d4f'),
    ('examples/experimental_workflow/demo.py', 'vstd-workflow-verdict-neutrality-specimen', 1258, '74e03226e44c418201b300b7213d3023ee3c0cd0bd05406adebfbf4bb54e380a'),
    ('examples/experimental_workflow/github_snapshot.json', 'vstd-workflow-verdict-neutrality-specimen', 1150, '385ca2606e628631062e2440e31eaa8e48bc05ab5bef816d7ffbda56c52e68ac'),
    ('examples/first_verifiable_software/apply-policy.json', 'vstd-first-software-workflow-declarations', 768, 'c77631ca7e8244dde9e29d3668d9c2ebca63e0987aeb4eac09312f2060a88b2b'),
    ('examples/first_verifiable_software/check-policy.json', 'vstd-first-software-workflow-declarations', 772, '8f82cb9f842b333912ec89ddc8e7852a3bcadc7a2f896822387f0c7adcb5183a'),
    ('examples/first_verifiable_software/definitions.json', 'vstd-first-software-workflow-declarations', 462, '41c6a9625ee6edd565c10e9021beabb9b8fd347cd86aac0614601325f31b9caa'),
    ('examples/first_verifiable_software/quality-profile.json', 'vstd-first-software-workflow-declarations', 475, 'd6393d6c699fe1855de571f5f44d152692000db52b0ee9fb44fdae3f0853fa6f'),
    ('examples/first_verifiable_software/source/demo.py', 'vstd-first-software-workflow-declarations', 43, '833556db828032d49efc4c58a380411c53465c917da89bf613a607a10cee2ba6'),
    ('examples/flagship_demo/README.md', 'vstd-flagship-adversarial-receipts', 1744, '98141f9ed0d73bf18e0daeece6095d8f79125ab6c9527c6082309c493bf5b15e'),
    ('examples/flagship_demo/specimens/honest-unknown.json', 'vstd-flagship-adversarial-receipts', 4834, 'ff19953a598b9236f738da52063ad49aa7e68678df6ad96b643dce99e6c89868'),
    ('examples/flagship_demo/specimens/index.json', 'vstd-flagship-adversarial-receipts', 2326, '4ac4c44b00fb447ac57780ba81d7e26422b7f3719a86af2f1a55b64d2450eb18'),
    ('examples/flagship_demo/specimens/inflated-tier.json', 'vstd-flagship-adversarial-receipts', 4749, '2e9cd2dc017ba9b4dd12fe6849cac8a17c9c112eed136969e0b6397cad7be93a'),
    ('examples/flagship_demo/specimens/poisoned-ancestor.json', 'vstd-flagship-adversarial-receipts', 16734, 'ba1ba598ad59a3b11819cca7005395d87edf4e227dca3ad34180b94691342de9'),
    ('examples/flagship_demo/specimens/wrong-artifact.json', 'vstd-flagship-adversarial-receipts', 4927, '627d0ad82e4daad8ec3cd7d2e510eb411c427ab242f07039f11c883c1605dcf8'),
    ('examples/gate_pipeline.json', 'vstd-example-gate-pipeline', 1351, '799715ca110ee70febc0ebb673295783db1c634d1b90c1a43b7eee490e789b8f'),
    ('examples/gate_project/check_dataset.py', 'vstd-example-dataset-gate-verifier', 2851, '9fa3f52441f024195f5358e2ae160b33cd2575c07a6b3d51c95475f372d4260c'),
    ('examples/gate_project/contract.json', 'vstd-example-dataset-gate-verifier', 93, '375526d81f3d8b4b894ac64f945ddf04b3b19bd47019082f193ae310d2b38e63'),
    ('examples/gate_project/dataset.json', 'vstd-example-dataset-gate-verifier', 58, '291e85ece3983b6488b75ddd29187c1e115092b97586574d04c80e231ceaed03'),
    ('examples/generic_run/compute.py', 'vstd-generic-run-specimen', 1770, '8cb4ca6a770e1d740a5a02fb10b0637a50d9f0bec2a6cfd20fbe9c8670a50ddb'),
    ('examples/generic_run/input.txt', 'vstd-generic-run-specimen', 225, '8a3cb666ae4a6e363f00dc6ae526a450ee8c913905090b4997e27abc9dac4672'),
    ('examples/generic_run/manifest.json', 'vstd-generic-run-specimen', 3532, '768a455c86ddb99a1a22627c88866c805d309654c83e3ac6b8df46948bfd21ad'),
    ('examples/generic_run/metrics.json', 'vstd-generic-run-specimen', 48, 'a014d42fa79881900213e5b02b89fb0488f3602b95f3a4707502484fb1e98890'),
    ('examples/generic_run/output.json', 'vstd-generic-run-specimen', 741, '1b3ffa13202dc0e9dba29ac04fb416cddadd5bb411d1f1e6c3f975bcfd4efc89'),
    ('examples/geometry_constraints/README.md', 'vstd-geometry-constraint-verifier-specimen', 3883, 'b72151ae8125edb14a5b3c0f01875105af510447028d2ae1c48278b1f716f9d4'),
    ('examples/geometry_constraints/demo.py', 'vstd-geometry-constraint-verifier-specimen', 5140, '9873f44b16731e2af2df456e81e19134b008b2f6165b984f8ff9b9454ef854be'),
    ('examples/graph_topology/README.md', 'vstd-graph-topology-specimen', 2299, '62a4c0d9babd250eb6224a01d10768a0ce4746eb3a2b76b4c6538de8df59e05c'),
    ('examples/graph_topology/demo.py', 'vstd-graph-topology-specimen', 4351, 'fc9657bf22121f55cbfe77a8deaa8416466cba9c203f5dbd4c2a131196091444'),
    ('examples/grounded_certification.py', 'vstd-grounded-certification-specimen', 4227, '497f306772208f58a38970efe3f8b6fcbabb749394905887e1bdbfb7fda933da'),
    ('examples/interoperability_compositions/README.md', 'vstd-interoperability-composition-harness', 2630, '4c8bb4fbc5dad29eb31ac91d179fa6384d4361ac38fb7a240a3df64ae5ca507a'),
    ('examples/interoperability_compositions/refutation_chain.py', 'vstd-interoperability-composition-harness', 12527, '499d121bb269adb015bc3ae460dd92132944fde19286b4b87d8e54fe8c0862f6'),
    ('examples/interoperability_planning/README.md', 'vstd-interoperability-planning-harness', 1844, '5b10511b1f644ff226031a15fdbf5a40a1ec09b6af2f2c9ee37dfb2d86b3bd17'),
    ('examples/interoperability_planning/demo.py', 'vstd-interoperability-planning-harness', 7212, '772d27ca16906183da1928f076187c7f1f5490529c012e9c4d3fa2c89c2c55eb'),
    ('examples/logits_constraint_kernel/README.md', 'vstd-logits-constraint-harness', 1131, '00292c5a7f1f77741d03e4f12b4611a4eeeb61632e13802503e355615440d8df'),
    ('examples/logits_constraint_kernel/demo.py', 'vstd-logits-constraint-harness', 1712, 'bd6c6fd5b505d0ffbfcf97fd025e8e76a0dabe5cb0903171170e30339c9b2650'),
    ('examples/logits_constraint_kernel/trace.json', 'vstd-logits-constraint-harness', 8848, 'dd94be7d867b52dd552e39c5aef58396f11597a89cad51aabd50b6c418796afe'),
    ('examples/mainstay_admission.py', 'vstd-mainstay-admission-specimen', 6764, '730310af23b7a728ea5d3c83377f365f8ccd0a72d600fee231f7e25b3868a21f'),
    ('examples/prdel_self_polish/definitions.json', 'vstd-prdel-self-polish-declarations', 4275, '5886844139dc69366dc167aca33fbb2219816e9781e4da82db8f76a086188b6a'),
    ('examples/prdel_self_polish/format-config.json', 'vstd-prdel-self-polish-declarations', 78, '0ce3338d2a2790d36405d44ba4a32ab6b648925fa18feda4ecd116914652e687'),
    ('examples/prdel_self_polish/lint-config.json', 'vstd-prdel-self-polish-declarations', 114, '0f8950afc49614cdd488998321b86f601e370d119c19fd67a867bab8b893ce5e'),
    ('examples/scitt_interop/README.md', 'vstd-scitt-local-log-specimen', 8751, '7ca011b0c32cd41cd727530c75b4351b1549bdab62658c9762f2741a5c8d5993'),
    ('examples/scitt_interop/artifact.txt', 'vstd-scitt-local-log-specimen', 51, '39c442988b425a1e4cc7c6bb41d4fb35046dea61a5be3cdf39a582b054eae341'),
    ('examples/scitt_interop/demo.py', 'vstd-scitt-local-log-specimen', 28846, '029792973e032cb88d848e409440c6e1daf625038e6e8c6acd51f25226b6d6d9'),
    ('examples/scitt_interop/generated/boundary_demo_result.json', 'vstd-scitt-local-log-specimen', 2349, '03a7108c68a31a99a6b198d4df39774f1a4113a7bb944a552febb6de967635e8'),
    ('examples/scitt_interop/generated/issuer_public.pem', 'vstd-scitt-local-log-specimen', 113, '45b82e3528f834817db06868146f1a565badc739aeeeba864894778a7cd46db7'),
    ('examples/scitt_interop/generated/log_public.pem', 'vstd-scitt-local-log-specimen', 113, 'e3272849658664b4b237ad6028d900584a7719c505af526a3c5a2b6e795f5d79'),
    ('examples/scitt_interop/generated/receipt.cose', 'vstd-scitt-local-log-specimen', 250, '700df05d3c99098f8dbabb0757bf24fbe46073aa3823e1f5612bb373f426cfea'),
    ('examples/scitt_interop/generated/registration_template.json', 'vstd-scitt-local-log-specimen', 7081, '17fd199e17bfcac30865f28b001a7e269f68da1c595dab4a47f3201ae9f667b8'),
    ('examples/scitt_interop/generated/signed_statement.cose', 'vstd-scitt-local-log-specimen', 5105, '3e6f2a928abc6162511d648305a91b7fa242803f4b607c4beb91a0d8ab8391b5'),
    ('examples/scitt_interop/generated/transparent_statement.cose', 'vstd-scitt-local-log-specimen', 5361, 'c75ff44dcc7b9630a05ad5c0040bc4c5dbb89651d47f345a18fdb4ddcb1bca7b'),
    ('examples/scitt_interop/generated/verification_result.json', 'vstd-scitt-local-log-specimen', 4816, '9d5fe58d5ae277fdbff4daa3ca6481c2ef2c0ace33a2ba6740130cab70bf80ea'),
    ('examples/scitt_interop/generated/vstd_receipt.json', 'vstd-scitt-local-log-specimen', 4766, 'a2b1f51b417b518cccbc58e849b1596695c68706f57426e73c826ac05c20b737'),
    ('examples/scitt_interop/generated/vstd_scitt_payload.json', 'vstd-scitt-local-log-specimen', 4772, '35e2e6d2e15c983ba777fb91532bcad6680926905842ebcc3cc8540a7950d821'),
    ('examples/scitt_native_interop/README.md', 'vstd-scitt-native-comparison-plan', 26493, '65946d824eddbbc472d3c02ad509e9be6ffd92acb82e4f137d7d839c97974a2e'),
    ('examples/scitt_native_interop/__init__.py', 'vstd-scitt-native-package-marker', 83, 'a4097ffde98cd408c39e43284bea692ae7deef819e9fe5c09dac60f954a4d2a4'),
    ('examples/scitt_native_interop/catalog_entry.py', 'vstd-scitt-comparison-catalog-entry', 13129, '2ad8a7698ca1b8ae3b02946e884d6ca71af5b89e713d38e05cd01268d0f6a981'),
    ('examples/scitt_native_interop/fetch_distribution.py', 'vstd-scitt-distribution-fetch-controller', 12087, 'abd44ede92fd51afa6a82d360f71b8da7fbae885fcce5dffe1c12458f7981216'),
    ('examples/scitt_native_interop/freeze_reconstruction.py', 'vstd-scitt-source-freeze-transaction', 9105, '548aa2365572b9d81effc447499a71195de302b4af276df1dfa1707be5d15d24'),
    ('examples/scitt_native_interop/native_runner.py', 'vstd-scitt-native-execution-harness', 22774, '4d5d994602107e2d1ad7737c720abf9bfa8a19f65830809a9773bf9f8a2c435b'),
    ('examples/scitt_native_interop/package_comparison.py', 'vstd-scitt-recorded-comparison-verifier', 23661, 'a83c95b58722647f4520177c98e63e82e421ebaa77423677cd045b05009d87dd'),
    ('examples/scitt_native_interop/planning_geometry.json', 'vstd-scitt-native-comparison-plan', 6037, '356e98f536a3c9a5becfac439205d610dead1cde4d1913da0fceb4cba2cf27cd'),
    ('examples/scitt_native_interop/python_requirements.py', 'vstd-scitt-requirement-consistency-verifier', 22128, '7ec7696438c9bad9c9adecf2485e92d194d30c5a81b5012ccf0f23d459599853'),
    ('examples/scitt_native_interop/stage_distribution.py', 'vstd-scitt-distribution-staging', 6999, 'fac9f4de6e132719d2a64ce3718e61280b534c01c78aa6bf4aa204eb42057adf'),
    ('examples/scitt_native_interop/statement_mechanism.py', 'vstd-scitt-native-execution-harness', 12402, 'a3dde2c69af62bfb5581f102a6aac60f9b7a6c6ef76ffbb81d83c16d5c175c33'),
    ('examples/selected_validation/README.md', 'vstd-selected-validation-guide', 9891, '22fcff31caea8de669574d39c37cf98bf78634b6e10ffcf86fa78101847d357d'),
    ('examples/selected_validation/artifact.txt', 'vstd-selected-validation-subjects', 17, '51528c18af66b4150ebb77dd2392a1db2a4d1b55f182e7626ac4830b5ba951a8'),
    ('examples/selected_validation/pantry.txt', 'vstd-selected-validation-subjects', 11, '7fc4fd6f9214ff1a2f0e0f1f83b977dae43db13fc30208d6590236fc51433915'),
    ('examples/stored_components/README.md', 'vstd-stored-component-export', 10417, 'f12f59b12ff8424200de2042ba2398a48ae3389797cdbae504fef9366465436a'),
    ('examples/stored_components/build_reference_package.py', 'vstd-stored-component-export', 13248, '3409fd8b2b386501975084b1c340329aec9b2f7c5a51fdf48542082c65f652b5'),
    ('examples/verification_geometry_residual/README.md', 'vstd-verification-geometry-residual', 2754, 'd976c62b003758f3ac4a30dbed2dc3e977a6f3e09ab704c181002f2a3483bc6a'),
    ('examples/verification_geometry_residual/geometry.json', 'vstd-verification-geometry-residual', 8147, 'ba528e6ca63dc760699ac55a21bf95385540db8d583869b5b13799d8866141b3'),
    ('examples/verifier_admission.py', 'vstd-verifier-bootstrap-admission-specimen', 3855, '37197e3a8dffee4536e78f4ac3b72373edebda7ae53c193e7e34575c629b3bdc'),
    ('examples/zizk_artifact_first/README.md', 'vstd-zizk-reference-guide', 1999, 'e8dbd910b6627ce407cbe3c189d6a2211ea08d5cdea7f0e52f4f554ac59e1a58'),
    ('examples/zizk_artifact_first/risc0/.gitignore', 'vstd-risc0-proof-environment', 61, '63a42021ab4fac2d6a374bedbf5786a4c6e0633c04791dc3f0da66feb2f27df0'),
    ('examples/zizk_artifact_first/risc0/CLAIM_BOUNDARY.md', 'vstd-risc0-proof-boundary', 3265, '677456bc8d01c33b5a73b722e98e6d887f3c5b30880b9e939ae909e8513790a8'),
    ('examples/zizk_artifact_first/risc0/Cargo.lock', 'vstd-risc0-proof-environment', 89841, '22649aec332451586fe23d31a451082e875151f128cc8794593d1be4b0e3821d'),
    ('examples/zizk_artifact_first/risc0/Cargo.toml', 'vstd-risc0-proof-environment', 205, '8586f3d73910b6a4a3f4bb9fc673930fb9ecef3e82982a6d3d69f570342f0aba'),
    ('examples/zizk_artifact_first/risc0/README.md', 'vstd-risc0-proof-boundary', 9273, '717db559638dab8f155d08062472cfc8ef8f8053882da01e733625be87a1abde'),
    ('examples/zizk_artifact_first/risc0/ROUND1_ZERO_KNOWLEDGE_REPORT.md', 'vstd-risc0-proof-boundary', 9901, 'a3b0cdc18e81216cedd3adcaaa65119d20cd755eaa530e2a5d9219d26eda1758'),
    ('examples/zizk_artifact_first/risc0/THREAT_MODEL.md', 'vstd-risc0-proof-boundary', 5932, '2b7facc6abb584dbea6bf8aa87a24aa148e2c7a6e5e3711c2e43fcd77c59445f'),
    ('examples/zizk_artifact_first/risc0/fixtures/README.md', 'vstd-risc0-proof-boundary', 1076, 'b8d3987ae9efbaaf7fb1eaf46b5d63435e5005651ec38317ea5b27977c02fa54'),
    ('examples/zizk_artifact_first/risc0/host/Cargo.toml', 'vstd-risc0-proof-environment', 380, 'f7f2736bf4d019a07a4c06f9270fa6723ab1a68564000de30cc11deb82968949'),
    ('examples/zizk_artifact_first/risc0/host/src/main.rs', 'vstd-risc0-proof-host-controller', 16112, '968b8dc95b87f5ffe39f12a00107f72189b4b34d327eacf83a9aec0fb297141b'),
    ('examples/zizk_artifact_first/risc0/methods/Cargo.toml', 'vstd-risc0-proof-environment', 191, '32752108f0bada9ed263c0f2fba9b4bf0c6883ef9891dc240aa4e1247925ee3e'),
    ('examples/zizk_artifact_first/risc0/methods/build.rs', 'vstd-risc0-proof-program', 48, 'd3d0aa4add6d6294b4cd9199c9b7162187b7383980cda986051fe94497334f75'),
    ('examples/zizk_artifact_first/risc0/methods/guest/Cargo.lock', 'vstd-risc0-proof-environment', 36612, '1c1ef45133eb24090dfc136a479c1e007b0d2a6bab9b9ae0954a25f03dea27e9'),
    ('examples/zizk_artifact_first/risc0/methods/guest/Cargo.toml', 'vstd-risc0-proof-environment', 236, '6991f064c33f0e6a322333eeddad7833078f0b87395749f8b11aee0a7c188b66'),
    ('examples/zizk_artifact_first/risc0/methods/guest/src/main.rs', 'vstd-risc0-proof-program', 2455, 'c341c67016deafa7b744481d34031542f9e3b395ab904f2173d97c10a72be935'),
    ('examples/zizk_artifact_first/risc0/methods/src/lib.rs', 'vstd-risc0-proof-program', 51, '902d56d952004dd42e65c148a4b537710f869054556528b25ed3e67d050bb255'),
    ('examples/zizk_artifact_first/risc0/recorded-proof/public.json', 'vstd-risc0-recorded-proof', 2590, '188098e6ba1ac940475f15e0a4304ff08d678d98a9ed708dbe41dc6dde596b76'),
    ('examples/zizk_artifact_first/risc0/recorded-proof/receipt.msgpack', 'vstd-risc0-recorded-proof', 301835, '04813c4757ba4efbdad9d51d50d7402f3a98f6c23e53b9b58cce8af12ef9caa2'),
    ('examples/zizk_artifact_first/risc0/recorded-proof/self-test-results.json', 'vstd-risc0-recorded-proof', 377, 'e4c1bff21fb6161221276157fa96af6661af8635da35970ba12e462881f2c6fe'),
    ('examples/zizk_artifact_first/risc0/rust-toolchain.toml', 'vstd-risc0-proof-environment', 75, 'fc334ef0a9281c6739a9324d864eee1b603630f2b40e20e24bd8085dddce76f9'),
    ('examples/zizk_artifact_first/risc0/scripts/run_real_proof.sh', 'vstd-risc0-proof-host-controller', 529, 'fdf416d91a40b33982cfaa645f3775a2da1816114f71300825d63a7bd619de90'),
    ('examples/zizk_artifact_first/risc0/scripts/verify_recorded_proof.sh', 'vstd-risc0-proof-host-controller', 988, 'd059e7057cd02bf8e214e6fdd31fe9d80e69447b421d72972eba64ba2ca9df68'),
    ('examples/zizk_artifact_first/risc0/types/Cargo.toml', 'vstd-risc0-proof-environment', 156, '381dc1505a77f455d54a55728613a6425cf3b59fe116df902995d55ed57b3152'),
    ('examples/zizk_artifact_first/risc0/types/src/lib.rs', 'vstd-risc0-proof-program', 2038, '69f9b66c60bee93e85349e07af9a5f6724d372e5da0107a2d4aeae4c8b7991f8'),
    ('examples/zizk_artifact_first/zero_identity/README.md', 'vstd-zero-identity-policy', 3540, '3e8ada0c6964c2f0ae974aae1099a64127137f56b29ee4aa4d238c1ced142313'),
    ('examples/zizk_artifact_first/zero_identity/ROUND1_ZERO_IDENTITY_REPORT.md', 'vstd-zero-identity-policy', 18885, 'fdff8d9ce732c4111baebca8a787dc502f85f2a1463f73fa8c9c3804b7fed64b'),
    ('examples/zizk_artifact_first/zero_identity/SEMANTIC_MODEL.md', 'vstd-zero-identity-policy', 7806, 'd31dd00f4cafcb0275fabf7aaced3fb76fd8ada1a0d0d3e31896c771f574d449'),
    ('examples/zizk_artifact_first/zero_identity/THREAT_MODEL.md', 'vstd-zero-identity-policy', 6459, '13245fa72460029b8078a5e8ff45c42960df564be3830c6220fb8eaaf0483be2'),
    ('examples/zizk_artifact_first/zero_identity/evaluate.py', 'vstd-zero-identity-reference-verifier', 21538, 'b5d6540efdd6bbecca8c814e3ad5d21a66702709b936a8f7bfe2104e9062d95f'),
    ('examples/zizk_artifact_first/zero_identity/fixtures/conflicted_authorship_degree_vs_chain.json', 'vstd-zero-identity-fixture-corpus', 2719, '304fb452e87260fa33fb690d2708876197f71c9f3c69ed70611f2f992ee50b08'),
    ('examples/zizk_artifact_first/zero_identity/fixtures/conflicted_identity_evidence.json', 'vstd-zero-identity-fixture-corpus', 2599, '5d7fe06752389c125d02e311dea3e5a08fa49d2904d83bfc61b0d21aa5235402'),
    ('examples/zizk_artifact_first/zero_identity/fixtures/positive_bounded_authorization.json', 'vstd-zero-identity-fixture-corpus', 2423, 'b2198fd9f7d4b04c9b138038880d014be3171dd01523e0daa1d17d3010623fbc'),
    ('examples/zizk_artifact_first/zero_identity/fixtures/positive_minimized_boundary_narrowed.json', 'vstd-zero-identity-fixture-corpus', 2828, 'ec9b91f0ff09b024efc3188623bea52f4b237c88797ae56a918f30a9f8a08d0a'),
    ('examples/zizk_artifact_first/zero_identity/fixtures/rejected_delegation_widens_scope.json', 'vstd-zero-identity-fixture-corpus', 2727, '911d008bbf88c9dcfd00bcc0cde7106e47292326a3da0bcc4c03e8e5b96242cf'),
    ('examples/zizk_artifact_first/zero_identity/fixtures/rejected_expired_authority.json', 'vstd-zero-identity-fixture-corpus', 2360, '87a38e5d1b97015d4cd8f5822c1569d3e82d077fbeef4fa42f9f3d5e87f8b979'),
    ('examples/zizk_artifact_first/zero_identity/fixtures/rejected_key_compromise.json', 'vstd-zero-identity-fixture-corpus', 2430, '0ceb50e5ea7a3c13a4612a4cc318ae6caaa03c5627cd0c88588e5f970cbb0c76'),
    ('examples/zizk_artifact_first/zero_identity/fixtures/rejected_minimization_erases_key_binding.json', 'vstd-zero-identity-fixture-corpus', 2799, '2db1fd19e5d1e40026af374dcd8c6617989f91b98bc8b865bec61f52e2263310'),
    ('examples/zizk_artifact_first/zero_identity/fixtures/rejected_minimization_widens_boundary.json', 'vstd-zero-identity-fixture-corpus', 2795, 'abe6d1f08cf5966b33c65f48881a665aeee24f91cb4426166336951cccd8dde4'),
    ('examples/zizk_artifact_first/zero_identity/fixtures/rejected_missing_challenge.json', 'vstd-zero-identity-fixture-corpus', 2280, '10b07d421cfcfb5a4b3df565e73b60bd4d362f5d7f7117c4cbc3fa78fd55b343'),
    ('examples/zizk_artifact_first/zero_identity/fixtures/rejected_relay_claims_origination.json', 'vstd-zero-identity-fixture-corpus', 2651, '6f884b6a88d18e7dc40b17a651c9f32afda08fa794d0cbd76d71f941257c35e6'),
    ('examples/zizk_artifact_first/zero_identity/fixtures/rejected_replayed_challenge.json', 'vstd-zero-identity-fixture-corpus', 2392, '54d252a4888cc63da098d01fd2736595d18081fe792c864ad0f88496ac333bf5'),
    ('examples/zizk_artifact_first/zero_identity/fixtures/rejected_revoked_ancestor.json', 'vstd-zero-identity-fixture-corpus', 2712, 'a96df72c95cb8e948146fd47ce437e4c1ec77d9728e8bcd5f8f337e4a6bbf500'),
    ('examples/zizk_artifact_first/zero_identity/fixtures/rejected_revoked_authority.json', 'vstd-zero-identity-fixture-corpus', 2351, '77fdc4458137d4a746981bab520388e89c26a627906f685f25ffdb1a495aa712'),
    ('examples/zizk_artifact_first/zero_identity/fixtures/rejected_unlinkability_erases_trust_root.json', 'vstd-zero-identity-fixture-corpus', 2778, '464fc36801fade936d9ebac73359f4ecbed5a59310919345a142b32ef278729a'),
    ('examples/zizk_artifact_first/zero_identity/fixtures/unknown_absent_authorship.json', 'vstd-zero-identity-fixture-corpus', 2242, 'f3f4c566a5584a6b3c643eb54cb85ff3ee4224b695b00f5f59bcaa64e961f2e4'),
    ('examples/zizk_artifact_first/zero_identity/fixtures/unknown_distinct_pseudonyms.json', 'vstd-zero-identity-fixture-corpus', 2462, '8d6bc8a4a271b2c6397dc2e88445e3654282190612d89b48bbfb7ce2336693d5'),
    ('examples/zizk_artifact_first/zero_identity/fixtures/unknown_missing_authorization.json', 'vstd-zero-identity-fixture-corpus', 2131, '28dbdc525c30702be22fb084d979ce72102dfd379b758fbf87037c0204a65b40'),
    ('examples/zizk_artifact_first/zero_identity/fixtures/unknown_shared_pseudonym_independence.json', 'vstd-zero-identity-fixture-corpus', 2546, '8577d4ea0dd4b9a10fa5357affb0a9c90f2fd98bfa821895858306a02872c1fd'),
    ('examples/zizk_artifact_first/zero_identity/fixtures/unknown_unattested_ancestry_link.json', 'vstd-zero-identity-fixture-corpus', 2660, 'f068b12cb7987a320eaa2a69082c8da33b9eabddfda37825b5387ed0add23182'),
    ('examples/zizk_artifact_first/zero_identity/fixtures/unknown_unattested_rotation.json', 'vstd-zero-identity-fixture-corpus', 2549, '5e2a755ccdff0f8ad49c79b2634eeef757de7a3bcd183ada0b8be917bad18170'),
    ('examples/zizk_artifact_first/zero_identity/fixtures/unknown_uniqueness_absent.json', 'vstd-zero-identity-fixture-corpus', 2362, 'd60d8d837d71293124dc994f87fc40b90ffe648bf5998194d17cc1654674bf28'),
    ('examples/zizk_artifact_first/zero_identity/model/zero_identity_model.json', 'vstd-zero-identity-status-model', 10096, 'fb8c9f85fcfe806276edae668cfe42464279d9e295d9e1865e5e102b47cd93e2'),
    ('examples/zizk_artifact_first/zero_identity/run_validation.py', 'vstd-zero-identity-reference-verifier', 1554, '559ebef6f5f797eb57f93b37ea037018178d314ebbcf258ead9c4231b22832a5'),
    ('examples/zizk_artifact_first/zero_identity/tests/test_zero_identity.py', 'vstd-zero-identity-reference-verifier', 11711, '556c54fd2ad1e8e5850b22b661824830c4b32f6a9879b968d95928b716585e75'),
    ('scripts/build_component_index.py', 'vstd-public-reference-generation', 30145, '568df945b9e997ab9c19a862ba4cbfc03317c39682fa432504c6fe1466e69ac7'),
    ('scripts/build_docs.py', 'vstd-documentation-site-assembly', 29187, '4e0ebe6144a48308dd83d03864b9c207655e3d33aea8bdcff89e201c48a2feab'),
    ('scripts/build_docs_portal.py', 'vstd-documentation-site-assembly', 25215, '3ddf9b19b0abccbf729d1c001b1edb04dd950f2a73947ff497e9c9bd578059bc'),
    ('scripts/build_experiment_index.py', 'vstd-experiment-index-materialization', 4415, 'b78a94d304bdcbf81c44cb7d53052737e53ed689a2134add32aa6bf7a0d81f16'),
    ('scripts/build_monograph.py', 'vstd-monograph-build-transaction', 9017, '8b5fb3570dae1722f2cd642a7dfd9bbd76ec9e5525b6407e406eafd9f15f0f95'),
    ('scripts/build_pages.py', 'vstd-documentation-site-assembly', 9486, '098907aced148452fd6bef9f57ecb5c56ca3b908f84985beb037083c2e89355f'),
    ('scripts/build_platform_component_report.py', 'vstd-platform-evidence-recording', 26124, '80ffe922c158cfbac45e2e67c4aa0248f344242a62b4de37ed075f0111a4cdff'),
    ('scripts/build_reference.py', 'vstd-public-reference-generation', 34452, '433778cf21db74c19351f17cac691be9c6e3873bf302b47d1a1a45fd980eac7b'),
    ('scripts/check_acronyms.py', 'vstd-public-source-policy-gates', 5533, '656fc4afcd518d25a63e2f1c0e560c9d4fb6b3a082e07cad188a7baf83f8536c'),
    ('scripts/check_external_links.py', 'vstd-publication-state-observers', 5864, 'b6effd7a03e4d19ecb159b3a91f1b58097ae44571596e60c78751e2622f8c4c8'),
    ('scripts/check_merge_group_policy.py', 'vstd-pull-request-promotion-policy', 8768, '2649d3ea95e9f77203cb8c94d11f6e9f93173b828879238a2485bded2a4939da'),
    ('scripts/check_namespace_closure.py', 'vstd-public-source-policy-gates', 45541, '85726b85a70f107053b69c4f5e4659f527223fe1b2d622e6f515125af1c6e4c9'),
    ('scripts/check_pages_deployment.py', 'vstd-publication-state-observers', 24474, 'c0636a8864f65d95d835b0077e376926ae244e7c7272eddeb005c099cf68ea87'),
    ('scripts/check_policy_notification.py', 'vstd-pull-request-promotion-policy', 6608, 'b904c5cad1353f3aea953822fa3d99649b3a5a70a7d38235c675bd24d5a52868'),
    ('scripts/check_pr_description.py', 'vstd-pull-request-promotion-policy', 57698, '0038f376751305145b9acd67cb63fbbd06e2c16870709e73b2c14cc40872007b'),
    ('scripts/check_pr_description_changed.py', 'vstd-pull-request-promotion-policy', 16223, '85b11dae82a4744afc95f092b325f6565af84572cf1e35bf17f68bef5a91d198'),
    ('scripts/check_pr_description_revision.py', 'vstd-pull-request-promotion-policy', 13540, 'a1a423dceeb95c1b9f69e8602db73c8d811081c0044b0e59e94a3d88f66c7184'),
    ('scripts/check_pr_policy.py', 'vstd-pull-request-promotion-policy', 39661, 'd6ec9d9ad66639a6b10ffcf7332d72a6f6622ae17cceef1e2b193e5cdf1fa937'),
    ('scripts/check_prdel_v2_selection.py', 'vstd-prdel-source-selection-checks', 14742, '58f2a11755e9ad33b04cb5b7c096e411d65e8f2ef45b6bf524d50a8d8b57ad19'),
    ('scripts/check_prdel_v2_selection_r2.py', 'vstd-prdel-source-selection-checks', 34251, 'ecdf2335ab684780e34ed666c8d92514bfb2bc30b052fcd28bb801b9c8dae123'),
    ('scripts/check_presentation.py', 'vstd-public-source-policy-gates', 32720, '9793d4e474acc9c639c44df3ce42680b630c96acc8caca8aff637cbcac02c85e'),
    ('scripts/check_public_estate_sync.py', 'vstd-publication-state-observers', 21024, '3866ebfab8f1512421872050c689b2d40e27cf9061bb36f233042c6d1ec11383'),
    ('scripts/check_release_boundary.py', 'vstd-release-admission-utilities', 9550, '0325c7ad47db6d65f3811e99ab7d0f11645dbf3e8f59c9a8b75f46eb44f66349'),
    ('scripts/check_release_metadata.py', 'vstd-release-admission-utilities', 4396, '40ec1c8f29e8f4c18bb1f5de0184151b90f59aa9b0f63f7ed2613a46bb99bc2d'),
    ('scripts/check_terminology.py', 'vstd-public-source-policy-gates', 4212, '497077a3c9ca47558941dc1bccaeffa0ce6f89ba99e2f37fbe899cbcef6bd29f'),
    ('scripts/check_time_status.py', 'vstd-public-source-policy-gates', 976, '0799c548af1e4449465b41b27286c318fad1700516ae8c6ce5725e3d64f38698'),
    ('scripts/classify_release_version.py', 'vstd-release-admission-utilities', 1068, '4f403fffc686876a1f5eaadf6dc6979099df4c7b783aa88e54b8b92279cf3d9f'),
    ('scripts/extract_release_notes.py', 'vstd-release-admission-utilities', 2127, '95a6e4d54ad2916d5d46af13b671824b125822c1ec481a579bd05a79338ae5c6'),
    ('scripts/migrate_package_manifest.py', 'vstd-package-manifest-migration-controller', 527, 'aecddd20326ee6207f3907e9073588658dc54848712e43a8c815c1d5aa4f2562'),
    ('scripts/portal/home.html.in', 'vstd-documentation-site-assembly', 4102, '2d7a397b2d39ef53294865255f1e528888ca673fd8f16cc77499b93d138a4560'),
    ('scripts/portal/portal-mark.svg', 'vstd-documentation-site-assembly', 225, '77613adbc774e6b12e963476c7098d7a3820ec131072d7e4b72ba6c8a4a98e43'),
    ('scripts/portal/portal.css', 'vstd-documentation-site-assembly', 18923, '9eef4d6d724458ca50e589e3f1b6214903dac6798bd42daaa357180403935e97'),
    ('scripts/portal/portal.js', 'vstd-documentation-site-assembly', 7129, '005ff90cbebdbb897a0b9fc6fd701bea1702c45417cf767952c542d22445f9c5'),
    ('scripts/portal/release-home.html.in', 'vstd-documentation-site-assembly', 4023, '417752ec55981c8b521c69efcf4d0bb94460c5ef4afc10102e785ceaa299f915'),
    ('scripts/preflight.py', 'vstd-local-preflight-controller', 34585, '04631ee735248af418f758f281f165394d5996eec6f1815c3426fd8e9cf5235b'),
    ('scripts/prepare_platform_release_evidence.py', 'vstd-platform-evidence-recording', 11980, '120d9eef62e2b7b2fd9eb7b3a688c81c6bbc4fd1cac3db31778d286c7fb1b489'),
    ('scripts/pytest_public_evidence.py', 'vstd-platform-evidence-recording', 1441, '9ec72c6e242d3d6117b842868ddc3f2f420a30c5a45818633994074cc8484623'),
    ('scripts/record_ci_coordinate.py', 'vstd-platform-evidence-recording', 3285, '6fb4b1f3f65d699299aaa291c06b86d3afe89872fa7976ec04cffa9713d684bc'),
    ('scripts/release_artifacts.py', 'vstd-release-artifact-controller', 54945, '804a8d7b98402678b620ecb3b54159585de561ae5398be18607f55eff489715e'),
    ('scripts/summarize_test_skips.py', 'vstd-platform-evidence-recording', 3313, '879113348b516d6b51875e292e55f4997e17316b86a95428f0e9d4ff3c0f9a1b'),
    ('src/verifier/runtime/package_git_clean_transport.py', 'vstd-package-manifest-migration-controller', 26106, '0120afa0c1173f01cd71d4d22ccf0b2d92f18852cff265c811ec523a981feb4f'),
    ('src/verifier/runtime/package_manifest_migration.py', 'vstd-package-manifest-migration-controller', 716916, '364018d1f1c3a52f18dd828a10bd922576af6fc7b018458d80a12416fa865ad5'),
    ('src/verifier/runtime/package_manifest_refresh.py', 'vstd-package-manifest-migration-controller', 419415, 'f81014a371474ec1d7b3f4d348e7ed2540d5f4106539e82e36e1e022f58ffad0'),
)
CURRENT_OWNER_ROLE_DIGESTS = {'vstd-artifact-network-fixture-ledger': 'febaadcc45227275971c0c949e9429aaf4111d615637a4bdd26347040f3d9782',
 'vstd-documentation-site-assembly': 'e377903f85edcddca6efa5b0cd6ddfca0e33953e890f803efe0a488ef4b3eca7',
 'vstd-domain-grounding-specimen': '4e65f33bacd7e79d8596042850d78ba9a104d64c056c973fd224d333214de144',
 'vstd-example-catalog-guide': '56021ad8f89b3c2bbf17fb8d89e2c93c80b6e4319233e309049bdff7ee05629b',
 'vstd-example-dataset-gate-verifier': '7a801ced6ca956b3c4ef5a5e9ccd65317e3184885bcbc2c103486f40391d0277',
 'vstd-example-gate-pipeline': '988d2bf4516f01e47246c1a33527ea2931eaf34af78762ceea3cf17ca3b5a244',
 'vstd-experiment-index-materialization': '3b77f23a87bc1f2f9f0633d6fd005b7ba41caa9b485e08e9cebc7225ab3d5263',
 'vstd-first-software-workflow-declarations': '78d30af3d5ef39e8b7b183d402bfc11921e9bf5e98c7ef4e7c2ddb933cdba36a',
 'vstd-flagship-adversarial-receipts': '4224f9c8c84381bf32c67a46e5d508f482f435b82d3cff8102e1535ae45515bd',
 'vstd-generic-run-specimen': '4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945',
 'vstd-geometry-constraint-verifier-specimen': '4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945',
 'vstd-graph-topology-specimen': 'ee7e1184c2a87ee1a930a4d853756ea95cc64ac56afa746149874a6db334d7ba',
 'vstd-grounded-certification-specimen': '4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945',
 'vstd-interoperability-composition-harness': '7424540e3bdfb4ef56f92bee3c7e83e787ec7e2e8e1f901c70b07a5233899256',
 'vstd-interoperability-planning-harness': '4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945',
 'vstd-local-preflight-controller': 'b51dae55a9a0df4b542337b353b055f2f214fb732b7c65de11dfe9b79c33bc90',
 'vstd-logits-constraint-harness': '1b2d1c9bcface288cd292cacb8807c6c07770c7087f44f76d1c03284f38f1498',
 'vstd-mainstay-admission-specimen': '4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945',
 'vstd-monograph-build-transaction': '09ab4e87d29fa03a783c8ed678508383f5b8203cd15ebea01d4e2bd25ab02a99',
 'vstd-package-manifest-migration-controller': '9e71b8b97f3da1f48d190591fabc7fb17b797861d95634a026856e6b451d56db',
 'vstd-platform-evidence-recording': '0d143af31b71e5dbe778e3c508fb24d07f1227e2b6d1ee4596011cc665a24547',
 'vstd-prdel-self-polish-declarations': 'c0b72268b4c8e1b0466f6ddb9485c166ea3ea93441915b0c240245c1e1b2891b',
 'vstd-prdel-source-selection-checks': '0f67aea9d45cb73331ce873c4dcf3fd07fc9cae068c39ab36574bdb297124d06',
 'vstd-public-reference-generation': '1c21a08cd3b61bf138816a4f8913e829168205aec36edfa6502552bdce9f2de7',
 'vstd-public-source-policy-gates': '86cd559fe4cedcef4f43e5043cb510d838097f796d450c0e4f978e4628419345',
 'vstd-publication-state-observers': '0138f1b2b10e51dd88336b376a3c267205f4b8455dabcac0a41d3f64e51cda4d',
 'vstd-pull-request-promotion-policy': 'f88a31a3795793ba9e24463ff8b0fb7392fc4c79766623df7accb4880af4cfd8',
 'vstd-release-admission-utilities': '4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945',
 'vstd-release-artifact-controller': 'b3ef02362b9348703376234c9866e0ef73e305ddfd6e3a89576ef914787fc51f',
 'vstd-risc0-proof-boundary': '4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945',
 'vstd-risc0-proof-environment': 'c52daf39b4d341ba8f0bd6f086727331c4dabf9633040570a34ee885206b8f07',
 'vstd-risc0-proof-host-controller': '1d4cc0f8adb5a9948a2b9a11b92351dcf3d7ab932f9a92e1eef68693fd5f148d',
 'vstd-risc0-proof-program': '4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945',
 'vstd-risc0-recorded-proof': 'ef96ab3f435c9f1e05da4e54ea7bcadfe008f030ed51af73eb2d9721999daa6c',
 'vstd-scitt-comparison-catalog-entry': 'df2ee1278c8f713a8bc5b8e21712830bf538c16aab61acd5c5de85191dc63690',
 'vstd-scitt-distribution-fetch-controller': '9b95f2c5774ef05895d3a9569a09bc73be1266591d3fe619ff4ae7e24cc02389',
 'vstd-scitt-distribution-staging': '4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945',
 'vstd-scitt-local-log-specimen': '3b6d8182d0451a5752549c0bee1fb05eb55795f69cbbb5562e5cdf481ae58e04',
 'vstd-scitt-native-comparison-plan': 'a95ddf98c08862f1e4f6f497de2dca8e839372a80e3a3707684f8bb852345779',
 'vstd-scitt-native-execution-harness': 'f6511472e2d0aa508d5d6919f29f6e411ae2c1a608ca4875d9a969d2064d3359',
 'vstd-scitt-native-package-marker': 'e786407d33e5cfa2efd8dfab5fad007776e18193a32be38b09dc2e016d381b57',
 'vstd-scitt-recorded-comparison-verifier': '4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945',
 'vstd-scitt-requirement-consistency-verifier': '0617d574fbeecb3e556d6bfcb25426201e2f127e321fb736fb85c8aaa9aa619a',
 'vstd-scitt-source-freeze-transaction': 'b41cea368b9aaf56ba1dd60929f6e0fe72003ae6253b8fa2a6c1efd2b65d92d7',
 'vstd-selected-validation-guide': '98e47e6367b3d8cecad8433d8d84a6ff1009f66754e88d2d8a99b5c997846253',
 'vstd-selected-validation-subjects': '4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945',
 'vstd-stored-component-export': '3d84faebf89be1f74308ecd1e13dad99e6a90acbb8164aacddded49bab5e703e',
 'vstd-verification-geometry-residual': 'f49f33e22f8c39789b8ec5fb0caad03ea0c16c0a4e394e827f673806085e7d3d',
 'vstd-verifier-bootstrap-admission-specimen': '4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945',
 'vstd-workflow-verdict-neutrality-specimen': '8302d514cc0c6e0bbe1eea4b0bb3b8af1bad75d3e1267c55fe3603d58b458eab',
 'vstd-zero-identity-fixture-corpus': '4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945',
 'vstd-zero-identity-policy': '980e72574dcb43860c90d4765c9086ed0af13afc3e929f08a285181ca40ca344',
 'vstd-zero-identity-reference-verifier': '4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945',
 'vstd-zero-identity-status-model': '3ba131c0f1f8c4f9f553ef5b4512af8b2da9ca1c9d34f54aad3541d977f39b61',
 'vstd-zizk-reference-guide': '991c886e4f0de0779dbf2f65fd58cc8e226d735a0d6ab70f02d6e3754a509917'}


def _role_digest(item):
    raw = json.dumps([asdict(role) for role in item.root_role_decisions], sort_keys=True,
                     separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return hashlib.sha256(raw).hexdigest()


def _check_current_inventory(expected, expected_roles, actual, actual_roles, read_bytes):
    expected_by_path = {path: (owner, size, digest) for path, owner, size, digest in expected}
    if len(expected_by_path) != len(expected) or len({path for _, path in actual}) != len(actual):
        raise AssertionError("duplicate source path")
    actual_by_path = {path: owner for owner, path in actual}
    if set(actual_by_path) != set(expected_by_path):
        raise AssertionError("source path denominator differs")
    if actual_roles != expected_roles:
        raise AssertionError("owner role decisions differ")
    for path, (owner, size, digest) in expected_by_path.items():
        if actual_by_path[path] != owner:
            raise AssertionError("source owner differs")
        content = read_bytes(path)
        if len(content) != size or hashlib.sha256(content).hexdigest() != digest:
            raise AssertionError("source bytes differ")


def test_current_inventory_falsifiers():
    data = {"a.py": b"abc", "b.py": b"def"}
    expected = tuple((path, "owner-" + path[0], len(value), hashlib.sha256(value).hexdigest())
                     for path, value in data.items())
    roles = {"owner-a": "roles-a", "owner-b": "roles-b"}
    actual = [(owner, path) for path, owner, _, _ in expected]
    _check_current_inventory(expected, roles, actual, roles, data.__getitem__)
    cases = (
        (actual[:-1], roles, data, "source path denominator differs"),
        (actual + [("owner-c", "c.py")], roles, data, "source path denominator differs"),
        (actual + [actual[0]], roles, data, "duplicate source path"),
        ([("owner-b", "a.py"), ("owner-a", "b.py")], roles, data, "source owner differs"),
        (actual, roles, {**data, "a.py": b"abd"}, "source bytes differ"),
        (actual, {**roles, "owner-a": "changed"}, data, "owner role decisions differ"),
    )
    for actual_rows, actual_roles, source_data, expected_failure in cases:
        try:
            _check_current_inventory(expected, roles, actual_rows, actual_roles, source_data.__getitem__)
        except AssertionError as exc:
            assert str(exc) == expected_failure
        else:
            raise AssertionError("inventory falsifier was accepted")


def test_actual_owner_role_mutation_changes_checked_digest():
    from dataclasses import replace

    item = next(item for item in SCRIPT_EXAMPLE_OWNERSHIP_SPECS if item.root_role_decisions)
    old = item.root_role_decisions[0]
    changed = replace(item, root_role_decisions=(replace(old, reason=old.reason + " changed"),) + item.root_role_decisions[1:])
    assert _role_digest(changed) != CURRENT_OWNER_ROLE_DIGESTS[item.object_id]
    actual = [(owner.object_id, path) for owner in SCRIPT_EXAMPLE_OWNERSHIP_SPECS for path in owner.owned_paths]
    roles = {owner.object_id: _role_digest(owner) for owner in SCRIPT_EXAMPLE_OWNERSHIP_SPECS}
    roles[item.object_id] = _role_digest(changed)
    try:
        _check_current_inventory(CURRENT_INVENTORY_ROWS, CURRENT_OWNER_ROLE_DIGESTS, actual, roles, lambda path: (ROOT / path).read_bytes())
    except AssertionError as exc:
        assert str(exc) == "owner role decisions differ"
    else:
        raise AssertionError("altered owner role was accepted")

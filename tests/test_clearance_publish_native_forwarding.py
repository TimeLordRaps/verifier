"""Real forwarding replay; incomplete facet coverage never authorizes issuance.

Git commits below are synthetic test data in new task-owned fixture directories.
No existing repository, remote, user identity, hooks, or signing service is used.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest

from verifier.core.certificate import canonical_bytes
from verifier.core.namespace import NamespaceObject
from verifier.domains.contracts import facet_coverage as facets
from verifier.runtime import clearance_publish, gates, polish_workflow as workflow, public_cli
from verifier.runtime.artifact_snapshot import digest


def fixture_git(root, allowed, *args):
    allowed = allowed.resolve(strict=True)
    root = root.resolve()
    assert root.is_relative_to(allowed) and root != allowed
    assert root == allowed / "synthetic-git-objects"
    git = shutil.which("git")
    assert git
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
        GIT_TERMINAL_PROMPT="0", GIT_AUTHOR_NAME="Synthetic fixture",
        GIT_AUTHOR_EMAIL="fixture" + "@" + "example.invalid", GIT_COMMITTER_NAME="Synthetic fixture",
        GIT_COMMITTER_EMAIL="fixture" + "@" + "example.invalid", GIT_AUTHOR_DATE="2000-01-01T00:00:00Z",
        GIT_COMMITTER_DATE="2000-01-01T00:00:00Z")
    result = subprocess.run([git, "-c", "core.hooksPath=" + os.devnull,
        "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false", "-C", str(root), *args],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True, timeout=10,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    return result.stdout.decode().strip()


def fresh_structural_inputs():
    """Generate one finite certificate directed acyclic graph with current code.

    This is the selected-pass branch of ClaimGarden's current structural
    fixture builder. It supplies no historical receipt or positive issuer.
    """
    from copy import deepcopy
    from verifier.core.namespace import composition_digest
    from verifier.domains.contracts import certificate_dag as dag, object_facets, typed_facets
    from verifier.domains.contracts.current_object_routes import current_object_route_catalog

    routes = {row["objective"]: row for row in current_object_route_catalog()}

    def obligation(claim, objective, dependencies=()):
        row = routes[objective]
        return {"claim_id": claim, "semantic_version": row["semantic_version"], "objective": objective,
            "proposition_digest": row["proposition_digest"], "scope": row["scope"],
            "assumptions": [], "dependencies": list(dependencies)}

    root = NamespaceObject.create("root", "OBJECT", {"synthetic_value": 3})
    objects = [root]
    trust = ["claim-garden:synthetic-current-structural-fixture"]
    generic = object_facets.object_facets_policy(trust_roots=trust)
    request = object_facets.object_facets_request(root, policy=generic)
    files = {"representation.json": object_facets.build_object_facets_certificate(
        request, canonical_bytes(root.to_dict()), policy=generic)}

    def node(claim, path, req, policy):
        return {"node_id": root.object_id + ":" + claim, "object_id": root.object_id, "claim_id": claim,
            "certificate_path": path, "certificate_digest": digest(files[path]), "request": req,
            "checker_policy": policy, "contract_version": "1",
            "artifact_bindings": [{"path": path, "digest": digest(files[path])}],
            "facet_bindings": {"payload_digest": digest(root.payload_bytes),
                "operands_digest": digest(canonical_bytes(root.to_dict()["operands"]))}}

    nodes = [node("representation", "representation.json", request, generic)]
    dependency = {"claim_id": "representation", "operand_role": None,
        "object_kind": "OBJECT", "profile_digest": None}
    typed_policy = typed_facets.typed_facets_policy(trust_roots=trust)
    evidence = canonical_bytes({"schema_version": typed_facets.COLLECTION_VERSION,
        "objects": [item.to_dict() for item in objects]})
    typed_request = typed_facets.typed_facets_request(object_kind=root.kind.value, subject_id=root.object_id,
        object_digest=root.digest, collection_digest=composition_digest(objects),
        evidence_ref=digest(evidence), policy=typed_policy)
    files["declared-facets.json"] = typed_facets.build_typed_facets_certificate(typed_request, evidence, policy=typed_policy)
    nodes.append(node("declared-facets", "declared-facets.json", typed_request, typed_policy))
    profile = {"schema_version": dag.PROFILE, "profile_id": "claim-garden-synthetic-current-structural",
        "profile_version": "2", "object_kind": root.kind.value,
        "obligations": [obligation("representation", "OBJECT-1.1"),
            obligation("declared-facets", typed_facets.coordinate(root.kind.value), [dependency])]}
    bundle = {"schema_version": dag.BUNDLE, "profiles": [profile], "objects": [root.to_dict()],
        "nodes": nodes, "edges": [{"node_id": nodes[1]["node_id"], "prerequisite_id": nodes[0]["node_id"], "operand_role": None}]}
    profile_pin = digest(canonical_bytes(profile))
    dependency_policy = {"schema_version": dag.POLICY, "approved_profiles": [profile_pin],
        "required_objects": [{"object_id": root.object_id, "object_kind": root.kind.value,
            "record_digest": root.digest, "profile_digest": profile_pin}],
        "required_roots": [nodes[1]["node_id"]], "nodes": deepcopy(nodes),
        "artifact_files_digest": dag.artifact_files_digest(files)}
    gate_policy = deepcopy(gates.DEFAULT_POLICY)
    gate_policy["selections"] = [{"gate_id": "current-object:" + object_facets.SEMANTIC_VERSION + ":"
            + ("OBJECT-1.1" if entry["claim_id"] == "representation" else typed_facets.coordinate(root.kind.value)),
        "path": entry["certificate_path"], "request": entry["request"], "policy": entry["checker_policy"],
        "represented_kind": root.kind.value, "contract_version": entry["contract_version"]} for entry in nodes]
    assert set(files) == {"representation.json", "declared-facets.json"}
    assert all(type(raw) is bytes and 0 < len(raw) <= 65536 for raw in files.values())
    assert sum(map(len, files.values())) <= 262144
    selected = tuple(canonical_bytes(value) for value in (bundle, dependency_policy, gate_policy))
    assert all(0 < len(raw) <= 1024 * 1024 for raw in selected)
    return files, *selected


@pytest.fixture(scope="module")
def native_case(request, tmp_path_factory):
    case = tmp_path_factory.mktemp("native-forwarding")
    checkout = Path(__file__).resolve().parents[1]
    for module, relative in ((clearance_publish, "clearance_publish.py"), (gates, "gates.py"),
                             (workflow, "polish_workflow.py"), (public_cli, "public_cli.py")):
        assert Path(module.__file__).resolve() == checkout / "src/verifier/runtime" / relative
    artifact = case / "artifact"
    artifact.mkdir()
    files, bundle, dependency, gate_policy = fresh_structural_inputs()
    assert len(files) == 2
    for name, raw in files.items():
        assert Path(name).name == name
        (artifact / name).write_bytes(raw)
    policy = workflow.canonical({"schema_version": workflow.POLICY_SCHEMA, "input_paths": sorted(files),
        "stages": [{"id": row["id"], "selected": row["id"] in {"bind-inputs", "retain-bundle"},
            "required": row["id"] in {"bind-inputs", "retain-bundle"}, "depends_on": row["depends_on"]}
            for row in workflow.STAGES],
        "bounds": {"max_files": 8, "max_file_bytes": 65536, "max_total_bytes": 262144}})
    git_root, revision = None, None
    if request.param:
        git_root = case / "synthetic-git-objects"
        # Copy only finite synthetic inputs into a newly created fixture, never an existing repository.
        shutil.copytree(artifact, git_root)
        assert not (git_root / ".git").exists()
        fixture_git(git_root, case, "init", "--quiet", "--template=")
        fixture_git(git_root, case, "add", "--", *sorted(files))
        fixture_git(git_root, case, "commit", "--quiet", "--no-verify", "-m", "Finite synthetic replay fixture")
        revision = fixture_git(git_root, case, "rev-parse", "HEAD")
        assert len(revision) == 40
        assert fixture_git(git_root, case, "remote") == ""
        assert fixture_git(git_root, case, "status", "--porcelain") == ""
    prepared = workflow.prepare_workflow(artifact, policy_bytes=policy,
        expected_policy_digest=workflow.digest(policy), git_root=git_root, base=revision, head=revision)
    assert prepared["status"] == "PASS", prepared
    if request.param:
        correspondence = prepared["commit_correspondence"]
        assert correspondence["status"] == "PASS"
        assert correspondence["input_matches_selected_head"] is True
        assert correspondence["prepared_matches_selected_head"] is True
    contract = canonical_bytes({"schema_version": "verifier-gates-workflow-preparation-contract-1",
        "policy_json": policy.decode(), "policy_digest": workflow.digest(policy),
        "definition_json": None, "definition_digest": None, "quality_profile_json": None,
        "quality_profile_digest": None, "requirements_json": None, "requirements_digest": None,
        "base": revision, "head": revision, "definition_path": None})
    report = gates.run_gates(artifact, policy_bytes=gate_policy,
        polish_report_bytes=workflow.canonical(prepared), preparation_contract_bytes=contract,
        expected_preparation_contract_digest=digest(contract), git_root=git_root,
        dependency_bundle_bytes=bundle, dependency_policy_bytes=dependency)
    assert report["status"] == "PASS", report
    assert report["schema_version"] == "verifier-gates-clearance-3"
    assert report["dependency_assessment"]["status"] == "PASS"
    objects = [NamespaceObject.create(row["object_id"], row["kind"], row["payload"], row["operands"])
        for row in json.loads(bundle)["objects"]]
    inventory = canonical_bytes(facets.namespace_facet_inventory(objects))
    specification = canonical_bytes({"schema_version": "verifier-facet-obligation-specification-1",
        "specification_id": "test-explicitly-incomplete", "specification_version": "1",
        "facets": [], "interactions": []})
    facet_policy = canonical_bytes({"schema_version": "verifier-facet-derivation-policy-1",
        "inventory_digest": digest(inventory), "specification_digest": digest(specification),
        "rule_set_digest": digest(canonical_bytes(facets.installed_facet_derivation_rules())),
        "approved_rule_digests": []})
    coverage = facets.assess_facet_completeness(inventory, specification, expected_policy_bytes=facet_policy,
        bundle_bytes=bundle, expected_dependency_policy_bytes=dependency, artifact_files=files)
    assert coverage["status"] == "UNKNOWN", coverage
    selection = dict(expected_policy_bytes=gate_policy, expected_dependency_policy_bytes=dependency,
        expected_preparation_contract_bytes=contract, expected_preparation_contract_digest=digest(contract),
        git_root=git_root, expected_facet_inventory_bytes=inventory,
        expected_facet_specification_bytes=specification, expected_facet_policy_bytes=facet_policy)
    for name, raw in {"clearance": canonical_bytes(report), "contract": contract,
            "policy": gate_policy, "dependency": dependency, "inventory": inventory,
            "specification": specification, "facet-policy": facet_policy,
            "preparation": canonical_bytes(prepared), "facet-coverage": canonical_bytes(coverage)}.items():
        (case / (name + ".json")).write_bytes(raw)
    return dict(case=case, artifact=artifact, files=files, git_root=git_root, revision=revision,
        clearance=canonical_bytes(report), selection=selection, coverage=coverage)


@pytest.mark.parametrize("native_case", [False, True], indirect=True, ids=["uncommitted", "committed"])
def test_producer_reaches_real_unknown_without_issuing(native_case):
    with pytest.raises(clearance_publish.FacetCoverageIncomplete) as stopped:
        clearance_publish.prepare_clearance_publication(native_case["artifact"], native_case["clearance"],
            **native_case["selection"])
    assert stopped.value.assessment == native_case["coverage"]
    assert stopped.value.assessment["status"] == "UNKNOWN"


@pytest.mark.parametrize("native_case", [False, True], indirect=True, ids=["uncommitted", "committed"])
def test_command_replays_then_preserves_unknown_without_output(native_case, tmp_path, capsys):
    case = native_case["case"]
    output = tmp_path / "publication.json"
    args = ["publish", "--clearance", str(case / "clearance.json"),
        "--artifact", str(native_case["artifact"]), "--policy", str(case / "policy.json"),
        "--dependency-policy", str(case / "dependency.json"),
        "--preparation-contract", str(case / "contract.json"),
        "--preparation-contract-digest", native_case["selection"]["expected_preparation_contract_digest"],
        "--facet-inventory", str(case / "inventory.json"),
        "--facet-specification", str(case / "specification.json"),
        "--facet-policy", str(case / "facet-policy.json"),
        "--dry-run", "--output", str(output), "--json"]
    if native_case["git_root"]:
        args.extend(["--git-root", str(native_case["git_root"])])
    assert public_cli.main(args) == 2
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "UNKNOWN" and report["result"] == "REJECTED"
    assert report["reason"] == "FACET_COVERAGE_NOT_ESTABLISHED"
    assert report["facet_coverage"] == native_case["coverage"]
    assert report["publication"] == "NOT_ESTABLISHED" and report["transport_performed"] is False
    assert not output.exists()


@pytest.mark.parametrize("mutation", ["missing-contract", "missing-digest", "wrong-digest", "different-contract"])
@pytest.mark.parametrize("native_case", [False, True], indirect=True, ids=["uncommitted", "committed"])
def test_independent_contract_refuses_before_facet_assessment(native_case, mutation):
    selected = dict(native_case["selection"])
    if mutation == "missing-contract":
        selected["expected_preparation_contract_bytes"] = None
    elif mutation == "missing-digest":
        selected["expected_preparation_contract_digest"] = None
    elif mutation == "wrong-digest":
        selected["expected_preparation_contract_digest"] = "sha256:" + "f" * 64
    else:
        selected["expected_preparation_contract_bytes"] += b" "
        selected["expected_preparation_contract_digest"] = digest(selected["expected_preparation_contract_bytes"])
    with pytest.raises(ValueError) as stopped:
        clearance_publish.prepare_clearance_publication(native_case["artifact"], native_case["clearance"], **selected)
    assert not isinstance(stopped.value, clearance_publish.FacetCoverageIncomplete)


@pytest.mark.parametrize("native_case", [True], indirect=True, ids=["committed"])
def test_committed_object_source_cannot_be_omitted_or_substituted(native_case, tmp_path):
    assert native_case["git_root"] is not None
    for replacement in (None, tmp_path):
        selected = {**native_case["selection"], "git_root": replacement}
        with pytest.raises(ValueError) as stopped:
            clearance_publish.prepare_clearance_publication(native_case["artifact"], native_case["clearance"], **selected)
        assert not isinstance(stopped.value, clearance_publish.FacetCoverageIncomplete)


@pytest.mark.parametrize("native_case", [True], indirect=True, ids=["committed"])
def test_committed_replay_reads_objects_not_mutated_working_files(native_case):
    root = native_case["git_root"]
    assert root is not None
    name = sorted(native_case["files"])[0]
    target = root / name
    original = target.read_bytes()
    try:
        target.write_bytes(b"Working file differs from committed synthetic certificate.\n")
        assert fixture_git(root, native_case["case"], "status", "--porcelain")
        with pytest.raises(clearance_publish.FacetCoverageIncomplete) as stopped:
            clearance_publish.prepare_clearance_publication(native_case["artifact"], native_case["clearance"],
                **native_case["selection"])
        assert stopped.value.assessment == native_case["coverage"]
        assert fixture_git(root, native_case["case"], "rev-parse", "HEAD") == native_case["revision"]
    finally:
        target.write_bytes(original)
    assert fixture_git(root, native_case["case"], "status", "--porcelain") == ""

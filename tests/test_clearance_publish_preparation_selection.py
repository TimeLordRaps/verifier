"""Replay-input forwarding only; these tests establish no positive issuer."""
from pathlib import Path
import json

import pytest

from verifier.runtime import clearance_publish, public_cli


class ReplayReached(RuntimeError):
    pass


@pytest.mark.parametrize("selected", [False, True])
def test_producer_replays_with_external_preparation_selection(monkeypatch, tmp_path, selected):
    contract = b'{"independent":"selected"}' if selected else None
    contract_digest = "sha256:" + "a" * 64 if selected else None
    git_root = tmp_path / "object-source" if selected else None
    carried = b'{"preparation_contract_json":"untrusted carried selection"}'
    seen = []

    def replay(raw, artifact, **selection):
        seen.append((raw, artifact, selection))
        raise ReplayReached

    monkeypatch.setattr(clearance_publish, "validate_clearance", replay)
    keywords = {} if not selected else {
        "expected_preparation_contract_bytes": contract,
        "expected_preparation_contract_digest": contract_digest,
        "git_root": git_root,
    }
    with pytest.raises(ReplayReached):
        clearance_publish.prepare_clearance_publication(tmp_path, carried,
            expected_policy_bytes=b"gate-policy", expected_dependency_policy_bytes=b"dependency-policy", **keywords)
    assert seen == [(carried, tmp_path, {
        "expected_policy_bytes": b"gate-policy", "expected_dependency_policy_bytes": b"dependency-policy",
        "expected_preparation_contract_bytes": contract,
        "expected_preparation_contract_digest": contract_digest,
        "git_root": git_root,
    })]


def test_cli_forwards_separate_selection_and_preserves_unknown(monkeypatch, tmp_path, capsys):
    artifact = tmp_path / "artifact"
    artifact.mkdir()
    clearance, dependency, contract = [tmp_path / name for name in ("clearance.json", "dependency.json", "contract.json")]
    clearance.write_bytes(b"carried-clearance")
    dependency.write_bytes(b"selected-dependency")
    contract.write_bytes(b"selected-contract")
    output = tmp_path / "publication.json"
    git_root = tmp_path / "git-object-source"
    expected_digest = "sha256:" + "b" * 64
    seen = []

    def prepare(path, raw, **selection):
        seen.append((path, raw, selection))
        raise clearance_publish.FacetCoverageIncomplete({"status": "UNKNOWN"})

    monkeypatch.setattr(clearance_publish, "prepare_clearance_publication", prepare)
    code = public_cli.main(["publish", "--clearance", str(clearance), "--artifact", str(artifact),
        "--dependency-policy", str(dependency), "--preparation-contract", str(contract),
        "--preparation-contract-digest", expected_digest, "--git-root", str(git_root),
        "--dry-run", "--output", str(output), "--json"])
    assert code == 2
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "UNKNOWN" and report["publication"] == "NOT_ESTABLISHED"
    assert report["transport_performed"] is False and not output.exists()
    assert len(seen) == 1 and seen[0][:2] == (str(artifact), b"carried-clearance")
    assert seen[0][2]["expected_dependency_policy_bytes"] == b"selected-dependency"
    assert seen[0][2]["expected_preparation_contract_bytes"] == b"selected-contract"
    assert seen[0][2]["expected_preparation_contract_digest"] == expected_digest
    assert seen[0][2]["git_root"] == str(git_root)


@pytest.mark.parametrize("option", ["--preparation-contract", "--preparation-contract-digest", "--git-root"])
def test_preparation_selection_is_not_accepted_by_other_publish_modes(option, capsys):
    with pytest.raises(SystemExit) as stopped:
        public_cli.main(["publish", "receipt.json", option, "external-selection"])
    assert stopped.value.code == 2
    assert "preparation replay selections require --clearance" in capsys.readouterr().err


@pytest.mark.parametrize("shape", ["legacy-namespace", "explicit-none", "selected"])
def test_handler_optional_replay_fields_preserve_namespace_compatibility(monkeypatch, tmp_path, capsys, shape):
    """Handler compatibility only; the sentinel is not native replay evidence."""
    artifact = tmp_path / "artifact"
    artifact.mkdir()
    clearance = tmp_path / "clearance.json"
    dependency = tmp_path / "dependency.json"
    contract = tmp_path / "contract.json"
    clearance.write_bytes(b"carried-clearance")
    dependency.write_bytes(b"selected-dependency")
    contract.write_bytes(b"independent-contract")
    output = tmp_path / "output.json"
    selected_digest = "sha256:" + "a" * 64
    selected_root = tmp_path / "git-objects"
    args = public_cli.build_parser().parse_args(["publish", "--clearance", str(clearance),
        "--artifact", str(artifact), "--dependency-policy", str(dependency),
        "--dry-run", "--output", str(output), "--json"])
    names = ("preparation_contract", "preparation_contract_digest", "git_root")
    if shape == "legacy-namespace":
        # Exactly the pre-extension argument shape, not malformed required data.
        del args.preparation_contract, args.preparation_contract_digest, args.git_root
    elif shape == "selected":
        args.preparation_contract = str(contract)
        args.preparation_contract_digest = selected_digest
        args.git_root = str(selected_root)
    else:
        assert all(getattr(args, name) is None for name in names)
    calls = []

    def replay(path, raw, **selected):
        calls.append((path, raw, selected))
        raise clearance_publish.FacetCoverageIncomplete({"status": "UNKNOWN"})

    monkeypatch.setattr(clearance_publish, "prepare_clearance_publication", replay)
    assert clearance_publish.handle_clearance_publish(args) == 2
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "UNKNOWN" and report["publication"] == "NOT_ESTABLISHED"
    assert report["transport_performed"] is False and not output.exists()
    assert len(calls) == 1 and calls[0][:2] == (str(artifact), b"carried-clearance")
    selected = calls[0][2]
    assert selected["expected_dependency_policy_bytes"] == b"selected-dependency"
    assert selected["expected_preparation_contract_bytes"] == (b"independent-contract" if shape == "selected" else None)
    assert selected["expected_preparation_contract_digest"] == (selected_digest if shape == "selected" else None)
    assert selected["git_root"] == (str(selected_root) if shape == "selected" else None)

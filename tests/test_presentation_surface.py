"""The public first impression is a checked repository surface."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_professional_presentation_surface_has_no_drift() -> None:
    path = ROOT / "scripts/check_presentation.py"
    spec = importlib.util.spec_from_file_location("check_presentation", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.run() == []


def test_public_boundary_catches_private_coordinates_without_naming_them() -> None:
    path = ROOT / "scripts" / "check_presentation.py"
    spec = importlib.util.spec_from_file_location("check_presentation_boundaries", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    drive_path = "E:" + "\\" + "private-workspace" + "\\" + "plan.md"
    private_locator = "evaluator" + "-vault://artifact"
    local_artifact = "private-model" + ".gguf"
    deployment_field = "model" + "_path"
    assert "drive-qualified local path" in module.public_boundary_violations(drive_path)
    assert "synthetic private locator" in module.public_boundary_violations(private_locator)
    assert "local model artifact filename" in module.public_boundary_violations(local_artifact)
    assert "private deployment field" in module.public_boundary_violations(deployment_field)


def test_recorded_provenance_language_does_not_claim_causal_identification() -> None:
    surfaces = {
        "run": (ROOT / "src/verifiable/core/run.py").read_text(encoding="utf-8"),
        "policy": (ROOT / "src/verifiable/data/policy.py").read_text(encoding="utf-8"),
        "graph": (ROOT / "standard/VSTD-Graph-1.md").read_text(encoding="utf-8"),
    }

    forbidden = (
        "transformations causally contributed",
        "causal ancestors",
        "causal lineage",
        "N-ary causal process",
    )
    combined = "\n".join(surfaces.values())
    for phrase in forbidden:
        assert phrase not in combined

    assert "recorded transformations are" in surfaces["run"]
    assert "recorded ancestors" in surfaces["run"]
    assert "recorded lineage" in surfaces["policy"]
    assert "recorded transformation step" in surfaces["graph"]


def test_pages_artifact_serves_every_canonical_schema_id(tmp_path: Path) -> None:
    path = ROOT / "scripts/build_pages.py"
    spec = importlib.util.spec_from_file_location("build_pages", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    output = tmp_path / "site"
    copied = module.build(output)
    assert (output / "index.html").is_file()
    sources = sorted((ROOT / "receipts/schema").glob("*.json"))
    assert [path.name for path in copied] == [path.name for path in sources]
    for source, deployed in zip(sources, copied):
        assert deployed.read_bytes() == source.read_bytes()
        assert json.loads(deployed.read_text(encoding="utf-8"))["$id"].endswith(
            f"/schemas/{deployed.name}"
        )


def test_pages_builder_refuses_to_merge_into_existing_content(tmp_path: Path) -> None:
    path = ROOT / "scripts/build_pages.py"
    spec = importlib.util.spec_from_file_location("build_pages_safety", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    output = tmp_path / "site"
    output.mkdir()
    marker = output / "keep.txt"
    marker.write_text("keep\n", encoding="utf-8")
    try:
        module.build(output)
    except module.PagesBuildError:
        pass
    else:
        raise AssertionError("Pages builder merged into non-empty output")
    assert marker.read_text(encoding="utf-8") == "keep\n"

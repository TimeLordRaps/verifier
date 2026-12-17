"""Terminology: 64-bit Arm instruction-set architecture (ARM64);
application programming interface (API); Concise Binary Object Representation (CBOR);
CBOR Object Signing and Encryption (COSE); continuous integration (CI); Hypertext Markup Language (HTML);
Supply Chain Integrity, Transparency, and Trust (SCITT); uniform resource locator (URL);
Verifier Standard (VSTD).

The public first impression is a checked repository surface."""

from __future__ import annotations

import enum
from html.parser import HTMLParser
import inspect
import json
from pathlib import Path
from urllib.parse import unquote

import pytest
import yaml

from scripts import (
    build_docs,
    build_pages,
    build_reference,
    check_acronyms,
    check_presentation,
    check_terminology,
    extract_release_notes,
)


ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("ending", (b"\n", b"\r\n", b"\r"), ids=("lf", "crlf", "cr"))
def test_reference_drift_check_compares_exact_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ending: bytes,
) -> None:
    module = build_reference
    output = tmp_path / "reference.html"
    output.write_bytes(b"<p>reference</p>" + ending)
    monkeypatch.setattr(module, "OUTPUT", output)
    monkeypatch.setattr(module, "render", lambda: "<p>reference</p>\n")
    assert module.main(["--check"]) == (0 if ending == b"\n" else 1)


def test_reference_writer_retains_platform_neutral_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = build_reference
    output = tmp_path / "reference.html"
    monkeypatch.setattr(module, "ROOT", tmp_path)
    monkeypatch.setattr(module, "OUTPUT", output)
    monkeypatch.setattr(module, "render", lambda: "<p>reference</p>\n")
    assert module.main([]) == 0
    assert output.read_bytes() == b"<p>reference</p>\n"


def test_artifact_first_experiment_distinguishes_implemented_mechanisms_from_horizons() -> None:
    document = (ROOT / "experiments/artifact_first_mechanisms/README.md").read_text(
        encoding="utf-8"
    )
    assert "## Implemented bounded mechanisms" in document
    assert "## Remaining experimental work" in document
    implemented, remaining = document.split("## Remaining experimental work", 1)
    for binding in ("verifier-graph-assurance-1", "recheck_assurance_log", "record_trust"):
        assert binding in implemented
    for horizon in ("domain-independent", "independent", "hidden-witness", "proof backends"):
        assert horizon in remaining
    assert "../../docs/ARCHITECTURE.md" in document
    assert "Only the following unfinished mechanisms" not in document


def test_artifact_awareness_contract_preserves_release_and_inference_boundaries() -> None:
    document = (ROOT / "docs/ARTIFACT_AWARENESS.md").read_text(encoding="utf-8")
    for term in (
        "Artifact awareness", "Awareness relation", "Awareness boundary",
        "Confidentiality of awareness", "Actual awareness", "Permitted awareness",
        "Potentially inferable awareness",
    ):
        assert term in document
    for boundary in (
        "Permission does not establish knowledge",
        "withholding direct access does not establish that something cannot be inferred",
        "No automatic awareness inheritance",
        "does not implement a general inference engine",
        "Continuous awareness tracking",
        "non-inferability",
        "verifier.interoperability.untraversable",
    ):
        assert boundary in document
    for guide in ("docs/ARCHITECTURE.md", "docs/CLAIMS_AND_LIMITS.md", "docs/COMPONENT_PACKAGES.md"):
        assert "ARTIFACT_AWARENESS.md" in (ROOT / guide).read_text(encoding="utf-8")


def test_architecture_separates_bounded_untraversability_from_hidden_witness_proving() -> None:
    document = (ROOT / "docs/ARCHITECTURE.md").read_text(encoding="utf-8")
    assert "implemented bounded composed-graph untraversability analyzer" in document
    assert "does not prove arbitrary hidden-witness predicates" in document


class _BuiltPageLinks(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(attrs)
        for name in ("href", "src"):
            if attributes.get(name):
                self.links.append(attributes[name])


@pytest.mark.timeout(180)
def test_professional_presentation_surface_has_no_drift() -> None:
    module = check_presentation
    assert module.run() == []


def test_changelog_acronym_block_glosses_every_domain_mainstay() -> None:
    """The changelog's acronym block is hand-maintained and no gate could see it.

    ``scripts/check_acronyms.py`` only requires first-use expansion for terms that
    are already registered in ``docs/ACRONYMS.md``, and that glossary registers no
    domain name at all, so a mainstay missing from the block was invisible. Read
    the roster from the catalogue at runtime rather than restating it here, so a
    new domain cannot be added without its gloss.
    """

    from itertools import takewhile

    from verifier.domains.catalog import CHECKS

    lines = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8").splitlines()
    block = " ".join(takewhile(lambda line: not line.startswith("## "), lines))
    missing = sorted(name for name in CHECKS if f"({name})" not in block)
    assert not missing, f"changelog acronym block does not gloss {missing}"


def test_acronym_gate_rejects_missing_and_late_first_use(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = check_acronyms

    docs = tmp_path / "docs"
    docs.mkdir()
    glossary = docs / "ACRONYMS.md"
    glossary.write_text(
        "| Term | Expansion | Note |\n"
        "|---|---|---|\n"
        "| `API` | application programming interface | interface |\n"
        "| `VSTD` | Verifier Standard | standard |\n",
        encoding="utf-8",
    )
    readme = tmp_path / "README.md"
    readme.write_text("# VSTD API\n\nVerifier Standard (VSTD).\n", encoding="utf-8")
    monkeypatch.setattr(module, "ROOT", tmp_path)
    monkeypatch.setattr(module, "GLOSSARY", glossary)

    errors = module.validate_repo()
    assert any("VSTD appears before its expansion" in error for error in errors)
    assert any("API is not expanded" in error for error in errors)

    readme.write_text(
        "# Verifier Standard (VSTD) application programming interface (API)\n",
        encoding="utf-8",
    )
    assert module.validate_repo() == []

    # Pluralized acronym detection:
    readme.write_text(
        "# Verifier Standard (VSTD)\n\nWe provide public APIs.\n",
        encoding="utf-8",
    )
    errors = module.validate_repo()
    assert any("API is not expanded" in error for error in errors)

    # Pluralized definition parsing:
    readme.write_text(
        "# Verifier Standard (VSTD)\n\n"
        "We support application programming interfaces (APIs).\n",
        encoding="utf-8",
    )
    assert module.validate_repo() == []

    # Backticked definition parsing:
    readme.write_text(
        "# Verifier Standard (VSTD)\n\n"
        "We support application programming interface (`API`).\n",
        encoding="utf-8",
    )
    assert module.validate_repo() == []

    # Compound definitions should not falsely require a child acronym.
    c_term = "SUB" + "TERM"
    p_term = "PAR" + "ENT"
    glossary.write_text(
        "| Term | Expansion | Note |\n"
        "|---|---|---|\n"
        f"| `{c_term}` | sub term | child |\n"
        f"| `{p_term}` | parent {c_term} standard | parent |\n"
        "| `VSTD` | Verifier Standard | standard |\n",
        encoding="utf-8",
    )
    readme.write_text(
        "# Verifier Standard (VSTD)\n\n"
        f"We support parent {c_term} standard ({p_term}).\n",
        encoding="utf-8",
    )
    assert module.validate_repo() == []


@pytest.fixture
def registered_payload_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> tuple[Path, Path]:
    monkeypatch.setattr(check_acronyms, "ROOT", tmp_path)
    runtime = tmp_path / "src" / "verifier" / "runtime"
    runtime.mkdir(parents=True)
    return runtime / "self_polish_native_cases.py", runtime / "fixture_recovery_inputs.py"


def test_acronym_gate_ignores_generated_base85_payload_literals(
        registered_payload_paths: tuple[Path, Path]) -> None:
    module = check_acronyms
    generated = registered_payload_paths[0]
    generated.write_text(
        '"""Readable module prose."""\n'
        "_PAYLOAD_B85 = (\n"
        "    b'noise-GB-ID-ML-PS-TS-VM'\n"
        ")\n\n"
        "def retained_code():\n"
        "    return True\n",
        encoding="utf-8",
    )

    readable = module._public_reader_text(generated)

    assert "noise-GB-ID-ML-PS-TS-VM" not in readable
    assert "Readable module prose." in readable
    assert "def retained_code" in readable


def _payload_terms() -> tuple[str, ...]:
    # Assembled from fragments so this test file carries no pattern-visible
    # occurrence of the registered terms it exercises.
    return ("G" + "B", "I" + "R", "N" + "P", "T" + "S")


def _payload_text() -> str:
    return "+" + "+".join(_payload_terms()) + "+"


def test_acronym_gate_ignores_fixture_ledger_inverse_payload(
        registered_payload_paths: tuple[Path, Path]) -> None:
    """The real fixture declaration shape must not flag encoded terms."""
    module = check_acronyms
    generated = registered_payload_paths[1]
    generated.write_text(
        '"""Fixture recovery inputs."""\n'
        "_FIXTURE_LEDGER_INVERSE = (\n"
        f"    b'{_payload_text()}'\n"
        ")\n",
        encoding="utf-8",
    )

    readable = module._public_reader_text(generated)

    for term in _payload_terms():
        assert module._term_pattern(term).search(readable) is None


def test_acronym_gate_masks_payload_at_file_start(registered_payload_paths: tuple[Path, Path]) -> None:
    module = check_acronyms
    generated = registered_payload_paths[0]
    generated.write_text(
        "_PAYLOAD_B85 = (\n"
        f"    b'{_payload_text()}'\n"
        ")\n",
        encoding="utf-8",
    )

    readable = module._public_reader_text(generated)

    for term in _payload_terms():
        assert module._term_pattern(term).search(readable) is None


def test_acronym_gate_does_not_mask_marker_shaped_docstring(
        registered_payload_paths: tuple[Path, Path]) -> None:
    """Docstring text resembling the old text marker is prose, not a payload."""
    module = check_acronyms
    generated = registered_payload_paths[0]
    generated.write_text(
        '"""Example:\n'
        "_PAYLOAD_B85 = (\n"
        f"    b'{_payload_text()}'\n"
        ")\n"
        '"""\n',
        encoding="utf-8",
    )

    readable = module._public_reader_text(generated)

    assert _payload_text() in readable


def test_acronym_gate_does_not_mask_malformed_or_nonliteral_payload(
        registered_payload_paths: tuple[Path, Path]) -> None:
    module = check_acronyms
    malformed, nonliteral = registered_payload_paths
    malformed.write_text(
        "_PAYLOAD_B85 = (\n"
        f"    b'{_payload_text()}'\n",
        encoding="utf-8",
    )
    nonliteral.write_text(
        f"_PAYLOAD_B85 = build_payload('{_payload_text()}')\n",
        encoding="utf-8",
    )

    assert _payload_text() in module._public_reader_text(malformed)
    assert _payload_text() in module._public_reader_text(nonliteral)


def test_acronym_gate_flags_prose_around_payload_with_original_lines(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        registered_payload_paths: tuple[Path, Path],
) -> None:
    """Terms in real prose beside a payload stay flagged at their true lines."""
    module = check_acronyms
    first_term = _payload_terms()[0]
    docs = tmp_path / "docs"
    docs.mkdir()
    glossary = docs / "ACRONYMS.md"
    glossary.write_text(
        "| Term | Expansion | Note |\n"
        "|---|---|---|\n"
        f"| `{first_term}` | gigabyte | storage |\n"
        "| `VSTD` | Verifier Standard | standard |\n",
        encoding="utf-8",
    )
    payload_file = registered_payload_paths[1]
    payload_file.write_text(
        '"""Verifier Standard (VSTD) module."""\n'
        f"# {first_term} mentioned before the payload.\n"
        "_FIXTURE_LEDGER_INVERSE = (\n"
        f"    b'{_payload_text()}'\n"
        ")\n"
        f"# {first_term} mentioned after the payload.\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(module, "GLOSSARY", glossary)

    errors = module.validate_repo()

    assert any(f"{first_term} is not expanded" in error for error in errors)
    for term in _payload_terms()[1:]:
        assert not any(f"{term} is not expanded" in error for error in errors)

    # A late expansion reports the first prose use at its original line,
    # unaffected by the masked payload lines above it.
    payload_file.write_text(
        '"""Verifier Standard (VSTD) module."""\n'
        f"# {first_term} mentioned before the payload.\n"
        "_FIXTURE_LEDGER_INVERSE = (\n"
        f"    b'{_payload_text()}'\n"
        ")\n"
        f"# gigabyte ({first_term}) expanded here.\n",
        encoding="utf-8",
    )
    errors = module.validate_repo()
    assert any(f"fixture_recovery_inputs.py:2: {first_term} appears before its expansion" in error for error in errors)


def test_acronym_gate_keeps_comment_between_payload_literals(
        registered_payload_paths: tuple[Path, Path]) -> None:
    """A comment between concatenated literals is prose, not payload."""
    module = check_acronyms
    first_term = _payload_terms()[0]
    generated = registered_payload_paths[0]
    generated.write_text(
        "_PAYLOAD_B85 = (\n"
        f"    b'{_payload_text()}'  # {first_term} noted between literals\n"
        f"    b'{_payload_text()}'\n"
        ")\n",
        encoding="utf-8",
    )

    readable = module._public_reader_text(generated)

    assert f"# {first_term} noted between literals" in readable
    assert _payload_text() not in readable


def test_acronym_gate_does_not_mask_unrelated_b85_name(
    registered_payload_paths: tuple[Path, Path],
) -> None:
    """Only known generated declarations are masked, not any ``*_B85`` name."""
    module = check_acronyms
    generated = registered_payload_paths[0]
    generated.write_text(
        "_UNRELATED_B85 = (\n"
        f"    b'{_payload_text()}'\n"
        ")\n",
        encoding="utf-8",
    )

    readable = module._public_reader_text(generated)

    assert _payload_text() in readable


def test_acronym_gate_reports_first_use_after_payload_at_original_line(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        registered_payload_paths: tuple[Path, Path],
) -> None:
    """A first use after a masked payload reports its true line number."""
    module = check_acronyms
    first_term = _payload_terms()[0]
    docs = tmp_path / "docs"
    docs.mkdir()
    glossary = docs / "ACRONYMS.md"
    glossary.write_text(
        "| Term | Expansion | Note |\n"
        "|---|---|---|\n"
        f"| `{first_term}` | gigabyte | storage |\n"
        "| `VSTD` | Verifier Standard | standard |\n",
        encoding="utf-8",
    )
    payload_file = registered_payload_paths[1]
    payload_file.write_text(
        '"""Verifier Standard (VSTD) module."""\n'
        "_FIXTURE_LEDGER_INVERSE = (\n"
        f"    b'{_payload_text()}'\n"
        ")\n"
        f"# {first_term} first used here.\n"
        f"# gigabyte ({first_term}) expanded here.\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(module, "GLOSSARY", glossary)

    errors = module.validate_repo()

    assert any(f"fixture_recovery_inputs.py:5: {first_term} appears before its expansion" in error for error in errors)


def test_acronym_gate_keeps_registered_name_at_wrong_path(
    registered_payload_paths: tuple[Path, Path],
) -> None:
    known, wrong = registered_payload_paths
    text = f"_PAYLOAD_B85 = b'{_payload_text()}'\n"
    known.write_text(text, encoding="utf-8")
    assert _payload_text() not in check_acronyms._public_reader_text(known)
    for path in (wrong, known.with_name("unrelated.py")):
        path.write_text(text, encoding="utf-8")
        assert check_acronyms._public_reader_text(path) == text


def test_acronym_gate_keeps_columns_after_non_ascii_prefix(
    registered_payload_paths: tuple[Path, Path],
) -> None:
    known = registered_payload_paths[0]
    before = 'label = "é"; _PAYLOAD_B85 = '
    literal = f"b'{_payload_text()}'"
    after = f'; note = "{_payload_terms()[0]}"\n'
    known.write_text(before + literal + after, encoding="utf-8")
    assert check_acronyms._public_reader_text(known) == before + " " * len(literal) + after


def test_terminology_gate_rejects_interchangeable_structural_terms() -> None:
    module = check_terminology

    ambiguous = "Graph level 3 depends on lower-layer conformance."
    labels = [label for label, _line in module.terminology_violations(ambiguous)]
    assert "Graph profile called a level" in labels
    assert "profile dependency called lower-layer" in labels
    assert module.terminology_violations(
        "Candidate Graph profile 3 depends on prerequisite-profile conformance."
    ) == []


def test_public_boundary_catches_private_coordinates_without_naming_them() -> None:
    module = check_presentation

    drive_path = "E:" + "\\" + "private-workspace" + "\\" + "plan.md"
    private_locator = "evaluator" + "-vault://artifact"
    local_artifact = "private-model" + ".gguf"
    deployment_field = "model" + "_path"
    assert "drive-qualified local path" in module.public_boundary_violations(drive_path)
    assert "synthetic private locator" in module.public_boundary_violations(private_locator)
    assert "local model artifact filename" in module.public_boundary_violations(local_artifact)
    assert "private deployment field" in module.public_boundary_violations(deployment_field)


def test_absent_model_suffix_never_enters_the_greedy_filename_search(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = check_presentation

    class UnexpectedSearch:
        def search(self, text: str) -> None:
            pytest.fail("absent suffix entered the greedy filename search")

    monkeypatch.setattr(
        module, "PUBLIC_BOUNDARY_PATTERNS",
        (("local model artifact filename", UnexpectedSearch()),),
    )
    text = "a-" * 100_000
    assert module.public_boundary_violations(text) == []
    sample = tmp_path / "sample.json"
    sample.write_text(text, encoding="utf-8")
    monkeypatch.setattr(module, "ROOT", tmp_path)
    monkeypatch.setattr(module, "_public_files", lambda: [sample])
    errors: list[str] = []
    module.check_public_paths(errors)
    assert errors == []


def test_boundary_prefilter_preserves_original_matches_and_offsets() -> None:
    module = check_presentation
    suffix = "." + "gguf"
    prefixes = ("", "model", "-model", "é", "λ", "_", ".", "/", "\\", "line\nmodel", "a-" * 32)
    endings = ("", suffix, suffix.upper(), suffix + ".next", suffix + "x", suffix + "é", suffix + "_", suffix + "\u0301", suffix + "\n")
    texts = [prefix + ending for prefix in prefixes for ending in endings]
    texts.extend((
        "first line\nmodel" + suffix.upper(),
        "a-" * 32 + suffix + " and second" + suffix,
        "account" + "@" + "example.invalid",
        "model" + "_path",
        "E:" + "\\" + "synthetic" + "\\" + "record.json",
    ))
    for text in texts:
        expected_labels = []
        for label, pattern in module.PUBLIC_BOUNDARY_PATTERNS:
            original = pattern.search(text)
            actual = module._public_boundary_match(label, pattern, text)
            assert (actual.span() if actual else None) == (original.span() if original else None)
            if original:
                expected_labels.append(label)
        assert module.public_boundary_violations(text) == expected_labels


def test_prefilter_preserves_file_line_reporting_and_fixture_inclusion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = check_presentation
    public_files = set(module._public_files())
    assert ROOT / "tests/fixtures/formation-interoperability-corpus.json" in public_files
    assert ROOT / "tests/fixtures/formation-receipt-corpus.json" in public_files
    sample = tmp_path / "sample.txt"
    sample.write_text("ordinary first line\nmodel" + "." + "GGUF\n", encoding="utf-8")
    monkeypatch.setattr(module, "ROOT", tmp_path)
    monkeypatch.setattr(module, "_public_files", lambda: [sample])
    errors: list[str] = []
    module.check_public_paths(errors)
    assert errors == ["local model artifact filename leaked into sample.txt:2"]


def test_maturity_table_requires_each_major_surface_and_explicit_conformance() -> None:
    module = check_presentation

    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert module.maturity_table_violations(readme) == []
    assert "## The 90-second mental model" in readme
    assert "Exact surface-by-surface matrix for reviewers and integrators" in readme
    assert readme.index("## The 90-second mental model") < readme.index(
        "## Current maturity"
    )

    combined = readme.replace("| GRAPH-3 |", "| GRAPH-2 |", 1)
    errors = module.maturity_table_violations(combined)
    assert any("GRAPH-2" in error and "observed 2" in error for error in errors)
    assert any("GRAPH-3" in error and "observed 0" in error for error in errors)


def test_artifact_state_vocabulary_is_process_bound_and_unambiguous() -> None:
    ladder = (ROOT / "src/verifier/standard" / "LADDER.md").read_text(encoding="utf-8")
    humans = (ROOT / "HUMANS.md").read_text(encoding="utf-8")
    agents = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
    architecture = (ROOT / "docs" / "ARCHITECTURE.md").read_text(encoding="utf-8")

    for text in (ladder, humans, agents, architecture):
        assert "TRUST" in text
        assert "ROT" in text
        assert "RUST" in text
    assert "whether an actor is good, bad" in ladder
    assert "zero unevidenced knowledge is presumed" in ladder
    assert "bearer- and artifact-bound, never prover-identity-bound" in ladder
    assert "inverse-TRUST diagnostic mechanic" in ladder
    assert "historical receipt" in ladder
    assert "actor ratings" in architecture


def test_standard_orients_readers_before_formal_terminology() -> None:
    ladder = (ROOT / "src/verifier/standard" / "LADDER.md").read_text(encoding="utf-8")
    orientation = ladder.index("### Read this first:")
    terminology = ladder.index("### Terminology contract")
    assert orientation < terminology
    assert "A field, document, or actor merely saying" in ladder
    assert "Its **object profile depth is 1**" in ladder
    assert "The cumulative checklist cannot skip the missing" in ladder
    assert "not a new verdict, evidence-strength rating" in ladder


def test_object_receipts_use_full_ladder_identifiers() -> None:
    vstd1 = json.loads(
        (ROOT / "receipts" / "schema" / "vstd1_receipt.json").read_text(encoding="utf-8")
    )
    generic = json.loads(
        (ROOT / "receipts" / "schema" / "vstd1_generic_run_receipt.json").read_text(
            encoding="utf-8"
        )
    )
    vstd2 = json.loads(
        (ROOT / "receipts" / "schema" / "vstd2_receipt.json").read_text(encoding="utf-8")
    )

    assert vstd1["properties"]["schema_version"]["enum"] == ["VSTD-1"]
    assert vstd1["properties"]["receipt_kind"]["const"] == "claim_mechanics"
    assert generic["properties"]["schema_version"]["const"] == "VSTD-1"
    assert generic["properties"]["receipt_kind"]["const"] == "generic_computational_run"
    assert vstd2["properties"]["schema_version"]["const"] == "VSTD-2"


def test_long_lived_docs_reject_transient_time_state() -> None:
    module = check_presentation

    assert module.transient_time_status_violations("TIME.md is CLEAR today")
    assert module.transient_time_status_violations("TIME == OPEN")
    assert module.transient_time_status_violations(
        "TIME.md is a contradiction annunciator"
    ) == []


def test_lineage_claim_gate_rejects_causal_upgrades_without_blocking_boundaries() -> None:
    module = check_presentation

    causal_lineage = "causal" + " lineage"
    causal_ancestors = "causal" + " ancestors"
    causal_process = "causal" + " process"
    causal_contribution = "causally" + " contributed"
    for phrase in (
        causal_lineage,
        causal_ancestors,
        causal_process,
        causal_contribution,
    ):
        assert module.lineage_causality_violations(phrase)

    assert module.lineage_causality_violations("recorded lineage") == []
    assert module.lineage_causality_violations(
        "The recorded edge does not establish causal influence."
    ) == []


def test_pages_artifact_serves_every_canonical_schema_id(tmp_path: Path) -> None:
    module = build_pages

    output = tmp_path / "site"
    copied = module.build(output, source_ref="test-commit")
    assert (output / "index.html").is_file()
    assert (output / "guides.html").is_file()
    assert (output / "reference.html").is_file()
    assert (output / "docs/QUICKSTART.html").is_file()
    assert (output / "standard/index.html").is_file()
    assert (output / "standard/ARTIFACT_CONTROL.html").is_file()
    assert (output / "experiments/index.html").is_file()
    assert (output / "project/ROADMAP.html").is_file()
    assert (output / "assets/orientation-previews.js").is_file()
    coordinate = json.loads(
        (output / "documentation-coordinate.json").read_text(encoding="utf-8")
    )
    assert coordinate == {
        "canonical_base_url": "https://timelordraps.github.io/verifier/",
        "documentation_version": "2.0.0",
        "normative_source": "standard/",
        "release_state": "UNRELEASED_CANDIDATE",
        "schema_version": 1,
        "source_ref": "test-commit",
    }
    for page in (output / "index.html", output / "guides.html"):
        text = page.read_text(encoding="utf-8")
        assert "v2.0.0 candidate source" in text
        assert "1.5.0" in text
        assert text.index("v2.0.0 candidate source") < text.index("1.5.0")
        assert "not a published package" in text or "not yet published as a" in text
    sources = sorted(
        (
            *ROOT.joinpath("receipts/schema").glob("*.json"),
            *ROOT.joinpath("src/verifier/schemas").glob("*.json"),
        ),
        key=lambda path: path.name,
    )
    assert [path.name for path in copied] == [path.name for path in sources]
    for source, deployed in zip(sources, copied):
        assert deployed.read_bytes() == source.read_bytes()
        assert json.loads(deployed.read_text(encoding="utf-8"))["$id"].endswith(
            f"/schemas/{deployed.name}"
        )


def test_every_declared_document_is_rendered_with_source_aware_navigation(
    tmp_path: Path,
) -> None:
    module = build_docs

    output = tmp_path / "site"
    output.mkdir()
    written = module.build(output, source_ref="test-commit")
    declared = module.documents()
    assert len(written) == len(declared)
    for document in declared:
        target = output / Path(document.route.as_posix())
        assert target.is_file(), f"documentation omits {document.source.relative_to(ROOT)}"
    for target in written:
        assert "\x00" not in target.read_text(encoding="utf-8")

    ladder = (output / "standard/index.html").read_text(encoding="utf-8")
    assert 'class="doc-sidebar"' in ladder
    assert "On this page" in ladder
    assert '>Standard</a>' in ladder
    assert '>Specifications</a>' not in ladder
    assert 'href="VSTD-1.html"' in ladder
    assert 'href="../docs/CONCEPTS_AND_PRECEDENTS.html"' in ladder
    assert (
        '<a href="../docs/CONCEPTS_AND_PRECEDENTS.html"><code>Concept guide and '
        'intellectual precedents</code></a>' in ladder
    )
    releasing = (output / "project/RELEASING.html").read_text(encoding="utf-8")
    assert '<ol start="4"><li>Run ' in releasing
    assert '<li>Confirm <code>python scripts/check_time_status.py</code> passes' in releasing
    assert '<ol start="8"><li>Push the tag ' in releasing
    assert '<ol start="10"><li>Let Zenodo ' in releasing
    assert (
        '<a href="../docs/CONCEPTS_AND_PRECEDENTS.html"><code>concept guide</code></a>'
        in ladder
    )
    assert (
        "github.com/TimeLordRaps/verifier/blob/main/docs/CONCEPTS_AND_PRECEDENTS.md"
        not in ladder
    )
    assert "/blob/test-commit/src/verifier/standard/LADDER.md" in ladder
    assert "without changing its status" in ladder
    assert "Evidence for one closure coordinate never supplies evidence for another." in ladder
    assert "An <code>UNKNOWN</code> is never a pass" in ladder
    assert 'data-orientation-preview="repository"' in ladder
    assert 'data-orientation-concept="Defense in depth"' in ladder
    assert 'src="../assets/orientation-previews.js" defer' in ladder

    readme = (output / "project/README.html").read_text(encoding="utf-8")
    assert 'href="../docs/QUICKSTART.html"' in readme
    assert 'href="../standard/index.html"' in readme

    concepts = (output / "docs/CONCEPTS_AND_PRECEDENTS.html").read_text(
        encoding="utf-8"
    )
    assert 'class="orientation-link"' in concepts
    assert 'data-orientation-preview="repository"' in concepts
    assert 'data-orientation-concept="Assurance"' in concepts
    assert (
        'data-orientation-definition="VSTD reports evidence-bounded results, '
        'not universal confidence or institutional accreditation."' in concepts
    )
    assert (
        'data-orientation-boundary="Wikipedia orientation; not a VSTD authority"'
        in concepts
    )
    assert 'rel="noreferrer"' in concepts
    assert 'src="../assets/orientation-previews.js" defer' in concepts
    assert 'href="../reference.html#api-compute_canonical_digest"' in concepts
    assert 'href="../reference.html#api-ReproducibilityLevel"' in concepts
    assert 'href="../reference.html#api-DecisionCertificate"' in concepts

    quickstart = (output / "docs/QUICKSTART.html").read_text(encoding="utf-8")
    assert "orientation-previews.js" not in quickstart


def test_orientation_previews_are_bounded_and_fail_to_ordinary_links() -> None:
    source = (ROOT / "docs/CONCEPTS_AND_PRECEDENTS.md").read_text(encoding="utf-8")
    script = (ROOT / "docs/assets/orientation-previews.js").read_text(encoding="utf-8")

    assert "short definition is versioned in" in source
    assert "popup performs no" in source
    assert "data-orientation-preview=\"repository\"" in script
    assert "dataset.orientationDefinition" in script
    assert "Repository definition · versioned with VSTD" in script
    assert "optional external background" in script
    assert "fetch(" not in script
    assert "w/api.php" not in script
    assert ".textContent = text" in script


def test_generated_api_reference_has_documented_supported_exports() -> None:
    reference = (ROOT / "docs/reference.html").read_text(encoding="utf-8")

    assert "No docstring is declared for this export" not in reference
    assert "Canonical grounded decision certificate (GDC) blocks" in reference
    assert "canonically digested VSTD-1 claim receipt" in reference
    assert "Validate one generic-run receipt" in reference
    assert "Outcome vocabulary returned by the VSTD-1 claim-mechanics checker" in reference


def test_assembled_site_has_no_broken_internal_navigation(tmp_path: Path) -> None:
    module = build_pages

    output = tmp_path / "site"
    module.build(output, source_ref="test-commit")
    canonical = "https://timelordraps.github.io/verifier/"
    for source in output.rglob("*.html"):
        parser = _BuiltPageLinks()
        parser.feed(source.read_text(encoding="utf-8"))
        for raw in parser.links:
            if raw.startswith(canonical):
                relative = unquote(raw.removeprefix(canonical).split("#", 1)[0])
                target = output / relative
                if not relative or relative.endswith("/"):
                    target /= "index.html"
            elif raw.startswith(("#", "http://", "https://", "mailto:", "data:")):
                continue
            else:
                relative = unquote(raw.split("#", 1)[0])
                target = source.parent / relative
                if relative.endswith("/"):
                    target /= "index.html"
            assert target.exists(), f"{source.relative_to(output)} links missing {raw}"


def test_guides_keep_repository_documentation_inside_the_site() -> None:
    guides = (ROOT / "docs/guides.html").read_text(encoding="utf-8")
    assert '<a href="standard/">Standard</a>' in guides
    assert '>Specifications</a>' not in guides
    assert 'href="docs/QUICKSTART.html"' in guides
    assert 'href="standard/"' in guides
    assert 'href="experiments/"' in guides
    assert 'href="project/ROADMAP.html"' in guides
    assert "github.com/TimeLordRaps/verifier/blob/main/docs/" not in guides
    assert "github.com/TimeLordRaps/verifier/blob/main/standard/" not in guides
    assert (
        "github.com/TimeLordRaps/verifier/blob/main/src/verifier/standard/" not in guides
    )


def test_pages_output_does_not_invalidate_exact_checkout_binding() -> None:
    """The hosted build must not make its own exact-commit checkout appear dirty."""
    ignored = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert "_site/" in ignored


def test_pages_explains_artifact_first_state_without_actor_ratings() -> None:
    page = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
    assert "Verify the process, not the actor." in page
    assert "TRUST · FORWARD" in page
    assert "ROT · CURRENT STATE" in page
    assert "RUST · BACKWARD" in page
    assert "cryptographic zero knowledge can enclose" in page
    assert "not acronyms or actor ratings" in page


def test_architecture_map_names_every_published_schema() -> None:
    architecture = (ROOT / "docs" / "ARCHITECTURE.md").read_text(encoding="utf-8")
    for schema in (ROOT / "receipts" / "schema").glob("*.json"):
        assert schema.name in architecture, schema.name


def test_reader_guides_match_supported_strict_geometry_loading_boundary() -> None:
    architecture = (ROOT / "docs" / "ARCHITECTURE.md").read_text(encoding="utf-8")
    claims = (ROOT / "docs" / "CLAIMS_AND_LIMITS.md").read_text(encoding="utf-8")

    for text in (architecture, claims):
        assert "Strict VSTD-2 wire loading remains unsupported" not in text
    assert "load_verification_geometry" in architecture
    assert "vstd surface analyze" in architecture
    assert "truth or completeness" in architecture
    assert "Successful loading does not establish the truth or completeness" in claims


def test_conformance_gate_requires_real_scitt_cose_integration() -> None:
    workflow = yaml.safe_load(
        (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    )
    jobs = workflow["jobs"]
    scitt_job = jobs["scitt-crypto"]
    steps = "\n".join(str(step.get("run", "")) for step in scitt_job["steps"])
    assert 'pip install ".[test,scitt]"' in steps
    assert "import cbor2, cryptography, scitt_cose" in steps
    assert "tests/test_scitt_crypto_example.py" in steps
    assert "scitt-crypto" in jobs["conformance-gate"]["needs"]


def test_conformance_gate_requires_real_logits_constraints_integration() -> None:
    workflow = yaml.safe_load(
        (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    )
    jobs = workflow["jobs"]
    logits_job = jobs["logits-constraints"]
    steps = "\n".join(str(step.get("run", "")) for step in logits_job["steps"])
    assert 'pip install --extra-index-url https://download.pytorch.org/whl/cpu ".[test,constraints]" transformers' in steps
    assert "import llguidance, torch, transformers" in steps
    assert "tests/test_logits_constraint_kernel.py" in steps
    assert "logits-constraints" in jobs["conformance-gate"]["needs"]


def test_installed_wheel_smoke_exercises_supported_surface_analysis() -> None:
    workflow = yaml.safe_load(
        (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    )
    commands = "\n".join(
        str(step.get("run", ""))
        for step in workflow["jobs"]["installed-wheel-smoke"]["steps"]
    )

    assert "vstd surface analyze" in commands
    assert "verification_geometry_residual/geometry.json" in commands
    assert "load_verification_geometry" in commands
    assert "analyze_verification_surface" in commands


def test_platform_release_evidence_remains_bounded_and_durable() -> None:
    platform = (ROOT / "docs" / "PLATFORM_INTEROPERABILITY.md").read_text(
        encoding="utf-8"
    )
    releasing = (ROOT / "RELEASING.md").read_text(encoding="utf-8")

    assert "repository_checks_run_id" in releasing
    assert "pull-request run or synthetic merge is not" in releasing
    assert "verification_effect = NONE" in platform
    assert "retained for 30 days" in platform
    assert "attested, and attached to the immutable release" in platform


def test_repository_checks_do_not_self_certify_conformance() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    guides = (ROOT / "docs" / "guides.html").read_text(encoding="utf-8")
    workflow_text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
        encoding="utf-8"
    )
    workflow = yaml.safe_load(workflow_text)

    assert "[![Conformance]" not in readme
    assert "[![Repository checks]" in readme
    assert workflow["name"] == "repository-checks"
    assert "trace poisoned ancestry" not in guides
    assert "examples/zizk_artifact_first" in guides


def test_pull_requests_retain_a_commit_addressed_pages_preview() -> None:
    workflow = yaml.safe_load(
        (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    )
    presentation = workflow["jobs"]["presentation"]
    commands = "\n".join(str(step.get("run", "")) for step in presentation["steps"])
    uploads = [
        step
        for step in presentation["steps"]
        if "upload-artifact@" in step.get("uses", "")
    ]

    assert '--source-ref "$GITHUB_SHA"' in commands
    assert uploads[0]["with"]["name"] == "pages-preview-${{ github.sha }}"
    assert uploads[0]["with"]["path"] == "_site"


def test_codeql_is_pinned_and_required_by_the_protected_gate() -> None:
    workflow = yaml.safe_load(
        (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    )
    jobs = workflow["jobs"]
    codeql = jobs["codeql"]
    uses = [str(step.get("uses", "")) for step in codeql["steps"]]

    assert any(
        item
        == "github/codeql-action/init@cdf488f595d80d6e07e03d4674febd5ab45fa938"
        for item in uses
    )
    assert any(
        item
        == "github/codeql-action/analyze@cdf488f595d80d6e07e03d4674febd5ab45fa938"
        for item in uses
    )
    assert "codeql" in jobs["conformance-gate"]["needs"]


def test_branch_coverage_is_retained_without_a_global_threshold() -> None:
    workflow = yaml.safe_load(
        (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    )
    jobs = workflow["jobs"]
    coverage = jobs["coverage"]
    commands = "\n".join(str(step.get("run", "")) for step in coverage["steps"])
    uploads = {
        step["with"]["name"]: step
        for step in coverage["steps"]
        if "upload-artifact@" in step.get("uses", "")
    }

    assert "coverage run --branch --source=src/verifier" in commands
    assert "coverage report --show-missing" in commands
    assert "coverage json --pretty-print -o coverage.json" in commands
    assert "coverage xml -o coverage.xml" in commands
    assert "--fail-under" not in commands
    skip_evidence_name = (
        "coverage-tests-${{ github.run_id }}-${{ github.run_attempt }}-python-3.12"
    )
    runner_report = '"$RUNNER_TEMP/coverage-tests.xml"'
    boundary = next(
        step for step in coverage["steps"] if step.get("id") == "coverage-evidence-boundary"
    )
    skip_summary = next(
        step for step in coverage["steps"] if "scripts/summarize_test_skips.py" in step.get("run", "")
    )
    upload = uploads[skip_evidence_name]
    assert f"--junitxml={runner_report}" in commands
    assert f"python scripts/check_release_boundary.py {runner_report}" == boundary["run"]
    assert boundary["if"] == "always()"
    assert f"python scripts/summarize_test_skips.py {runner_report}" in skip_summary["run"]
    assert skip_summary["if"] == upload["if"] == (
        "always() && steps.coverage-evidence-boundary.outcome == 'success'"
    )
    assert upload["with"]["path"] == "${{ runner.temp }}/coverage-tests.xml"
    assert upload["with"]["if-no-files-found"] == "error"
    assert set(uploads["branch-coverage-python-3.12"]["with"]["path"].splitlines()) == {
        "coverage.json",
        "coverage.xml",
    }
    assert "coverage" in jobs["conformance-gate"]["needs"]


def test_cross_platform_comparability_uses_three_native_operating_systems() -> None:
    workflow = yaml.safe_load(
        (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    )
    jobs = workflow["jobs"]
    release_platforms = set(jobs["release-integrity"]["strategy"]["matrix"]["os"])
    assert release_platforms == {
        "ubuntu-latest",
        "windows-latest",
        "macos-latest",
    }

    observation = jobs["platform-comparability-observation"]
    runner_platforms = {
        (item["runner"], item["platform"])
        for item in observation["strategy"]["matrix"]["include"]
    }
    assert runner_platforms == {
        ("ubuntu-24.04", "Linux"),
        ("windows-latest", "Windows"),
        ("macos-15-intel", "Darwin"),
    }
    observation_setup = next(
        step
        for step in observation["steps"]
        if str(step.get("uses", "")).startswith("actions/setup-python@")
    )
    assert observation_setup["with"]["python-version"] == "3.12.10"
    assert observation["needs"] == ["release-integrity"]
    download = next(
        step for step in observation["steps"]
        if str(step.get("uses", "")).startswith("actions/download-artifact@")
    )
    assert download["with"]["name"] == "release-integrity-ubuntu-latest"
    observation_commands = "\n".join(
        str(step.get("run", "")) for step in observation["steps"]
    )
    assert "platform.system()" in observation_commands
    assert "vstd validate" in observation_commands
    assert "vstd reproduce" in observation_commands
    assert "dist/platform-install" in observation_commands
    assert "python -m pip install ." not in observation_commands
    assert "git status --porcelain" in observation_commands

    aggregate = jobs["platform-comparability"]
    aggregate_commands = "\n".join(
        str(step.get("run", "")) for step in aggregate["steps"]
    )
    assert aggregate["needs"] == ["platform-comparability-observation"]
    aggregate_setup = next(
        step
        for step in aggregate["steps"]
        if str(step.get("uses", "")).startswith("actions/setup-python@")
    )
    assert aggregate_setup["with"]["python-version"] == "3.12.10"
    assert "vstd compare-platforms" in aggregate_commands
    assert "platform-comparison.json" in aggregate_commands
    assert "platform-comparability-observation" in jobs["conformance-gate"]["needs"]
    assert "platform-comparability" in jobs["conformance-gate"]["needs"]


def test_portable_python_contracts_cover_x64_and_arm64_platforms() -> None:
    workflow = yaml.safe_load(
        (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    )
    jobs = workflow["jobs"]
    contracts = jobs["platform-python-contracts"]
    coordinates = {
        (
            item["runner"],
            item["expected_platform"],
            item["expected_machine"],
            item["expected_runner_arch"],
        )
        for item in contracts["strategy"]["matrix"]["include"]
    }
    assert coordinates == {
        ("ubuntu-24.04", "Linux", "x86_64", "X64"),
        ("windows-2025", "Windows", "AMD64", "X64"),
        ("macos-15-intel", "Darwin", "x86_64", "X64"),
        ("macos-15", "Darwin", "arm64", "ARM64"),
    }
    setup = next(
        step
        for step in contracts["steps"]
        if str(step.get("uses", "")).startswith("actions/setup-python@")
    )
    assert setup["with"]["python-version"] == "3.12.10"
    commands = "\n".join(str(step.get("run", "")) for step in contracts["steps"])
    assert 'pip install ".[test,seal,scitt]"' in commands
    assert "python -u -m pytest -vv -s --durations=10 --timeout=60" in commands
    assert "tests/test_" not in commands
    assert "platform-environment.json" in commands
    assert '--junitxml="${{ runner.temp }}/platform-contracts.xml"' in commands
    assert commands.index("write(json.dumps(observed") < commands.index("assert actual")
    assert contracts["steps"].index(
        next(
            step
            for step in contracts["steps"]
            if "platform-environment.json" in str(step.get("run", ""))
        )
    ) < contracts["steps"].index(
        next(
            step
            for step in contracts["steps"]
            if 'pip install ".[test,seal,scitt]"' in str(step.get("run", ""))
        )
    )
    for field in (
        "executed_git_sha",
        "git_ref",
        "event_name",
        "run_id",
        "run_attempt",
        "pull_request_head_sha",
        "pull_request_base_sha",
        "image_os",
        "image_version",
    ):
        assert field in commands
    assert "assert observed['image_os'] and observed['image_version']" in commands
    upload = next(
        step
        for step in contracts["steps"]
        if "upload-artifact@" in str(step.get("uses", ""))
    )
    assert set(upload["with"]["path"].splitlines()) == {
        "${{ runner.temp }}/platform-environment.json",
        "${{ runner.temp }}/platform-contracts.xml",
    }
    assert upload["with"]["if-no-files-found"] == "error"
    assert upload["if"] == (
        "always() && steps.platform-evidence-boundary.outcome == 'success'"
    )
    assert "-p scripts.pytest_public_evidence" in commands
    assert "platform-python-contracts" in jobs["conformance-gate"]["needs"]
    conformance_commands = "\n".join(
        str(step.get("run", "")) for step in jobs["conformance-gate"]["steps"]
    )
    assert 'test "$PLATFORM_PYTHON_CONTRACTS" = success' in conformance_commands


def test_pages_builder_refuses_to_merge_into_existing_content(tmp_path: Path) -> None:
    module = build_pages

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


def test_generated_reference_covers_commands_and_top_level_exports() -> None:
    """The docs tab is generated and must list its declared live surface."""

    module = build_reference

    page = (ROOT / "docs/reference.html").read_text(encoding="utf-8")
    assert page == module.render()
    assert "<td><code>--schema-id</code></td><td>required option</td>" in page
    assert "<td><code>--interaction-mode</code></td><td>required option</td>" in page

    import verifier
    from verifier.runtime.public_cli import build_parser

    source_coordinate = module._source_coordinate(
        verifier.__version__,
        (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"),
    )
    assert source_coordinate in page

    for command in module._walk(build_parser()):
        anchor = 'id="cli-' + str(command["prog"]).replace(" ", "-") + '"'
        assert anchor in page, f"reference page omits {command['prog']}"
    for name in verifier.__all__:
        assert f'id="api-{name}"' in page, f"reference page omits export {name}"
    assert verifier.__standard__ == "VSTD-5"
    assert (
        verifier.__standard_status__
        == "PROJECT SPECIFICATION; EVIDENCE-BOUND REFERENCE MECHANISM"
    )
    assert "VSTD-5 PROJECT SPECIFICATION; EVIDENCE-BOUND REFERENCE MECHANISM" in page
    assert "Monotone reproduction-fidelity states" in page


def test_generated_reference_projects_numeric_polish_tier_arguments_exactly() -> None:
    """Numeric polish dispatch must publish its real parser, not help-only stubs."""

    expected = {
        "0": (
            "--source-root",
            "--manifest",
            "--json",
            "--manifest-refresh",
            "--manifest-refresh-journal",
            "--manifest-review-policy",
        ),
        "1": (
            "--union-authority",
            "--union-contributions",
            "--union-authority-digest",
            "--application-authority-assessment",
            "--application-authority-assessment-digest",
            "--complete-tier-ledger",
            "--complete-tier-ledger-digest",
            "--complete-self-representation",
            "--complete-self-representation-digest",
            "--source-root",
            "--native-specimens",
            "--cancelled",
            "--complete-tier-evidence-manifest",
            "--complete-tier-evidence-manifest-digest",
            "--evidence-replay-mechanism-digest",
            "--json",
                "--manifest-refresh",
                "--manifest-refresh-journal",
                "--manifest-review-policy",
                "--worker-authority",
                "--worker-authority-digest",
            "--package-graph",
            "--package-obligation-cards",
            "--package-obligation-manifest",
            "--package-obligation-manifest-digest",
            "--package-obligation-reasons",
            "--package-obligation-reasons-digest",
                "--package-owner-policy",
                "--package-owner-policy-digest",
                "--package-owner-decisions",
                "--package-owner-decisions-digest",
            "--selection-digest",
            "--candidate-estate-repository",
            "--candidate-estate-revision",
            "--candidate-estate-digest",
            "--candidate-estate-applicability-ledger",
            "--candidate-estate-applicability-ledger-digest",
            "--candidate-estate-authority-policy",
            "--candidate-estate-authority-policy-digest",
            "--candidate-estate-authority-receipt",
            "--candidate-estate-authority-receipt-digest",
            "--candidate-estate-authority-mechanism-digest",
            "--candidate-estate-authority-operation-revision-digest",
            "--candidate-estate-authority-instruction-revision-digest",
            "--candidate-estate-authority-context-revision-digest",
            "--candidate-estate-authority-subject-digest",
            "--candidate-estate-authority-evaluation-time",
            "--candidate-estate-authority-minimum-status-sequence",
            "--candidate-estate-evidence-manifest",
            "--candidate-estate-evidence-manifest-digest",
            "--candidate-estate-evidence-mechanism-digest",
            "--candidate-estate-evidence-selection",
            "--candidate-estate-evidence-artifact",
        ),
        "2": (
            "--union-authority",
            "--union-contributions",
            "--union-authority-digest",
            "--application-authority-assessment",
            "--application-authority-assessment-digest",
            "--complete-tier-ledger",
            "--complete-tier-ledger-digest",
            "--complete-self-representation",
            "--complete-self-representation-digest",
            "--source-root",
            "--native-specimens",
            "--cancelled",
            "--complete-tier-evidence-manifest",
            "--complete-tier-evidence-manifest-digest",
            "--evidence-replay-mechanism-digest",
            "--json",
                "--manifest-refresh",
                "--manifest-refresh-journal",
                "--manifest-review-policy",
                "--worker-authority",
                "--worker-authority-digest",
            "--tier1-report",
            "--tier1-report-digest",
            "--progression-selection",
            "--bundle",
            "--policy",
            "--artifacts",
            "--progression-selection-digest",
            "--progression-mechanism-digest",
        ),
        "3": (
            "--source-root",
            "--cancelled",
            "--json",
            "--native-specimens",
            "--manifest-refresh",
            "--manifest-refresh-journal",
            "--manifest-review-policy",
            "--worker-authority",
            "--worker-authority-digest",
        ),
    }

    module = build_reference
    page = module.render()

    from verifier.runtime.self_polish_tiers import build_self_polish_tier_parser

    projected = {
        str(command["prog"]).rsplit(" ", 1)[-1]: tuple(
            argument["name"] for argument in command["arguments"]
        )
        for command in module._walk(build_self_polish_tier_parser())
        if str(command["prog"]) in {
            "vstd polish 0", "vstd polish 1", "vstd polish 2", "vstd polish 3"
        }
    }
    assert projected == expected
    commands = module._cli_commands()
    progs = [str(command["prog"]) for command in commands]
    assert len(progs) == len(set(progs)) == 125

    for tier, names in expected.items():
        article = page.split(f'id="cli-vstd-polish-{tier}"', 1)[1].split(
            "</article>", 1
        )[0]
        assert "No arguments" not in article
        rendered_names = tuple(
            row.split("</code>", 1)[0]
            for row in article.split("<tr><td><code>")[1:]
        )
        assert rendered_names == names


@pytest.mark.parametrize(
    ("public_progs", "tier_progs", "message"),
    (
        (("vstd polish 1",),
         ("vstd polish 0", "vstd polish 1", "vstd polish 2", "vstd polish 3"),
         "missing public command targets"),
        (("vstd polish 0", "vstd polish 1", "vstd polish 2", "vstd polish 3", "vstd polish 1"),
         ("vstd polish 0", "vstd polish 1", "vstd polish 2", "vstd polish 3"),
         "duplicate public command target"),
        (("vstd polish 0", "vstd polish 1", "vstd polish 2", "vstd polish 3"),
         ("vstd polish 1",),
         "missing tier parser targets"),
        (("vstd polish 0", "vstd polish 1", "vstd polish 2", "vstd polish 3"),
         ("vstd polish 0", "vstd polish 1", "vstd polish 2", "vstd polish 3", "vstd polish 2"),
         "duplicate tier parser target"),
    ),
)
def test_numeric_polish_reference_projection_fails_closed(
    public_progs: tuple[str, ...], tier_progs: tuple[str, ...], message: str,
) -> None:
    module = build_reference
    public_commands = [
        {"prog": prog, "help": "stub", "arguments": []} for prog in public_progs
    ]
    tier_commands = [
        {
            "prog": prog,
            "help": "tier",
            "arguments": [{"name": "--example"}],
        }
        for prog in tier_progs
    ]
    with pytest.raises(module.ReferenceBuildError, match=message):
        module._replace_numeric_polish_stubs(public_commands, tier_commands)


def test_generated_reference_explains_every_public_class_member() -> None:
    """A public class member needs a reachable entry and a source-grounded summary."""
    import verifier

    page = (ROOT / "docs/reference.html").read_text(encoding="utf-8")
    missing = []
    for export_name in verifier.__all__:
        value = getattr(verifier, export_name)
        if not inspect.isclass(value) or issubclass(value, enum.Enum):
            continue
        for member_name, member in inspect.getmembers(value):
            if member_name.startswith("_"):
                continue
            if not (inspect.isfunction(member) or inspect.ismethod(member)
                    or isinstance(member, property)):
                continue
            anchor = f'id="api-{export_name}.{member_name}"'
            if anchor not in page:
                missing.append(f"{export_name}.{member_name}")
    assert not missing, f"reference omits public class members: {missing}"
    assert "No method docstring is declared." not in page
    assert "No public member docstring is declared." not in page


def test_generated_reference_rejects_stale_member_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A summary detached from the public source surface must fail the build."""
    module = build_reference

    summaries = json.loads((ROOT / "docs/API_MEMBER_SUMMARIES.json").read_text(encoding="utf-8"))
    source = "src/verifier/core/evidence.py"
    summaries["source_files"][source]["EvidenceStore.not_a_public_method"] = "Stale description."
    candidate = tmp_path / "member_summaries.json"
    candidate.write_text(json.dumps(summaries), encoding="utf-8")
    monkeypatch.setattr(module, "MEMBER_SUMMARIES", candidate)

    with pytest.raises(module.ReferenceBuildError, match="unused member summaries"):
        module._api_section()


@pytest.mark.parametrize(
    ("docstring", "expected"),
    (
        ("An enumeration.", "Enumeration of the exported values."),
        ("str(object='') -> str", "Enumeration of the exported values."),
        ("Deliberate interaction modes.", "Deliberate interaction modes."),
    ),
    ids=("python310-default", "inherited-str-default", "explicit-docstring"),
)
def test_generated_enum_summary_is_interpreter_independent(
    monkeypatch: pytest.MonkeyPatch, docstring: str, expected: str
) -> None:
    from verifier import InteractionMode

    module = build_reference
    monkeypatch.setattr(InteractionMode, "__doc__", docstring)
    entry = module._api_section().split('id="api-InteractionMode"', 1)[1].split(
        "</article>", 1
    )[0]
    assert f'<p class="ref-help">{expected}</p>' in entry
    assert "LIVE_MUTATING" in entry


def test_generated_reference_coordinate_is_release_aware() -> None:
    module = build_reference

    assert module._source_coordinate(
        "1.3.0",
        "# Changelog\n\n## Unreleased\n\n## 1.3.0 - 2026-09-08\n",
    ) == "RELEASED SOURCE · package version 1.3.0"
    assert module._source_coordinate(
        "1.2.0",
        "# Changelog\n\n## Unreleased\n\n- next change\n\n## 1.2.0 - 2026-09-01\n",
    ) == "UNRELEASED SOURCE · base package version 1.2.0"


def test_pages_coordinate_distinguishes_released_base_from_descendant_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = build_pages
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nversion = "1.3.0"\n', encoding="utf-8"
    )
    monkeypatch.setattr(module, "ROOT", tmp_path)

    changelog = tmp_path / "CHANGELOG.md"
    changelog.write_text(
        "# Changelog\n\n## Unreleased\n\n## 1.3.0 - 2026-09-08\n\n- released\n",
        encoding="utf-8",
    )
    assert module._documentation_coordinate("released-ref")["release_state"] == "RELEASED"

    changelog.write_text(
        "# Changelog\n\n## Unreleased\n\n- next change\n\n"
        "## 1.3.0 - 2026-09-08\n\n- released\n",
        encoding="utf-8",
    )
    assert (
        module._documentation_coordinate("descendant-ref")["release_state"]
        == "UNRELEASED_SOURCE"
    )

    changelog.write_text(
        "# Changelog\n\n## 1.4.0 - UNRELEASED\n\n- candidate\n",
        encoding="utf-8",
    )
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nversion = "1.4.0"\n', encoding="utf-8"
    )
    assert (
        module._documentation_coordinate("candidate-ref")["release_state"]
        == "UNRELEASED_CANDIDATE"
    )


def test_post_release_clarification_does_not_rewrite_v130_release_notes() -> None:
    module = extract_release_notes

    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    unreleased, _released = changelog.split("## 1.3.0 - 2026-09-08", 1)
    notes = module.extract_release_notes(changelog, "1.3.0")
    assert "### Post-release clarification" in unreleased
    assert "does not rewrite the tagged changelog or published release notes" in unreleased
    assert "Post-release clarification" not in notes
    normalized_notes = " ".join(notes.split())
    for frozen_phrase in (
        "current-candidate evidence",
        "final-main publication evidence",
        "unreleased source has passed it",
    ):
        assert frozen_phrase in normalized_notes


def test_presentation_version_gate_rejects_published_candidate_language(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = check_presentation

    (tmp_path / "src/verifier").mkdir(parents=True)
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nversion = "1.3.0"\n', encoding="utf-8"
    )
    (tmp_path / "src/verifier/__init__.py").write_text(
        '__version__ = "1.3.0"\n', encoding="utf-8"
    )
    (tmp_path / "CHANGELOG.md").write_text(
        "# Changelog\n\n## Unreleased\n\n## 1.3.0 - 2026-09-08\n",
        encoding="utf-8",
    )
    (tmp_path / "CITATION.cff").write_text(
        "cff-version: 1.2.0\n"
        'message: "This release candidate is not published."\n'
        "version: 1.3.0\n"
        "date-released: 2026-09-08\n",
        encoding="utf-8",
    )
    (tmp_path / ".zenodo.json").write_text(
        json.dumps(
            {
                "version": "1.3.0",
                "publication_date": "2026-09-08",
                "description": "Release-candidate metadata to update after the release exists.",
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "README.md").write_text(
        'python -m pip install "verifier-standard==1.3.0"\n'
        "At the version 1.3.0 source coordinate\n"
        "Version 1.3.0 is the current release,\n"
        "published on 2026-09-08; use "
        "https://github.com/TimeLordRaps/verifier/releases/tag/v1.3.0\n",
        encoding="utf-8",
    )
    docs = tmp_path / "docs"
    docs.mkdir()
    for name in ("index.html", "guides.html"):
        (docs / name).write_text(
            "<code>verifier-standard 1.3.0</code>, released 2026-09-08 "
            "https://github.com/TimeLordRaps/verifier/releases/tag/v1.3.0\n",
            encoding="utf-8",
        )
    monkeypatch.setattr(module, "ROOT", tmp_path)

    errors: list[str] = []
    module.check_versions(errors)
    assert "released CITATION.cff must not describe a release candidate" in errors
    assert "released .zenodo.json must not describe an unpublished candidate" in errors

    (docs / "guides.html").write_text(
        "<code>verifier-standard 1.3.0</code>, released 2026-09-09 "
        "https://github.com/TimeLordRaps/verifier/releases/tag/v1.3.0\n",
        encoding="utf-8",
    )
    errors = []
    module.check_versions(errors)
    assert (
        "docs/guides.html release coordinate must match 1.3.0 on 2026-09-08"
        in errors
    )

    (tmp_path / "README.md").write_text(
        'python -m pip install "verifier-standard==1.2.0"\n'
        "At the version 1.2.0 source coordinate\n"
        "Version 1.3.0 is the current release,\n"
        "published on 2026-09-08; use "
        "https://github.com/TimeLordRaps/verifier/releases/tag/v1.3.0\n",
        encoding="utf-8",
    )
    errors = []
    module.check_versions(errors)
    assert 'README.md install command must pin \'python -m pip install "verifier-standard==1.3.0"\'' in errors
    assert "README.md source coordinate must declare 'At the version 1.3.0 source coordinate'" in errors


def test_generated_reference_detects_drift(monkeypatch: pytest.MonkeyPatch) -> None:
    module = build_reference
    monkeypatch.setattr(module, "PIPELINE", ((
        "vstd ghost",
        "A command that no longer exists.",
        ("verifier.core.run:not_a_real_entry_point",),
    ),))
    try:
        module.render()
    except module.ReferenceBuildError:
        pass
    else:
        raise AssertionError("reference build published a missing pipeline entry point")


def test_generated_reference_ignores_ci_run_environment(monkeypatch) -> None:
    """Hosted runner identity must not become a committed command-line interface (CLI) default."""
    module = build_reference

    for key, value in {
        "GITHUB_WORKFLOW": "repository-checks",
        "GITHUB_RUN_ID": "36331256722",
        "GITHUB_RUN_NUMBER": "223",
        "GITHUB_JOB": "base",
        "GITHUB_ACTOR": "test-actor",
        "GITHUB_SHA": "f" * 40,
        "GITHUB_REF": "refs/pull/53/merge",
        "GITHUB_EVENT_NAME": "pull_request",
    }.items():
        monkeypatch.setenv(key, value)

    from verifier.runtime.public_cli import build_parser

    attest = next(command for command in module._walk(build_parser())
                  if command["prog"] == "vstd gate attest")
    run_id = next(argument for argument in attest["arguments"]
                  if argument["name"] == "--run-id")
    assert run_id["default"] == "36331256722"

    page = (ROOT / "docs/reference.html").read_text(encoding="utf-8")
    assert module.render() == page

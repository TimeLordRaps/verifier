"""Refutable tests for 234-slot applicability and objective inventory.

Acronyms: application programming interface (API); command-line interface (CLI);
JavaScript Object Notation (JSON); Secure Hash Algorithm 256-bit (SHA-256);
Simulation (SIM); Verifier Standard (VSTD).
"""
from __future__ import annotations

import json
from typing import Any

import pytest

from verifier.core.namespace import MetaTier, ObjectKind
from verifier.domains.inventory import (
    GOVERNING_QUESTIONS, MECHANIZED_12_POINT_BINDINGS, OBJECT_DESCRIPTIONS,
    SCHEMA_VERSION, SlotRequirement, build_234_inventory, get_slot, slot_inventory,
)
from verifier.runtime.public_cli import main


def test_inventory_total_slot_count_is_exactly_234() -> None:
    slots = build_234_inventory()
    assert len(slots) == 234
    serialized = slot_inventory()
    assert len(serialized) == 234


def test_every_object_and_meta_tier_is_represented() -> None:
    slots = build_234_inventory()
    observed_pairs = {(slot.object_kind, slot.tier) for slot in slots}
    expected_pairs = {(kind, tier) for kind in ObjectKind for tier in MetaTier}
    assert observed_pairs == expected_pairs
    assert len(observed_pairs) == 26 * 9


def test_all_234_slots_have_required_applicability() -> None:
    slots = build_234_inventory()
    for slot in slots:
        assert slot.applicability == "REQUIRED", f"{slot.coordinate} applicability is not REQUIRED"


def test_all_234_slots_have_non_empty_rationales_and_governing_questions() -> None:
    slots = build_234_inventory()
    for slot in slots:
        assert isinstance(slot.rationale, str) and len(slot.rationale.strip()) > 10, (
            f"{slot.coordinate} rationale must be a non-empty descriptive string"
        )
        assert isinstance(slot.governing_question, str) and len(slot.governing_question.strip()) > 10, (
            f"{slot.coordinate} governing question must be non-empty"
        )
        assert slot.governing_question == GOVERNING_QUESTIONS[slot.tier]


def test_tier_numbers_and_names_agree_with_meta_tier_enum() -> None:
    slots = build_234_inventory()
    for slot in slots:
        assert 1 <= slot.tier.value <= 9
        assert slot.tier.name in {
            "FACETS", "DYNAMICS", "STATICS", "CLOSURE", "INDEPENDENCE",
            "PRIVACY", "CONSENT", "GOVERNANCE", "SECURITY"
        }
        assert slot.tier.value == 8 and slot.tier.name == "GOVERNANCE" or slot.tier.value != 8
        assert slot.tier.value == 9 and slot.tier.name == "SECURITY" or slot.tier.value != 9


def test_exactly_four_mechanized_routes_with_complete_12_point_bindings() -> None:
    slots = build_234_inventory()
    mechanized = [slot for slot in slots if slot.mechanized]
    assert len(mechanized) == 4
    mechanized_coords = {slot.coordinate for slot in mechanized}
    assert mechanized_coords == {"OBJECT-1.1", "SIM-5.1", "HYPER-4.1", "VERIFIER-2.1"}

    required_12_points = {
        "exact_claim",
        "artifact_coordinate",
        "facet_examined",
        "translation",
        "checking_mechanism",
        "resulting_evidence",
        "admitted_verdicts",
        "assumptions_and_exclusions",
        "reproduction_instructions",
        "invalidating_dependencies",
        "resource_limits",
        "public_route_and_tests",
    }

    for slot in mechanized:
        assert slot.status == "REPLAYABLE"
        assert slot.mechanized_route is not None
        binding = slot.mechanized_route
        assert set(binding.keys()) == required_12_points
        assert binding["artifact_coordinate"] == slot.coordinate
        assert isinstance(binding["resource_limits"], dict)
        assert binding["resource_limits"]["max_certificate_bytes"] > 0
        assert binding["resource_limits"]["max_selection_text_bytes"] > 0
        assert "PASS" in binding["admitted_verdicts"]
        assert "FAIL" in binding["admitted_verdicts"]
        assert "UNKNOWN" in binding["admitted_verdicts"]


def test_230_unmechanized_slots_have_unknown_status() -> None:
    slots = build_234_inventory()
    unmechanized = [slot for slot in slots if not slot.mechanized]
    assert len(unmechanized) == 230
    for slot in unmechanized:
        assert slot.status == "UNKNOWN"
        assert slot.mechanized_route is None


def test_get_slot_lookup_by_string_and_enum() -> None:
    slot_enum = get_slot(ObjectKind.SIM, MetaTier.INDEPENDENCE)
    slot_str = get_slot("SIM", 5)
    assert slot_enum == slot_str
    assert slot_enum.coordinate == "SIM-5.1"
    assert slot_enum.mechanized is True

    sec_slot = get_slot("HUMAN", 9)
    assert sec_slot.tier == MetaTier.SECURITY
    assert sec_slot.tier.value == 9
    assert sec_slot.mechanized is False
    assert sec_slot.status == "UNKNOWN"

    gov_slot = get_slot("HUMAN", 8)
    assert gov_slot.tier == MetaTier.GOVERNANCE
    assert gov_slot.tier.value == 8

    with pytest.raises(ValueError):
        get_slot("INVALID_OBJECT", 1)
    with pytest.raises(ValueError):
        get_slot("SIM", 10)


def test_cli_current_object_catalog_inventory(capsys: Any) -> None:
    exit_code = main(["current-object", "catalog", "--inventory", "--json"])
    assert exit_code == 0
    captured = capsys.readouterr()
    report = json.loads(captured.out)
    assert report["schema_version"] == "verifier-current-object-inventory-1"
    assert report["slot_count"] == 234
    assert len(report["inventory"]) == 234
    assert len(report["routes"]) == 4

    # Plain text mode
    exit_code_txt = main(["current-object", "catalog", "--inventory"])
    assert exit_code_txt == 0
    captured_txt = capsys.readouterr()
    assert "234-slot applicability and objective inventory (234 slots):" in captured_txt.out
    assert "OBJECT-1.1: OBJECT Tier 1 (FACETS) - REQUIRED (REPLAYABLE) [mechanized: OBJECT-1.1]" in captured_txt.out


def test_cli_polish_catalog_inventory(capsys: Any) -> None:
    exit_code = main(["polish", "catalog", "--inventory", "--json"])
    assert exit_code == 0
    captured = capsys.readouterr()
    report = json.loads(captured.out)
    assert report["schema_version"] == "verifier-polish-catalog-1"
    assert report["slot_count"] == 234
    assert len(report["inventory"]) == 234
    assert len(report["tiers"]) == 9
    assert report["tiers"][-1] == {"name": "SECURITY", "tier": 9}
    assert report["tiers"][-2] == {"name": "GOVERNANCE", "tier": 8}

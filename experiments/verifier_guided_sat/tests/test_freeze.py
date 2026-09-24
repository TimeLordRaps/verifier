from __future__ import annotations

from pathlib import Path

from verifier_guided_sat.freeze import validate_freeze


ROOT = Path(__file__).resolve().parents[1]


def test_pre_held_out_freeze_is_intact() -> None:
    assert validate_freeze(ROOT) == []

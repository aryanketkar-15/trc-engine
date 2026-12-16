"""The payload schemas: round trips, numbering, counts, and the match with Team 1's own record spine."""

from __future__ import annotations

import json
import os
import sys
from typing import Any

import pytest

from agents.team2_contract import ThreatAgent
from agents.team2_contract.schemas import (
    ArtefactRecord,
    ThreatArtefactContent,
    ThreatItem,
    carry_numbers,
    count_high_risks,
    mean_confidence,
)
from tests.session_contract.conftest import TEAM1
from tests.session_contract.helpers import INPUTS, candidates, fake_generate, scenario


def make() -> ThreatArtefactContent:
    return ThreatAgent(fetch=candidates, generate=fake_generate).run(**INPUTS)


def test_the_payload_survives_json_and_validates_again() -> None:
    record = make()
    again = ThreatArtefactContent.model_validate(json.loads(record.model_dump_json()))
    assert again == record


def test_a_threat_item_rebuilds_the_engine_record_it_came_from() -> None:
    original = scenario("THR-PATH-0001-001", "AS-1", "CAPEC-94", "RUN-1")
    rebuilt = ThreatItem.from_scenario(original, "T1").to_scenario()
    assert rebuilt == original


def test_threat_numbers_are_kept_and_never_reused() -> None:
    parent = {"threats": [{"id": "T1", "team2_tid": "A"}, {"id": "T4", "team2_tid": "B"}]}
    assert carry_numbers(["B", "C", "A", "D"], parent) == {"B": "T4", "C": "T5", "A": "T1", "D": "T6"}
    assert carry_numbers(["X", "Y"], None) == {"X": "T1", "Y": "T2"}


def test_high_risks_use_the_risk_the_expert_adjusted_to() -> None:
    content = {
        "risks": [
            {"risk": "High", "effective_risk": "High"},
            {"risk": "High", "adjusted_risk": "Medium", "effective_risk": "Medium"},
            {"risk": "Medium", "adjusted_risk": "High"},
            {"risk": "Low"},
        ]
    }
    assert count_high_risks(content) == 2


def test_confidence_is_a_mean_capped_below_full_certainty() -> None:
    assert mean_confidence([0.5, 0.7, None]) == 0.6
    assert mean_confidence([1.0, 1.0]) == 0.95
    assert mean_confidence([]) == 0.0


def test_the_record_spine_has_no_unknown_confidence_or_status_values() -> None:
    with pytest.raises(ValueError):
        ArtefactRecord(id="X", session_id="S", confidence=1.2)
    with pytest.raises(ValueError):
        ArtefactRecord(id="X", session_id="S", approval_status="done")  # type: ignore[arg-type]


def test_the_spine_matches_team_1s_artefact_record() -> None:
    if not (TEAM1 / "app").is_dir():
        pytest.skip("Team 1's package is not available")
    sys.path.insert(0, str(TEAM1))
    os.environ.setdefault("DATABASE_URL", "postgresql://unused:unused@localhost:5435/unused")
    try:
        from app.schemas.common import ArtefactRecord as Theirs
    except ModuleNotFoundError as exc:
        pytest.skip(f"a library Team 1 needs is missing: {exc}")
    ours: dict[str, Any] = {k: (f.is_required(), f.default) for k, f in ArtefactRecord.model_fields.items()}
    theirs: dict[str, Any] = {k: (f.is_required(), f.default) for k, f in Theirs.model_fields.items()}
    assert ours.keys() == theirs.keys()
    for key in ours:
        assert ours[key][0] == theirs[key][0], key
        if not ours[key][0] and key != "created_at":
            assert str(ours[key][1]).lower().split(".")[-1] == str(theirs[key][1]).lower().split(".")[-1], key

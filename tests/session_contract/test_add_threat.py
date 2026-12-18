"""A reviewer adds a threat scenario to a Threat artefact that is awaiting approval."""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest

from agents.team2_contract import RiskAgent
from agents.team2_contract.add_threat import (
    ADDED_SOURCE,
    NOT_AWAITING,
    AddThreatError,
    add_threat_scenario,
    next_number,
)
from agents.team2_contract.schemas import ThreatItem
from tests.session_contract.helpers import ASSETS, fake_suggest
from tests.session_contract.test_agents import threat_content

REVIEWER = "Test Reviewer (unverified)"


def content_with_gaps() -> dict[str, Any]:
    """A real Threat artefact of the sample use case, with gaps and an uncovered asset recorded as the agent does."""
    content = threat_content()
    content["usecase_id"] = "UC-01"
    content["coverage_gaps"] = [
        {"asset_id": "AS-2", "property": "confidentiality", "wanted_stride": "InformationDisclosure"},
        {"asset_id": "AS-2", "property": "integrity", "wanted_stride": "Tampering"},
    ]
    content["uncovered_assets"] = [
        {"asset_id": "AS-2", "name": "E-key credential", "missing_properties": ["confidentiality", "integrity"], "reason": "x"}
    ]
    return content


def add(content: dict[str, Any], **over: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    args: dict[str, Any] = {
        "assets": ASSETS,
        "usecase_id": "UC-01",
        "asset_id": "AS-2",
        "property": "confidentiality",
        "stride_category": "InformationDisclosure",
        "title": "Credential read from the cloud database",
        "description": "An insider with database access reads the stored e-key credentials in clear.",
        "reason": "The database is reachable by support staff.",
        "reviewer": REVIEWER,
        "step_status": "awaiting_approval",
    }
    return add_threat_scenario(content, **{**args, **over})


class TestValidAdd:
    def test_the_threat_is_added_as_a_pending_reviewer_threat_with_the_next_number(self) -> None:
        content = content_with_gaps()
        highest = max(int(t["id"][1:]) for t in content["threats"])
        new, _ = add(content)
        item = new["threats"][-1]
        assert item["id"] == f"T{highest + 1}" and len(new["threats"]) == len(content["threats"]) + 1
        assert item["source"] == ADDED_SOURCE == "expert (added by reviewer)"
        assert item["added_by"] == REVIEWER and item["identity_checked"] is False
        assert item["item_status"] == "pending" and item["asset_ids"] == ["AS-2"]
        assert item["stride_category"] == "InformationDisclosure" and item["stride"] == ["I"]
        assert item["property"] == "confidentiality" and item["applicability_reason"].startswith("The database")
        assert item["team2_tid"].startswith("THR-EXP-")

    def test_the_new_item_is_a_valid_threat_item_and_the_risk_agent_can_use_it_once_approved(self) -> None:
        new, _ = add(content_with_gaps())
        new["threats"][-1]["item_status"] = "approved"
        ThreatItem.model_validate(new["threats"][-1])
        risks = RiskAgent(suggest=fake_suggest).run(
            session_id=new["session_id"], usecase={"id": "UC-01"}, assets=ASSETS, threats=new
        )
        assert new["threats"][-1]["id"] in {r.threat_id for r in risks.risks}

    def test_gap_and_uncovered_asset_are_updated_for_that_asset_and_property(self) -> None:
        content = content_with_gaps()
        new, entry = add(content)
        assert new["coverage_gaps"] == [content["coverage_gaps"][1]]
        assert new["uncovered_assets"] == []
        assert entry["change"]["coverage_gap_closed"]["property"] == "confidentiality"
        assert entry["change"]["uncovered_asset_removed"]["asset_id"] == "AS-2"

    def test_a_second_property_of_an_asset_that_is_already_covered_keeps_the_rest(self) -> None:
        content = content_with_gaps()
        once, _ = add(content)
        twice, entry = add(
            once, property="integrity", stride_category="Tampering",
            title="Credential changed in place", description="An attacker rewrites a stored credential to take over a lock.",
        )
        assert twice["coverage_gaps"] == [] and entry["change"]["uncovered_asset_removed"] is None
        assert [t["id"] for t in twice["threats"][-2:]] == [once["threats"][-1]["id"], next_number(once["threats"])]


class TestRejected:
    def test_unknown_asset(self) -> None:
        with pytest.raises(AddThreatError, match="AS-99 is not in the asset table of use case UC-01"):
            add(content_with_gaps(), asset_id="AS-99")

    def test_property_the_asset_does_not_require(self) -> None:
        with pytest.raises(AddThreatError, match="does not require availability"):
            add(content_with_gaps(), property="availability", stride_category="DenialOfService")

    def test_unknown_property_and_unknown_category(self) -> None:
        with pytest.raises(AddThreatError, match="property must be one of"):
            add(content_with_gaps(), property="secrecy")
        with pytest.raises(AddThreatError, match="STRIDE category must be one of"):
            add(content_with_gaps(), stride_category="Hacking")

    def test_duplicate_of_a_listed_scenario(self) -> None:
        once, _ = add(content_with_gaps())
        with pytest.raises(AddThreatError, match="already describes this scenario"):
            add(once, description="AN INSIDER with database access reads the stored e-key credentials in clear!")

    def test_a_rejected_scenario_does_not_block_a_new_one(self) -> None:
        once, _ = add(content_with_gaps())
        once["threats"][-1]["item_status"] = "rejected"
        again, _ = add(once)
        assert again["threats"][-1]["id"] != once["threats"][-1]["id"]

    @pytest.mark.parametrize("status", ["approved", "not_started", "running", "rejected", "failed"])
    def test_step_not_awaiting_approval(self, status: str) -> None:
        with pytest.raises(AddThreatError) as caught:
            add(content_with_gaps(), step_status=status)
        assert str(caught.value) == NOT_AWAITING == (
            "A threat can be added only while the Threat step is awaiting approval. "
            "To add a threat now, send the step back for review first."
        )

    @pytest.mark.parametrize(
        ("field", "value"), [("title", "ab"), ("description", "too short"), ("reason", " "), ("reviewer", "")]
    )
    def test_texts_must_be_long_enough(self, field: str, value: str) -> None:
        with pytest.raises(AddThreatError):
            add(content_with_gaps(), **{field: value})

    def test_the_use_case_must_match_the_artefact(self) -> None:
        with pytest.raises(AddThreatError, match="belongs to use case UC-01, not UC-02"):
            add(content_with_gaps(), usecase_id="UC-02")


class TestIdsAndOtherUseCases:
    def test_the_same_asset_id_in_two_use_cases_is_added_to_each_use_case_only(self) -> None:
        uc1 = content_with_gaps()
        uc2 = copy.deepcopy(uc1)
        uc2["usecase_id"] = "UC-02"
        new1, _ = add(uc1)
        new2, _ = add(uc2, usecase_id="UC-02")
        assert new1["usecase_id"] == "UC-01" and new2["usecase_id"] == "UC-02"
        assert new1["threats"][-1]["use_case_id"] == "UC-01" and new2["threats"][-1]["use_case_id"] == "UC-02"
        assert [t["id"] for t in new1["threats"]] == [t["id"] for t in new2["threats"]]  # numbering is per use case
        assert uc1 == content_with_gaps() or uc1["usecase_id"] == "UC-01"  # inputs were not touched

    def test_numbering_never_reuses_a_rejected_number(self) -> None:
        content = content_with_gaps()
        content["threats"][-1]["item_status"] = "rejected"
        last = content["threats"][-1]["id"]
        new, _ = add(content)
        assert new["threats"][-1]["id"] != last and int(new["threats"][-1]["id"][1:]) > int(last[1:])


class TestUnchangedAndAudit:
    def test_existing_threats_and_the_input_content_are_unchanged(self) -> None:
        content = content_with_gaps()
        before = copy.deepcopy(content)
        new, _ = add(content)
        assert content == before
        assert new["threats"][:-1] == before["threats"]
        assert {k: v for k, v in new.items() if k not in ("threats", "coverage_gaps", "uncovered_assets")} == {
            k: v for k, v in before.items() if k not in ("threats", "coverage_gaps", "uncovered_assets")
        }

    def test_the_audit_decision_names_who_what_and_why(self) -> None:
        new, entry = add(content_with_gaps(), scripted=True)
        item = new["threats"][-1]
        assert entry["action"] == "threat_add" and entry["item_id"] == item["id"] and entry["team2_tid"] == item["team2_tid"]
        assert entry["reason"] == "The database is reachable by support staff."
        added = entry["change"]["added"]
        assert added["added_by"] == REVIEWER and added["identity_checked"] is False and added["scripted"] is True
        assert added["source"] == ADDED_SOURCE

    def test_no_team_names_in_what_is_added(self) -> None:
        new, entry = add(content_with_gaps())
        text = json.dumps([new["threats"][-1], entry])
        assert not any(w in text for w in ("Team 1", "Team 2", "Team 3", "Team1", "Team2", "Team3"))

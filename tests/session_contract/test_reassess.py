"""Reassessing one risk: the tables re-rate it, the baseline stays, the source is the expert."""

from __future__ import annotations

import copy
from typing import Any

import pytest

from agents.risk_agent.engine import RatingsError
from agents.team2_contract.reassess import reassess_in_content, reassess_risk
from tests.session_contract.test_agents import TestRiskAgent

WHO = "Test Reviewer"
WHY = "the lock can only be reached in person"


def content() -> dict[str, Any]:
    return TestRiskAgent().run()


class TestReassessRisk:
    def test_the_tables_re_rate_the_risk_and_the_source_becomes_the_expert(self) -> None:
        item = content()["risks"][0]
        assert (item["attack_feasibility"], item["risk"], item["feasibility_points"]) == ("Medium", "High", 18)
        new, _ = reassess_risk(item, reviewer=WHO, reason=WHY, factors={"window": "difficult", "equipment": "bespoke"})
        assert new["feasibility_factors"]["window"] == "difficult" and new["feasibility_factors"]["equipment"] == "bespoke"
        assert (new["feasibility_points"], new["attack_feasibility"], new["risk"]) == (27, "Low", "Medium")
        assert new["suggestion_source"] == "expert" and new["ai_suggested"] is False
        assert WHO in new["suggestion_basis"] and WHY in new["suggestion_basis"]
        assert "window moderate to difficult" in new["suggestion_basis"]
        assert "Risk matrix: Major impact with Low feasibility gives Medium risk." in new["justification"]

    def test_an_impact_axis_can_be_changed_too(self) -> None:
        item = content()["risks"][0]
        new, _ = reassess_risk(item, reviewer=WHO, reason=WHY, impact={"operational": "Moderate"})
        assert new["overall_impact"] == "Moderate" and new["impact"]["operational"] == "Moderate"
        assert new["feasibility_factors"] == item["feasibility_factors"]

    def test_the_baseline_and_what_the_model_changed_stay_on_the_record(self) -> None:
        item = content()["risks"][0]
        item.update(
            baseline_factors=item["feasibility_factors"], baseline_rule_ids=["IB-1", "FB-1"],
            baseline_impact=item["impact"], model_view_note="model's view, not a rating",
            rating_adjustments=[{"item": "window", "span": None, "reason": "attack_vector", "accepted": False,
                                 "to_value": "moderate", "note_only": False, "from_value": "easy",
                                 "span_field": None, "rejected_because": "no evidence in record"}],
        )
        new, _ = reassess_risk(item, reviewer=WHO, reason=WHY, factors={"window": "difficult"})
        for key in ("baseline_factors", "baseline_rule_ids", "baseline_impact", "model_view_note", "rating_adjustments"):
            assert new[key] == item[key], key

    def test_the_treatment_and_the_decision_are_cleared_for_a_new_decision(self) -> None:
        item = content()["risks"][0]
        item.update(status="approved", approved_by="Someone", treatment="Reduce", treatment_rationale="x",
                    residual_risk="Low", residual_basis="y", adjusted_risk="Low", adjustment_reason="z")
        new, _ = reassess_risk(item, reviewer=WHO, reason=WHY, factors={"window": "difficult"})
        assert new["status"] == "pending_human" and new["approved_by"] is None
        for key in ("treatment", "treatment_rationale", "residual_risk", "residual_basis", "adjusted_risk"):
            assert new[key] is None, key

    def test_the_audit_entry_names_the_old_and_the_new_rating(self) -> None:
        item = content()["risks"][0]
        original = copy.deepcopy(item)
        new, audit = reassess_risk(item, reviewer=WHO, reason=WHY, factors={"window": "difficult"})
        assert item == original, "the input item must not be changed"
        assert audit["action"] == "risk_reassess" and audit["reviewer"] == WHO and audit["reason"] == WHY
        assert audit["item_id"] == "T1" and audit["team2_tid"] == item["tid"]
        assert audit["from"]["risk"] == "High" and audit["to"]["risk"] == new["risk"]
        assert audit["from"]["suggestion_source"] == "llm" and audit["to"]["suggestion_source"] == "expert"
        assert audit["from"]["feasibility_factors"]["window"] == "moderate"
        assert audit["to"]["feasibility_factors"]["window"] == "difficult"

    @pytest.mark.parametrize(
        ("kwargs", "message"),
        [
            ({"reviewer": "", "reason": WHY, "factors": {"window": "difficult"}}, "name"),
            ({"reviewer": WHO, "reason": "no", "factors": {"window": "difficult"}}, "reason"),
            ({"reviewer": WHO, "reason": WHY}, "at least one"),
            ({"reviewer": WHO, "reason": WHY, "factors": {"window": "moderate"}}, "nothing changed"),
        ],
    )
    def test_a_reassessment_needs_a_name_a_reason_and_a_change(self, kwargs: dict[str, Any], message: str) -> None:
        with pytest.raises(ValueError, match=message):
            reassess_risk(content()["risks"][0], **kwargs)

    def test_a_value_outside_the_tables_is_refused(self) -> None:
        with pytest.raises(RatingsError, match="window"):
            reassess_risk(content()["risks"][0], reviewer=WHO, reason=WHY, factors={"window": "invisible"})


class TestReassessInContent:
    def test_the_risks_of_the_same_asset_are_renumbered(self) -> None:
        data = content()
        first = data["risks"][0]
        second = {**copy.deepcopy(first), "tid": "THR-OTHER", "threat_id": "T9", "risk_id": "RISK-THR-OTHER"}
        data["risks"] = [first, second]
        assert [r["rank_in_asset"] for r in data["risks"]] == [1, 1]
        out, audit = reassess_in_content(data, "T1", reviewer=WHO, reason=WHY,
                                         factors={"window": "difficult", "equipment": "bespoke"})
        ranks = {r["threat_id"]: (r["risk"], r["rank_in_asset"]) for r in out["risks"]}
        assert ranks == {"T1": ("Medium", 2), "T9": ("High", 1)}
        assert audit["item_id"] == "T1" and out is not data

    def test_an_unknown_threat_is_refused(self) -> None:
        with pytest.raises(ValueError, match="T99 is not a risk"):
            reassess_in_content(content(), "T99", reviewer=WHO, reason=WHY, factors={"window": "difficult"})

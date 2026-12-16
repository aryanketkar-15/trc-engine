"""Phase 6b: rule baseline, treatment suggestion, computed residual risk and the model settings."""

from __future__ import annotations

from typing import Any, ClassVar

import pytest

from agents.risk_agent import baseline, engine
from agents.risk_agent.engine import Ratings, RatingsError
from agents.risk_agent.schemas import (
    ControlEffect,
    Feasibility,
    ImpactLevel,
    ImpactRatings,
    RiskInput,
    RiskLevel,
    Treatment,
    TreatmentDecision,
)
from agents.threat_agent.schemas import AssetModel, DFDContext, SecurityAttributes
from tests.risk_agent.unit.test_risk_engine import _threat


@pytest.fixture(scope="module")
def ratings() -> Ratings:
    return Ratings.load()


def _asset(zone: str, interfaces: list[str], location: str = "x", **props: bool) -> AssetModel:
    return AssetModel(
        asset_id="AS-1",
        name="Door command",
        location=location,
        security_attributes=SecurityAttributes(**({"integrity": True} | props)),
        dfd_context=DFDContext(interfaces=interfaces, trust_zone=zone),
    )


class TestExposure:
    @pytest.mark.parametrize(
        ("zone", "interfaces", "klass", "window", "equipment"),
        [
            ("cloud zone", ["HTTPS"], "remote", "easy", "standard"),
            ("phone zone", ["encrypted BLE"], "near", "moderate", "specialized"),
            ("boot zone to device zone", ["internal bus"], "on-device", "difficult", "specialized"),
            ("untrusted", ["internal API"], "not stated", "moderate", "standard"),
        ],
    )
    def test_class_follows_where_the_asset_sits(
        self, ratings: Ratings, zone: str, interfaces: list[str], klass: str, window: str,
        equipment: str,
    ) -> None:
        got = baseline.exposure(_asset(zone, interfaces), ratings)
        assert (got["class"], got["window"], got["equipment"]) == (klass, window, equipment)

    def test_the_easiest_route_wins(self, ratings: Ratings) -> None:
        got = baseline.exposure(_asset("device zone to cloud zone", ["internal bus"]), ratings)
        assert got["class"] == "remote"

    def test_words_are_matched_whole(self, ratings: Ratings) -> None:
        # "table" must not count as BLE, "total" must not count as OTA
        assert baseline.exposure(_asset("untrusted", ["table", "total"]), ratings)["class"] == "not stated"


class TestBaselineRatings:
    def test_a_required_property_is_rated_major_on_its_axis(self, ratings: Ratings) -> None:
        impact, factors, rule_ids, text = baseline.baseline_ratings(
            _threat("AS-1", "T-1", "Tampering"), _asset("cloud zone", ["HTTPS"]), ratings
        )
        assert impact.operational == ImpactLevel.MAJOR and impact.privacy is None
        assert rule_ids[0] == "IB-1" and "FB-1" in rule_ids and "FB-5" in rule_ids
        assert (factors.window, factors.equipment) == ("easy", "standard")
        assert (factors.elapsed_time, factors.expertise, factors.knowledge) == (
            "1_month", "proficient", "restricted",
        )
        assert "IB-1" in text

    def test_a_property_the_asset_does_not_need_is_moderate(self, ratings: Ratings) -> None:
        impact, *_ = baseline.baseline_ratings(
            _threat("AS-1", "T-1", "InformationDisclosure"), _asset("cloud zone", ["HTTPS"]), ratings
        )
        assert impact.privacy == ImpactLevel.MODERATE

    def test_the_same_input_gives_the_same_baseline(self, ratings: Ratings) -> None:
        a = baseline.baseline_ratings(_threat(), _asset("cloud zone", ["HTTPS"]), ratings)
        b = baseline.baseline_ratings(_threat(), _asset("cloud zone", ["HTTPS"]), ratings)
        assert a == b


class TestEvidenceTable:
    """One test per row of the evidence table, and the rejected and downward cases."""

    FIELDS: ClassVar[dict[str, str]] = {
        "attack_vector": "Replaying a captured BLE unlock command.",
        "why_applicable": "The command has no freshness check at all.",
        "catalogue_reference": "CAPEC-94",
        "asset_name": "Door command",
        "damage_scenario": "if it is compromised, a stranger can open the door",
        "interfaces": "encrypted BLE",
        "trust_zone": "phone zone",
        "location": "Homeowner to mobile app",
    }

    def _run(self, ratings: Ratings, proposed: list[dict[str, Any]]) -> Any:
        impact = ImpactRatings(operational=ImpactLevel.MAJOR)
        _, factors, *_ = baseline.baseline_ratings(
            _threat(), _asset("phone zone", ["encrypted BLE"]), ratings
        )  # window moderate, equipment specialized
        return (*baseline.apply_adjustments(impact, factors, proposed, self.FIELDS, ratings), factors)

    def test_impact_axis_row_is_a_note_never_a_rating(self, ratings: Ratings) -> None:
        impact, _, done, _ = self._run(
            ratings,
            [{"item": "operational", "to": "Severe", "reason": "a stranger can open the door"}],
        )
        assert impact.operational == ImpactLevel.MAJOR
        assert done[0].accepted is False and done[0].note_only is True
        assert "no evidence in record" in (done[0].rejected_because or "")

    @pytest.mark.parametrize(
        ("item", "to"),
        [("elapsed_time", "2_months"), ("expertise", "expert"), ("knowledge", "sensitive")],
    )
    def test_data_gap_row_is_a_note_never_a_rating(
        self, ratings: Ratings, item: str, to: str
    ) -> None:
        _, factors, done, base = self._run(
            ratings,
            [{"item": item, "to": to, "reason": "Replaying a captured BLE unlock command"}],
        )
        assert factors == base and done[0].note_only and not done[0].accepted

    def test_window_may_move_one_step_down_with_a_four_word_span(self, ratings: Ratings) -> None:
        _, factors, done, _ = self._run(
            ratings,
            [{"item": "window", "to": "easy", "reason": "Replaying a captured BLE unlock is possible"}],
        )
        assert factors.window == "easy" and done[0].accepted
        assert done[0].span == "replaying a captured ble unlock"
        assert done[0].span_field == "attack_vector"

    def test_window_may_move_one_step_up_the_same_way(self, ratings: Ratings) -> None:
        _, factors, done, _ = self._run(
            ratings,
            [{"item": "window", "to": "difficult", "reason": "no freshness check at all, so it waits"}],
        )
        assert factors.window == "difficult" and done[0].span_field == "why_applicable"
        assert done[0].span == "no freshness check at all"

    def test_equipment_follows_the_same_rule_downward(self, ratings: Ratings) -> None:
        _, factors, done, base = self._run(
            ratings,
            [{"item": "equipment", "to": "standard", "reason": "a captured BLE unlock command is enough"}],
        )
        assert base.equipment == "specialized" and factors.equipment == "standard"
        assert done[0].accepted and done[0].to_value == "standard"

    @pytest.mark.parametrize(
        ("entry", "why"),
        [
            ({"item": "window", "to": "easy", "reason": "a captured BLE only here"}, "at most 3"),
            ({"item": "window", "to": "easy", "reason": "it feels easier to reach somehow"}, "at most"),
            ({"item": "window", "to": "unlimited", "reason": "Replaying a captured BLE unlock command"}, "more than 1 step"),
            ({"item": "window", "to": "tomorrow", "reason": "Replaying a captured BLE unlock command"}, "not on the scale"),
            ({"item": "window", "to": "moderate", "reason": "Replaying a captured BLE unlock command"}, "no change"),
            # words repeated only from fields the baseline already used do not count
            ({"item": "equipment", "to": "bespoke", "reason": "Homeowner to mobile app encrypted"}, "at most"),
            ({"item": "colour", "to": "red", "reason": "Replaying a captured BLE unlock command"}, "not a rated item"),
        ],
    )
    def test_a_change_without_enough_evidence_is_rejected_and_recorded(
        self, ratings: Ratings, entry: dict[str, Any], why: str
    ) -> None:
        _, factors, done, base = self._run(ratings, [entry])
        assert done[0].accepted is False and why in (done[0].rejected_because or "")
        assert factors == base and done[0].span is None

    def test_an_item_is_adjusted_only_once(self, ratings: Ratings) -> None:
        quote = "Replaying a captured BLE unlock command"
        _, factors, done, _ = self._run(
            ratings,
            [
                {"item": "window", "to": "easy", "reason": quote},
                {"item": "window", "to": "difficult", "reason": quote},
            ],
        )
        assert [a.accepted for a in done] == [True, False] and factors.window == "easy"

    def test_the_rules_file_says_the_same(self, ratings: Ratings) -> None:
        pol = ratings.baseline["adjustment_policy"]
        assert pol["impact"]["model_may_change"] is False
        assert pol["data_gap_factors"]["items"] == ["elapsed_time", "expertise", "knowledge"]
        assert pol["evidence_factors"]["items"] == ["window", "equipment"]
        assert pol["evidence_factors"]["min_span_words"] == 4 and ratings.version == "v3"


class TestTreatmentSuggestion:
    def _suggest(self, ratings: Ratings, **kw: Any) -> Any:
        base = {
            "effective_risk": RiskLevel.HIGH,
            "feasibility": Feasibility.MEDIUM,
            "overall_impact": ImpactLevel.MAJOR,
            "safety": None,
            "trust_zone": "device zone",
        }
        return baseline.suggest_treatment(**(base | kw), ratings=ratings)

    def test_low_risk_is_retained_by_tr1(self, ratings: Ratings) -> None:
        t, rule, _, _ = self._suggest(ratings, effective_risk=RiskLevel.LOW)
        assert (t, rule) == (Treatment.RETAIN, "TR-1")

    def test_a_major_safety_impact_is_reduced_by_tr2(self, ratings: Ratings) -> None:
        t, rule, _, _ = self._suggest(ratings, safety=ImpactLevel.MAJOR)
        assert (t, rule) == (Treatment.REDUCE, "TR-2")

    def test_other_risks_are_reduced_by_tr4(self, ratings: Ratings) -> None:
        t, rule, _, _ = self._suggest(ratings, effective_risk=RiskLevel.MEDIUM)
        assert (t, rule) == (Treatment.REDUCE, "TR-4")

    def test_share_is_only_a_hint_and_never_the_suggestion(self, ratings: Ratings) -> None:
        t, _, _, hints = self._suggest(
            ratings, effective_risk=RiskLevel.MEDIUM, trust_zone="cloud zone"
        )
        assert t == Treatment.REDUCE
        assert any("possible Share: crosses a cloud zone, expert to decide" in h for h in hints)

    def test_avoid_is_only_a_hint_for_high_high_severe(self, ratings: Ratings) -> None:
        t, _, _, hints = self._suggest(
            ratings, feasibility=Feasibility.HIGH, overall_impact=ImpactLevel.SEVERE
        )
        assert t == Treatment.REDUCE and any(h.startswith("consider Avoid") for h in hints)

    def test_no_rule_ever_suggests_share_or_avoid(self, ratings: Ratings) -> None:
        assert {r["treatment"] for r in ratings.treatment["rules"]} <= {"Retain", "Reduce"}


def _assessment(ratings: Ratings, feasibility: str = "Medium", **axes: ImpactLevel) -> Any:
    ri = RiskInput(
        tid="THR-1",
        impact=ImpactRatings(**(axes or {"operational": ImpactLevel.SEVERE})),
        attack_feasibility=Feasibility(feasibility),
    )
    return engine.score(_threat("AS-1", "THR-1"), ri, ratings)


def _decide(**kw: Any) -> TreatmentDecision:
    return TreatmentDecision(rationale="add a control", approver="Dr. A", **kw)


class TestResidualRisk:
    def test_reduce_without_a_control_effect_cannot_be_decided(self) -> None:
        with pytest.raises(ValueError, match="not yet rated"):
            _decide(treatment=Treatment.REDUCE, residual_reason="x")

    def test_assumed_levels_are_computed_from_the_matrix(self, ratings: Ratings) -> None:
        a = _assessment(ratings, "High", operational=ImpactLevel.MAJOR)  # Major x High = High
        effect = ControlEffect(
            description="scripted control", assumed_levels_harder=1, assumption_id="AUTO-R1", scripted=True
        )
        done = engine.apply_treatment(
            a, _decide(treatment=Treatment.REDUCE, control_effect=effect), ratings=ratings
        )
        # one level harder: High -> Medium feasibility; Major x Medium is still High
        assert done.residual_risk == RiskLevel.HIGH
        assert done.residual_detail is not None
        assert done.residual_detail["assumption_id"] == "AUTO-R1" and done.residual_detail["scripted"]

    def test_two_levels_harder_reach_medium(self, ratings: Ratings) -> None:
        a = _assessment(ratings, "High", operational=ImpactLevel.MAJOR)
        effect = ControlEffect(
            description="strong control", assumed_levels_harder=2, assumption_id="TEST"
        )
        done = engine.apply_treatment(
            a, _decide(treatment=Treatment.REDUCE, control_effect=effect), ratings=ratings
        )
        assert done.residual_risk == RiskLevel.MEDIUM

    def test_factor_changes_are_added_up_with_the_same_points(self, ratings: Ratings) -> None:
        ri = RiskInput(
            tid="THR-1",
            impact=ImpactRatings(operational=ImpactLevel.MAJOR),
            feasibility_factors={
                "elapsed_time": "1_day", "expertise": "layman", "knowledge": "public",
                "window": "unlimited", "equipment": "standard",
            },
        )
        a = engine.score(_threat("AS-1", "THR-1"), ri, ratings)
        assert a.attack_feasibility == Feasibility.HIGH
        effect = ControlEffect(
            description="secure element and signed commands",
            feasibility_factors={"expertise": "expert", "equipment": "bespoke", "knowledge": "sensitive"},
        )
        done = engine.apply_treatment(
            a, _decide(treatment=Treatment.REDUCE, control_effect=effect), ratings=ratings
        )
        assert done.residual_detail is not None and done.residual_detail["points_after"] == 20
        assert done.residual_detail["feasibility_after"] == "Low"
        assert done.residual_risk == RiskLevel.MEDIUM  # Major x Low

    def test_a_control_cannot_make_the_attack_easier(self, ratings: Ratings) -> None:
        ri = RiskInput(
            tid="THR-1",
            impact=ImpactRatings(operational=ImpactLevel.MAJOR),
            feasibility_factors={
                "elapsed_time": "1_month", "expertise": "expert", "knowledge": "public",
                "window": "easy", "equipment": "standard",
            },
        )
        a = engine.score(_threat("AS-1", "THR-1"), ri, ratings)
        effect = ControlEffect(description="a bad idea", feasibility_factors={"expertise": "layman"})
        with pytest.raises(RatingsError, match="easier"):
            engine.apply_treatment(
                a, _decide(treatment=Treatment.REDUCE, control_effect=effect), ratings=ratings
            )

    def test_a_stated_residual_must_match_the_computed_one(self, ratings: Ratings) -> None:
        a = _assessment(ratings, "High", operational=ImpactLevel.MAJOR)
        effect = ControlEffect(description="control", assumed_levels_harder=1, assumption_id="T")
        with pytest.raises(RatingsError, match="computed as High"):
            engine.apply_treatment(
                a,
                _decide(treatment=Treatment.REDUCE, control_effect=effect, residual_risk=RiskLevel.LOW),
                ratings=ratings,
            )

    def test_avoid_gives_low_by_rule_rr2(self, ratings: Ratings) -> None:
        done = engine.apply_treatment(
            _assessment(ratings), _decide(treatment=Treatment.AVOID), ratings=ratings
        )
        assert done.residual_risk == RiskLevel.LOW and "RR-2" in (done.residual_basis or "")

    def test_a_control_effect_must_name_something(self) -> None:
        with pytest.raises(ValueError, match="at least one"):
            ControlEffect(description="nothing changes")


class TestTreatmentFieldsOnTheRecord:
    def test_annotate_adds_suggestion_rule_and_hints(self, ratings: Ratings) -> None:
        a = _assessment(ratings, "Low", operational=ImpactLevel.MAJOR)  # Medium risk
        out = baseline.annotate_treatment(a, _asset("cloud zone", ["HTTPS"]), ratings)
        assert out.suggested_treatment == Treatment.REDUCE and out.suggested_treatment_rule == "TR-4"
        assert any("possible Share" in h for h in out.treatment_hints)
        assert out.treatment is None  # the expert's choice stays empty


class TestModelSettings:
    def test_rating_calls_send_a_fixed_temperature_and_seed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agents.risk_agent import suggester

        seen: dict[str, Any] = {}

        def fake(**kw: Any) -> str:
            seen.update(kw)
            return '{"adjustments": []}'

        monkeypatch.setenv("USE_LIVE_LLM", "true")
        monkeypatch.setattr(
            suggester, "get_settings", lambda: type("S", (), {"USE_LIVE_LLM": True})()
        )
        monkeypatch.setattr(suggester, "chat_completion", fake)
        s = suggester.suggest(_threat(), None, {k: list(v) for k, v in Ratings.load().points.items()})
        assert seen["temperature"] == 0.0 and seen["seed"] == suggester.RATING_SEED
        assert s.rating_settings is not None
        assert s.rating_settings["seed"] == suggester.RATING_SEED
        assert s.rating_settings["prompt_version"] == suggester.PROMPT_VERSION

    def test_client_sends_the_settings_only_when_given_and_logs_them(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import common.llm_client as client

        calls: list[dict[str, Any]] = []

        class _Completions:
            def create(self, **kw: Any) -> Any:
                calls.append(kw)
                msg = type("M", (), {"content": "ok"})()
                return type("C", (), {"choices": [type("Ch", (), {"message": msg})()]})()

        fake_client = type("Cl", (), {"chat": type("Ch", (), {"completions": _Completions()})()})()
        client._call_api(fake_client, "m", "s", "u")
        client._call_api(fake_client, "m", "s", "u", temperature=0.0, seed=7)
        assert "temperature" not in calls[0] and "seed" not in calls[0]
        assert calls[1]["temperature"] == 0.0 and calls[1]["seed"] == 7

    def test_the_audit_listener_receives_temperature_and_seed(self) -> None:
        from common import llm_audit

        got: list[dict[str, Any]] = []
        llm_audit.add_call_listener(got.append)
        try:
            llm_audit.record_call(
                run_id="r", model="m", prompt_version="p", system_prompt="s", user_prompt="u",
                response="x", latency_ms=1, temperature=0.0, seed=5,
            )
        finally:
            llm_audit.remove_call_listener(got.append)
        assert got[0]["temperature"] == 0.0 and got[0]["seed"] == 5

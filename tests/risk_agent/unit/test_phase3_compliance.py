"""Phase 3: asset criticality, citations, protection targets and the guarded LLM rationale."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from agents.compliance_agent import claims, explainer
from agents.compliance_agent import engine as cengine
from agents.compliance_agent.engine import ComplianceDecision, Rules
from agents.risk_agent import engine, report
from agents.risk_agent.engine import Ratings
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
from agents.threat_agent.schemas import SecurityAttributes
from common.llm_client import chat_completion
from scrp.state_manager import StateManager
from tests.risk_agent.unit.test_risk_engine import _inp, _threat

CHUNKS = [
    {
        "standard": "Common Criteria",
        "doc": "CEM:2022 R1",
        "locator": "p. 464.1",
        "text": "Table B.3 rating of vulnerabilities",
        "similarity": 0.72,
    },
    {
        "standard": "JIL",
        "doc": "JIL v3.2.1",
        "locator": "p. 30.2",
        "text": "Table 14",
        "similarity": 0.6,
    },
]


EFFECT = ControlEffect(
    description="test control", assumed_levels_harder=1, assumption_id="TEST"
)


@pytest.fixture(scope="module")
def rules() -> Rules:
    return Rules.load()


def _risk(
    tid: str = "THR-1",
    asset: str = "AS-1",
    impact: ImpactLevel = ImpactLevel.MODERATE,
    feasibility: Feasibility = Feasibility.MEDIUM,
) -> Any:
    ri = RiskInput(
        tid=tid, impact=ImpactRatings(operational=impact), attack_feasibility=feasibility
    )
    return engine.apply_treatment(
        engine.score(_threat(asset, tid), ri, Ratings.load()),
        TreatmentDecision(
            treatment=Treatment.REDUCE,
            rationale="add a control",
            control_effect=EFFECT,
            residual_reason="control added",
            approver="Dr. A",
        ),
    )


def _asset(c: bool, i: bool, a: bool, auth: bool) -> Any:
    return (
        _inp()
        .assets[0]
        .model_copy(
            update={
                "security_attributes": SecurityAttributes(
                    confidentiality=c, integrity=i, availability=a, authenticity=auth
                )
            }
        )
    )


class TestCriticality:
    @pytest.mark.parametrize(
        ("flags", "level"),
        [
            ((True, True, True, True), "High"),
            ((True, True, True, False), "High"),
            ((False, True, True, True), "Medium"),
            ((True, True, False, True), "Medium"),
            ((False, True, True, False), "Medium"),
            ((True, False, False, False), "Low"),
            ((False, False, False, False), "Low"),
        ],
    )
    def test_level_follows_the_required_properties(
        self, rules: Rules, flags: tuple[bool, ...], level: str
    ) -> None:
        assert cengine.asset_criticality(_asset(*flags), rules) == level

    def test_no_asset_facts_means_unknown(self, rules: Rules) -> None:
        assert cengine.asset_criticality(None, rules) == cengine.UNKNOWN

    def test_high_criticality_raises_a_medium_risk(self, rules: Rules) -> None:
        risk = _risk()  # Moderate impact, Medium feasibility -> Medium risk
        assert risk.effective_risk == RiskLevel.MEDIUM
        plain = cengine.propose(risk, rules)
        assert (plain.attacker_class, plain.rule_id) == ("Enhanced-Basic", "CR-2")
        raised = cengine.propose(risk, rules, criticality="High")
        assert (raised.attacker_class, raised.rule_id) == ("Moderate", "CR-2+CR-5")
        assert raised.asset_criticality == "High" and "criticality High" in raised.justification

    def test_lower_criticality_changes_nothing(self, rules: Rules) -> None:
        assert cengine.propose(_risk(), rules, criticality="Low").attacker_class == "Enhanced-Basic"

    def test_confirm_keeps_the_criticality(self, rules: Rules) -> None:
        rec = cengine.confirm(
            _risk(), rules, ComplianceDecision(approver="Dr. A"), criticality="High"
        )
        assert rec.attacker_class == "Moderate" and rec.asset_criticality == "High"
        assert rec.suggested_attacker_class == "Moderate" and not rec.overridden


class TestCitations:
    def test_every_record_cites_the_standards(self, rules: Rules) -> None:
        rec = cengine.propose(_risk(), rules)
        assert {(c["doc"], c["locator"]) for c in rec.citations} == {
            ("CEM:2022 R1", "p. 464.1"),
            ("JIL Application of Attack Potential to Smartcards v3.2.1", "p. 30.2"),
            ("GlobalPlatform SESIP Methodology v1.2 (GP_FST_070)", "Table B-2, p. 77"),
        }


class TestProtectionTargets:
    def test_strongest_class_wins_per_asset_and_for_the_product(self, rules: Rules) -> None:
        records = [
            cengine.propose(_risk("THR-A", "AS-1"), rules),  # Enhanced-Basic
            cengine.propose(_risk("THR-B", "AS-1", ImpactLevel.SEVERE), rules),  # Moderate
            cengine.propose(_risk("THR-C", "AS-2"), rules),  # Enhanced-Basic
        ]
        out = cengine.protection_targets(records, rules)
        assert out["per_asset"]["AS-1"]["attacker_class"] == "Moderate"
        assert out["per_asset"]["AS-1"]["driven_by"] == ["THR-B"]
        assert out["per_asset"]["AS-2"]["cc_eal"] == "EAL2+"
        assert out["product"]["sesip_level"] == "SESIP 4"

    def test_same_asset_id_in_two_use_cases_is_not_merged(self, rules: Rules) -> None:
        a = cengine.propose(_risk("THR-A", "AS-1"), rules).model_copy(
            update={"use_case_id": "UC-01"}
        )
        b = cengine.propose(_risk("THR-B", "AS-1", ImpactLevel.SEVERE), rules).model_copy(
            update={"use_case_id": "UC-02"}
        )
        out = cengine.protection_targets([a, b], rules)
        assert sorted(out["per_asset"]) == ["UC-01/AS-1", "UC-02/AS-1"]
        assert out["per_asset"]["UC-01/AS-1"]["driven_by"] == ["THR-A"]
        assert out["per_asset"]["UC-02/AS-1"]["driven_by"] == ["THR-B"]
        assert out["product"]["driven_by"] == ["THR-B"]

    def test_one_use_case_keeps_the_plain_asset_id(self, rules: Rules) -> None:
        a = cengine.propose(_risk("THR-A", "AS-1"), rules).model_copy(
            update={"use_case_id": "UC-01"}
        )
        assert list(cengine.protection_targets([a], rules)["per_asset"]) == ["AS-1"]

    def test_report_of_one_use_case_shows_only_its_own_assets(
        self, tmp_path: Path, rules: Rules
    ) -> None:
        sm = StateManager(tmp_path / "s.json")
        for uc, asset, tid in (("UC-01", "AS-1", "THR-1"), ("UC-02", "AS-4", "THR-2")):
            risk = _risk(tid, asset, ImpactLevel.SEVERE).model_copy(update={"use_case_id": uc})
            threat = _threat(asset, tid).model_copy(update={"use_case_id": uc})
            sm.commit_approved_run(threat.run_id, [threat])
            sm.commit_risk_assessments([risk.model_dump(mode="json")])
            rec = cengine.confirm(risk, rules, ComplianceDecision(approver="Dr. A"))
            sm.commit_compliance_records([rec.model_dump(mode="json")])
        data = report.build_report(sm, use_case_id="UC-01")
        assert list(data["protection_targets"]["per_asset"]) == ["AS-1"]

    def test_no_records_means_no_product_target(self, rules: Rules) -> None:
        assert cengine.protection_targets([], rules) == {"per_asset": {}, "product": None}

    def test_report_shows_the_targets(self, tmp_path: Path, rules: Rules) -> None:
        sm = StateManager(tmp_path / "s.json")
        risk = _risk(impact=ImpactLevel.SEVERE)
        threat = _threat("AS-1", risk.tid)
        sm.commit_approved_run(threat.run_id, [threat])
        sm.commit_risk_assessments([risk.model_dump(mode="json")])
        rec = cengine.confirm(risk, rules, ComplianceDecision(approver="Dr. A"))
        sm.commit_compliance_records([rec.model_dump(mode="json")])
        data = report.build_report(sm)
        assert data["protection_targets"]["product"]["cc_eal"] == "EAL4+"
        md = report.to_markdown(data)
        assert "## Required protection level" in md and "| Product | Moderate |" in md


TABLE_B3 = (
    "Vulnerability assessment Page 464 of 471 Table B.3 - Rating of vulnerabilities and TOE "
    "resistance Values Attack potential required to exploit scenario: Meets assurance "
    "components: Failure of components: 0-9 Basic - AVA_VAN.1, AVA_VAN.2, AVA_VAN.3, AVA_VAN.4, "
    "AVA_VAN.5 10-13 Enhanced- Basic AVA_VAN.1, AVA_VAN.2 AVA_VAN.3, AVA_VAN.4, AVA_VAN.5 "
    "14-19 Moderate AVA_VAN.1, AVA_VAN.2, AVA_VAN.3 AVA_VAN.4, AVA_VAN.5 20-24 High AVA_VAN.1, "
    "AVA_VAN.2, AVA_VAN.3, AVA_VAN.4 AVA_VAN.5 =>25 Beyond High AVA_VAN.1, AVA_VAN.2, "
    "AVA_VAN.3, AVA_VAN.4, AVA_VAN.5 - An approach such as this cannot take account of every "
    "circumstance or factor, but should give a better indication of the level of resistance to "
    "attack required to achieve the standard ratings."
)


class TestDeterministicRationale:
    """The rationale holds no model text: the rule's sentence plus the standard's own words."""

    @pytest.fixture()
    def chunk(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            explainer,
            "fetch_chunk",
            lambda doc, loc: {
                "standard": "Common Criteria", "doc": doc, "locator": loc, "text": TABLE_B3,
            },
        )

    def _record(self, rules: Rules) -> Any:
        return cengine.propose(_risk(impact=ImpactLevel.SEVERE), rules)  # Moderate, EAL4+, SESIP 4

    def test_table_row_is_cut_out_per_class(self, rules: Rules) -> None:
        rx = rules.standards_quote["row_keyword_by_class"]
        assert explainer.table_row(TABLE_B3, rx["Moderate"]) == (
            "14-19 Moderate AVA_VAN.1, AVA_VAN.2, AVA_VAN.3 AVA_VAN.4, AVA_VAN.5"
        )
        assert explainer.table_row(TABLE_B3, rx["Basic"]).startswith("0-9 Basic - AVA_VAN.1")
        assert explainer.table_row(TABLE_B3, rx["High"]).startswith("20-24 High")
        assert "Beyond" not in explainer.table_row(TABLE_B3, rx["High"])

    def test_sentence_is_found_by_keyword(self, rules: Rules) -> None:
        sentence = explainer.sentence_with(TABLE_B3, rules.standards_quote["sentence_keyword"])
        assert sentence is not None and sentence.startswith("An approach such as this")

    def test_quote_carries_its_locator_and_goes_into_the_justification(
        self, chunk: None, rules: Rules
    ) -> None:
        rec = self._record(rules)
        out = explainer.attach(rec, explainer.explain(rec, "replay", rules))
        assert out.standards_quote is not None
        assert out.standards_quote["locator"] == "p. 464.1"
        assert "Standard (CEM:2022 R1, p. 464.1), verbatim" in out.justification
        assert out.attacker_class == rec.attacker_class and out.rule_id == rec.rule_id

    def test_attaching_twice_does_not_repeat_the_quote(self, chunk: None, rules: Rules) -> None:
        rec = self._record(rules)
        quote = explainer.explain(rec, "", rules)
        once = explainer.attach(rec, quote)
        assert explainer.attach(once, quote).justification == once.justification

    def test_no_knowledge_base_means_no_quote_and_no_error(
        self, monkeypatch: pytest.MonkeyPatch, rules: Rules
    ) -> None:
        monkeypatch.setattr(explainer, "fetch_chunk", lambda *_: None)
        rec = self._record(rules)
        assert explainer.explain(rec, "", rules) is None
        assert explainer.attach(rec, None) == rec

    def test_no_model_is_called(self, chunk: None, rules: Rules) -> None:
        assert not hasattr(explainer, "chat_completion")

    def test_the_rule_sentence_has_no_unsupported_claim(self, rules: Rules) -> None:
        rec = self._record(rules)
        sentence = rec.justification.split(" Standard (")[0]
        assert claims.unsupported_claims(sentence, rec, allowed_points=set()) == []
        assert "has not been tested" in sentence and f"Rule {rec.rule_id}" in sentence

    def test_authenticity_is_a_flag_not_a_count(self, rules: Rules) -> None:
        assert rules.version == "v3" and rules.criticality_properties == [
            "confidentiality", "integrity", "availability",
        ]
        rec = cengine.propose(_risk(), rules, criticality="Medium", authenticity_required=True)
        assert rec.authenticity_required is True and "authenticity required" in rec.justification
        assert cengine.authenticity_flag(_asset(False, False, False, True), rules) is True
        assert cengine.authenticity_flag(None, rules) is None


class TestClaimsChecker:
    @pytest.mark.parametrize(
        ("text", "claim"),
        [
            ("The TOE resists Moderate attackers.", "names the TOE"),
            ("The product was evaluated at EAL4+.", "says evaluated"),
            ("This has been demonstrated in tests.", "says demonstrated"),
            ("It withstood a skilled attacker.", "says withstood"),
            ("The design is resistant to replay.", "says is resistant"),
            ("It meets the requirement.", "says meets or achieves"),
            ("A total of 21 points is reached.", "quotes a points figure the record does not hold"),
            ("It needs AVA_VAN.5 instead.", "names a level the record does not hold"),
        ],
    )
    def test_each_unsupported_claim_is_found(self, rules: Rules, text: str, claim: str) -> None:
        rec = cengine.propose(_risk(impact=ImpactLevel.SEVERE), rules)
        assert claim in claims.unsupported_claims(text, rec)

    def test_a_points_figure_the_record_holds_is_allowed(self, rules: Rules) -> None:
        rec = cengine.propose(_risk(impact=ImpactLevel.SEVERE), rules)
        assert claims.unsupported_claims("A total of 21 points.", rec, allowed_points={21}) == []


class TestLlmTimeoutSetting:
    def test_timeout_comes_from_the_settings(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import common.llm_client as client

        seen: dict[str, Any] = {}

        class Fake:
            def __init__(self, **kw: Any) -> None:
                seen.update(kw)

        settings = type(
            "S",
            (),
            {
                "OPENAI_API_KEY": type("K", (), {"get_secret_value": lambda _self: "ollama"})(),
                "OPENAI_BASE_URL": "http://localhost:11434/v1",
                "LLM_TIMEOUT_SECONDS": 180.0,
            },
        )()
        monkeypatch.setattr(client, "get_settings", lambda: settings)
        monkeypatch.setattr(client.openai, "OpenAI", Fake)
        monkeypatch.setattr(client, "_call_api", lambda *_a, **_k: "ok")
        assert chat_completion("s", "u", model="llama3.1:8b") == "ok"
        assert seen["timeout"] == 180.0 and seen["base_url"] == "http://localhost:11434/v1"

"""The three agent classes: pure, wrapping the engines, with the surface Team 1's orchestrator expects."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agents.team2_contract import ComplianceAgent, RiskAgent, ThreatAgent
from agents.team2_contract.base import provider_label
from agents.threat_agent.schemas import KBCandidate, KBSource, STRIDECategory
from common import llm_audit
from tests.session_contract.helpers import (
    INPUTS,
    KB,
    SESSION,
    candidates,
    fake_generate,
    fake_suggest,
)


def threat_content(**over: Any) -> dict[str, Any]:
    agent = ThreatAgent(fetch=candidates, generate=fake_generate)
    record = agent.run(**{**INPUTS, "run_suffix": "TEST01", **over})
    return json.loads(record.model_dump_json())


def approved(content: dict[str, Any], key: str, field: str) -> dict[str, Any]:
    return {**content, key: [{**i, field: "approved"} for i in content[key]]}


class TestContractSurface:
    @pytest.mark.parametrize(
        ("cls", "name", "kind"),
        [
            (ThreatAgent, "threat_agent", "threat"),
            (RiskAgent, "risk_agent", "risk"),
            (ComplianceAgent, "compliance_agent", "compliance"),
        ],
    )
    def test_names_follow_step_agent_and_each_has_a_prompt_version(
        self, cls: Any, name: str, kind: str
    ) -> None:
        agent = cls()
        assert agent.name == name and agent.artefact_type == kind
        assert agent.name == f"{agent.artefact_type}_agent"
        assert agent.prompt_template_version
        assert callable(agent.run) and callable(agent.reset_calls) and callable(agent.audit_meta)

    def test_audit_meta_without_calls_names_the_agent_only(self) -> None:
        meta = ThreatAgent().audit_meta()
        assert meta == {
            "agent": "threat_agent",
            "prompt_template_version": ThreatAgent.prompt_template_version,
            "llm_calls": 0,
        }

    def test_audit_meta_reports_each_call_as_a_digest_never_the_prompt(self) -> None:
        agent = RiskAgent()
        with agent.tracking():
            llm_audit.record_call(
                run_id="R",
                model="llama3.1:8b",
                prompt_version="risk-suggest-v2",
                system_prompt="system text",
                user_prompt="mail me at owner@example.com",
                response="{}",
                latency_ms=1500,
            )
        meta = agent.audit_meta()
        assert meta["llm_calls"] == 1 and meta["llm_model"] == "llama3.1:8b"
        assert meta["llm_seconds"] == 1.5 and meta["llm_attempts"] == 1
        # nobody masked this prompt: nothing was removed, and the address that reached the model is counted
        assert meta["redactions"] == 0 and meta["personal_data_left_in_prompt"] == 1
        assert len(meta["prompts"][0]["sha256"]) == 64
        assert "owner@example.com" not in json.dumps(meta) and "system text" not in json.dumps(meta)
        agent.reset_calls()
        assert agent.audit_meta()["llm_calls"] == 0

    def test_calls_outside_the_block_are_not_recorded_and_listeners_are_removed(self) -> None:
        agent = RiskAgent()
        with agent.tracking():
            pass
        llm_audit.record_call(
            run_id="R", model="m", prompt_version="v", system_prompt="a", user_prompt="b",
            response="c", latency_ms=1,
        )
        assert agent.audit_meta()["llm_calls"] == 0

    def test_provider_is_named_from_the_server_address(self) -> None:
        assert provider_label("http://localhost:11434/v1") == "ollama"
        assert provider_label("https://openrouter.ai/api/v1") == "openrouter"
        assert provider_label(None) == "openai"


class TestThreatAgent:
    def test_returns_pending_threats_that_carry_their_own_explanation(self) -> None:
        content = threat_content()
        assert content["session_id"] == SESSION and content["usecase_id"] == "UC-01"
        assert content["project_id"] == "CSDL-100" and content["run_id"] == "CSDL-100-UC-01-TEST01"
        assert content["asset_version"] == 2 and content["id"] == "THREATS-UC-01"
        assert content["approval_status"] == "pending" and content["needs_review"] is True
        assert [t["id"] for t in content["threats"]] == ["T1", "T2"]
        for t in content["threats"]:
            assert t["item_status"] == "pending" and t["approved_by"] is None
            assert t["kb_reference"] and t["citation"] and t["matched_pattern"]
            assert t["kb_snapshot_version"] == KB and t["asset_fingerprint"]
            assert t["references"][0]["reference_id"] == t["kb_reference"]
        assert content["provenance"]["kb_snapshot_version"] == KB
        assert content["provenance"]["upstream_versions"] == {"asset": 2}

    def test_confidence_is_computed_in_code_and_never_above_0_95(self) -> None:
        assert threat_content()["confidence"] == pytest.approx(0.8)
        original = fake_generate

        def high(agent_input: Any, paths: Any = None, **kw: Any) -> Any:
            scenarios, retries, status = original(agent_input, paths, **kw)
            return [s.model_copy(update={"confidence_score": 1.0}) for s in scenarios], retries, status

        record = ThreatAgent(fetch=candidates, generate=high).run(**INPUTS)
        assert record.confidence == 0.95

    def test_a_new_version_keeps_earlier_numbers_and_continues_after_the_highest(self) -> None:
        first = threat_content()
        again = ThreatAgent(fetch=candidates, generate=fake_generate).run(**INPUTS, previous=first)
        assert [t.id for t in again.threats] == ["T1", "T2"]
        first["threats"][0]["team2_tid"] = "OLD-TID"
        mixed = ThreatAgent(fetch=candidates, generate=fake_generate).run(**INPUTS, previous=first)
        assert sorted(t.id for t in mixed.threats) == ["T2", "T3"]

    def test_max_paths_and_skip_limit_what_is_proposed(self) -> None:
        one = ThreatAgent(fetch=candidates, generate=fake_generate).run(**INPUTS, max_paths=1, coverage=False)
        assert len(one.threats) == 1
        none = ThreatAgent(fetch=candidates, generate=fake_generate).run(
            **INPUTS, skip={("AS-1", "CAPEC-94"), ("AS-2", "CWE-345")}
        )
        assert none.threats == []

    def test_coverage_mode_proposes_only_for_required_properties_and_writes_the_gaps(self) -> None:
        """Default mode: one path per required (asset, property) pair with a matching STRIDE hint, gaps saved."""
        record = ThreatAgent(fetch=candidates, generate=fake_generate).run(**INPUTS)
        assert [(t.asset_ids[0], t.kb_reference) for t in record.threats] == [("AS-1", "CAPEC-94"), ("AS-2", "CWE-345")]
        assert record.coverage_gaps == [
            {"asset_id": "AS-1", "property": "availability", "wanted_stride": "DenialOfService"},
            {"asset_id": "AS-1", "property": "authenticity", "wanted_stride": "Spoofing"},
            {"asset_id": "AS-2", "property": "confidentiality", "wanted_stride": "InformationDisclosure"},
        ]

    def test_an_asset_with_no_matching_pattern_is_listed_as_uncovered_not_left_out_silently(self) -> None:
        record = ThreatAgent(fetch=candidates, generate=fake_generate).run(**INPUTS)
        assert record.uncovered_assets == []  # both assets got a threat

        def only_first(plan: Any) -> list[KBCandidate]:
            return [c for c in candidates(plan) if c.asset_id == "AS-1"]

        record = ThreatAgent(fetch=only_first, generate=fake_generate).run(**INPUTS)
        assert [t.asset_ids[0] for t in record.threats] == ["AS-1"]
        assert record.uncovered_assets == [
            {
                "asset_id": "AS-2",
                "name": "E-key credential",
                "missing_properties": ["confidentiality", "integrity"],
                "reason": "no retrieved pattern has a STRIDE hint that matches a required property",
            }
        ]
        assert ThreatAgent(fetch=candidates, generate=fake_generate).run(**INPUTS, coverage=False).uncovered_assets is None

    def test_coverage_mode_does_not_propose_a_property_the_asset_does_not_require(self) -> None:
        def two_hints(plan: Any) -> list[KBCandidate]:
            out = []
            for query in plan.queries:
                for pattern, hint in (("CAPEC-94", STRIDECategory.TAMPERING), ("CWE-200", STRIDECategory.INFORMATION_DISCLOSURE)):
                    out.append(
                        KBCandidate(
                            pattern_id=pattern, source=KBSource.CAPEC if pattern.startswith("CAPEC") else KBSource.CWE,
                            title=pattern, description="A pattern from the catalogue.", retrieval_score=0.8,
                            asset_id=query["asset_id"], stride_hint=hint, mitre_tactics=[],
                        )
                    )
            return out

        loose = ThreatAgent(fetch=two_hints, generate=fake_generate).run(**INPUTS, max_paths=4, coverage=False)
        assert ("AS-1", "CWE-200") in {(t.asset_ids[0], t.kb_reference) for t in loose.threats}
        assert loose.coverage_gaps is None
        tight = ThreatAgent(fetch=two_hints, generate=fake_generate).run(**INPUTS, max_paths=1)
        assert {(t.asset_ids[0], t.kb_reference) for t in tight.threats} == {
            ("AS-1", "CAPEC-94"), ("AS-2", "CAPEC-94"), ("AS-2", "CWE-200"),
        }
        assert [g["property"] for g in tight.coverage_gaps or []] == ["availability", "authenticity"]

    def test_a_table_without_assets_is_refused(self) -> None:
        with pytest.raises(ValueError, match="no assets"):
            ThreatAgent(fetch=candidates, generate=fake_generate).run(
                **{**INPUTS, "assets": {"id": "A", "version": 1, "assets": []}}
            )

    def test_it_writes_nothing_and_never_opens_the_state(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from scrp.state_manager import StateManager

        def forbidden(*_: Any, **__: Any) -> None:
            raise AssertionError("an agent must not open the shared state")

        monkeypatch.setattr(StateManager, "__init__", forbidden)
        monkeypatch.chdir(tmp_path)
        threat_content()
        assert list(tmp_path.iterdir()) == []


class TestRiskAgent:
    def run(self, **over: Any) -> dict[str, Any]:
        threats = approved(threat_content(), "threats", "item_status")
        record = RiskAgent(suggest=fake_suggest).run(
            session_id=SESSION,
            usecase=INPUTS["usecase"],
            diagrams=INPUTS["diagrams"],
            assets=INPUTS["assets"],
            threats=threats,
            versions={"asset": 2, "threat": 1},
            **over,
        )
        return json.loads(record.model_dump_json())

    def test_the_tables_compute_and_the_treatment_is_left_to_the_expert(self) -> None:
        content = self.run()
        assert content["id"] == "RISKS-UC-01" and content["ratings_version"] == "v3"
        assert content["threat_version"] == 1 and content["usecase_id"] == "UC-01"
        assert sorted(r["threat_id"] for r in content["risks"]) == ["T1", "T2"]
        for r in content["risks"]:
            assert r["overall_impact"] == "Major" and r["feasibility_points"] == 18
            assert r["attack_feasibility"] == "Medium" and r["risk"] == "High"
            assert r["suggestion_source"] == "llm" and r["status"] == "pending_human"
            assert r["treatment"] is None and r["residual_risk"] is None and r["approved_by"] is None
            assert r["kb_snapshot_version"] == KB and r["ratings_version"] == "v3"
        assert content["provenance"]["upstream_versions"] == {"asset": 2, "threat": 1}

    def test_only_threats_a_person_approved_are_rated(self) -> None:
        threats = threat_content()  # all items still pending
        record = RiskAgent(suggest=fake_suggest).run(
            session_id=SESSION, usecase=INPUTS["usecase"], diagrams=INPUTS["diagrams"],
            assets=INPUTS["assets"], threats=threats,
        )
        assert record.risks == []

    def test_a_risk_a_person_already_approved_is_carried_over_unchanged(self) -> None:
        first = self.run()
        first["risks"][0]["status"] = "approved"
        first["risks"][0]["approved_by"] = "Chetan"
        first["risks"][0]["treatment"] = "Reduce"
        again = self.run(previous=first)
        kept = next(r for r in again["risks"] if r["tid"] == first["risks"][0]["tid"])
        assert kept["approved_by"] == "Chetan" and kept["treatment"] == "Reduce"


class TestComplianceAgent:
    def risks(self) -> dict[str, Any]:
        content = TestRiskAgent().run()
        for r in content["risks"]:
            r["status"], r["approved_by"], r["treatment"] = "approved", "Chetan", "Reduce"
        content["risks"][1]["treatment"] = "Retain"  # accepted risks need no resistance level
        return content

    def run(self, **over: Any) -> dict[str, Any]:
        threats = approved(threat_content(), "threats", "item_status")
        record = ComplianceAgent(explain=lambda *_a, **_k: None).run(
            session_id=SESSION,
            usecase=INPUTS["usecase"],
            diagrams=INPUTS["diagrams"],
            assets=INPUTS["assets"],
            threats=threats,
            risks=over.pop("risks", self.risks()),
            versions={"asset": 2, "threat": 1, "risk": 1},
            **over,
        )
        return json.loads(record.model_dump_json())

    def test_only_reduced_and_approved_risks_get_a_resistance_level_from_the_rule_base(self) -> None:
        content = self.run()
        assert content["rules_version"] == "v3" and content["risk_version"] == 1
        assert len(content["mappings"]) == 1
        m = content["mappings"][0]
        assert m["attacker_class"] == "Moderate" and m["rule_id"].startswith("CR-1")
        assert (m["jil_attack_potential"], m["assurance_component"]) == ("High", "AVA_VAN.4")
        assert (m["sesip_level"], m["cc_eal"]) == ("SESIP 4", "EAL4+")
        assert m["status"] == "pending_human" and m["confirmed_by"] is None
        assert m["threat_id"] and m["kb_snapshot_version"] == KB and m["rules_version"] == "v3"

    def test_a_risk_not_yet_approved_is_skipped(self) -> None:
        risks = self.risks()
        for r in risks["risks"]:
            r["status"] = "pending_human"
        assert self.run(risks=risks)["mappings"] == []

    def test_the_written_rationale_is_attached_only_when_it_fits_the_record(self) -> None:
        def explain(record: Any, text: str, rules: Any = None) -> Any:
            return {
                "standard": "CC", "doc": "CEM:2022 R1", "locator": "p. 464.1",
                "table_row": "14-19 Moderate AVA_VAN.1", "sentence": "Rated by table.",
            }

        threats = approved(threat_content(), "threats", "item_status")
        record = ComplianceAgent(explain=explain).run(
            session_id=SESSION, usecase=INPUTS["usecase"], diagrams=INPUTS["diagrams"],
            assets=INPUTS["assets"], threats=threats, risks=self.risks(),
        )
        m = record.mappings[0]
        assert m.standards_quote is not None and m.standards_quote["locator"] == "p. 464.1"
        assert m.ai_rationale is None and "verbatim" in m.justification
        assert record.confidence == 0.0

    def _quoted(self, **extra: Any) -> Any:
        def explain(record: Any, text: str, rules: Any = None) -> Any:
            return {"standard": "CC", "doc": "CEM:2022 R1", "locator": "p. 464.1",
                    "table_row": "14-19 Moderate AVA_VAN.1", "sentence": "Rated by table."}

        threats = approved(threat_content(), "threats", "item_status")
        return ComplianceAgent(explain=explain).run(
            session_id=SESSION, usecase=INPUTS["usecase"], diagrams=INPUTS["diagrams"],
            assets=INPUTS["assets"], threats=threats, risks=self.risks(), **extra,
        )

    def test_the_standard_is_quoted_by_default_and_not_when_quote_standard_is_false(self) -> None:
        assert all(m.standards_quote for m in self._quoted().mappings)
        assert not any(m.standards_quote for m in self._quoted(quote_standard=False).mappings)

    def test_explain_with_model_is_a_deprecated_alias_that_no_longer_switches_the_quotation_off(self) -> None:
        with pytest.warns(DeprecationWarning, match="quote_standard"):
            record = self._quoted(explain_with_model=False)
        assert all(m.standards_quote for m in record.mappings)
        with pytest.warns(DeprecationWarning):
            assert all(m.standards_quote for m in self._quoted(explain_with_model=True).mappings)


class TestStandardsVersion:
    def test_the_compliance_payload_carries_the_version_of_the_standards_passages(self) -> None:
        threats = approved(threat_content(), "threats", "item_status")
        risks = TestComplianceAgent().risks()
        record = ComplianceAgent(explain=lambda *_a, **_k: None, standards_version=lambda: "standards-5097-abc").run(
            session_id=SESSION, usecase=INPUTS["usecase"], diagrams=INPUTS["diagrams"],
            assets=INPUTS["assets"], threats=threats, risks=risks,
        )
        assert record.standards_snapshot_version == "standards-5097-abc"

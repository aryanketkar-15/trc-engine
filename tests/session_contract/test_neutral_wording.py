"""Nothing the agents put in a payload, and none of the explanation texts, names a team: the system is shown as one."""

from __future__ import annotations

import json
import re

from agents.team2_contract import ComplianceAgent, ThreatAgent
from agents.team2_contract.explain import rating_tables, rule_sentences
from agents.team2_contract.reassess import reassess_risk
from agents.team2_contract.schemas import SOURCE
from tests.session_contract import test_agents as agents_tests
from tests.session_contract.helpers import INPUTS, candidates, fake_generate

TEAM = re.compile(r"\bTeams? ?[123]\b|\bteam[123]\b|Infineon|\bcompany\b", re.IGNORECASE)


def names(text: str) -> list[str]:
    return TEAM.findall(text)


def test_the_payload_source_names_the_engine_not_a_team() -> None:
    assert not names(SOURCE) and "TRC engine" in SOURCE


def test_no_payload_text_of_the_three_agents_names_a_team() -> None:
    threats = json.loads(ThreatAgent(fetch=candidates, generate=fake_generate).run(**INPUTS).model_dump_json())
    risks = agents_tests.TestRiskAgent().run()
    mappings = json.loads(
        ComplianceAgent(explain=lambda *_a, **_k: None)
        .run(
            session_id=INPUTS["session_id"], usecase=INPUTS["usecase"], diagrams=INPUTS["diagrams"],
            assets=INPUTS["assets"], threats=agents_tests.approved(agents_tests.threat_content(), "threats", "item_status"),
            risks=agents_tests.TestComplianceAgent().risks(),
        )
        .model_dump_json()
    )
    for payload in (threats, risks, mappings):
        assert names(json.dumps(payload)) == []


def test_the_explanation_helpers_and_a_reassessment_name_no_team() -> None:
    assert names(json.dumps(rating_tables())) == [] and names(json.dumps(rule_sentences())) == []
    item = agents_tests.TestRiskAgent().run()["risks"][0]
    new, audit = reassess_risk(item, reviewer="Test Reviewer", reason="reached in person only", factors={"window": "difficult"})
    assert names(json.dumps(new)) == [] and names(json.dumps(audit)) == []

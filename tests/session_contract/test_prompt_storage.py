"""The optional switch that keeps the redacted prompt text and the retrieved passages in the audit meta (off by default)."""

from __future__ import annotations

import hashlib
import json
from typing import Any

import pytest

from agents.team2_contract import RiskAgent, ThreatAgent
from agents.team2_contract.base import STORE_PROMPT_TEXT_ENV
from agents.threat_agent.schemas import KBCandidate, KBSource
from common import llm_audit
from tests.session_contract.helpers import INPUTS, candidates, fake_generate

EMAIL = "owner@example.com"


def one_call(agent: Any, user: str = f"please write to {EMAIL}") -> dict[str, Any]:
    with agent.tracking():
        llm_audit.record_call(
            run_id="R", model="m", prompt_version="v1", system_prompt="system text", user_prompt=user,
            response="{}", latency_ms=1000,
        )
    return agent.audit_meta()


@pytest.fixture(autouse=True)
def switch_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(STORE_PROMPT_TEXT_ENV, raising=False)


class TestOffByDefault:
    def test_nothing_extra_is_stored_when_the_switch_is_off(self) -> None:
        meta = one_call(RiskAgent())
        assert "prompt_texts" not in meta and "retrieved_kb" not in meta
        text = json.dumps(meta)
        assert "system text" not in text and EMAIL not in text and "please write" not in text
        assert len(meta["prompts"][0]["sha256"]) == 64 and set(meta["prompts"][0]) == {
            "purpose", "prompt_version", "sha256", "prompt_chars", "response_chars",
        }

    def test_threat_payload_and_meta_hold_no_retrieved_passages_when_off(self) -> None:
        agent = ThreatAgent(fetch=candidates, generate=fake_generate)
        record = agent.run(**INPUTS)
        assert "retrieved_kb" not in agent.audit_meta()
        assert "retrieved_kb" not in record.model_dump_json() and "prompt_texts" not in record.model_dump_json()

    @pytest.mark.parametrize("value", ["0", "", "no", "off", "false"])
    def test_other_values_of_the_environment_variable_keep_it_off(self, monkeypatch: pytest.MonkeyPatch, value: str) -> None:
        monkeypatch.setenv(STORE_PROMPT_TEXT_ENV, value)
        assert "prompt_texts" not in one_call(RiskAgent())


class TestOn:
    @pytest.mark.parametrize("how", ["env", "attribute"])
    def test_the_redacted_prompt_text_is_stored_and_matches_its_digest(self, monkeypatch: pytest.MonkeyPatch, how: str) -> None:
        agent = RiskAgent()
        if how == "env":
            monkeypatch.setenv(STORE_PROMPT_TEXT_ENV, "1")
        else:
            agent.store_prompt_text = True
        meta = one_call(agent)
        (stored,) = meta["prompt_texts"]
        assert stored["system"] == "system text"
        assert EMAIL not in json.dumps(meta) and "REDACTED" in stored["user"]  # redacted like the prompt the model got
        assert hashlib.sha256((stored["system"] + "\n" + stored["user"]).encode("utf-8")).hexdigest() == stored["sha256"]
        assert stored["sha256"] == meta["prompts"][0]["sha256"]

    def test_the_instance_setting_beats_the_environment(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv(STORE_PROMPT_TEXT_ENV, "1")
        agent = RiskAgent()
        agent.store_prompt_text = False
        assert "prompt_texts" not in one_call(agent)

    def test_retrieved_passages_are_stored_redacted_and_the_payload_does_not_change(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def with_address(plan: Any) -> list[KBCandidate]:
            return [c.model_copy(update={"description": f"Write to {EMAIL} about it."}) for c in candidates(plan)]

        off = ThreatAgent(fetch=with_address, generate=fake_generate)
        off_record = json.loads(off.run(**INPUTS, run_suffix="T1").model_dump_json())
        monkeypatch.setenv(STORE_PROMPT_TEXT_ENV, "1")
        on = ThreatAgent(fetch=with_address, generate=fake_generate)
        on_record = json.loads(on.run(**INPUTS, run_suffix="T1").model_dump_json())
        rows = on.audit_meta()["retrieved_kb"]
        assert {r["asset_id"] for r in rows} == {"AS-1", "AS-2"} and all(r["used_in_a_prompt"] for r in rows)
        assert all(EMAIL not in (r["description"] or "") and "REDACTED" in r["description"] for r in rows)
        assert {r["source"] for r in rows} <= {s.value for s in KBSource}
        for rec in (off_record, on_record):
            rec.pop("created_at", None)
            rec["provenance"].pop("generated_at", None)
            for t in rec["threats"]:
                t.pop("created_at", None)
        assert on_record == off_record  # the artefact payload is the same with the switch on or off

    def test_reset_calls_clears_the_stored_passages(self) -> None:
        agent = ThreatAgent(fetch=candidates, generate=fake_generate)
        agent.store_prompt_text = True
        agent.run(**INPUTS)
        assert "retrieved_kb" in agent.audit_meta()
        agent.reset_calls()
        assert "retrieved_kb" not in agent.audit_meta()

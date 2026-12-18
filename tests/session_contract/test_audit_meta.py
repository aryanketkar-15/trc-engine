"""What ``audit_meta()`` reports about attempts and redactions, with Team 1's meaning of each key.

* ``llm_attempts`` is the sum of the tries the client made, retries included (not the number of answers).
* ``redactions`` is the total of items the engines masked before the prompt was sent.
* ``personal_data_left_in_prompt`` is personal data still found in the prompt the model saw; non-zero
  means something got through. (This was what ``redactions`` meant in earlier saved entries.)
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import httpx
import openai
import pytest

from agents.risk_agent import suggester
from agents.risk_agent.engine import Ratings
from agents.team2_contract import ComplianceAgent, RiskAgent
from common import llm_audit, llm_client
from tests.risk_agent.unit.test_risk_engine import _threat
from tests.threat_agent.unit.test_generator import (
    _build_user_prompt,
    _make_asset,
    _make_attack_path,
    _make_context,
    _make_kb_candidate,
)

EMAIL = "anna.keller@example.com"


@pytest.fixture()
def client(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    """The real ``chat_completion`` with its network call replaced; no sleeping, no audit file."""
    state = SimpleNamespace(failures=0, sent=[])

    def fake_api(_client: Any, _model: str, system: str, user: str, **_: Any) -> str:
        state.sent.append(user)
        if state.failures > 0:
            state.failures -= 1
            raise openai.APIConnectionError(request=httpx.Request("POST", "http://localhost:11434"))
        return '{"adjustments": []}'

    settings = SimpleNamespace(
        OPENAI_API_KEY=SimpleNamespace(get_secret_value=lambda: "test-key"),
        OPENAI_BASE_URL="http://localhost:11434/v1",
        OPENAI_MODEL="test-model",
        LLM_TIMEOUT_SECONDS=5,
        LLM_AUDIT_PATH=None,
        USE_LIVE_LLM=True,
    )
    monkeypatch.setattr(llm_client, "_call_api", fake_api)
    monkeypatch.setattr(llm_client, "get_settings", lambda: settings)
    monkeypatch.setattr(llm_audit, "get_settings", lambda: settings)
    monkeypatch.setattr(suggester, "get_settings", lambda: settings)
    monkeypatch.setattr(llm_client.time, "sleep", lambda _s: None)
    monkeypatch.setenv("USE_LIVE_LLM", "true")
    llm_audit.take_pending_redactions()  # start clean
    return state


def _ask(prompt: str = "a prompt") -> str:
    return llm_client.chat_completion("system", prompt, prompt_version="test-v1", run_id="r")


class TestAttempts:
    def test_an_answered_first_try_counts_one(self, client: SimpleNamespace) -> None:
        seen: list[dict[str, Any]] = []
        llm_audit.add_call_listener(seen.append)
        try:
            _ask()
        finally:
            llm_audit.remove_call_listener(seen.append)
        assert seen[0]["attempts"] == 1

    def test_a_call_that_retries_twice_reports_three_attempts(self, client: SimpleNamespace) -> None:
        client.failures = 2
        agent = RiskAgent()
        with agent.tracking():
            _ask()
        meta = agent.audit_meta()
        assert meta["llm_calls"] == 1 and meta["llm_attempts"] == 3
        assert len(client.sent) == 3

    def test_audit_meta_adds_up_the_attempts_of_all_calls(self, client: SimpleNamespace) -> None:
        agent = RiskAgent()
        with agent.tracking():
            client.failures = 2
            _ask("first")  # 3 tries
            _ask("second")  # 1 try
            client.failures = 1
            _ask("third")  # 2 tries
        meta = agent.audit_meta()
        assert meta["llm_calls"] == 3 and meta["llm_attempts"] == 3 + 1 + 2

    def test_a_call_that_never_answers_is_not_counted(self, client: SimpleNamespace) -> None:
        client.failures = 99
        agent = RiskAgent()
        with agent.tracking(), pytest.raises(llm_client.LLMClientError):
            _ask()
        assert agent.audit_meta() == {
            "agent": "risk_agent",
            "prompt_template_version": agent.prompt_template_version,
            "llm_calls": 0,
        }

    def test_the_audit_log_line_carries_the_attempts_too(
        self, client: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, tmp_path: Any
    ) -> None:
        path = tmp_path / "audit.jsonl"
        settings = SimpleNamespace(LLM_AUDIT_PATH=str(path))
        monkeypatch.setattr(llm_audit, "get_settings", lambda: settings)
        client.failures = 2
        llm_audit.set_pending_redactions(4)
        _ask()
        line = json.loads(path.read_text(encoding="utf-8").splitlines()[0])
        assert line["attempts"] == 3 and line["redactions_removed"] == 4


class TestRedactions:
    def test_the_risk_suggester_reports_what_it_masked(self, client: SimpleNamespace) -> None:
        threat = _threat().model_copy(
            update={"attack_vector": f"Replay of a command; contact {EMAIL} for the key"}
        )
        agent = RiskAgent()
        with agent.tracking():
            suggester.suggest(threat, None, {k: list(v) for k, v in Ratings.load().points.items()})
        meta = agent.audit_meta()
        assert meta["redactions"] >= 1
        assert meta["personal_data_left_in_prompt"] == 0
        assert EMAIL not in client.sent[0]

    def test_the_threat_generator_reports_what_it_masked(self, client: SimpleNamespace) -> None:
        asset = _make_asset().model_copy(update={"name": f"Controller (poc {EMAIL})"})
        context = _make_context(assets=[asset])
        path = _make_attack_path(
            candidate=_make_kb_candidate(asset_id=asset.asset_id), target_asset_ids=[asset.asset_id]
        )
        prompt = _build_user_prompt(path, context, run_id=context.run_id)
        assert EMAIL not in prompt
        agent = RiskAgent()
        with agent.tracking():
            _ask(prompt)
        meta = agent.audit_meta()
        assert meta["redactions"] >= 1 and meta["personal_data_left_in_prompt"] == 0

    def test_a_prompt_with_nothing_to_mask_reports_zero(self, client: SimpleNamespace) -> None:
        agent = RiskAgent()
        with agent.tracking():
            suggester.suggest(_threat(), None, {k: list(v) for k, v in Ratings.load().points.items()})
        meta = agent.audit_meta()
        assert meta["redactions"] == 0 and meta["personal_data_left_in_prompt"] == 0

    def test_personal_data_that_reaches_the_model_shows_in_the_new_key(
        self, client: SimpleNamespace
    ) -> None:
        agent = RiskAgent()
        with agent.tracking():
            _ask(f"please write to {EMAIL}")  # nobody masked this one
        meta = agent.audit_meta()
        assert meta["redactions"] == 0
        assert meta["personal_data_left_in_prompt"] >= 1

    def test_a_decimal_number_such_as_a_retrieval_score_is_not_counted_as_personal_data(self) -> None:
        from agents.team2_contract.base import personal_data_found

        assert personal_data_found('"retrieval_score": 0.7886752572260876, "x": 12.5') == 0
        assert personal_data_found("call 555-123-4567 today") == 1
        assert personal_data_found("call 555.123.4567 or 5551234567") == 2
        assert personal_data_found(f"score 0.7886752572260876 and {EMAIL}") == 1

    def test_the_count_cannot_leak_into_a_later_call(self, client: SimpleNamespace) -> None:
        agent = RiskAgent()
        with agent.tracking():
            llm_audit.set_pending_redactions(5)
            _ask("one")
            _ask("two")
        assert agent.audit_meta()["redactions"] == 5

    def test_redactions_is_a_plain_total_with_no_labels(self, client: SimpleNamespace) -> None:
        agent = RiskAgent()
        with agent.tracking():
            llm_audit.set_pending_redactions(2)
            _ask()
        assert agent.audit_meta()["redactions"] == 2
        assert not isinstance(agent.audit_meta()["redactions"], dict)

    def test_the_compliance_agent_calls_no_model_so_it_reports_no_redactions(self) -> None:
        agent = ComplianceAgent()
        meta = agent.audit_meta()
        assert meta["llm_calls"] == 0
        assert "redactions" not in meta and "personal_data_left_in_prompt" not in meta
        from agents.compliance_agent import explainer

        assert not hasattr(explainer, "chat_completion")

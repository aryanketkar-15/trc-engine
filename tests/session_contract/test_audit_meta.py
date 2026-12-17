"""What ``audit_meta()`` reports about attempts, with Team 1's meaning of the key.

``llm_attempts`` is the sum of the tries the client made, retries included (not the number of answers).
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import httpx
import openai
import pytest

from agents.team2_contract import RiskAgent
from common import llm_audit, llm_client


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
    monkeypatch.setattr(llm_client.time, "sleep", lambda _s: None)
    monkeypatch.setenv("USE_LIVE_LLM", "true")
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
        _ask()
        line = json.loads(path.read_text(encoding="utf-8").splitlines()[0])
        assert line["attempts"] == 3

"""Answers shaped the way local models (Ollama) really write them, end to end over HTTP.

A fake server speaks the OpenAI chat protocol, so the real client, the real parser and the real
Risk Agent fallback are all exercised without a GPU. The modes mirror what Llama, Qwen and
DeepSeek do in practice: bare JSON, a Markdown fence, a thinking block, chatty prose around the
JSON, and an answer that is not JSON at all.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

import pytest

from agents.risk_agent import suggester
from agents.risk_agent.engine import Ratings
from common.llm_json import extract_json_text
from config.settings import get_settings
from tests.risk_agent.unit.test_risk_engine import _threat

# --- extract_json_text ------------------------------------------------------------------------

BARE = '{"a": 1, "b": [1, 2]}'


@pytest.mark.parametrize(
    "raw",
    [
        BARE,
        f"```json\n{BARE}\n```",
        f"```\n{BARE}\n```",
        f"<think>hmm {{not json}}</think>\n{BARE}",
        f"<thinking>x</thinking>{BARE}",
        f"Sure! Here is the JSON:\n{BARE}\nHope that helps.",
        f"<think>plan</think>\nAnswer:\n```json\n{BARE}\n```\nDone.",
        f"  \n{BARE}\n  ",
    ],
)
def test_every_wrapping_is_removed(raw: str) -> None:
    assert json.loads(extract_json_text(raw)) == {"a": 1, "b": [1, 2]}


def test_braces_inside_strings_do_not_end_the_object_early() -> None:
    raw = 'Here: {"reason": "uses } and { and \\" quotes", "n": 2} trailing'
    assert json.loads(extract_json_text(raw)) == {"reason": 'uses } and { and " quotes', "n": 2}


def test_a_list_answer_is_kept() -> None:
    assert json.loads(extract_json_text('Result: [{"x": 1}] ok')) == [{"x": 1}]


@pytest.mark.parametrize("raw", ["", "no json here", '<think>never finished {"a": 1}', None])
def test_nothing_usable_stays_unparseable(raw: str | None) -> None:
    with pytest.raises(json.JSONDecodeError):
        json.loads(extract_json_text(raw or ""))


def test_a_truncated_answer_is_not_repaired() -> None:
    with pytest.raises(json.JSONDecodeError):
        json.loads(extract_json_text('{"a": 1, "b": '))


# --- a fake Ollama ----------------------------------------------------------------------------


class _Fake(BaseHTTPRequestHandler):
    mode = "plain"
    answer = "{}"

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        text = {
            "plain": self.answer,
            "fenced": f"```json\n{self.answer}\n```",
            "think": f"<think>The user wants JSON; I will think.</think>\n{self.answer}",
            "prose": f"Certainly! Here is my proposal:\n{self.answer}\nLet me know if you need more.",
            "garbage": "I am sorry, I cannot do that.",
        }[self.mode]
        body = json.dumps(
            {
                "id": "x",
                "object": "chat.completion",
                "created": 0,
                "model": "fake",
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": text},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
            }
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_: Any) -> None:  # keep the test output quiet
        pass


@pytest.fixture
def fake_ollama(monkeypatch: pytest.MonkeyPatch):
    server = HTTPServer(("127.0.0.1", 0), _Fake)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setenv("OPENAI_BASE_URL", f"http://127.0.0.1:{server.server_port}/v1")
    monkeypatch.setenv("OPENAI_API_KEY", "ollama")
    monkeypatch.setenv("USE_LIVE_LLM", "true")
    get_settings.cache_clear()
    yield _Fake
    server.shutdown()
    server.server_close()
    get_settings.cache_clear()


QUOTE = "Replaying a captured BLE unlock"  # from the attack vector of the test threat


def _adjust(**to: str) -> str:
    items = [
        {"item": k, "to": v, "reason": f"{QUOTE} command needs a different {k} than the baseline"}
        for k, v in to.items()
    ]
    return json.dumps({"adjustments": items})


@pytest.mark.parametrize("mode", ["plain", "fenced", "think", "prose"])
def test_risk_agent_uses_the_model_whatever_the_wrapping(fake_ollama, mode: str) -> None:
    valid = {k: list(v) for k, v in Ratings.load().points.items()}
    fake_ollama.mode = mode
    fake_ollama.answer = _adjust(window="easy")
    result = suggester.suggest(_threat(), None, valid)
    assert result.suggestion_source == "rule+llm", mode
    assert result.feasibility_factors is not None and result.feasibility_factors.window == "easy"
    assert result.rating_adjustments[0].span_field == "attack_vector"
    assert result.rating_adjustments[0].span is not None
    assert result.rating_settings is not None and result.rating_settings["temperature"] == 0.0
    assert result.baseline_factors is not None and result.baseline_factors.window == "moderate"


def test_risk_agent_falls_back_when_the_model_does_not_answer_in_json(fake_ollama) -> None:
    valid = {k: list(v) for k, v in Ratings.load().points.items()}
    fake_ollama.mode = "garbage"
    fake_ollama.answer = "{}"
    result = suggester.suggest(_threat(), None, valid)
    assert result.suggestion_source == "rule"
    assert "LLM unavailable" in (result.suggestion_basis or "")
    assert result.data_gaps == ["elapsed_time", "expertise", "knowledge"]


def test_an_empty_adjustment_list_keeps_the_baseline(fake_ollama) -> None:
    valid = {k: list(v) for k, v in Ratings.load().points.items()}
    fake_ollama.mode = "plain"
    fake_ollama.answer = json.dumps({"adjustments": []})
    result = suggester.suggest(_threat(), None, valid)
    assert result.suggestion_source == "rule"
    assert result.impact == result.baseline_impact
    assert result.feasibility_factors == result.baseline_factors


def test_a_change_of_more_than_one_step_is_rejected_and_recorded(fake_ollama) -> None:
    valid = {k: list(v) for k, v in Ratings.load().points.items()}
    fake_ollama.mode = "plain"
    fake_ollama.answer = _adjust(window="unlimited")  # moderate -> unlimited is two steps
    result = suggester.suggest(_threat(), None, valid)
    assert result.feasibility_factors is not None and result.feasibility_factors.window == "moderate"
    assert [a.accepted for a in result.rating_adjustments] == [False]
    assert "more than 1 step" in (result.rating_adjustments[0].rejected_because or "")


def test_an_impact_proposal_is_a_note_and_never_a_rating(fake_ollama) -> None:
    valid = {k: list(v) for k, v in Ratings.load().points.items()}
    fake_ollama.mode = "plain"
    fake_ollama.answer = _adjust(operational="Severe")
    result = suggester.suggest(_threat(), None, valid)
    assert result.impact == result.baseline_impact
    assert result.suggestion_source == "rule"
    assert result.rating_adjustments[0].note_only is True
    assert "no evidence in record" in (result.model_view_note or "")


@pytest.mark.parametrize("item", ["elapsed_time", "expertise", "knowledge"])
def test_a_factor_with_no_field_in_the_record_is_a_note(fake_ollama, item: str) -> None:
    valid = {k: list(v) for k, v in Ratings.load().points.items()}
    fake_ollama.mode = "plain"
    fake_ollama.answer = _adjust(**{item: "2_months" if item == "elapsed_time" else "expert" if item == "expertise" else "sensitive"})
    result = suggester.suggest(_threat(), None, valid)
    assert result.feasibility_factors == result.baseline_factors
    assert result.rating_adjustments[0].note_only and item in result.data_gaps


def test_the_suggestion_can_be_scored_and_is_labelled(fake_ollama) -> None:
    from agents.risk_agent import engine

    valid = {k: list(v) for k, v in Ratings.load().points.items()}
    fake_ollama.mode = "garbage"
    threat = _threat()
    result = suggester.suggest(threat, None, valid)
    scored = engine.score(threat, result, Ratings.load())
    assert scored.suggestion_source == "rule" and scored.ai_suggested is True
    assert "Rule baseline:" in scored.justification
    assert scored.baseline_rule_ids and scored.ratings_version == "v3"
    assert scored.data_gaps == ["elapsed_time", "expertise", "knowledge"]

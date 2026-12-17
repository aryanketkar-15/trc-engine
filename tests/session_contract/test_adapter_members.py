"""The members Team 1's orchestrator reads from an agent, on each of Team 2's three agents.

Team 1's orchestrator builds an agent with no arguments, calls ``reset_calls()``, then reads
``audit_meta()`` (spread into the audit entry) and ``prompt_template_version``; the agent's ``name`` must be
``<step>_agent``. Team 2's agents do not subclass Team 1's ``BaseAgent``: they only carry the same members.
"""

from __future__ import annotations

import ast
import inspect
import json
import os
from pathlib import Path
from typing import Any

import pytest

from agents.team2_contract import ComplianceAgent, RiskAgent, ThreatAgent
from agents.team2_contract.base import CallRecord, Team2Agent

AGENTS = [(ThreatAgent, "threat"), (RiskAgent, "risk"), (ComplianceAgent, "compliance")]
BASE_KEYS = {"agent", "prompt_template_version", "llm_calls"}
CALL_KEYS = {
    "llm_provider", "llm_model", "llm_attempts", "llm_seconds", "redactions",
    "personal_data_left_in_prompt", "prompts",
}


def _record(**over: Any) -> CallRecord:
    base: dict[str, Any] = {
        "purpose": "p-v1", "prompt_version": "p-v1", "model": "m", "sha256": "a" * 64,
        "prompt_chars": 10, "response_chars": 5, "seconds": 1.5, "attempts": 1, "redactions": 0,
        "personal_data_left": 0, "failed": False,
    }
    return CallRecord(**(base | over))


@pytest.mark.parametrize(("cls", "step"), AGENTS)
class TestEveryAgentCarriesTheMembers:
    def test_it_is_built_with_no_arguments(self, cls: type[Team2Agent], step: str) -> None:
        agent = cls()
        assert isinstance(agent, Team2Agent)

    def test_name_is_the_step_name_plus_agent(self, cls: type[Team2Agent], step: str) -> None:
        agent = cls()
        assert isinstance(agent.name, str) and agent.name == f"{step}_agent"
        assert agent.artefact_type == step

    def test_prompt_template_version_is_a_non_empty_string(
        self, cls: type[Team2Agent], step: str
    ) -> None:
        assert isinstance(cls().prompt_template_version, str) and cls().prompt_template_version

    def test_reset_calls_returns_nothing_and_clears(self, cls: type[Team2Agent], step: str) -> None:
        agent = cls()
        agent._calls.append(_record())
        assert agent.reset_calls() is None
        assert agent.audit_meta()["llm_calls"] == 0

    def test_audit_meta_without_a_call_has_exactly_the_three_base_keys(
        self, cls: type[Team2Agent], step: str
    ) -> None:
        meta = cls().audit_meta()
        assert set(meta) == BASE_KEYS
        assert meta["agent"] == f"{step}_agent" and meta["llm_calls"] == 0
        assert meta["prompt_template_version"] == cls().prompt_template_version

    def test_audit_meta_with_calls_has_the_keys_and_types_the_orchestrator_stores(
        self, cls: type[Team2Agent], step: str
    ) -> None:
        agent = cls()
        agent._calls.extend([_record(attempts=3, redactions=2), _record(seconds=0.5)])
        meta = agent.audit_meta()
        assert BASE_KEYS | CALL_KEYS <= set(meta)
        assert isinstance(meta["llm_calls"], int) and meta["llm_calls"] == 2
        assert isinstance(meta["llm_provider"], str) and isinstance(meta["llm_model"], str)
        assert isinstance(meta["llm_attempts"], int) and meta["llm_attempts"] == 4
        assert isinstance(meta["llm_seconds"], float)
        assert isinstance(meta["redactions"], int) and meta["redactions"] == 2
        assert isinstance(meta["personal_data_left_in_prompt"], int)
        for prompt in meta["prompts"]:
            assert {"purpose", "sha256", "prompt_chars", "response_chars"} <= set(prompt)

    def test_audit_meta_can_be_written_to_json(self, cls: type[Team2Agent], step: str) -> None:
        agent = cls()
        agent._calls.append(_record())
        assert json.loads(json.dumps(agent.audit_meta()))["agent"] == f"{step}_agent"

    def test_run_takes_keyword_arguments_with_a_session_and_a_use_case(
        self, cls: type[Team2Agent], step: str
    ) -> None:
        params = inspect.signature(cls.run).parameters  # type: ignore[attr-defined]
        keyword_only = {n for n, p in params.items() if p.kind is inspect.Parameter.KEYWORD_ONLY}
        assert {"session_id", "usecase"} <= keyword_only


def test_the_agents_do_not_inherit_team_1s_base_agent() -> None:
    for cls, _ in AGENTS:
        assert all(base.__module__.split(".")[0] != "app" for base in cls.__mro__)


def test_the_members_are_the_ones_team_1s_base_agent_has() -> None:
    """If Team 1's source is at hand, every member we carry is also a member of their ``BaseAgent``.

    Their module needs libraries that may be missing here, so the file is read, not imported.
    """
    root = Path(__file__).resolve().parents[2]
    candidates = [os.environ.get("TEAM1_APP_PATH"), root / "external" / "ai-threat-modelling", root.parent]
    files = [Path(c) / "app" / "agents" / "base_agent.py" for c in candidates if c]
    files = [f for f in files if f.is_file()]
    if not files:
        pytest.skip("Team 1's package is not available")
    tree = ast.parse(files[0].read_text(encoding="utf-8-sig"))
    base = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "BaseAgent")
    members: set[str] = set()
    for node in base.body:
        if isinstance(node, ast.FunctionDef):
            members.add(node.name)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            members.add(node.target.id)
        elif isinstance(node, ast.Assign):
            members.update(t.id for t in node.targets if isinstance(t, ast.Name))
    for member in ("name", "artefact_type", "prompt_template_version", "reset_calls", "audit_meta"):
        assert member in members, f"Team 1's BaseAgent has no {member}"
        assert hasattr(Team2Agent, member), f"Team 2's agents have no {member}"

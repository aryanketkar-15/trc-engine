"""Phase 6b in the scripts: approver in the Threat stage, coverage mode, scripted treatment."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

from agents.risk_agent import engine
from agents.risk_agent.baseline import annotate_treatment
from agents.risk_agent.engine import Ratings
from agents.risk_agent.schemas import (
    Feasibility,
    ImpactLevel,
    ImpactRatings,
    RiskInput,
    Treatment,
)
from agents.threat_agent.schemas import AssetModel, DFDContext, SecurityAttributes
from scrp.state_manager import StateManager
from tests.demo.test_run_pipeline import _args, _project, rp
from tests.risk_agent.unit.test_risk_engine import _threat

_SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(f"{name}_under_test", _SCRIPTS / f"{name}.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


risk_demo = _load("risk_demo")
scrp_demo = _load("scrp_demo")


def _stage_commands(tmp_path: Path, *extra: str) -> list[tuple[str, ...]]:
    stages, _notes = rp.build_plan(_args(_project(tmp_path), "--auto", *extra), ["UC-01", "UC-02"])
    return [tuple(s.cmd) for s in stages]


def test_the_runner_passes_the_approver_to_the_threat_stage(tmp_path: Path) -> None:
    threat = _stage_commands(tmp_path, "--approver", "Chetan")[0]
    assert "scrp_demo.py" in threat[1] and threat[threat.index("--approver") + 1] == "Chetan"


def test_without_an_approver_the_threat_stage_gets_none(tmp_path: Path) -> None:
    assert "--approver" not in _stage_commands(tmp_path)[0]


def test_the_runner_passes_coverage_on(tmp_path: Path) -> None:
    assert "--coverage" in _stage_commands(tmp_path, "--coverage")[0]
    assert "--coverage" not in _stage_commands(tmp_path)[0]


def test_the_actor_named_on_the_command_line_is_recorded_by_the_state_manager(
    tmp_path: Path,
) -> None:
    sm = StateManager(tmp_path / "s.json")
    sm.set_actor("Chetan (command line, unverified)")
    assert sm._default_actor() == "Chetan (command line, unverified)"
    assert StateManager(tmp_path / "t.json")._default_actor().startswith("local:")


def _asset(aid: str, **props: bool) -> AssetModel:
    return AssetModel(
        asset_id=aid,
        name=aid,
        security_attributes=SecurityAttributes(**props),
        dfd_context=DFDContext(interfaces=["HTTPS"], trust_zone="cloud zone"),
    )


def _cand(asset: str, pattern: str, stride: str) -> Any:
    return SimpleNamespace(asset_id=asset, pattern_id=pattern, stride_hint=stride)


def _path(asset: str, pattern: str, pid: str) -> Any:
    return SimpleNamespace(
        path_id=pid, target_asset_ids=[asset], steps=[SimpleNamespace(pattern_id=pattern)]
    )


def test_coverage_takes_one_path_per_supported_pair_and_lists_the_rest_as_gaps() -> None:
    agent_input = SimpleNamespace(
        assets=[_asset("AS-1", integrity=True, authenticity=True, availability=True)]
    )
    candidates = [_cand("AS-1", "P-T", "Tampering"), _cand("AS-1", "P-S", "Spoofing"),
                  _cand("AS-1", "P-X", "Tampering")]
    per_asset = {"AS-1": [_path("AS-1", "P-T", "a"), _path("AS-1", "P-S", "b"), _path("AS-1", "P-X", "c")]}
    chosen, gaps = scrp_demo.coverage_paths(agent_input, candidates, per_asset, set())
    assert [p.path_id for p in chosen] == ["a", "b"]  # integrity, then authenticity; not the 2nd Tampering
    assert gaps == [{"asset_id": "AS-1", "property": "availability", "wanted_stride": "DenialOfService"}]


def test_coverage_has_no_cap_on_the_number_of_threats() -> None:
    assets = [_asset(f"AS-{i}", integrity=True) for i in range(40)]
    candidates = [_cand(a.asset_id, f"P{i}", "Tampering") for i, a in enumerate(assets)]
    per_asset = {a.asset_id: [_path(a.asset_id, f"P{i}", f"p{i}")] for i, a in enumerate(assets)}
    chosen, gaps = scrp_demo.coverage_paths(SimpleNamespace(assets=assets), candidates, per_asset, set())
    assert len(chosen) == 40 and gaps == []


def test_gaps_are_saved_next_to_the_state_file(tmp_path: Path) -> None:
    scrp_demo.save_coverage_gaps(
        tmp_path / "SCRS_demo.json", SimpleNamespace(use_case_id="UC-01"),
        [{"asset_id": "AS-1", "property": "availability", "wanted_stride": "DenialOfService"}],
    )
    data = json.loads((tmp_path / "coverage_gaps.json").read_text(encoding="utf-8"))
    assert data["UC-01"]["gaps"][0]["property"] == "availability" and "gap" in data["UC-01"]["note"]


def _risk(feasibility: str = "Medium", impact: ImpactLevel = ImpactLevel.MAJOR) -> Any:
    ratings = Ratings.load()
    ri = RiskInput(
        tid="THR-1", impact=ImpactRatings(operational=impact), attack_feasibility=Feasibility(feasibility)
    )
    scored = engine.score(_threat("AS-1", "THR-1"), ri, ratings)
    return annotate_treatment(scored, _asset("AS-1", integrity=True), ratings)


def test_auto_takes_the_suggested_treatment_and_the_labelled_assumption() -> None:
    decision = risk_demo.treatment_for(_risk("High"), "Chetan", auto=True)
    assert decision.treatment == Treatment.REDUCE and "TR-4" in decision.rationale
    effect = decision.control_effect
    assert effect is not None and effect.scripted and effect.assumption_id == "AUTO-R1"
    done = engine.apply_treatment(_risk("High"), decision)
    assert done.residual_detail is not None and done.residual_detail["scripted"] is True
    assert done.residual_detail["assumption_id"] == "AUTO-R1"
    assert "one feasibility level harder" in (done.residual_basis or "")


def test_auto_retains_a_low_risk_by_tr1() -> None:
    risk = _risk("Low", ImpactLevel.NEGLIGIBLE)
    decision = risk_demo.treatment_for(risk, "Chetan", auto=True)
    assert decision.treatment == Treatment.RETAIN and "TR-1" in decision.rationale
    assert engine.apply_treatment(risk, decision).residual_risk == risk.effective_risk


class TestThreatGeneratorSettings:
    def test_the_threat_calls_send_temperature_and_seed(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from agents.threat_agent import generator

        seen: dict[str, Any] = {}
        monkeypatch.setattr(generator, "chat_completion", lambda **kw: seen.update(kw) or "{}")
        generator._call_llm("system", "user", "run-1")
        assert seen["temperature"] == generator.LLM_TEMPERATURE == 0.1
        assert seen["seed"] == generator.LLM_SEED and isinstance(seen["seed"], int)

    def test_the_audit_log_line_carries_both(self, tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> None:
        import json

        from common import llm_audit

        path = tmp_path / "audit.jsonl"
        monkeypatch.setattr(
            llm_audit, "get_settings", lambda: type("S", (), {"LLM_AUDIT_PATH": str(path)})()
        )
        llm_audit.record_call(
            run_id="r", model="m", prompt_version="p", system_prompt="s", user_prompt="u",
            response="x", latency_ms=1, temperature=0.1, seed=20260101,
        )
        line = json.loads(path.read_text(encoding="utf-8").splitlines()[0])
        assert line["temperature"] == 0.1 and line["seed"] == 20260101


class TestPyprojectExtra:
    def test_the_session_db_extra_lists_exactly_the_two_libraries(self) -> None:
        import tomllib
        from pathlib import Path

        data = tomllib.loads(
            (Path(__file__).resolve().parents[2] / "pyproject.toml").read_text(encoding="utf-8")
        )
        assert data["project"]["optional-dependencies"]["session-db"] == [
            "sqlalchemy==2.0.31",
            "psycopg2-binary==2.9.9",
        ]

"""Asset ids repeat across use cases: AS-1 of UC-A and AS-1 of UC-B are two different assets.

Every test builds a project with two use cases whose AS-1 differ (security properties and interface)
and checks that the stage, the report or the router uses the asset of the right use case. Before the
lookups were keyed by (use case, asset id), the use case read last overwrote the others.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from agents.risk_agent import engine
from agents.risk_agent.engine import Ratings
from agents.risk_agent.router import router as risk_router
from agents.risk_agent.schemas import (
    ControlEffect,
    Feasibility,
    ImpactLevel,
    ImpactRatings,
    RiskInput,
    Treatment,
    TreatmentDecision,
)
from agents.threat_agent.router import get_state_manager
from agents.threat_agent.schemas import (
    AssetModel,
    DFDContext,
    SecurityAttributes,
    ThreatAgentInput,
    ThreatScenario,
)
from agents.threat_agent.staleness import traceability_stamp
from scrp.router import router as scrs_router
from scrp.state_manager import StateManager

ROOT = Path(__file__).resolve().parents[2]
_SCRIPTS = ROOT / "scripts"
API_KEY = "trc-dev-secret-key"
UC_A, UC_B = "UC-A", "UC-B"


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(f"{name}_lookup_test", _SCRIPTS / f"{name}.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _asset(asset_id: str, interface: str, *, strict: bool) -> AssetModel:
    """strict: all four properties required; otherwise only integrity (no authenticity)."""
    return AssetModel(
        asset_id=asset_id,
        name=f"asset {asset_id} ({'strict' if strict else 'loose'})",
        asset_type="control command",
        location=f"channel {interface}",
        security_attributes=SecurityAttributes(
            confidentiality=strict, integrity=True, availability=strict, authenticity=strict
        ),
        damage_scenario="Unauthorised entry",
        dfd_context=DFDContext(
            interfaces=[interface], trust_zone="untrusted", data_flows=[f"flow {interface}"]
        ),
        version="1.0",
    )


def _use_case(use_case_id: str, assets: list[AssetModel]) -> dict[str, Any]:
    return {
        "use_case_id": use_case_id,
        "title": f"Use case {use_case_id}",
        "description": "A use case with its own assets.",
        "system_model": "The lock talks to the cloud over one channel.",
        "assets": [a.model_dump(mode="json") for a in assets],
    }


@pytest.fixture()
def project(tmp_path: Path) -> Path:
    """UC-A: AS-1 strict on a shared interface with AS-2. UC-B (read last): AS-1 loose, nothing shared."""
    data = {
        "project_id": "LOOKUP-1",
        "product_name": "Lookup test product",
        "use_cases": [
            _use_case(UC_A, [_asset("AS-1", "BLE", strict=True), _asset("AS-2", "BLE", strict=True)]),
            _use_case(UC_B, [_asset("AS-1", "CAN", strict=False), _asset("AS-2", "LIN", strict=False)]),
        ],
    }
    path = tmp_path / "project.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def _threat(use_case: str, asset: str, tid: str, stride: str) -> ThreatScenario:
    inp = ThreatAgentInput(
        run_id=f"R-{use_case}",
        project_id="LOOKUP-1",
        use_case_id=use_case,
        use_case="A use case of the lookup test.",
        system_model="The lock talks to the cloud.",
        assets=[_asset(asset, "BLE", strict=True)],
    )
    return ThreatScenario.model_validate(
        {
            "tid": tid,
            "run_id": inp.run_id,
            "project_id": "LOOKUP-1",
            "use_case_id": use_case,
            "asset_id": asset,
            "stride_category": stride,
            "attack_vector": "Replaying a captured command.",
            "kb_reference": "CAPEC-94",
            "evidence_chain": {
                "exposure": "BLE channel",
                "matched_pattern": "CAPEC-94",
                "applicability_reason": "The command has no freshness check.",
                "citation": "CAPEC-94: Adversary in the Middle",
            },
            "confidence_score": 0.7,
            "status": "approved",
            "validation_status": "passed",
            **traceability_stamp(inp, asset),
        }
    )


THREATS = [
    _threat(UC_A, "AS-1", "THR-A1", "Spoofing"),
    _threat(UC_A, "AS-2", "THR-A2", "Tampering"),
    _threat(UC_B, "AS-1", "THR-B1", "Spoofing"),
    _threat(UC_B, "AS-2", "THR-B2", "Tampering"),
]


def _state_with_threats(tmp_path: Path) -> Path:
    path = tmp_path / "scrs.json"
    manager = StateManager(path)
    for use_case in (UC_A, UC_B):
        manager.commit_approved_run(
            f"R-{use_case}", [t for t in THREATS if t.use_case_id == use_case]
        )
    return path


def _approved_risk(threat: ThreatScenario) -> dict[str, Any]:
    scored = engine.score(
        threat,
        RiskInput(
            tid=threat.tid,
            impact=ImpactRatings(operational=ImpactLevel.SEVERE),
            attack_feasibility=Feasibility.MEDIUM,
        ),
        Ratings.load(),
    )
    done = engine.apply_treatment(
        scored,
        TreatmentDecision(
            treatment=Treatment.REDUCE,
            rationale="decision recorded",
            control_effect=ControlEffect(
                description="test control", assumed_levels_harder=1, assumption_id="TEST"
            ),
            residual_reason="control added",
            approver="Dr. A",
        ),
    )
    return done.model_dump(mode="json")


def _run(module: ModuleType, monkeypatch: pytest.MonkeyPatch, *argv: str) -> int:
    monkeypatch.setattr(sys, "argv", [module.__name__, *argv])
    monkeypatch.setenv("USE_LIVE_LLM", "false")
    return int(module.main())


# ------------------------------------------------------------------------------------ Compliance


def test_the_compliance_stage_reads_the_asset_of_the_records_own_use_case(
    tmp_path: Path, project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scrs = _state_with_threats(tmp_path)
    StateManager(scrs).commit_risk_assessments([_approved_risk(t) for t in THREATS])
    compliance = _load("compliance_demo")
    code = _run(
        compliance, monkeypatch, "--scrs", str(scrs), "--input", str(project),
        "--auto", "--approver", "Tester", "--no-ai",
    )
    assert code == 0
    records = StateManager(scrs).get_compliance_records()
    by_tid = {tid: r for tid, r in records.items() if isinstance(r, dict)}
    # UC-A AS-1 requires authenticity and all four properties; UC-B AS-1 (read last) requires neither.
    assert by_tid["THR-A1"]["authenticity_required"] is True
    assert by_tid["THR-A1"]["asset_criticality"] == "High"
    assert by_tid["THR-B1"]["authenticity_required"] is False
    assert by_tid["THR-B1"]["asset_criticality"] == "Low"


# ------------------------------------------------------------------------------------ Risk


def test_the_risk_stage_reads_the_asset_of_the_threats_own_use_case(
    tmp_path: Path, project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scrs = _state_with_threats(tmp_path)
    risk = _load("risk_demo")
    # no --use-case: the stage must still tell UC-A's AS-1 from UC-B's AS-1
    code = _run(
        risk, monkeypatch, "--scrs", str(scrs), "--input", str(project),
        "--auto", "--approver", "Tester",
    )
    assert code == 0
    risks = {tid: r for tid, r in StateManager(scrs).get_risk_assessments().items() if isinstance(r, dict)}
    basis_a = str(risks["THR-A1"]["suggestion_basis"])
    basis_b = str(risks["THR-B1"]["suggestion_basis"])
    assert "which the asset requires" in basis_a
    assert "which the asset requires" not in basis_b
    assert risks["THR-A1"]["baseline_factors"] != risks["THR-B1"]["baseline_factors"] or basis_a != basis_b


# ------------------------------------------------------------------------------------ Report


def test_the_report_of_a_use_case_links_chains_through_that_use_cases_assets(
    tmp_path: Path, project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scrs = _state_with_threats(tmp_path)
    report = _load("tara_report")
    out = tmp_path / "report"
    code = _run(
        report, monkeypatch, "--scrs", str(scrs), "--input", str(project),
        "--use-case", UC_A, "--out", str(out),
    )
    assert code == 0
    data = json.loads((out / f"tara_report_{UC_A}.json").read_text(encoding="utf-8"))
    # In UC-A, AS-1 and AS-2 share the BLE interface, so spoofing AS-1 can lead to tampering AS-2.
    # UC-B (read last) has different interfaces on its AS-1 and AS-2 and would hide the chain.
    assert [c["chain_id"] for c in data["attack_chains"]]


def test_a_report_over_all_use_cases_refuses_repeated_asset_ids(
    tmp_path: Path, project: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    scrs = _state_with_threats(tmp_path)
    report = _load("tara_report")
    code = _run(
        report, monkeypatch, "--scrs", str(scrs), "--input", str(project), "--out", str(tmp_path / "all")
    )
    assert code != 0
    assert "--use-case" in capsys.readouterr().out


# ------------------------------------------------------------------------------------ Routers


def _client(tmp_path: Path) -> TestClient:
    path = tmp_path / "router_scrs.json"
    StateManager(path)
    app = FastAPI()
    app.include_router(risk_router)
    app.include_router(scrs_router)
    app.dependency_overrides[get_state_manager] = lambda: StateManager(path)
    return TestClient(app, headers={"X-API-Key": API_KEY})


def _mixed_assets() -> list[dict[str, Any]]:
    return [
        _asset("AS-1", "BLE", strict=True).model_dump(mode="json"),
        _asset("AS-1", "CAN", strict=False).model_dump(mode="json"),
    ]


def test_the_risk_router_refuses_assets_with_a_repeated_id(tmp_path: Path) -> None:
    client = _client(tmp_path)
    res = client.post("/risk-agent/suggest", json={"assets": _mixed_assets()})
    assert res.status_code == 422
    assert "AS-1" in res.text


def test_the_chains_router_refuses_assets_with_a_repeated_id(tmp_path: Path) -> None:
    client = _client(tmp_path)
    res = client.post("/scrs/chains", json={"assets": _mixed_assets()})
    assert res.status_code == 422
    assert "AS-1" in res.text


def test_the_routers_still_accept_the_assets_of_one_use_case(tmp_path: Path) -> None:
    client = _client(tmp_path)
    one = [_asset("AS-1", "BLE", strict=True).model_dump(mode="json")]
    assert client.post("/scrs/chains", json={"assets": one}).status_code == 200


# ------------------------------------------------------------------------------------ Scan


_MERGED_LOOKUP = re.compile(r"\{\s*\w+\.asset_id\s*:\s*\w+\s+for\s+\w+\s+in\s+([\w.]+)")
#: Lookups over ONE use case's list (a single agent input, one use case's asset table, one request that
#: the router has checked). A new line that builds the table from a list of several use cases is not on it.
_ALLOWED = {
    "agents/risk_agent/router.py": {"body.assets"},  # checked by _one_use_case
    "agents/team2_contract/agents.py": {"asset_models"},
    "agents/threat_agent/generator.py": {"context.assets"},
    "agents/threat_agent/staleness.py": {"agent_input.assets"},
    "agents/threat_agent/grounding.py": {"assets"},
    "agents/threat_agent/project.py": {"project.assets", "u.assets"},
    "scripts/live_agents_check.py": {"run.assets"},
    "scripts/measure_risk_spread.py": {"inp.assets"},
}


def test_no_new_lookup_keyed_by_asset_id_over_a_merged_list() -> None:
    """A new `{a.asset_id: a for a in ...}` must either be on the list above or use asset_table()."""
    found: list[str] = []
    for folder in ("agents", "scripts", "scrp"):
        for path in sorted((ROOT / folder).rglob("*.py")):
            relative = path.relative_to(ROOT).as_posix()
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                for source in _MERGED_LOOKUP.findall(line):
                    if source not in _ALLOWED.get(relative, set()):
                        found.append(f"{relative}:{number}: {line.strip()}")
    assert not found, "asset lookup keyed by asset id over a list that may hold several use cases:\n" + "\n".join(found)

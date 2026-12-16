"""Phase 3 endpoints: asset criticality, rationale kept with the record, protection targets."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from agents.compliance_agent import explainer
from agents.compliance_agent.router import router as compliance_router
from agents.risk_agent.schemas import Treatment
from agents.threat_agent.router import get_state_manager
from scrp.state_manager import StateManager
from tests.risk_agent.integration.test_compliance_router import _risk
from tests.risk_agent.unit.test_risk_engine import _inp, _threat

API_KEY = "trc-dev-secret-key"


@pytest.fixture()
def env(tmp_path: Path) -> tuple[TestClient, Path]:
    path = tmp_path / "scrs.json"
    sm = StateManager(path)
    threat = _threat("AS-1", "THR-A")
    sm.commit_approved_run(threat.run_id, [threat])
    sm.commit_risk_assessments([_risk("THR-A", Treatment.REDUCE)])
    app = FastAPI()
    app.include_router(compliance_router)
    app.dependency_overrides[get_state_manager] = lambda: StateManager(path)
    return TestClient(app, headers={"X-API-Key": API_KEY}), path


def _asset_json() -> dict[str, Any]:
    asset = next(a for a in _inp().assets if a.asset_id == "AS-1")
    return asset.model_dump(mode="json")


def test_propose_works_without_a_body_and_cites_standards(env: Any) -> None:
    client, _ = env
    rec = client.post("/compliance-agent/propose").json()["proposals"][0]
    assert rec["asset_criticality"] == "Unknown" and len(rec["citations"]) == 3
    assert rec["ai_rationale"] is None


def test_propose_uses_the_asset_facts(env: Any) -> None:
    client, _ = env
    body = {"assets": [_asset_json()]}
    rec = client.post("/compliance-agent/propose", json=body).json()["proposals"][0]
    assert rec["asset_criticality"] in ("High", "Medium", "Low")


def test_explain_adds_the_standards_text_that_confirm_keeps(
    env: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, path = env
    text = (
        "Table B.3 0-9 Basic - AVA_VAN.1 10-13 Enhanced- Basic AVA_VAN.1 14-19 Moderate "
        "AVA_VAN.1, AVA_VAN.2, AVA_VAN.3 AVA_VAN.4, AVA_VAN.5 20-24 High AVA_VAN.1 "
        "=>25 Beyond High AVA_VAN.1 - An approach such as this gives an indication of the "
        "level of resistance to attack required."
    )
    monkeypatch.setattr(
        explainer,
        "fetch_chunk",
        lambda doc, loc: {"standard": "Common Criteria", "doc": doc, "locator": loc, "text": text},
    )
    rec = client.post("/compliance-agent/propose", json={"explain": True}).json()["proposals"][0]
    assert rec["standards_quote"]["locator"] == "p. 464.1" and rec["ai_rationale"] is None
    res = client.post(
        "/compliance-agent/confirm", json={"items": [{"tid": "THR-A", "decision": {"approver": "Dr. A"}}]}
    ).json()
    assert res["rationale_dropped"] == []
    stored = StateManager(path).get_compliance_records()["THR-A"]
    assert stored["standards_quote"]["table_row"].startswith("14-19 Moderate")  # type: ignore[index]
    assert stored["cc_eal"] == "EAL4+"  # type: ignore[index]


def test_model_text_sent_with_a_confirmation_is_never_stored(env: Any) -> None:
    client, path = env
    item = {
        "tid": "THR-A",
        "decision": {"approver": "Dr. A"},
        "ai": {"ai_rationale": "This needs EAL6."},
    }
    client.post("/compliance-agent/confirm", json={"items": [item]})
    stored = StateManager(path).get_compliance_records()["THR-A"]
    assert stored["ai_rationale"] is None and stored["cc_eal"] == "EAL4+"  # type: ignore[index]


def test_targets_endpoint(env: Any) -> None:
    client, _ = env
    assert client.get("/compliance-agent/targets").json()["product"] is None
    items = [{"tid": "THR-A", "decision": {"approver": "Dr. A"}}]
    client.post("/compliance-agent/confirm", json={"items": items})
    out = client.get("/compliance-agent/targets").json()
    assert out["product"]["sesip_level"] == "SESIP 4" and "AS-1" in out["per_asset"]

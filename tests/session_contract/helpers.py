"""Sample Team 1 data and stand-ins for the engines, shared by the session-contract tests."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from agents.risk_agent.schemas import FeasibilityFactors, ImpactLevel, ImpactRatings, RiskInput
from agents.threat_agent.schemas import (
    EvidenceChain,
    KBCandidate,
    KBSource,
    STRIDECategory,
    ThreatScenario,
)
from tests.threat_agent.unit.test_team1_import import (
    ASSET_FLOW,
    ASSET_STORE,
    DIAGRAMS,
    ITEM,
    USECASE,
)

SESSION = "11111111-2222-3333-4444-555555555555"
ASSETS: dict[str, Any] = {"id": "ASSET-ART", "version": 2, "assets": [ASSET_FLOW, ASSET_STORE]}
INPUTS: dict[str, Any] = {
    "session_id": SESSION,
    "item_definition": ITEM,
    "usecase": USECASE,
    "diagrams": DIAGRAMS,
    "assets": ASSETS,
    "versions": {"asset": 2},
}
KB = "kb-2300-testtesttest"


def candidates(plan: Any) -> list[KBCandidate]:
    """One catalogue pattern per asset, as the knowledge base would return them."""
    out = []
    for query in plan.queries:
        out.append(
            KBCandidate(
                pattern_id="CAPEC-94" if query["asset_id"] == "AS-1" else "CWE-345",
                source=KBSource.CAPEC if query["asset_id"] == "AS-1" else KBSource.CWE,
                title="Adversary in the Middle" if query["asset_id"] == "AS-1" else "Data authenticity",
                description="An attacker changes data in transit or at rest without being noticed.",
                retrieval_score=0.81,
                asset_id=query["asset_id"],
                stride_hint=STRIDECategory.TAMPERING,
                mitre_tactics=[],
            )
        )
    return out


def scenario(tid: str, asset_id: str, ref: str, run_id: str, **over: Any) -> ThreatScenario:
    base: dict[str, Any] = {
        "tid": tid,
        "asset_id": asset_id,
        "stride_category": STRIDECategory.TAMPERING,
        "attack_vector": "An attacker modifies the stored record so that an unauthorised key is accepted",
        "kb_reference": ref,
        "evidence_chain": EvidenceChain(
            exposure="data flow from the cloud to the asset",
            matched_pattern=ref,
            applicability_reason="The asset holds data that must keep its integrity and the pattern alters data.",
            citation=f"{ref}: pattern title",
        ),
        "confidence_score": 0.8,
        "status": "pending_test",
        "created_at": datetime(2026, 12, 1, tzinfo=UTC),
        "run_id": run_id,
        "use_case_id": "UC-01",
        "asset_version": "2.0",
        "kb_snapshot_version": KB,
        "project_id": "CSDL-100",
        "asset_fingerprint": "fp-asset",
        "context_fingerprint": "fp-context",
        "validation_status": "passed",
    }
    base.update(over)
    return ThreatScenario(**base)


def fake_generate(agent_input: Any, paths: Any = None, **_: Any) -> tuple[list[ThreatScenario], int, str]:
    """Stands in for the generator and validator: one threat per chosen path."""
    made = [
        scenario(f"THR-PATH-{n:04d}-001", p.target_asset_ids[0], p.steps[0].pattern_id, agent_input.run_id)
        for n, p in enumerate(paths or [], 1)
    ]
    return made, 1, "passed"


def fake_suggest(scenario_: ThreatScenario, asset: Any, valid: Any, **_: Any) -> RiskInput:
    return RiskInput(
        tid=scenario_.tid,
        impact=ImpactRatings(operational=ImpactLevel.MAJOR, financial=ImpactLevel.MODERATE),
        feasibility_factors=FeasibilityFactors(
            elapsed_time="1_month",
            expertise="proficient",
            knowledge="restricted",
            window="moderate",
            equipment="specialized",
        ),
        ai_suggested=True,
        suggestion_source="llm",
        suggestion_basis="test suggestion",
    )


def approve_all(content: dict[str, Any], key: str, status_field: str = "item_status") -> dict[str, Any]:
    """A person has approved every item (what the orchestrator would write on the items)."""
    out = dict(content)
    out[key] = [{**i, status_field: "approved"} for i in content[key]]
    return out

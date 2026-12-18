# ruff: noqa: E501
"""What goes into ``content_json`` of Team 2's three artefact tables.

Nothing here is new data. The fields are the ones ``scrp/team_export.py`` already publishes (the
names Team 1's kit and Team 3 read), plus the engine's own fields that are needed to rebuild the
record for the next agent, plus the provenance of the run.

``ArtefactRecord`` mirrors Team 1's class of the same name (``app/schemas/common.py``) field for field,
so the three payloads carry the same spine as their own artefacts. A test compares the two when the
vendored copy is present.

Per-item decisions (approve, reject, edit of one threat, risk or record) live inside the payload, on
the item (``item_status``/``status``, the approver, the time and the reason). The artefact row's own
approval is the single sign-off for the whole use case.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from agents.compliance_agent.engine import ComplianceRecord
from agents.risk_agent.schemas import RiskAssessment
from agents.threat_agent.schemas import EvidenceChain, ThreatScenario
from scrp.team_export import SOURCE_NAME, STRIDE_LETTER, reference

SOURCE = SOURCE_NAME
ItemStatus = Literal["pending", "approved", "rejected", "edited"]


def _now() -> datetime:
    return datetime.now(UTC)


# ---------------------------------------------------------------------------- Team 1's spine


class OpenQuestion(BaseModel):
    """Mirror of Team 1's ``OpenQuestion``: something the input did not settle."""

    field: str
    question: str
    srs_ref: str = ""
    asked_at: datetime | None = None
    answer: str | None = None


class ArtefactRecord(BaseModel):
    """Mirror of Team 1's ``ArtefactRecord``; same field names, types and defaults."""

    model_config = ConfigDict(use_enum_values=True)

    id: str
    session_id: str
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    needs_review: bool = True
    ai_rationale: str = ""
    open_questions: list[OpenQuestion] = Field(default_factory=list)
    version: int = Field(default=1, ge=1)
    parent_version_id: str | None = None
    approval_status: Literal["pending", "approved", "rejected"] = "pending"
    approved_by: str | None = None
    approved_at: datetime | None = None
    created_at: datetime = Field(default_factory=_now)

    def to_content(self) -> dict[str, Any]:
        """The JSON that goes into ``content_json``: the record without the fields the row's columns own."""
        return self.model_dump(mode="json", exclude=ROW_COLUMNS)


#: The row's own columns say whether and by whom the artefact was approved. A copy inside the JSON would
#: stay "pending" after the sign-off (the row is never edited), so it is left out of what is stored.
ROW_COLUMNS = {"approval_status", "approved_by", "approved_at", "needs_review"}


class RunProvenance(BaseModel):
    """Which run made this artefact, with what, and on which inputs."""

    source: str = SOURCE
    agent: str
    prompt_template_version: str
    llm_provider: str | None = None
    llm_model: str | None = None
    llm_calls: int = 0
    llm_seconds: float | None = None
    #: Sampling settings of the calls; None when the call did not fix them.
    llm_temperature: float | None = None
    llm_seed: int | None = None
    #: SHA-256 digests of the (redacted) prompts; the prompt text itself is never stored.
    prompts: list[dict[str, Any]] = Field(default_factory=list)
    kb_snapshot_version: str | None = None
    #: Versions of the approved artefacts this run read, for example {"asset": 1, "threat": 1}.
    upstream_versions: dict[str, int] = Field(default_factory=dict)
    generated_at: datetime = Field(default_factory=_now)

    @classmethod
    def from_meta(
        cls,
        meta: dict[str, Any],
        *,
        kb_snapshot_version: str | None,
        upstream_versions: dict[str, int] | None,
    ) -> RunProvenance:
        return cls(
            agent=str(meta.get("agent", "")),
            prompt_template_version=str(meta.get("prompt_template_version", "")),
            llm_provider=meta.get("llm_provider"),
            llm_model=meta.get("llm_model"),
            llm_calls=int(meta.get("llm_calls", 0)),
            llm_seconds=meta.get("llm_seconds"),
            llm_temperature=meta.get("llm_temperature"),
            llm_seed=meta.get("llm_seed"),
            prompts=list(meta.get("prompts", [])),
            kb_snapshot_version=kb_snapshot_version,
            upstream_versions=dict(upstream_versions or {}),
        )


# ---------------------------------------------------------------------------- threats


class ThreatItem(BaseModel):
    """One threat. Field names follow ``threats.json`` of the export; the rest rebuild the engine record."""

    # export names
    id: str  # T1, T2 ... never renumbered
    scenario: str  # the attack text (engine: attack_vector)
    asset_ids: list[str]
    stride: list[str]  # letters
    attack_vector: str  # the exposure (engine: evidence_chain.exposure)
    references: list[dict[str, str]]
    team2_tid: str
    confidence: float | None = None
    validation_status: str | None = None
    applicability_reason: str | None = None
    citation: str | None = None
    kb_snapshot_version: str | None = None
    approved_by: str | None = None
    approved_at: datetime | None = None
    # engine names needed to rebuild the ThreatScenario
    stride_category: str
    kb_reference: str
    matched_pattern: str | None = None  # not in the export today; stored in evidence_chain
    asset_version: str | None = None
    asset_fingerprint: str | None = None
    context_fingerprint: str | None = None
    run_id: str | None = None
    project_id: str | None = None
    use_case_id: str | None = None
    engine_status: str | None = None
    created_at: datetime | None = None
    # the decision on this one item (approved_by/approved_at above hold an approval; a rejection uses these)
    item_status: ItemStatus = "pending"
    decided_by: str | None = None
    decided_at: datetime | None = None
    decision_reason: str | None = None
    # only on a threat a reviewer added (see ``add_threat``); absent on the agent's own threats
    title: str | None = None
    property: str | None = None
    source: str | None = None
    added_by: str | None = None
    added_at: datetime | None = None
    identity_checked: bool | None = None
    scripted: bool | None = None

    @classmethod
    def from_scenario(cls, scenario: ThreatScenario, number: str) -> ThreatItem:
        evidence = scenario.evidence_chain
        stride_name = str(getattr(scenario.stride_category, "value", scenario.stride_category))
        return cls(
            id=number,
            scenario=scenario.attack_vector,
            asset_ids=[scenario.asset_id],
            stride=[STRIDE_LETTER.get(stride_name, "?")],
            attack_vector=evidence.exposure,
            references=[reference(scenario.kb_reference)],
            team2_tid=scenario.tid,
            confidence=float(scenario.confidence_score),
            validation_status=scenario.validation_status,
            applicability_reason=evidence.applicability_reason,
            citation=evidence.citation,
            kb_snapshot_version=scenario.kb_snapshot_version,
            stride_category=stride_name,
            kb_reference=scenario.kb_reference,
            matched_pattern=evidence.matched_pattern,
            asset_version=scenario.asset_version,
            asset_fingerprint=scenario.asset_fingerprint,
            context_fingerprint=scenario.context_fingerprint,
            run_id=scenario.run_id,
            project_id=scenario.project_id,
            use_case_id=scenario.use_case_id,
            engine_status=str(getattr(scenario.status, "value", scenario.status)),
            created_at=scenario.created_at,
        )

    def to_scenario(self) -> ThreatScenario:
        """The engine record again, for the Risk Agent."""
        return ThreatScenario(
            tid=self.team2_tid,
            asset_id=self.asset_ids[0],
            stride_category=self.stride_category,
            attack_vector=self.scenario,
            kb_reference=self.kb_reference,
            evidence_chain=EvidenceChain(
                exposure=self.attack_vector,
                matched_pattern=self.matched_pattern or self.kb_reference,
                applicability_reason=self.applicability_reason or "",
                citation=self.citation or "",
            ),
            confidence_score=self.confidence or 0.0,
            status=self.engine_status or "pending_test",
            created_at=self.created_at or _now(),
            run_id=self.run_id or "",
            use_case_id=self.use_case_id,
            asset_version=self.asset_version,
            kb_snapshot_version=self.kb_snapshot_version,
            project_id=self.project_id,
            asset_fingerprint=self.asset_fingerprint,
            context_fingerprint=self.context_fingerprint,
            validation_status=self.validation_status,
        )


class ThreatArtefactContent(ArtefactRecord):
    """``content_json`` of ``threat_artefacts``: the threats of one use case."""

    usecase_id: str
    project_id: str | None = None
    run_id: str
    asset_version: int | None = None
    #: How often the checker asked the model to try again. None when the run did not report it.
    validator_retries: int | None = None
    validation_status: str | None = None
    #: Required (asset, property) pairs with no retrieved candidate whose STRIDE hint matches the
    #: property: no threat was generated for them. None when the run did not measure coverage.
    coverage_gaps: list[dict[str, str]] | None = None
    #: Assets with no threat at all and the properties that found no pattern (None when coverage selection is off).
    uncovered_assets: list[dict[str, Any]] | None = None
    provenance: RunProvenance
    threats: list[ThreatItem] = Field(default_factory=list)


# ---------------------------------------------------------------------------- risks


class RiskItem(RiskAssessment):
    """One risk: the engine's own record plus the threat's number and the knowledge-base version."""

    threat_id: str  # T1 ...
    kb_snapshot_version: str | None = None  # taken from the threat this risk belongs to
    decided_at: datetime | None = None


class RiskArtefactContent(ArtefactRecord):
    usecase_id: str
    project_id: str | None = None
    run_id: str
    threat_version: int | None = None
    ratings_version: str
    #: Rated items for which the records hold no data (the model cannot change them).
    data_gaps: list[str] = Field(default_factory=list)
    data_gaps_note: str | None = None
    provenance: RunProvenance
    risks: list[RiskItem] = Field(default_factory=list)


# ---------------------------------------------------------------------------- compliance


class ComplianceItem(ComplianceRecord):
    """One resistance record plus the threat's number and the knowledge-base version."""

    threat_id: str
    kb_snapshot_version: str | None = None
    confirmed_at: datetime | None = None


class ComplianceArtefactContent(ArtefactRecord):
    usecase_id: str
    project_id: str | None = None
    run_id: str
    risk_version: int | None = None
    rules_version: str
    #: Version of the standards passages the written rationales were drawn from (count and content hash).
    standards_snapshot_version: str | None = None
    provenance: RunProvenance
    mappings: list[ComplianceItem] = Field(default_factory=list)


# ---------------------------------------------------------------------------- helpers


def carry_numbers(new_tids: list[str], parent: dict[str, Any] | None) -> dict[str, str]:
    """``T<n>`` for each threat: numbers of an earlier version are kept, new ones continue after the highest.

    A number is never reused or changed, so links made against ``T3`` stay valid when threats are
    added or retired in a later version.
    """
    numbers: dict[str, str] = {}
    highest = 0
    for item in (parent or {}).get("threats", []):
        tid, number = item.get("team2_tid"), str(item.get("id", ""))
        if tid and number.startswith("T") and number[1:].isdigit():
            numbers[tid] = number
            highest = max(highest, int(number[1:]))
    out: dict[str, str] = {}
    for tid in new_tids:
        if tid in numbers:
            out[tid] = numbers[tid]
        else:
            highest += 1
            out[tid] = f"T{highest}"
    return out


def count_high_risks(content: dict[str, Any]) -> int:
    """How many risks are High, using the risk the expert adjusted to when there is one."""
    high = 0
    for risk in content.get("risks", []):
        level = risk.get("effective_risk") or risk.get("adjusted_risk") or risk.get("risk")
        high += str(level) == "High"
    return high


def mean_confidence(values: list[float | None], cap: float = 0.95) -> float:
    """Confidence of an artefact: the mean of its items' own scores, never above 0.95.

    Full confidence belongs to a human-approved artefact (Team 1's rule), and a model never reports it.
    """
    real = [v for v in values if v is not None]
    return round(min(cap, sum(real) / len(real)), 3) if real else 0.0

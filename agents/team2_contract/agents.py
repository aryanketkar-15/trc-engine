# ruff: noqa: E501
"""Team 2's three agents as Team 1's orchestrator wants them: pure, dictionaries in, a validated record out.

Each class wraps an engine that already exists and keeps working on its own:

* ``ThreatAgent``     steps 1 to 6 of ``scripts/scrp_demo.py`` (plan, search, attack paths, generate, check)
* ``RiskAgent``       ``agents/risk_agent`` suggester and rule engine (the model suggests, the tables compute)
* ``ComplianceAgent`` ``agents/compliance_agent`` rule base, with the optional written rationale

They never write a file or a database, never approve, version or audit, and reach the model only through
``common.llm_client``. The engines they call are passed in as functions, so a test can replace them.
What a person decides about one item is not made here: it is written on the item afterwards, by the
orchestrator, and in the audit log.
"""

from __future__ import annotations

import uuid
import warnings
from collections.abc import Callable
from typing import Any

from agents.compliance_agent import engine as compliance_engine
from agents.compliance_agent import explainer
from agents.risk_agent import engine as risk_engine
from agents.risk_agent import suggester
from agents.risk_agent.baseline import annotate_treatment, data_gaps_note
from agents.risk_agent.engine import Ratings
from agents.risk_agent.schemas import RiskAssessment, RiskInput
from agents.team2_contract.base import Team2Agent
from agents.team2_contract.schemas import (
    ComplianceArtefactContent,
    ComplianceItem,
    RiskArtefactContent,
    RiskItem,
    RunProvenance,
    ThreatArtefactContent,
    ThreatItem,
    carry_numbers,
    mean_confidence,
)
from agents.threat_agent import orchestrator as threat_orchestrator
from agents.threat_agent.coverage import coverage_paths, uncovered_assets
from agents.threat_agent.generator import PROMPT_TEMPLATE_VERSION as THREAT_PROMPT_VERSION
from agents.threat_agent.schemas import AssetModel, ThreatAgentInput
from agents.threat_agent.team1_import import (
    Source,
    asset_to_model,
    derive_project_id,
    system_model_text,
    use_case_parts,
)
from common.kb_version import standards_fingerprint

THREAT_ARTEFACT = "threat"


def _usecase_id(usecase: dict[str, Any]) -> str:
    value = str(usecase.get("id") or "").strip()
    if not value:
        raise ValueError("the use case has no id")
    return value


def asset_models(
    assets: dict[str, Any],
    diagrams: dict[str, Any],
    versions: dict[str, int] | None,
) -> list[AssetModel]:
    """Team 1's approved asset table as our asset models (the same mapping the importer uses)."""
    table = Source(
        artefact_id=assets.get("id"),
        version=(versions or {}).get("asset") or assets.get("version"),
        approved_by=None,
        approved_at=None,
    )
    notes: list[str] = []
    rows = assets.get("assets") or []
    if not rows:
        raise ValueError("the approved asset table has no assets")
    return [asset_to_model(a, diagrams or {}, table, notes) for a in rows]


# ------------------------------------------------------------------------------------ threats


class ThreatAgent(Team2Agent):
    name = "threat_agent"
    artefact_type = THREAT_ARTEFACT
    prompt_template_version = THREAT_PROMPT_VERSION

    def __init__(
        self,
        *,
        fetch: Callable[..., Any] | None = None,
        generate: Callable[..., Any] | None = None,
    ) -> None:
        super().__init__()
        self._fetch = fetch
        self._generate = generate

    def build_input(
        self,
        *,
        session_id: str,
        item_definition: dict[str, Any] | None,
        usecase: dict[str, Any],
        diagrams: dict[str, Any],
        assets: dict[str, Any],
        versions: dict[str, int] | None = None,
        project_id: str | None = None,
        run_suffix: str | None = None,
        kb_snapshot_version: str = "latest",
    ) -> ThreatAgentInput:
        models = asset_models(assets, diagrams, versions)
        use_case_id = _usecase_id(usecase)
        project = project_id or derive_project_id(item_definition, session_id)
        title, description = use_case_parts(usecase, item_definition)
        return ThreatAgentInput(
            run_id=f"{project}-{use_case_id}-{run_suffix or uuid.uuid4().hex[:6].upper()}",
            project_id=project,
            use_case_id=use_case_id,
            use_case=f"{title}. {description}",
            system_model=system_model_text(diagrams),
            assets=models,
            kb_snapshot_version=kb_snapshot_version,
        )

    def run(
        self,
        *,
        session_id: str,
        usecase: dict[str, Any],
        assets: dict[str, Any],
        diagrams: dict[str, Any] | None = None,
        item_definition: dict[str, Any] | None = None,
        versions: dict[str, int] | None = None,
        previous: dict[str, Any] | None = None,
        project_id: str | None = None,
        run_suffix: str | None = None,
        max_paths: int = 12,
        skip: set[tuple[str, str]] | None = None,
        coverage: bool = True,
    ) -> ThreatArtefactContent:
        """Propose threats for one use case. Every threat comes back ``pending``.

        ``previous`` is the content of an earlier version (if any); it keeps the ``T<n>`` numbers stable.
        ``skip`` holds (asset, pattern) pairs a person already approved, so they are not proposed again.
        ``coverage`` (default True) picks one path for every required (asset, property) pair whose retrieved
        candidate has a matching STRIDE hint, and writes the pairs that have none to ``coverage_gaps``; this is
        the selection the stand-alone pipeline uses. ``max_paths`` is ignored in this mode. ``coverage=False``
        takes the best ``max_paths`` paths in turn from each asset, with no property check and no gaps.
        """
        from agents.threat_agent.attack_chain import build_paths, build_single_step_path
        from agents.threat_agent.retrieval import build_retrieval_plan, fetch_candidates

        agent_input = self.build_input(
            session_id=session_id,
            item_definition=item_definition,
            usecase=usecase,
            diagrams=diagrams or {},
            assets=assets,
            versions=versions,
            project_id=project_id,
            run_suffix=run_suffix,
        )
        fetch = self._fetch or fetch_candidates
        generate = self._generate or threat_orchestrator.generate_and_validate_with_retry
        with self.tracking():
            plan = build_retrieval_plan(agent_input)
            candidates = fetch(plan)
            try:
                paths = build_paths(candidates, agent_input)
            except NotImplementedError:
                paths = [build_single_step_path(c) for c in candidates]
            if skip:
                paths = [
                    p
                    for p in paths
                    if (p.target_asset_ids[0] if p.target_asset_ids else "?", p.steps[0].pattern_id)
                    not in skip
                ]
            gaps: list[dict[str, str]] | None = None
            uncovered: list[dict[str, Any]] | None = None
            if coverage:
                per_asset: dict[str, list[Any]] = {}
                for p in sorted(paths, key=lambda x: -x.chain_confidence):
                    per_asset.setdefault(p.target_asset_ids[0] if p.target_asset_ids else "?", []).append(p)
                chosen, gaps = coverage_paths(agent_input, candidates, per_asset, skip or set())
                uncovered = uncovered_assets(agent_input.assets, chosen, gaps)
            else:
                chosen = _spread_over_assets(paths, max_paths)
            if self._store_text():
                used = {(p.target_asset_ids[0] if p.target_asset_ids else "?", p.steps[0].pattern_id) for p in chosen}
                self.set_retrieved_kb(
                    [
                        {
                            "asset_id": c.asset_id,
                            "pattern_id": c.pattern_id,
                            "source": str(getattr(c.source, "value", c.source)),
                            "title": c.title,
                            "retrieval_score": c.retrieval_score,
                            "stride_hint": None if c.stride_hint is None else str(getattr(c.stride_hint, "value", c.stride_hint)),
                            "used_in_a_prompt": (c.asset_id, c.pattern_id) in used,
                            "description": c.description if (c.asset_id, c.pattern_id) in used else None,
                        }
                        for c in candidates
                    ]
                )
            scenarios, retries, status = generate(agent_input, paths=chosen)
        scenarios = list(scenarios)
        numbers = carry_numbers([s.tid for s in scenarios], previous)
        items = [ThreatItem.from_scenario(s, numbers[s.tid]) for s in scenarios]
        use_case_id = agent_input.use_case_id or _usecase_id(usecase)
        asset_version = (versions or {}).get("asset") or assets.get("version")
        return ThreatArtefactContent(
            id=f"THREATS-{use_case_id}",
            session_id=session_id,
            confidence=mean_confidence([i.confidence for i in items]),
            ai_rationale=(
                f"{len(items)} threats from {len(candidates)} retrieved patterns; the checks were passed "
                f"by {sum(1 for i in items if i.validation_status == 'passed')} of them."
            ),
            usecase_id=use_case_id,
            project_id=agent_input.project_id,
            run_id=agent_input.run_id,
            asset_version=int(asset_version) if asset_version else None,
            validator_retries=int(retries),
            validation_status=str(status),
            coverage_gaps=gaps,
            uncovered_assets=uncovered,
            provenance=RunProvenance.from_meta(
                self.audit_meta(),
                kb_snapshot_version=next((i.kb_snapshot_version for i in items if i.kb_snapshot_version), None),
                upstream_versions={k: int(v) for k, v in (versions or {}).items()},
            ),
            threats=items,
        )


def _spread_over_assets(paths: list[Any], limit: int) -> list[Any]:
    """The best paths, taken in turn from each asset so that every asset gets a share (as the CLI does)."""
    per_asset: dict[str, list[Any]] = {}
    for p in sorted(paths, key=lambda x: -x.chain_confidence):
        per_asset.setdefault(p.target_asset_ids[0] if p.target_asset_ids else "?", []).append(p)
    chosen: list[Any] = []
    while len(chosen) < limit and any(per_asset.values()):
        for lst in per_asset.values():
            if lst and len(chosen) < limit:
                chosen.append(lst.pop(0))
    return chosen


# ------------------------------------------------------------------------------------ risks


class RiskAgent(Team2Agent):
    name = "risk_agent"
    artefact_type = "risk"
    prompt_template_version = suggester.PROMPT_VERSION

    def __init__(
        self,
        *,
        suggest: Callable[..., RiskInput] | None = None,
        ratings: Ratings | None = None,
    ) -> None:
        super().__init__()
        self._suggest = suggest
        self._ratings = ratings

    def run(
        self,
        *,
        session_id: str,
        usecase: dict[str, Any],
        assets: dict[str, Any],
        threats: dict[str, Any],
        diagrams: dict[str, Any] | None = None,
        versions: dict[str, int] | None = None,
        previous: dict[str, Any] | None = None,
    ) -> RiskArtefactContent:
        """Suggest ratings for the approved threats and compute impact, feasibility, risk and rank.

        Treatment and residual risk are the expert's call, so they stay empty here. ``previous`` is the
        content of an earlier version; ratings a person already approved are carried over as they are.
        """
        ratings = self._ratings or Ratings.load()
        suggest = self._suggest or suggester.suggest
        valid = {k: list(v) for k, v in ratings.points.items()}
        by_asset = {a.asset_id: a for a in asset_models(assets, diagrams or {}, versions)}
        approved = [t for t in threats.get("threats", []) if t.get("item_status") == "approved"]
        kept = {r["tid"]: r for r in (previous or {}).get("risks", []) if r.get("status") == "approved"}
        scored: list[RiskAssessment] = []
        numbers: dict[str, str] = {}
        kb: dict[str, str | None] = {}
        with self.tracking():
            for raw in approved:
                item = ThreatItem.model_validate(raw)
                numbers[item.team2_tid], kb[item.team2_tid] = item.id, item.kb_snapshot_version
                if item.team2_tid in kept:
                    scored.append(RiskAssessment.model_validate(kept[item.team2_tid]))
                    continue
                scenario = item.to_scenario()
                proposal = suggest(scenario, by_asset.get(scenario.asset_id), valid)
                asset = by_asset.get(scenario.asset_id)
                scored.append(
                    annotate_treatment(risk_engine.score(scenario, proposal, ratings), asset, ratings)
                )
        ranked = risk_engine.rank_per_asset(scored)
        use_case_id = _usecase_id(usecase)
        rows = [
            RiskItem(
                **r.model_dump(),
                threat_id=numbers[r.tid],
                kb_snapshot_version=kb.get(r.tid),
            )
            for r in ranked
        ]
        return RiskArtefactContent(
            id=f"RISKS-{use_case_id}",
            session_id=session_id,
            confidence=mean_confidence([r.evidence_confidence for r in rows]),
            ai_rationale=(
                f"{len(rows)} risks. Ratings are a rule baseline; the model changed it for "
                f"{sum(1 for r in rows if r.suggestion_source == 'rule+llm')} and left it as it was "
                f"for {sum(1 for r in rows if r.suggestion_source == 'rule')}. The tables computed "
                "every score."
            ),
            usecase_id=use_case_id,
            project_id=threats.get("project_id"),
            run_id=str(threats.get("run_id") or ""),
            threat_version=(versions or {}).get("threat"),
            ratings_version=ratings.version,
            data_gaps=sorted({g for r in rows for g in r.data_gaps}),
            data_gaps_note=data_gaps_note(sorted({g for r in rows for g in r.data_gaps})),
            provenance=RunProvenance.from_meta(
                self.audit_meta(),
                kb_snapshot_version=threats.get("provenance", {}).get("kb_snapshot_version"),
                upstream_versions={k: int(v) for k, v in (versions or {}).items()},
            ),
            risks=rows,
        )


# ------------------------------------------------------------------------------------ compliance


class ComplianceAgent(Team2Agent):
    name = "compliance_agent"
    artefact_type = "compliance"
    prompt_template_version = explainer.PROMPT_VERSION

    def __init__(
        self,
        *,
        explain: Callable[..., Any] | None = None,
        rules: compliance_engine.Rules | None = None,
        standards_version: Callable[[], str | None] | None = None,
    ) -> None:
        super().__init__()
        self._explain = explain
        self._rules = rules
        self._standards_version = standards_version

    def run(
        self,
        *,
        session_id: str,
        usecase: dict[str, Any],
        assets: dict[str, Any],
        threats: dict[str, Any],
        risks: dict[str, Any],
        diagrams: dict[str, Any] | None = None,
        versions: dict[str, int] | None = None,
        quote_standard: bool = True,
        explain_with_model: bool | None = None,
    ) -> ComplianceArtefactContent:
        """Propose the required attack resistance for the approved risks treated with Reduce.

        ``quote_standard`` (default True) attaches the standard's passage, word for word with its locator, to every
        record; no model is called. ``explain_with_model`` is the old name of this switch and is deprecated: it is
        ignored (it no longer turns the quotation off) and passing it emits a ``DeprecationWarning``.
        """
        if explain_with_model is not None:
            warnings.warn(
                "ComplianceAgent.run(explain_with_model=...) is deprecated and ignored; the standard is quoted "
                "unless quote_standard=False is passed",
                DeprecationWarning,
                stacklevel=2,
            )
        rules = self._rules or compliance_engine.Rules.load()
        explain = self._explain or explainer.explain
        by_asset = {a.asset_id: a for a in asset_models(assets, diagrams or {}, versions)}
        threat_by_tid = {t.get("team2_tid"): t for t in threats.get("threats", [])}
        proposals: list[ComplianceItem] = []
        with self.tracking():
            for raw in risks.get("risks", []):
                risk = RiskAssessment.model_validate(raw)
                if not compliance_engine.applies(risk):
                    continue
                asset = by_asset.get(risk.asset_id)
                level = compliance_engine.asset_criticality(asset, rules)
                record = compliance_engine.propose(
                    risk,
                    rules,
                    criticality=level,
                    authenticity_required=compliance_engine.authenticity_flag(asset, rules),
                )
                if quote_standard:
                    text = str((threat_by_tid.get(risk.tid) or {}).get("scenario", ""))
                    record = explainer.attach(record, explain(record, text, rules))
                threat = threat_by_tid.get(risk.tid) or {}
                proposals.append(
                    ComplianceItem(
                        **record.model_dump(),
                        threat_id=str(raw.get("threat_id") or threat.get("id") or ""),
                        kb_snapshot_version=threat.get("kb_snapshot_version"),
                    )
                )
        use_case_id = _usecase_id(usecase)
        with_quote = sum(1 for p in proposals if p.standards_quote)
        return ComplianceArtefactContent(
            id=f"COMPLIANCE-{use_case_id}",
            session_id=session_id,
            confidence=0.0,
            ai_rationale=(
                f"{len(proposals)} resistance records from rule base {rules.version}; "
                f"{with_quote} quote the standard's text with its locator. The rules chose every "
                "class; no model text is used."
            ),
            usecase_id=use_case_id,
            project_id=risks.get("project_id") or threats.get("project_id"),
            run_id=str(risks.get("run_id") or threats.get("run_id") or ""),
            risk_version=(versions or {}).get("risk"),
            rules_version=rules.version,
            standards_snapshot_version=(self._standards_version or standards_fingerprint)(),
            provenance=RunProvenance.from_meta(
                self.audit_meta(),
                kb_snapshot_version=risks.get("provenance", {}).get("kb_snapshot_version"),
                upstream_versions={k: int(v) for k, v in (versions or {}).items()},
            ),
            mappings=proposals,
        )

# ruff: noqa: E501, ANN401
"""Save Team 2's approved results in the session database (Team 1's tables), next to the JSON state file.

This is a thin layer in front of ``scrp.state_manager``: the state manager, the JSON file and our own audit
chain are not changed. When ``SESSION_DATABASE_URL`` and ``SESSION_ID`` are set, a stage that has finished
can hand the state to :func:`save_use_case`; without them nothing here runs and the tool behaves as before.

What one save of one use case does, in ONE transaction (all or nothing):

1. takes Team 1's per-session lock, so two writers cannot interleave their audit entries;
2. builds the three payloads from the state (threats, risks, compliance), with the numbers ``T1``, ``T2`` ...
   that the export uses;
3. for each table: no row yet, create version 1; a row with the same content, do nothing; changed content, add
   a new version through Team 1's ``_version_artefact`` (the old row is never edited, the diff is stored);
4. writes audit entries with Team 1's own ``write_audit_log`` (the session's chain continues, nothing is
   computed here): ``agent_started`` and ``agent_output`` for a new artefact, ``artefact_versioned`` for a new
   version, ``human_approval`` or ``human_rejection`` for every decision on one item (once each), and
   ``human_approval`` for the sign-off of the row;
5. signs the row off only when a named person is given and no item is still undecided.

It never touches ``tara_sessions`` (not the step, not the status): where the session stands for steps 10 to 15
is for Team 1 to decide.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import (
    text,  # Team 1's libraries: this module is imported only when a database is used
)

from agents.compliance_agent.engine import ComplianceRecord
from agents.compliance_agent.explainer import PROMPT_VERSION as COMPLIANCE_PROMPT
from agents.risk_agent.baseline import data_gaps_note
from agents.risk_agent.schemas import RiskAssessment
from agents.risk_agent.suggester import PROMPT_VERSION as RISK_PROMPT
from agents.team2_contract import crud
from agents.team2_contract.base import provider_label
from agents.team2_contract.schemas import (
    ComplianceArtefactContent,
    ComplianceItem,
    RiskArtefactContent,
    RiskItem,
    RunProvenance,
    ThreatArtefactContent,
    ThreatItem,
    count_high_risks,
    mean_confidence,
)
from agents.threat_agent.generator import PROMPT_TEMPLATE_VERSION as THREAT_PROMPT
from agents.threat_agent.schemas import ThreatScenario
from config.settings import get_settings
from scrp.state_manager import StateManager
from scrp.team_export import _dicts, _history_scenarios, threat_numbers

ENV_URL = "SESSION_DATABASE_URL"
ENV_SESSION = "SESSION_ID"

_APPROVALS = {"approve", "add", "risk_approve", "compliance_confirm", "compliance_override"}
_REJECTIONS = {"reject", "prune", "risk_reject", "compliance_reject"}
_STEP_OF = {"risk_": "risk", "compliance_": "compliance"}
_VOLATILE = ("created_at",)


class SessionNotFoundError(LookupError):
    """The session id is not a row of ``tara_sessions``."""


def configured_session() -> str | None:
    return os.environ.get(ENV_SESSION)


def configured() -> tuple[str, str] | None:
    """(database URL, session id) from the environment, or None for the stand-alone mode."""
    url, session = os.environ.get(ENV_URL), os.environ.get(ENV_SESSION)
    return (url, session) if url and session else None


# ---------------------------------------------------------------------------- payloads


def stable(content: dict[str, Any]) -> str:
    """The content without the moments it was built, so that the same state gives the same text."""
    body = {k: v for k, v in content.items() if k not in _VOLATILE}
    provenance = dict(body.get("provenance") or {})
    provenance.pop("generated_at", None)
    body["provenance"] = provenance
    return json.dumps(body, sort_keys=True, default=str, ensure_ascii=False)


def _step_of(action: str) -> str:
    for prefix, step in _STEP_OF.items():
        if action.startswith(prefix):
            return step
    return "threat"


def _read_llm_calls(path: str | None, run_ids: set[str], prompt_version: str) -> list[dict[str, Any]]:
    if not path or not Path(path).is_file():
        return []
    calls: list[dict[str, Any]] = []
    with Path(path).open(encoding="utf-8") as handle:
        for line in handle:
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            if (
                entry.get("run_id") in run_ids
                and entry.get("prompt_version") == prompt_version
                and not entry.get("error")
            ):
                calls.append(entry)
    return calls


def provenance_from_calls(
    *,
    agent: str,
    prompt_version: str,
    run_ids: set[str],
    kb_snapshot_version: str | None,
    upstream_versions: dict[str, int],
    llm_audit_path: str | None,
) -> RunProvenance:
    """What the run asked the model, read back from the model-call log (digests only, never the prompt)."""
    calls = _read_llm_calls(llm_audit_path, run_ids, prompt_version)
    meta: dict[str, Any] = {"agent": agent, "prompt_template_version": prompt_version, "llm_calls": len(calls)}
    if calls:
        meta.update(
            llm_provider=provider_label(getattr(get_settings(), "OPENAI_BASE_URL", None)),
            llm_model=calls[0].get("model"),
            llm_temperature=calls[0].get("temperature"),
            llm_seed=calls[0].get("seed"),
            llm_seconds=round(sum(float(c.get("latency_ms") or 0) for c in calls) / 1000, 2),
            prompts=[
                {
                    "purpose": prompt_version,
                    "prompt_version": prompt_version,
                    "sha256": hashlib.sha256(
                        (str(c.get("system_prompt") or "") + "\n" + str(c.get("user_prompt") or "")).encode("utf-8")
                    ).hexdigest(),
                    "prompt_chars": len(str(c.get("system_prompt") or "")) + len(str(c.get("user_prompt") or "")),
                    "response_chars": len(str(c.get("response") or "")),
                }
                for c in calls
            ],
        )
    return RunProvenance.from_meta(meta, kb_snapshot_version=kb_snapshot_version, upstream_versions=upstream_versions)


@dataclass
class Payloads:
    """The three artefact payloads of one use case, and what a person decided on each item."""

    threat: ThreatArtefactContent | None
    risk: RiskArtefactContent | None
    compliance: ComplianceArtefactContent | None
    decisions: list[dict[str, Any]] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)


def _coverage_gaps(state: StateManager, use_case_id: str) -> list[dict[str, str]] | None:
    """The coverage gaps the Threat stage saved next to the state file, if it measured them."""
    path = Path(getattr(state, "_scrs_path", "")).with_name("coverage_gaps.json")
    if not path.exists():
        return None
    try:
        entry = json.loads(path.read_text(encoding="utf-8")).get(use_case_id)
    except (OSError, ValueError):
        return None
    return list(entry["gaps"]) if entry else None


def build_threat_content(
    state: StateManager,
    use_case_id: str,
    *,
    session_id: str,
    project_id: str | None,
    upstream: dict[str, int],
    llm_audit_path: str | None,
) -> tuple[ThreatArtefactContent | None, dict[str, str], str | None, list[str]]:
    threats = {
        tid: t
        for tid, t in _dicts(state.get_threat_scenarios()).items()
        if t.get("use_case_id") == use_case_id and (project_id is None or t.get("project_id") in (None, project_id))
    }
    project = project_id or next((t.get("project_id") for t in threats.values()), None)
    numbers = threat_numbers(state).get((project, use_case_id), {})
    log = state.get_audit_log()
    approvals = {e.tid: e for e in log if e.action in ("approve", "add")}
    rejections = {e.tid: e for e in log if e.action in ("reject", "prune")}
    problems: list[str] = []
    items: list[ThreatItem] = []
    for tid in sorted(threats, key=lambda t: int(numbers.get(t, "T999999")[1:])):
        if tid not in numbers:
            problems.append(f"{tid} has no approval record in the audit log and was left out")
            continue
        item = ThreatItem.from_scenario(ThreatScenario.model_validate(threats[tid]), numbers[tid])
        approved = approvals.get(tid)
        items.append(
            item.model_copy(
                update={
                    "item_status": "approved",
                    "approved_by": approved.actor if approved else None,
                    "approved_at": approved.timestamp if approved else None,
                }
            )
        )
    history = _history_scenarios(state)
    for tid, number in numbers.items():
        if tid in threats or tid not in rejections or tid not in history:
            continue
        gone = rejections[tid]
        item = ThreatItem.from_scenario(ThreatScenario.model_validate(history[tid]), number)
        items.append(
            item.model_copy(
                update={
                    "item_status": "rejected",
                    "decided_by": gone.actor,
                    "decided_at": gone.timestamp,
                    "decision_reason": gone.reason,
                }
            )
        )
    if not items:
        return None, numbers, project, problems
    items.sort(key=lambda i: int(i.id[1:]))
    active = [i for i in items if i.item_status == "approved"]
    run_ids = {i.run_id for i in items if i.run_id}
    kb = next((i.kb_snapshot_version for i in items if i.kb_snapshot_version), None)
    versions = [i.asset_version for i in items if i.asset_version]
    latest_run = max(items, key=lambda i: i.created_at or datetime.min.replace(tzinfo=UTC)).run_id or ""
    content = ThreatArtefactContent(
        id=f"THREATS-{use_case_id}",
        session_id=session_id,
        confidence=mean_confidence([i.confidence for i in active]),
        ai_rationale=(
            f"{len(active)} approved threats ({len(items) - len(active)} rejected or retired). "
            f"The checks were passed by {sum(1 for i in active if i.validation_status == 'passed')} of the approved ones."
        ),
        usecase_id=use_case_id,
        project_id=project,
        run_id=latest_run,
        asset_version=int(float(versions[0])) if versions else None,
        coverage_gaps=_coverage_gaps(state, use_case_id),
        validation_status=(
            "passed" if all(i.validation_status == "passed" for i in active) else "escalated_after_retries"
        ),
        provenance=provenance_from_calls(
            agent="threat_agent",
            prompt_version=THREAT_PROMPT,
            run_ids=run_ids,
            kb_snapshot_version=kb,
            upstream_versions=upstream,
            llm_audit_path=llm_audit_path,
        ),
        threats=items,
    )
    return content, numbers, kb, problems


def build_payloads(
    state: StateManager,
    use_case_id: str,
    *,
    session_id: str,
    project_id: str | None = None,
    upstream: dict[str, int] | None = None,
    llm_audit_path: str | None = None,
    standards_version: str | None = None,
) -> Payloads:
    """The payloads of one use case, built only from what the state holds (nothing is invented).

    ``upstream`` holds the versions of the rows saved just before ({"threat": 2} for the risks).
    """
    upstream = dict(upstream or {})
    threat, numbers, kb, problems = build_threat_content(
        state, use_case_id, session_id=session_id, project_id=project_id,
        upstream={k: v for k, v in upstream.items() if k == "asset"}, llm_audit_path=llm_audit_path,
    )
    out = Payloads(threat=threat, risk=None, compliance=None, problems=problems)
    if threat is None:
        return out
    log = state.get_audit_log()
    by_tid = {i.team2_tid: i for i in threat.threats}
    every = set(numbers)
    runs = {t.run_id for t in threat.threats if t.run_id}
    for entry in log:
        # a candidate that was rejected before it was ever approved has no T-number, but the decision
        # is still a decision: it is kept in the audit log (and only there) when it belongs to this run
        never_approved = entry.tid not in every and entry.action in _REJECTIONS and entry.run_id in runs
        if entry.tid not in every and not never_approved:
            continue
        if entry.action in _APPROVALS:
            event = "human_approval"
        elif entry.action in _REJECTIONS:
            event = "human_rejection"
        else:
            continue
        out.decisions.append(
            {
                "entry_hash": entry.entry_hash,
                "event_type": event,
                "actor": entry.actor,
                "step": _step_of(entry.action),
                "item_id": numbers.get(entry.tid),
                "team2_tid": entry.tid,
                "action": entry.action,
                "reason": entry.reason,
                "decided_at": entry.timestamp.isoformat(),
            }
        )
    risk_times = {e.tid: e.timestamp for e in log if e.action == "risk_approve"}
    risks = [
        RiskItem(
            **RiskAssessment.model_validate(raw).model_dump(),
            threat_id=numbers[tid],
            kb_snapshot_version=getattr(by_tid.get(tid), "kb_snapshot_version", None),
            decided_at=risk_times.get(tid),
        )
        for tid, raw in sorted(_dicts(state.get_risk_assessments()).items(), key=lambda kv: int(numbers.get(kv[0], "T999999")[1:]))
        if tid in numbers and raw.get("use_case_id") == use_case_id
    ]
    if risks:
        run_ids = {r.run_id for r in risks if r.run_id}
        out.risk = RiskArtefactContent(
            id=f"RISKS-{use_case_id}",
            session_id=session_id,
            confidence=mean_confidence([r.evidence_confidence for r in risks]),
            ai_rationale=(
                f"{len(risks)} risks. Ratings are a rule baseline; the model changed it for "
                f"{sum(1 for r in risks if r.suggestion_source == 'rule+llm')}, left it as it was for "
                f"{sum(1 for r in risks if r.suggestion_source == 'rule')} and the expert entered "
                f"{sum(1 for r in risks if r.suggestion_source == 'expert')}. The tables computed every score."
            ),
            usecase_id=use_case_id,
            project_id=threat.project_id,
            run_id=threat.run_id,
            threat_version=upstream.get("threat"),
            ratings_version=risks[0].ratings_version,
            data_gaps=sorted({g for r in risks for g in r.data_gaps}),
            data_gaps_note=data_gaps_note(sorted({g for r in risks for g in r.data_gaps})),
            provenance=provenance_from_calls(
                agent="risk_agent", prompt_version=RISK_PROMPT, run_ids=run_ids, kb_snapshot_version=kb,
                upstream_versions=upstream, llm_audit_path=llm_audit_path,
            ),
            risks=risks,
        )
    confirmed = {e.tid: e.timestamp for e in log if e.action in ("compliance_confirm", "compliance_override")}
    mappings = [
        ComplianceItem(
            **ComplianceRecord.model_validate(raw).model_dump(),
            threat_id=numbers[tid],
            kb_snapshot_version=getattr(by_tid.get(tid), "kb_snapshot_version", None),
            confirmed_at=confirmed.get(tid),
        )
        for tid, raw in sorted(_dicts(state.get_compliance_records()).items(), key=lambda kv: int(numbers.get(kv[0], "T999999")[1:]))
        if tid in numbers and raw.get("use_case_id") == use_case_id
    ]
    if mappings:
        with_quote = [m for m in mappings if m.standards_quote]
        out.compliance = ComplianceArtefactContent(
            id=f"COMPLIANCE-{use_case_id}",
            session_id=session_id,
            confidence=0.0,
            ai_rationale=(
                f"{len(mappings)} resistance records from rule base {mappings[0].rules_version}; "
                f"{len(with_quote)} quote the standard's text with its locator. The rules chose "
                "every class; no model text is used."
            ),
            usecase_id=use_case_id,
            project_id=threat.project_id,
            run_id=threat.run_id,
            risk_version=upstream.get("risk"),
            rules_version=mappings[0].rules_version,
            standards_snapshot_version=standards_version,
            provenance=provenance_from_calls(
                agent="compliance_agent", prompt_version=COMPLIANCE_PROMPT,
                run_ids={m.run_id for m in mappings if m.run_id}, kb_snapshot_version=kb,
                upstream_versions=upstream, llm_audit_path=llm_audit_path,
            ),
            mappings=mappings,
        )
    return out


# ---------------------------------------------------------------------------- saving


@dataclass
class ArtefactOutcome:
    kind: str
    change: str  # created | versioned | unchanged
    version: int
    artefact_id: str
    signed_off: bool = False


@dataclass
class SaveReport:
    use_case_id: str
    artefacts: list[ArtefactOutcome] = field(default_factory=list)
    audit_entries: int = 0
    problems: list[str] = field(default_factory=list)


def _items(kind: str, content: dict[str, Any]) -> list[dict[str, Any]]:
    return content.get({"threat": "threats", "risk": "risks", "compliance": "mappings"}[kind], [])


def _pending_items(kind: str, content: dict[str, Any]) -> int:
    field_name = "item_status" if kind == "threat" else "status"
    return sum(1 for i in _items(kind, content) if str(i.get(field_name)) in ("pending", "pending_human"))


def save_use_case(
    db: Any,
    state: StateManager,
    use_case_id: str,
    *,
    session_id: str,
    project_id: str | None = None,
    sign_off_by: str | None = None,
    run_by: str = "system",
    scripted: bool = False,
    llm_audit_path: str | None = None,
    standards_version: str | None = None,
) -> SaveReport:
    """Save one use case in one transaction. On any error nothing of it stays (the caller sees the error)."""
    t1 = crud._team1()
    report = SaveReport(use_case_id)
    try:
        db.execute(text("SELECT pg_advisory_xact_lock(hashtext(:sid))"), {"sid": session_id})
        if t1.crud.get_session(db, session_id) is None:
            raise SessionNotFoundError(f"session {session_id} is not in the database")
        settings = get_settings()
        provider = provider_label(getattr(settings, "OPENAI_BASE_URL", None))
        seen = {
            str((e.detail_json or {}).get("team2_entry_hash"))
            for e in t1.crud.get_audit_log_for_session(db, session_id)
            if e.detail_json and e.detail_json.get("team2_entry_hash")
        }

        def audit(event: str, actor: str, kind: str | None, row: Any, detail: dict[str, Any], *, model: str | None, prompt_v: str | None = None) -> None:
            t1.crud.write_audit_log(
                db, session_id=session_id, event_type=event, actor=actor, artefact_type=kind,
                artefact_id=str(row.id) if row is not None else None, detail_json=detail,
                llm_provider=provider, llm_model=model, prompt_template_v=prompt_v, commit=False,
            )
            report.audit_entries += 1

        built = build_payloads(
            state, use_case_id, session_id=session_id, project_id=project_id,
            llm_audit_path=llm_audit_path, standards_version=standards_version,
        )
        report.problems += built.problems
        if built.threat is None:
            db.rollback()  # nothing to save; release the lock
            return report
        upstream: dict[str, int] = {}
        asset_version = built.threat.asset_version
        if asset_version:
            upstream["asset"] = int(asset_version)
        rows: dict[str, Any] = {}
        order = ("threat", "risk", "compliance")
        for kind in order:
            if kind != "threat":
                built = build_payloads(
                    state, use_case_id, session_id=session_id, project_id=project_id, upstream=upstream,
                    llm_audit_path=llm_audit_path, standards_version=standards_version,
                )
            payload = getattr(built, kind)
            if payload is None:
                continue
            content = payload.to_content()
            counts = {
                "threat": {"total_threats": len(payload.threats)} if kind == "threat" else {},
                "risk": {"total_risks": len(payload.risks), "high_risks": count_high_risks(content)} if kind == "risk" else {},
                "compliance": {},
            }[kind]
            create = getattr(crud, f"create_{kind}_artefact")
            current = getattr(crud, f"get_current_{kind}_artefact")(db, session_id, use_case_id)
            model = payload.provenance.llm_model or getattr(settings, "OPENAI_MODEL", None)
            prompt_v = payload.provenance.prompt_template_version
            if current is None:
                row = create(db, session_id=session_id, usecase_id=use_case_id, content_json=content, confidence=payload.confidence, commit=False, **counts)
                change = "created"
                audit("agent_started", run_by, kind, row, {"agent": f"{kind}_agent", "usecase_id": use_case_id}, model=model, prompt_v=prompt_v)
                audit("agent_output", run_by, kind, row, {"agent": f"{kind}_agent", "usecase_id": use_case_id, "version": row.version, "items": len(_items(kind, content)), "confidence": payload.confidence, "llm_calls": payload.provenance.llm_calls, "llm_seconds": payload.provenance.llm_seconds}, model=model, prompt_v=prompt_v)
            elif stable(current.content_json or {}) == stable(content):
                row, change = current, "unchanged"
            else:
                row = getattr(crud, f"version_{kind}_artefact")(db, str(current.id), content, confidence=payload.confidence, commit=False, usecase_id=use_case_id, **counts)
                change = "versioned"
                audit("artefact_versioned", run_by, kind, row, {"artefact_type": kind, "usecase_id": use_case_id, "from_version": current.version, "to_version": row.version, "parent_id": str(current.id)}, model=model, prompt_v=prompt_v)
            db.flush()
            rows[kind] = (row, content, model)
            outcome = ArtefactOutcome(kind, change, int(row.version), str(row.id))
            report.artefacts.append(outcome)
            upstream[kind] = int(row.version)

        for decision in built.decisions:
            if decision["entry_hash"] in seen:
                continue
            kind = decision["step"]
            row = rows.get(kind, (None, None, None))[0]
            actor = str(decision["actor"])
            detail = {
                "level": "item", "usecase_id": use_case_id, "item_id": decision["item_id"],
                "team2_tid": decision["team2_tid"], "action": decision["action"], "reason": decision["reason"],
                "decided_at": decision["decided_at"], "team2_entry_hash": decision["entry_hash"],
                "scripted": bool(scripted),
            }
            audit(decision["event_type"], actor, kind, row, detail, model=rows.get(kind, (None, None, None))[2])
            seen.add(decision["entry_hash"])

        if sign_off_by:
            for outcome in report.artefacts:
                row, content, model = rows[outcome.kind]
                if row.approval_status == "approved":
                    outcome.signed_off = True
                    continue
                pending = _pending_items(outcome.kind, content)
                if pending:
                    report.problems.append(f"{outcome.kind}: {pending} item(s) are still undecided, so the row was not signed off")
                    continue
                getattr(crud, f"approve_{outcome.kind}_artefact")(db, str(row.id), approved_by=sign_off_by, commit=False)
                audit(
                    "human_approval", sign_off_by, outcome.kind, row,
                    {"level": "artefact", "usecase_id": use_case_id, "version": row.version,
                     "items": len(_items(outcome.kind, content)), "scripted": bool(scripted),
                     "identity_checked": False},
                    model=model,
                )
                outcome.signed_off = True
        db.commit()
    except Exception:
        db.rollback()
        raise
    return report


class SessionDatabase:
    """The session database as the tools see it: a URL, a session id and one transaction per use case."""

    def __init__(self, url: str, session_id: str) -> None:
        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker

        self.session_id = session_id
        self._engine = create_engine(url, pool_pre_ping=True)
        self._maker = sessionmaker(bind=self._engine, expire_on_commit=False)

    @classmethod
    def from_environment(cls) -> SessionDatabase | None:
        found = configured()
        return cls(*found) if found else None

    @classmethod
    def from_environment_with(cls, session_id: str) -> SessionDatabase | None:
        """The address from the environment, the session id from the caller."""
        url = os.environ.get(ENV_URL)
        return cls(url, session_id) if url else None

    def save(self, state: StateManager, use_cases: list[str], **options: Any) -> list[SaveReport]:
        reports: list[SaveReport] = []
        for use_case in use_cases:
            with self._maker() as db:
                reports.append(save_use_case(db, state, use_case, session_id=self.session_id, **options))
        return reports

    def close(self) -> None:
        self._engine.dispose()

"""Saving Team 2's approved results in the session database: one transaction per use case, audit chain, versions."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agents.compliance_agent import engine as compliance_engine
from agents.risk_agent import engine as risk_engine
from agents.risk_agent.engine import Ratings
from agents.risk_agent.schemas import RiskLevel, RiskStatus, Treatment
from scrp.state_manager import StateManager
from tests.session_contract.helpers import KB, fake_suggest, scenario

STANDARDS = "standards-5097-dc4730d6c277"


def make_state(path: Path, count: int = 3, *, run_id: str = "RUN-1", offset: int = 0) -> StateManager:
    """A small state: approved threats with their approved risks and confirmed resistance records."""
    sm = StateManager(path, actor="Chetan (command line, unverified)")
    scenarios = [
        scenario(f"THR-PATH-{offset + i:04d}-001", "AS-1" if i % 2 else "AS-2", "CAPEC-94" if i % 2 else "CWE-345", run_id, status="approved")
        for i in range(1, count + 1)
    ]
    sm.commit_approved_run(run_id, scenarios)
    ratings, rules = Ratings.load(), compliance_engine.Rules.load()
    risks, records = [], []
    for sc in scenarios:
        risk = risk_engine.score(sc, fake_suggest(sc, None, {}), ratings).model_copy(
            update={"status": RiskStatus.APPROVED, "approved_by": "Chetan", "treatment": Treatment.REDUCE,
                    "treatment_rationale": "a control is added", "residual_risk": RiskLevel.LOW, "residual_basis": "test"}
        )
        risks.append(risk)
        records.append(
            compliance_engine.propose(risk, rules, criticality="High").model_copy(
                update={"status": compliance_engine.ComplianceStatus.CONFIRMED, "confirmed_by": "Chetan"}
            )
        )
    sm.commit_risk_assessments([r.model_dump(mode="json") for r in risks])
    sm.commit_compliance_records([r.model_dump(mode="json") for r in records])
    return sm


def store() -> Any:
    from agents.team2_contract import store as module

    return module


def audit_rows(db: Any) -> list[Any]:
    from app.db import models

    return db.query(models.AuditLog).filter(models.AuditLog.session_id == SESSION_ROW[0]).order_by(models.AuditLog.seq).all()


SESSION_ROW: list[str] = [""]


@pytest.fixture()
def sid(team1_session: str) -> str:
    SESSION_ROW[0] = team1_session
    return team1_session


def table_counts(db: Any) -> tuple[int, int, int]:
    from app.db import models

    return tuple(db.query(m).count() for m in (models.ThreatArtefact, models.RiskArtefact, models.ComplianceArtefact))  # type: ignore[return-value]


def verify(db: Any, sid: str) -> Any:
    from app.core.audit_logger import verify_audit_chain

    return verify_audit_chain(db, sid)


class TestFirstSave:
    def test_one_row_per_table_at_version_1_pending_with_counts(self, db: Any, sid: str, tmp_path: Path) -> None:
        report = store().save_use_case(db, make_state(tmp_path / "s.json"), "UC-01", session_id=sid, standards_version=STANDARDS)
        assert [(a.kind, a.change, a.version) for a in report.artefacts] == [("threat", "created", 1), ("risk", "created", 1), ("compliance", "created", 1)]
        from app.db import models

        threat, risk, comp = (db.query(m).one() for m in (models.ThreatArtefact, models.RiskArtefact, models.ComplianceArtefact))
        for row in (threat, risk, comp):
            assert str(row.session_id) == sid and row.usecase_id == "UC-01" and row.version == 1
            assert row.parent_version_id is None and row.approval_status == "pending" and row.needs_review is True
        assert (threat.total_threats, risk.total_risks, risk.high_risks) == (3, 3, 3)
        assert comp.content_json["standards_snapshot_version"] == STANDARDS
        assert comp.content_json["rules_version"] == "v3" and risk.content_json["ratings_version"] == "v3"

    def test_the_stored_content_explains_itself_and_holds_no_stale_status_copy(self, db: Any, sid: str, tmp_path: Path) -> None:
        store().save_use_case(db, make_state(tmp_path / "s.json"), "UC-01", session_id=sid)
        from app.db import models

        content = db.query(models.ThreatArtefact).one().content_json
        for forbidden in ("approval_status", "approved_by", "approved_at", "needs_review"):
            assert forbidden not in content
        assert content["session_id"] == sid and content["project_id"] == "CSDL-100" and content["usecase_id"] == "UC-01"
        assert content["run_id"] == "RUN-1" and content["asset_version"] == 2
        assert content["provenance"]["kb_snapshot_version"] == KB
        item = content["threats"][0]
        assert item["id"] == "T1" and item["item_status"] == "approved" and item["approved_by"].startswith("Chetan")
        assert item["kb_reference"] and item["citation"] and item["matched_pattern"] and item["kb_snapshot_version"] == KB

    def test_the_audit_chain_continues_and_every_entry_uses_teams_1_event_types(self, db: Any, sid: str, tmp_path: Path) -> None:
        store().save_use_case(db, make_state(tmp_path / "s.json"), "UC-01", session_id=sid, scripted=True)
        rows = audit_rows(db)
        assert [r.seq for r in rows] == list(range(1, len(rows) + 1))
        assert {r.event_type for r in rows} <= {"agent_started", "agent_output", "human_approval", "human_rejection", "artefact_versioned"}
        assert verify(db, sid).ok and verify(db, sid).entries_checked == len(rows)
        decisions = [r for r in rows if (r.detail_json or {}).get("level") == "item"]
        assert len(decisions) == 9  # per threat: the threat approval, the risk approval, the resistance confirmation
        assert all(r.detail_json["scripted"] is True for r in decisions)
        assert all(r.actor.startswith("Chetan") for r in decisions)  # the name exactly as the state recorded it

    def test_the_session_row_is_not_touched(self, db: Any, sid: str, tmp_path: Path) -> None:
        from app.db import models

        before = db.query(models.TARAsession).one()
        snapshot = (before.status, before.current_step, before.updated_at)
        store().save_use_case(db, make_state(tmp_path / "s.json"), "UC-01", session_id=sid, sign_off_by="Chetan")
        after = db.query(models.TARAsession).one()
        assert (after.status, after.current_step, after.updated_at) == snapshot


class TestRepeatAndChange:
    def test_a_second_save_of_the_same_state_adds_no_rows_and_no_audit_entries(self, db: Any, sid: str, tmp_path: Path) -> None:
        state = make_state(tmp_path / "s.json")
        store().save_use_case(db, state, "UC-01", session_id=sid, sign_off_by="Chetan")
        rows, counts = len(audit_rows(db)), table_counts(db)
        again = store().save_use_case(db, state, "UC-01", session_id=sid, sign_off_by="Chetan")
        assert {a.change for a in again.artefacts} == {"unchanged"} and again.audit_entries == 0
        assert table_counts(db) == counts and len(audit_rows(db)) == rows

    def test_sign_off_approves_the_rows_and_says_when_it_was_scripted(self, db: Any, sid: str, tmp_path: Path) -> None:
        store().save_use_case(db, make_state(tmp_path / "s.json"), "UC-01", session_id=sid, sign_off_by="Chetan", scripted=True)
        from app.db import models

        for model in (models.ThreatArtefact, models.RiskArtefact, models.ComplianceArtefact):
            row = db.query(model).one()
            assert row.approval_status == "approved" and row.approved_by == "Chetan" and row.needs_review is False
        sign = [r for r in audit_rows(db) if (r.detail_json or {}).get("level") == "artefact"]
        assert len(sign) == 3 and all(r.detail_json["scripted"] is True and r.detail_json["identity_checked"] is False and r.actor == "Chetan" for r in sign)

    def test_without_a_named_person_the_rows_stay_pending(self, db: Any, sid: str, tmp_path: Path) -> None:
        store().save_use_case(db, make_state(tmp_path / "s.json"), "UC-01", session_id=sid)
        from app.db import models

        assert db.query(models.ThreatArtefact).one().approval_status == "pending"
        assert not [r for r in audit_rows(db) if (r.detail_json or {}).get("level") == "artefact"]

    def test_a_change_after_sign_off_makes_a_new_version_and_never_edits_the_approved_row(self, db: Any, sid: str, tmp_path: Path) -> None:
        path = tmp_path / "s.json"
        store().save_use_case(db, make_state(path, 2), "UC-01", session_id=sid, sign_off_by="Chetan")
        from app.db import models

        first = db.query(models.ThreatArtefact).one()
        frozen = json.dumps(first.content_json, sort_keys=True)
        # a new approved threat is added to the same state (a later run)
        sm = make_state(path, 1, run_id="RUN-2", offset=50)
        report = store().save_use_case(db, sm, "UC-01", session_id=sid, sign_off_by="Chetan")
        assert [a.change for a in report.artefacts] == ["versioned"] * 3
        rows = db.query(models.ThreatArtefact).order_by(models.ThreatArtefact.version).all()
        assert [r.version for r in rows] == [1, 2] and str(rows[1].parent_version_id) == str(rows[0].id)
        assert rows[1].diff_from_parent and rows[1].total_threats == 3
        assert rows[0].approval_status == "approved" and json.dumps(rows[0].content_json, sort_keys=True) == frozen
        assert rows[1].approval_status == "approved" and rows[1].approved_by == "Chetan"
        assert any(r.event_type == "artefact_versioned" for r in audit_rows(db))
        assert verify(db, sid).ok

    def test_a_decision_is_written_once_even_when_it_arrives_in_a_later_save(self, db: Any, sid: str, tmp_path: Path) -> None:
        path = tmp_path / "s.json"
        store().save_use_case(db, make_state(path, 2), "UC-01", session_id=sid)
        make_state(path, 1, run_id="RUN-2", offset=50)
        store().save_use_case(db, StateManager(path), "UC-01", session_id=sid)
        hashes = [(r.detail_json or {}).get("team2_entry_hash") for r in audit_rows(db) if (r.detail_json or {}).get("level") == "item"]
        assert len(hashes) == len(set(hashes)) and len(hashes) == 9


class TestRejectedBeforeApproval:
    def test_such_a_decision_reaches_the_audit_log_once_without_a_number(self, db: Any, sid: str, tmp_path: Path) -> None:
        from datetime import UTC, datetime  # noqa: PLC0415

        from scrp.state_manager import AuditLogEntry  # noqa: PLC0415

        sm = make_state(tmp_path / "s.json")
        sm._state.audit_log.append(
            AuditLogEntry(run_id="RUN-1", tid="THR-PATH-9999-001", timestamp=datetime.now(UTC), action="reject",
                          reason="Be more specific", actor="local:test (unverified)")
        )
        sm._persist()
        mod = store()
        for _ in range(2):  # the second save must not write it again
            mod.save_use_case(db, StateManager(tmp_path / "s.json"), "UC-01", session_id=sid, scripted=True)
        rejected = [r for r in audit_rows(db) if r.event_type == "human_rejection"]
        assert len(rejected) == 1 and rejected[0].detail_json["item_id"] is None
        assert rejected[0].detail_json["team2_tid"] == "THR-PATH-9999-001" and rejected[0].detail_json["scripted"] is True
        assert rejected[0].actor == "local:test (unverified)" and rejected[0].detail_json["reason"] == "Be more specific"


class TestFailures:
    def test_a_failing_audit_write_leaves_nothing_of_the_use_case(self, db: Any, sid: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from agents.team2_contract import crud

        t1 = crud._team1()
        original = t1.crud.write_audit_log
        calls = {"n": 0}

        def flaky(*args: Any, **kwargs: Any) -> Any:
            calls["n"] += 1
            if calls["n"] == 4:
                raise RuntimeError("the database went away")
            return original(*args, **kwargs)

        monkeypatch.setattr(t1.crud, "write_audit_log", flaky)
        with pytest.raises(RuntimeError, match="went away"):
            store().save_use_case(db, make_state(tmp_path / "s.json"), "UC-01", session_id=sid, sign_off_by="Chetan")
        assert table_counts(db) == (0, 0, 0) and audit_rows(db) == []
        monkeypatch.setattr(t1.crud, "write_audit_log", original)
        ok = store().save_use_case(db, make_state(tmp_path / "t.json"), "UC-01", session_id=sid)
        assert [a.change for a in ok.artefacts] == ["created"] * 3 and verify(db, sid).ok

    def test_an_unknown_session_writes_nothing(self, db: Any, sid: str, tmp_path: Path) -> None:
        with pytest.raises(store().SessionNotFoundError):
            store().save_use_case(db, make_state(tmp_path / "s.json"), "UC-01", session_id="00000000-0000-0000-0000-000000000000")
        assert table_counts(db) == (0, 0, 0)

    def test_a_use_case_with_no_approved_threats_saves_nothing(self, db: Any, sid: str, tmp_path: Path) -> None:
        report = store().save_use_case(db, make_state(tmp_path / "s.json"), "UC-09", session_id=sid)
        assert report.artefacts == [] and table_counts(db) == (0, 0, 0)

    def test_unfinished_items_stop_the_sign_off_and_are_reported(self, db: Any, sid: str, tmp_path: Path) -> None:
        mod = store()
        built = mod.build_payloads(make_state(tmp_path / "s.json"), "UC-01", session_id=sid)
        assert built.risk is not None
        assert mod._pending_items("risk", {"risks": [{"status": "pending_human"}, {"status": "approved"}]}) == 1


class TestSources:
    def test_provenance_is_read_back_from_the_model_call_log_as_digests(self, tmp_path: Path, team1: Any) -> None:
        log = tmp_path / "llm.jsonl"
        log.write_text(
            json.dumps({"run_id": "R", "model": "llama3.1:8b", "prompt_version": "risk-suggest-v2", "latency_ms": 2500,
                        "system_prompt": "s", "user_prompt": "u", "response": "{}"}) + "\n"
            + json.dumps({"run_id": "OTHER", "model": "x", "prompt_version": "risk-suggest-v2", "latency_ms": 1}) + "\n"
            + "not json\n",
            encoding="utf-8",
        )
        prov = store().provenance_from_calls(agent="risk_agent", prompt_version="risk-suggest-v2", run_ids={"R"},
                                             kb_snapshot_version=KB, upstream_versions={"threat": 1}, llm_audit_path=str(log))
        assert prov.llm_calls == 1 and prov.llm_model == "llama3.1:8b" and prov.llm_seconds == 2.5
        assert len(prov.prompts[0]["sha256"]) == 64 and "user_prompt" not in json.dumps(prov.model_dump(mode="json"))
        none = store().provenance_from_calls(agent="a", prompt_version="v", run_ids={"R"}, kb_snapshot_version=None,
                                             upstream_versions={}, llm_audit_path=str(tmp_path / "missing.jsonl"))
        assert none.llm_calls == 0 and none.llm_model is None

    def test_the_environment_decides_whether_a_database_is_used(self, monkeypatch: pytest.MonkeyPatch, team1: Any) -> None:
        mod = store()
        monkeypatch.delenv(mod.ENV_URL, raising=False)
        monkeypatch.delenv(mod.ENV_SESSION, raising=False)
        assert mod.configured() is None and mod.SessionDatabase.from_environment() is None
        monkeypatch.setenv(mod.ENV_URL, "postgresql://u:p@localhost/x")
        assert mod.configured() is None  # the session id is also needed

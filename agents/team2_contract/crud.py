# ruff: noqa: E501, ANN401
"""The six functions per table that Team 1's integration guide (section 7.6) asks Team 2 to add.

They work on Team 1's ORM models (``ThreatArtefact``, ``RiskArtefact``, ``ComplianceArtefact``) and
Team 1's own helpers (``_create_artefact``, ``_get_latest``, ``_approve_artefact``, ``_reject_artefact``,
``_version_artefact``), which are **imported, not copied**. Why:

* the asset functions are written on top of the same helpers, so a threat, risk or compliance row is
  created, approved, rejected and versioned by exactly the code that handles Team 1's own rows (the
  diff stored on each new version, the parent link, ``needs_review``, the use-case check);
* if Team 1 changes a helper, these functions follow it, and nothing can drift;
* nothing of Team 1's is edited: the helpers are read from their package as it is.

The cost is that Team 1's package (``app``) must be importable and its libraries installed, so this module
is imported only when a database is used. The stand-alone mode (JSON state file) never loads it.

Each function has the same parameter names as its asset counterpart, because their orchestrator calls
them by keyword. The bodies are written so that they can be pasted into Team 1's ``app/db/crud.py``
unchanged apart from the two import lines in ``_team1()``.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

_ROOT = Path(__file__).resolve().parents[2]
_DEFAULT_TEAM1 = _ROOT / "external" / "ai-threat-modelling"


class Team1NotAvailableError(RuntimeError):
    """Team 1's package or its libraries cannot be imported; the message says what to set."""


def _team1() -> SimpleNamespace:
    """Team 1's crud helpers, constants and ORM models (imported on first use)."""
    try:
        from app.db import crud as t1crud
        from app.db import models
    except ModuleNotFoundError as first:
        home = Path(os.environ.get("TEAM1_APP_PATH") or _DEFAULT_TEAM1)
        if not (home / "app").is_dir():
            raise Team1NotAvailableError(
                f"The session database package was not found ({first}). Set TEAM1_APP_PATH to its folder."
            ) from first
        if str(home) not in sys.path:
            sys.path.insert(0, str(home))
        try:
            from app.db import crud as t1crud
            from app.db import models
        except ModuleNotFoundError as second:
            raise Team1NotAvailableError(
                f"The session database package needs a library that is not installed: {second}"
            ) from second
    return SimpleNamespace(crud=t1crud, models=models)


# ═════════════════════════════════════════════════════════════════
# Threats
# ═════════════════════════════════════════════════════════════════


def create_threat_artefact(
    db: Any,
    session_id: str,
    usecase_id: str,
    content_json: dict,
    total_threats: int = 0,
    confidence: float = 0.0,
    commit: bool = True,
) -> Any:
    t1 = _team1()
    return t1.crud._create_artefact(
        db,
        t1.models.ThreatArtefact,
        session_id=session_id,
        usecase_id=usecase_id,
        content_json=content_json,
        confidence=confidence,
        commit=commit,
        total_threats=total_threats,
    )


def get_threat_artefact(db: Any, artefact_id: str) -> Any:
    t1 = _team1()
    return t1.crud._get_artefact(db, t1.models.ThreatArtefact, artefact_id)


def get_current_threat_artefact(db: Any, session_id: str, usecase_id: str | None = None) -> Any:
    """Newest threat artefact regardless of approval status."""
    t1 = _team1()
    return t1.crud._get_latest(
        db, t1.models.ThreatArtefact, session_id, approved_only=False, usecase_id=usecase_id
    )


def get_latest_threat_for_session(db: Any, session_id: str, usecase_id: str | None = None) -> Any:
    """Newest **approved** threat artefact."""
    t1 = _team1()
    return t1.crud._get_latest(
        db, t1.models.ThreatArtefact, session_id, approved_only=True, usecase_id=usecase_id
    )


def approve_threat_artefact(db: Any, artefact_id: str, approved_by: str, commit: bool = True) -> Any:
    t1 = _team1()
    return t1.crud._approve_artefact(db, t1.models.ThreatArtefact, artefact_id, approved_by, commit)


def reject_threat_artefact(
    db: Any, artefact_id: str, rejected_by: str, reason: str = "", commit: bool = True
) -> Any:
    t1 = _team1()
    return t1.crud._reject_artefact(
        db, t1.models.ThreatArtefact, artefact_id, rejected_by, reason, commit
    )


def version_threat_artefact(
    db: Any,
    old_artefact_id: str,
    new_content_json: dict,
    confidence: float = 0.0,
    total_threats: int = 0,
    commit: bool = True,
    usecase_id: str | None = None,
) -> Any:
    t1 = _team1()
    return t1.crud._version_artefact(
        db,
        t1.models.ThreatArtefact,
        old_artefact_id,
        new_content_json,
        confidence,
        commit,
        usecase_id=usecase_id,
        total_threats=total_threats,
    )


# ═════════════════════════════════════════════════════════════════
# Risks
# ═════════════════════════════════════════════════════════════════


def create_risk_artefact(
    db: Any,
    session_id: str,
    usecase_id: str,
    content_json: dict,
    total_risks: int = 0,
    high_risks: int = 0,
    confidence: float = 0.0,
    commit: bool = True,
) -> Any:
    t1 = _team1()
    return t1.crud._create_artefact(
        db,
        t1.models.RiskArtefact,
        session_id=session_id,
        usecase_id=usecase_id,
        content_json=content_json,
        confidence=confidence,
        commit=commit,
        total_risks=total_risks,
        high_risks=high_risks,
    )


def get_risk_artefact(db: Any, artefact_id: str) -> Any:
    t1 = _team1()
    return t1.crud._get_artefact(db, t1.models.RiskArtefact, artefact_id)


def get_current_risk_artefact(db: Any, session_id: str, usecase_id: str | None = None) -> Any:
    t1 = _team1()
    return t1.crud._get_latest(
        db, t1.models.RiskArtefact, session_id, approved_only=False, usecase_id=usecase_id
    )


def get_latest_risk_for_session(db: Any, session_id: str, usecase_id: str | None = None) -> Any:
    t1 = _team1()
    return t1.crud._get_latest(
        db, t1.models.RiskArtefact, session_id, approved_only=True, usecase_id=usecase_id
    )


def approve_risk_artefact(db: Any, artefact_id: str, approved_by: str, commit: bool = True) -> Any:
    t1 = _team1()
    return t1.crud._approve_artefact(db, t1.models.RiskArtefact, artefact_id, approved_by, commit)


def reject_risk_artefact(
    db: Any, artefact_id: str, rejected_by: str, reason: str = "", commit: bool = True
) -> Any:
    t1 = _team1()
    return t1.crud._reject_artefact(
        db, t1.models.RiskArtefact, artefact_id, rejected_by, reason, commit
    )


def version_risk_artefact(
    db: Any,
    old_artefact_id: str,
    new_content_json: dict,
    confidence: float = 0.0,
    total_risks: int = 0,
    high_risks: int = 0,
    commit: bool = True,
    usecase_id: str | None = None,
) -> Any:
    t1 = _team1()
    return t1.crud._version_artefact(
        db,
        t1.models.RiskArtefact,
        old_artefact_id,
        new_content_json,
        confidence,
        commit,
        usecase_id=usecase_id,
        total_risks=total_risks,
        high_risks=high_risks,
    )


# ═════════════════════════════════════════════════════════════════
# Compliance (no extra count column)
# ═════════════════════════════════════════════════════════════════


def create_compliance_artefact(
    db: Any,
    session_id: str,
    usecase_id: str,
    content_json: dict,
    confidence: float = 0.0,
    commit: bool = True,
) -> Any:
    t1 = _team1()
    return t1.crud._create_artefact(
        db,
        t1.models.ComplianceArtefact,
        session_id=session_id,
        usecase_id=usecase_id,
        content_json=content_json,
        confidence=confidence,
        commit=commit,
    )


def get_compliance_artefact(db: Any, artefact_id: str) -> Any:
    t1 = _team1()
    return t1.crud._get_artefact(db, t1.models.ComplianceArtefact, artefact_id)


def get_current_compliance_artefact(db: Any, session_id: str, usecase_id: str | None = None) -> Any:
    t1 = _team1()
    return t1.crud._get_latest(
        db, t1.models.ComplianceArtefact, session_id, approved_only=False, usecase_id=usecase_id
    )


def get_latest_compliance_for_session(
    db: Any, session_id: str, usecase_id: str | None = None
) -> Any:
    t1 = _team1()
    return t1.crud._get_latest(
        db, t1.models.ComplianceArtefact, session_id, approved_only=True, usecase_id=usecase_id
    )


def approve_compliance_artefact(
    db: Any, artefact_id: str, approved_by: str, commit: bool = True
) -> Any:
    t1 = _team1()
    return t1.crud._approve_artefact(
        db, t1.models.ComplianceArtefact, artefact_id, approved_by, commit
    )


def reject_compliance_artefact(
    db: Any, artefact_id: str, rejected_by: str, reason: str = "", commit: bool = True
) -> Any:
    t1 = _team1()
    return t1.crud._reject_artefact(
        db, t1.models.ComplianceArtefact, artefact_id, rejected_by, reason, commit
    )


def version_compliance_artefact(
    db: Any,
    old_artefact_id: str,
    new_content_json: dict,
    confidence: float = 0.0,
    commit: bool = True,
    usecase_id: str | None = None,
) -> Any:
    t1 = _team1()
    return t1.crud._version_artefact(
        db,
        t1.models.ComplianceArtefact,
        old_artefact_id,
        new_content_json,
        confidence,
        commit,
        usecase_id=usecase_id,
    )

"""The command line that saves results: dry run, missing configuration, and a real save."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from tests.session_contract.conftest import ROOT, _database_urls
from tests.session_contract.test_store import make_state

SCRIPT = ROOT / "scripts" / "save_to_session_db.py"


def run(*args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    clean = {k: v for k, v in os.environ.items() if k not in ("SESSION_DATABASE_URL", "SESSION_ID")}
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args], capture_output=True, text=True, cwd=ROOT, timeout=180,  # noqa: S603
        check=False, env={**clean, **(env or {}), "HF_HUB_OFFLINE": "1"},
    )


def test_a_dry_run_shows_what_would_be_saved_and_needs_no_database(team1: Any, tmp_path: Path) -> None:
    make_state(tmp_path / "s.json")
    done = run("--state", str(tmp_path / "s.json"), "--dry-run")
    assert done.returncode == 0, done.stdout + done.stderr
    assert "UC-01: would save 3 threats, 3 risks, 3 resistance records; 9 decisions" in done.stdout


def test_without_a_database_address_nothing_is_saved_and_it_says_why(team1: Any, tmp_path: Path) -> None:
    make_state(tmp_path / "s.json")
    done = run("--state", str(tmp_path / "s.json"), "--session-id", "S")
    assert done.returncode == 2 and "NOT SAVED: set SESSION_DATABASE_URL" in done.stdout


def test_a_missing_state_file_is_refused(team1: Any, tmp_path: Path) -> None:
    done = run("--state", str(tmp_path / "none.json"))
    assert done.returncode == 2 and "state file not found" in done.stdout


def test_a_real_save_through_the_command_line_and_a_repeat_that_changes_nothing(
    team1: Any, engine: Any, tmp_path: Path
) -> None:
    from app.db import models  # noqa: PLC0415
    from sqlalchemy import text  # noqa: PLC0415
    from sqlalchemy.orm import Session  # noqa: PLC0415

    urls = _database_urls()
    assert urls is not None
    with Session(engine) as db:
        row = models.TARAsession(title="cli test", product="p", created_by="test")
        db.add(row)
        db.commit()
        sid = str(row.id)
    try:
        make_state(tmp_path / "s.json")
        env = {"SESSION_DATABASE_URL": urls[1], "SESSION_ID": sid}
        first = run("--state", str(tmp_path / "s.json"), "--sign-off-by", "Chetan", "--scripted", env=env)
        assert first.returncode == 0, first.stdout + first.stderr
        assert "threat created v1 signed off" in first.stdout and urls[1] not in first.stdout + first.stderr
        again = run("--state", str(tmp_path / "s.json"), "--sign-off-by", "Chetan", "--scripted", env=env)
        assert "0 audit entries" in again.stdout and "unchanged" in again.stdout
    finally:
        with Session(engine) as db:  # remove this test's own rows (audit rows are removed with the trigger-free test database)
            for table in ("threat_artefacts", "risk_artefacts", "compliance_artefacts", "audit_log", "tara_sessions"):
                column = "id" if table == "tara_sessions" else "session_id"
                db.execute(text(f"DELETE FROM {table} WHERE {column} = :s"), {"s": sid})  # noqa: S608
            db.commit()

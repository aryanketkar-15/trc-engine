"""Stand-alone mode: no database library, no Team 1 package, no file written by the new code."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Any

from common import llm_audit

ROOT = Path(__file__).resolve().parents[2]


def test_importing_the_agents_needs_no_database_library_and_no_team_1_package() -> None:
    code = (
        "import sys, agents.team2_contract as t;"
        "bad=[m for m in ('sqlalchemy','alembic','psycopg2','app') if m in sys.modules];"
        "assert not bad, bad;"
        "assert 'agents.team2_contract.crud' not in sys.modules;"
        "print('ok')"
    )
    done = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, cwd=ROOT, timeout=120, check=False  # noqa: S603
    )
    assert done.returncode == 0 and "ok" in done.stdout, done.stdout + done.stderr


def test_the_engines_do_not_import_the_new_package() -> None:
    for folder in ("agents/threat_agent", "agents/risk_agent", "agents/compliance_agent", "scrp"):
        for path in (ROOT / folder).rglob("*.py"):
            assert "team2_contract" not in path.read_text(encoding="utf-8"), path


def test_a_failing_call_listener_never_breaks_the_call_it_observes() -> None:
    def broken(_: dict[str, Any]) -> None:
        raise RuntimeError("observer failed")

    seen: list[dict[str, Any]] = []
    llm_audit.add_call_listener(broken)
    llm_audit.add_call_listener(seen.append)
    try:
        llm_audit.record_call(
            run_id="R", model="m", prompt_version="v", system_prompt="a", user_prompt="b",
            response="c", latency_ms=3,
        )
    finally:
        llm_audit.remove_call_listener(broken)
        llm_audit.remove_call_listener(seen.append)
    assert seen and seen[0]["run_id"] == "R" and seen[0]["latency_ms"] == 3

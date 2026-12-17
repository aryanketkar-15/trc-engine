# ruff: noqa: S603
"""The read-only check of a session database: its output, its exit codes and that it never prints the address."""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
from typing import Any

import pytest

from tests.session_contract.conftest import ROOT

SCRIPT = ROOT / "scripts" / "verify_session_db.py"
_spec = importlib.util.spec_from_file_location("verify_session_db_under_test", SCRIPT)
assert _spec and _spec.loader
v = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = v
_spec.loader.exec_module(v)


def _fake_runner(answers: dict[str, Any]):  # noqa: ANN202
    seen: list[str] = []

    def run(sql: str, params: dict[str, Any]) -> list[Any]:
        seen.append(sql)
        for key, value in answers.items():
            if key in sql:
                return value
        return [(0,)]

    run.seen = seen  # type: ignore[attr-defined]
    return run


def _answers(checksums: dict[str, str]) -> dict[str, Any]:
    out: dict[str, Any] = {
        "information_schema.tables": [(18,)],
        "alembic_version": [(v.ALEMBIC_HEAD,)],
        "pg_trigger": [("audit_log_immutable",)],
        "FROM audit_log WHERE session_id": [(401,)],
    }
    for table in v.TEAM2_TABLES:
        rows, low, high, approved = v.EXPECTED_ARTEFACTS[table]
        out[f"FROM {table} WHERE"] = [(rows, low, high, approved)]
        out[f"max(version) FROM {table} t"] = [(uc, ver) for uc, ver in v.EXPECTED_LATEST_APPROVED[table].items()]
    for label, (table, where, _e) in v.KNOWN_CHECKSUMS.items():
        out[f"FROM {table} WHERE {where}"] = [(checksums[label],)]
    return out


GOOD = {label: expected for label, (_t, _w, expected) in v.KNOWN_CHECKSUMS.items()}


def test_a_clean_database_passes_every_line() -> None:
    run = _fake_runner(_answers(GOOD))
    report = v.collect(run, v.KNOWN_SESSION)
    lines = v.judge(report, (True, 401))
    assert all(ok for ok, _ in lines), v.render(lines)
    text = v.render(lines)
    assert "18 tables" in text and "audit chain intact over 401 entries" in text
    assert "threat_artefacts: 3 rows, versions 1 to 1, 3 approved" in text
    assert "compliance_artefacts: 5 rows, versions 1 to 2, 5 approved" in text


def test_a_missing_version_2_of_the_compliance_rows_is_a_failure() -> None:
    answers = _answers(GOOD) | {
        "FROM compliance_artefacts WHERE": [(3, 1, 1, 3)],
        "max(version) FROM compliance_artefacts t": [("UC-01", 1), ("UC-02", 1), ("UC-03", 1)],
    }
    lines = v.judge(v.collect(_fake_runner(answers), v.KNOWN_SESSION), (True, 401))
    assert sum(1 for ok, _ in lines if not ok) == 2  # the row counts and the latest approved versions


def test_an_old_audit_count_is_a_failure() -> None:
    answers = _answers(GOOD) | {"FROM audit_log WHERE session_id": [(385,)]}
    lines = v.judge(v.collect(_fake_runner(answers), v.KNOWN_SESSION), (True, 385))
    assert not all(ok for ok, _ in lines)


def test_only_select_statements_are_sent() -> None:
    run = _fake_runner(_answers(GOOD))
    v.collect(run, v.KNOWN_SESSION)
    assert run.seen and all(s.lstrip().upper().startswith("SELECT") for s in run.seen)  # type: ignore[attr-defined]


def test_a_changed_team_1_row_is_a_failure() -> None:
    bad = dict(GOOD) | {"Team 1 assets": "3:00000000000000000000000000000000"}
    lines = v.judge(v.collect(_fake_runner(_answers(bad)), v.KNOWN_SESSION), (True, 401))
    failed = [text for ok, text in lines if not ok]
    assert failed == ["Team 1 assets: 3:00000000000000000000000000000000"]
    assert "FAIL  Team 1 assets" in v.render(lines)


def test_a_broken_chain_or_a_wrong_entry_count_is_a_failure() -> None:
    report = v.collect(_fake_runner(_answers(GOOD)), v.KNOWN_SESSION)
    assert not all(ok for ok, _ in v.judge(report, (False, 401)))
    assert not all(ok for ok, _ in v.judge(report, (True, 400)))
    assert not all(ok for ok, _ in v.judge(report, None))


def test_another_session_is_shown_but_not_compared_to_the_known_values() -> None:
    other = dict(GOOD) | {"Team 1 assets": "1:abc"}
    lines = v.judge(v.collect(_fake_runner(_answers(other)), "some-other-session"), (True, 401))
    assert any("no stored value for this session" in text for _, text in lines)


def test_wrong_alembic_head_or_missing_trigger_fails() -> None:
    answers = _answers(GOOD) | {"alembic_version": [("other",)], "pg_trigger": []}
    lines = v.judge(v.collect(_fake_runner(answers), v.KNOWN_SESSION), (True, 401))
    assert sum(1 for ok, _ in lines if not ok) == 2


def _run(env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    clean = {k: x for k, x in os.environ.items() if k not in ("SESSION_DATABASE_URL", "SESSION_ID")}
    return subprocess.run(  # noqa: S603
        [sys.executable, str(SCRIPT)], capture_output=True, text=True, cwd=ROOT, timeout=120,
        check=False, env={**clean, **env},
    )


def test_without_an_address_it_stops_with_code_2() -> None:
    done = _run({})
    assert done.returncode == 2 and "SESSION_DATABASE_URL" in done.stdout


def test_an_unreachable_database_stops_with_code_2_and_never_prints_the_address() -> None:
    url = "postgresql+psycopg2://someone:not-a-real-password-123@127.0.0.1:1/nothing"
    done = _run({"SESSION_DATABASE_URL": url})
    assert done.returncode == 2
    assert "not-a-real-password-123" not in done.stdout + done.stderr
    assert "127.0.0.1" not in done.stdout + done.stderr


@pytest.mark.skipif(not os.environ.get("TRC_VERIFY_TEST_URL"), reason="no test database address")
def test_against_a_real_database() -> None:
    done = _run({"SESSION_DATABASE_URL": os.environ["TRC_VERIFY_TEST_URL"]})
    assert done.returncode == 0 and "ALL CLEAN" in done.stdout

# ruff: noqa: E501, S608
"""Read-only check of a Team 2 session database: counts, audit chain and Team 1's row checksums.

    SESSION_DATABASE_URL=postgresql://... python scripts/verify_session_db.py
    (optional) SESSION_ID=<Team 1 session id>; without it the only session in the database is used.

The database address is read from the environment only (it holds a password) and is never printed.
The connection is opened read-only, so nothing in the database can change. Exit code 0 means every
check passed, 1 means a check failed, 2 means the check could not run.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

#: The session and the row checksums of Team 1's own rows in the Team 2 dump of the 55-asset run.
KNOWN_SESSION = "4a3ef5b1-43f2-4815-b3bc-f62791c8f695"
KNOWN_CHECKSUMS = {
    "Team 1 assets": ("asset_artefacts", "session_id = :s", "3:7a327af7fb729276a5d2da4d46450519"),
    "Team 1 audit seq 1-100": (
        "audit_log",
        "seq <= 100 AND session_id = :s",
        "100:c41299ae7ed0b9914e747ffd9aaa1ba2",
    ),
    "Team 1 session row": ("tara_sessions", "id = :s", "1:2d18bcfac43c3a716f160ca8daa70f5a"),
    "Team 1 use case tracks": (
        "usecase_tracks",
        "session_id = :s",
        "3:610bfe53ddfdd224e1d8582aeecb8a65",
    ),
}
ALEMBIC_HEAD = "9f3c1d04b7a2"
#: What this dump holds for the known session: audit entries, and per Team 2 table the rows, the lowest and the
#: highest version and how many rows are approved. The compliance rows of UC-01 and UC-02 have a version 2 that
#: corrects 12 items of version 1 (an asset lookup bug); UC-03 has only version 1.
EXPECTED_AUDIT_ROWS = 401
EXPECTED_ARTEFACTS = {
    "threat_artefacts": (3, 1, 1, 3),
    "risk_artefacts": (3, 1, 1, 3),
    "compliance_artefacts": (5, 1, 2, 5),
}
#: The latest approved version of each use case: the one a reader should take.
EXPECTED_LATEST_APPROVED = {
    "threat_artefacts": {"UC-01": 1, "UC-02": 1, "UC-03": 1},
    "risk_artefacts": {"UC-01": 1, "UC-02": 1, "UC-03": 1},
    "compliance_artefacts": {"UC-01": 2, "UC-02": 2, "UC-03": 1},
}
TEAM2_TABLES = ("threat_artefacts", "risk_artefacts", "compliance_artefacts")

Runner = Callable[[str, dict[str, Any]], list[Sequence[Any]]]


def checksum_sql(table: str, where: str) -> str:
    """Row count and an MD5 over all rows of the table that match, in a fixed order."""
    return (
        "SELECT count(*) || ':' || coalesce(md5(string_agg(x::text, '|' ORDER BY x::text)), '') "
        f"FROM (SELECT * FROM {table} WHERE {where}) x"  # - names are constants above
    )


def collect(run: Runner, session_id: str) -> dict[str, Any]:
    """Everything the check reports, using only SELECT statements."""
    scalar = lambda sql, **p: run(sql, p)[0][0]  # noqa: E731
    report: dict[str, Any] = {
        "session_id": session_id,
        "tables": scalar(
            "SELECT count(*) FROM information_schema.tables "
            "WHERE table_schema = 'public' AND table_type = 'BASE TABLE'"
        ),
        "alembic": scalar("SELECT version_num FROM alembic_version"),
        "triggers": sorted(
            r[0]
            for r in run(
                "SELECT tgname FROM pg_trigger WHERE tgrelid = 'audit_log'::regclass "
                "AND NOT tgisinternal",
                {},
            )
        ),
        "audit_rows": scalar("SELECT count(*) FROM audit_log WHERE session_id = :s", s=session_id),
        "artefacts": {},
        "checksums": {},
    }
    for table in TEAM2_TABLES:
        rows = run(
            f"SELECT count(*), min(version), max(version), "
            f"count(*) FILTER (WHERE approval_status = 'approved') FROM {table} "
            "WHERE session_id = :s",
            {"s": session_id},
        )[0]
        report["artefacts"][table] = {
            "rows": rows[0], "min_version": rows[1], "max_version": rows[2], "approved": rows[3],
        }
        latest = run(
            f"SELECT usecase_id, max(version) FROM {table} t "  # - table names are constants above
            "WHERE session_id = :s AND approval_status = 'approved' GROUP BY usecase_id",
            {"s": session_id},
        )
        report["artefacts"][table]["latest_approved"] = {str(r[0]): int(r[1]) for r in latest}
    for label, (table, where, _expected) in KNOWN_CHECKSUMS.items():
        report["checksums"][label] = scalar(checksum_sql(table, where), s=session_id)
    return report


def judge(report: dict[str, Any], chain: tuple[bool, int] | None) -> list[tuple[bool, str]]:
    """PASS/FAIL lines. The Team 1 checksums are compared only for the session they were taken on."""
    lines: list[tuple[bool, str]] = []
    lines.append((report["tables"] == 18, f"18 tables [{report['tables']}]"))
    lines.append(
        (report["alembic"] == ALEMBIC_HEAD, f"alembic head {ALEMBIC_HEAD} [{report['alembic']}]")
    )
    lines.append(
        ("audit_log_immutable" in report["triggers"], f"audit trigger present {report['triggers']}")
    )
    for table, info in report["artefacts"].items():
        lines.append(
            (info["rows"] > 0, f"{table}: {info['rows']} rows, versions {info['min_version']} to "
             f"{info['max_version']}, {info['approved']} approved")
        )
    if report["session_id"] == KNOWN_SESSION:
        for table, info in report["artefacts"].items():
            got = (info["rows"], info["min_version"], info["max_version"], info["approved"])
            lines.append((got == EXPECTED_ARTEFACTS[table], f"{table} as expected for this dump {EXPECTED_ARTEFACTS[table]} [{got}]"))
            lines.append((
                info.get("latest_approved") == EXPECTED_LATEST_APPROVED[table],
                f"{table}: latest approved version per use case {EXPECTED_LATEST_APPROVED[table]} "
                f"[{info.get('latest_approved')}]",
            ))
        lines.append((report["audit_rows"] == EXPECTED_AUDIT_ROWS, f"{EXPECTED_AUDIT_ROWS} audit entries [{report['audit_rows']}]"))
    if chain is None:
        lines.append((False, "audit chain could not be checked (Team 1's package not found)"))
    else:
        ok, checked = chain
        lines.append((ok and checked == report["audit_rows"], f"audit chain intact over {checked} entries "
                      f"[{report['audit_rows']} rows for the session]"))
    for label, got in report["checksums"].items():
        expected = KNOWN_CHECKSUMS[label][2]
        if report["session_id"] == KNOWN_SESSION:
            lines.append((got == expected, f"{label}: {got}"))
        else:
            lines.append((True, f"{label}: {got} (no stored value for this session)"))
    return lines


def render(lines: list[tuple[bool, str]]) -> str:
    return "\n".join(f"{'PASS' if ok else 'FAIL'}  {text}" for ok, text in lines)


def _libraries() -> None:
    try:
        import sqlalchemy  # noqa: F401
    except ModuleNotFoundError:
        extra = _ROOT / ".venv_session" / "Lib" / "site-packages"
        if extra.is_dir():
            sys.path.append(str(extra))


def main(argv: list[str] | None = None) -> int:
    url = os.environ.get("SESSION_DATABASE_URL")
    if not url:
        print("NOT CHECKED: set SESSION_DATABASE_URL (the address is read from the environment only).")
        return 2
    _libraries()
    try:
        from sqlalchemy import create_engine, text
        from sqlalchemy.orm import Session
    except ModuleNotFoundError as exc:
        print(f"NOT CHECKED: a library is missing ({exc}). Install sqlalchemy and psycopg2-binary.")
        return 2
    engine = create_engine(url, connect_args={"options": "-c default_transaction_read_only=on"})
    try:
        with Session(engine) as db:
            def run(sql: str, params: dict[str, Any]) -> list[Sequence[Any]]:
                return list(db.execute(text(sql), params).fetchall())

            session_id = os.environ.get("SESSION_ID")
            if not session_id:
                ids = [r[0] for r in run("SELECT id FROM tara_sessions", {})]
                if len(ids) != 1:
                    print(f"NOT CHECKED: {len(ids)} sessions found; set SESSION_ID.")
                    return 2
                session_id = str(ids[0])
            report = collect(run, session_id)
            chain: tuple[bool, int] | None
            try:
                from agents.team2_contract import crud

                crud._team1()
                from app.core.audit_logger import verify_audit_chain

                result = verify_audit_chain(db, session_id)
                chain = (bool(result.ok), int(result.entries_checked))
            except Exception:  # Team 1's package or a library is missing
                chain = None
    except Exception as exc:
        print(f"NOT CHECKED: the database could not be read ({type(exc).__name__}).")
        return 2
    lines = judge(report, chain)
    print(f"session {session_id}")
    print(render(lines))
    clean = all(ok for ok, _ in lines)
    print("ALL CLEAN" if clean else "NOT CLEAN")
    return 0 if clean else 1


if __name__ == "__main__":
    raise SystemExit(main())

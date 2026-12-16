# ruff: noqa: E501
"""Save Team 2's approved results in the session database (Team 1's tables), next to the JSON state file.

    SESSION_DATABASE_URL=postgresql://... SESSION_ID=<Team 1 session id> \\
        python scripts/save_to_session_db.py --state demo_output/SCRS_demo.json --sign-off-by "Chetan" --scripted

The database address is read from the environment only (it holds a password; it is never an argument).
One transaction per use case: either the whole use case is saved or none of it. Saving the same state again
changes nothing. A change after an approved sign-off becomes a new version; the approved row is never edited.
``--sign-off-by`` signs a row off only when none of its items is still undecided. ``--scripted`` records that
the approvals were made by a script and not by a person. ``--dry-run`` builds the payloads and prints what
would be saved, without a database.

Nothing here changes ``tara_sessions`` (step or status).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))


def _libraries() -> None:
    """Team 1's libraries (sqlalchemy, psycopg2): from the active environment, else from .venv_session."""
    try:
        import sqlalchemy  # noqa: F401
    except ModuleNotFoundError:
        extra = _ROOT / ".venv_session" / "Lib" / "site-packages"
        if extra.is_dir():
            sys.path.append(str(extra))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("--state", default=str(_ROOT / "demo_output" / "SCRS_demo.json"))
    parser.add_argument("--session-id", help="Team 1 session id (default: environment SESSION_ID)")
    parser.add_argument("--use-case", default="all", help="'all' (default) or one id, e.g. UC-02")
    parser.add_argument("--project-id", help="only this project's threats (default: any)")
    parser.add_argument("--sign-off-by", help="name that signs off the rows (typed, not checked)")
    parser.add_argument("--run-by", default="system", help="actor for the agent entries (default: system)")
    parser.add_argument("--scripted", action="store_true", help="the approvals were made by a script")
    parser.add_argument("--dry-run", action="store_true", help="build and show, write nothing")
    args = parser.parse_args(argv)

    _libraries()
    try:
        from agents.team2_contract import store
        from agents.team2_contract.crud import Team1NotAvailableError
        from common.kb_version import standards_fingerprint
        from config.settings import get_settings
        from scrp.state_manager import StateManager
        from scrp.team_export import use_cases_in
    except ModuleNotFoundError as exc:
        print(f"NOT SAVED: a library is missing ({exc}). Install sqlalchemy and psycopg2-binary, or create .venv_session.")
        return 2

    state_path = Path(args.state)
    if not state_path.exists():
        print(f"NOT SAVED: state file not found: {state_path}")
        return 2
    state = StateManager(state_path)
    found = [uc for project, uc in use_cases_in(state) if args.project_id in (None, project)]
    wanted = found if args.use_case.lower() == "all" else [args.use_case]
    if not wanted:
        print("NOT SAVED: the state has no approved threats.")
        return 1
    session_id = args.session_id or store.configured_session()
    options = {
        "project_id": args.project_id,
        "sign_off_by": args.sign_off_by,
        "run_by": args.run_by,
        "scripted": args.scripted,
        "llm_audit_path": getattr(get_settings(), "LLM_AUDIT_PATH", None) or None,
        "standards_version": standards_fingerprint(),
    }
    print(f"standards version: {options['standards_version']}")
    if args.dry_run:
        for uc in wanted:
            built = store.build_payloads(
                state, uc, session_id=session_id or "(no session)", project_id=args.project_id,
                llm_audit_path=options["llm_audit_path"], standards_version=options["standards_version"],
            )
            counts = [len(built.threat.threats) if built.threat else 0, len(built.risk.risks) if built.risk else 0, len(built.compliance.mappings) if built.compliance else 0]
            print(f"{uc}: would save {counts[0]} threats, {counts[1]} risks, {counts[2]} resistance records; {len(built.decisions)} decisions")
            for problem in built.problems:
                print(f"  note: {problem}")
        return 0
    database = store.SessionDatabase.from_environment() if not args.session_id else store.SessionDatabase.from_environment_with(args.session_id)
    if database is None:
        print(f"NOT SAVED: set {store.ENV_URL} (and {store.ENV_SESSION}, or pass --session-id).")
        return 2
    try:
        reports = database.save(state, wanted, **options)
    except (store.SessionNotFoundError, Team1NotAvailableError) as exc:
        print(f"NOT SAVED: {exc}")
        return 1
    except Exception as exc:
        print(f"NOT SAVED (rolled back, nothing of that use case was written): {type(exc).__name__}: {exc}")
        return 1
    finally:
        database.close()
    for report in reports:
        parts = ", ".join(f"{a.kind} {a.change} v{a.version}{' signed off' if a.signed_off else ''}" for a in report.artefacts)
        print(f"{report.use_case_id}: {parts or 'nothing to save'}; {report.audit_entries} audit entries")
        for problem in report.problems:
            print(f"  note: {problem}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

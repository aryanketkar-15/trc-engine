"""Run the whole chain with one command: Threat -> Risk -> Compliance -> TARA report -> export.

    python scripts/run_pipeline.py --input projects/imported_run_20261210/CSDL-100_project.json \\
        --use-case all --mode live --approver "Aryan" --auto --max-paths 12

Each stage is one of the existing scripts, started as a subprocess with this Python. Their
behaviour is not changed and no logic is copied. The next stage starts only when the previous one
ended with exit code 0; otherwise the chain stops at once and says which stage failed.

* With ``--auto`` every agent approves its own proposals (scripted, NOT a human review) and the
  approver name is only a signature. Without ``--auto`` each agent asks its normal questions in
  this terminal, so that a presenter can approve live.
* ``scrp_demo.py`` keeps its state in ``demo_output/SCRS_demo.json`` and, with ``--auto`` or
  ``--fresh``, starts that state clean. Only stage 1 can do this; no later stage deletes or
  overwrites it.
* Stages: 1 Threat Agent, 2 Risk Agent (per use case), 3 Compliance Agent (all risks in the
  state), 4 TARA report (per use case), 5 export for Team 1 and Team 3 (per use case, skip with
  ``--no-export``).
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from collections import deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
    except Exception:  # noqa: S110
        pass

SCRIPTS = _ROOT / "scripts"
STATE_FILE = Path(os.environ.get("TRC_DEMO_OUTPUT_DIR") or _ROOT / "demo_output") / "SCRS_demo.json"
TAIL_LINES = 25


@dataclass(frozen=True)
class Stage:
    """One command of the chain."""

    number: int  # 1..total, the logical stage shown in the banner
    name: str
    use_case: str | None
    cmd: tuple[str, ...]


@dataclass
class StageResult:
    stage: Stage
    code: int
    seconds: float
    tail: list[str] = field(default_factory=list)


Runner = Callable[[Stage, bool, bool], StageResult]


# --------------------------------------------------------------------------------------------
# planning
# --------------------------------------------------------------------------------------------
def use_cases_of(project: Path) -> list[str | None]:
    """Use case ids in a project file (``[None]`` for a product with a single, unnamed use case)."""
    from agents.threat_agent.project import load_inputs

    ids = [run.use_case_id for run in load_inputs(project, "PIPELINE")]
    return list(dict.fromkeys(ids)) or [None]


def per_use_case_file(project: Path, use_case: str | None) -> Path | None:
    """``X_project.json`` -> ``X_<UC>.json`` next to it, if that file exists."""
    if use_case and project.name.endswith("_project.json"):
        candidate = project.with_name(project.name[: -len("_project.json")] + f"_{use_case}.json")
        if candidate.exists():
            return candidate
    return None


def choose_use_cases(wanted: str, available: Sequence[str | None]) -> list[str | None]:
    if wanted.lower() == "all":
        return list(available)
    for uc in available:
        if uc is not None and uc.upper() == wanted.upper():
            return [uc]
    known = ", ".join(str(u) for u in available)
    raise ValueError(f"use case '{wanted}' is not in the project file (found: {known})")


def session_db_enabled() -> bool:
    """True only when the environment names a session database and a session."""
    return bool(os.environ.get("SESSION_DATABASE_URL") and os.environ.get("SESSION_ID"))


def total_stages(args: argparse.Namespace) -> int:
    return (4 if args.no_export else 5) + (1 if session_db_enabled() else 0)


def build_plan(
    args: argparse.Namespace, use_cases: Sequence[str | None], python: str = sys.executable
) -> tuple[list[Stage], list[str]]:
    """The ordered stages, and notes about input files that were not found."""
    project = Path(args.input)
    notes: list[str] = []
    total = total_stages(args)

    def script(name: str) -> str:
        return str(SCRIPTS / name)

    threat = [python, script("scrp_demo.py"), "--input", str(project), "--mode", args.mode]
    threat += ["--use-case", args.use_case, "--max-paths", str(args.max_paths)]
    if args.auto:
        threat.append("--auto")
    if args.fresh:
        threat.append("--fresh")
    if args.coverage:
        threat.append("--coverage")
    if args.approver:
        threat += ["--approver", args.approver]
    if args.quiet_agents:
        threat.append("--quiet")
    stages = [Stage(1, "Threat Agent", None, tuple(threat))]

    for uc in use_cases:
        risk_input = per_use_case_file(project, uc)
        if risk_input is None:
            risk_input = project
            if uc:
                notes.append(
                    f"no per-use-case file for {uc}; the Risk Agent reads {project.name} instead"
                )
        cmd = [python, script("risk_demo.py"), "--input", str(risk_input)]
        if uc:
            cmd += ["--use-case", uc]
        if args.approver:
            cmd += ["--approver", args.approver]
        if args.auto:
            cmd.append("--auto")
        stages.append(Stage(2, "Risk Agent", uc, tuple(cmd)))

    comp = [python, script("compliance_demo.py"), "--input", str(project)]
    if args.approver:
        comp += ["--approver", args.approver]
    if args.auto:
        comp.append("--auto")
    stages.append(Stage(3, "Compliance Agent", None, tuple(comp)))

    for uc in use_cases:
        cmd = [python, script("tara_report.py"), "--input", str(project)]
        if uc:
            cmd += ["--use-case", uc]
        stages.append(Stage(4, "TARA report", uc, tuple(cmd)))

    if not args.no_export:
        report = args.import_report
        if report is None and (project.parent / "import_report.json").exists():
            report = str(project.parent / "import_report.json")
        for uc in use_cases:
            cmd = [python, script("export_team1.py")]
            if uc:
                cmd += ["--use-case", uc]
            if args.session_id:
                cmd += ["--session-id", args.session_id]
            if report:
                cmd += ["--import-report", report]
            stages.append(Stage(5, "Export for Team 1 / Team 3", uc, tuple(cmd)))
    if session_db_enabled():
        save = [python, script("save_to_session_db.py"), "--state", str(STATE_FILE)]
        if args.approver:
            save += ["--sign-off-by", args.approver, "--run-by", args.approver]
        if args.auto:
            save.append("--scripted")
        stages.append(Stage(total, "Session database", None, tuple(save)))
    assert stages[-1].number <= total
    return stages, notes


# --------------------------------------------------------------------------------------------
# running
# --------------------------------------------------------------------------------------------
def run_stage(stage: Stage, capture: bool, show: bool) -> StageResult:
    """Run one command. ``capture`` keeps its output (scripted); otherwise it owns the terminal."""
    env = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONUNBUFFERED="1")
    start = time.monotonic()
    if not capture:
        # interactive: the agent asks its questions in this terminal
        code = subprocess.call(stage.cmd, cwd=_ROOT, env=env)  # noqa: S603
        return StageResult(stage, code, time.monotonic() - start)
    env["FORCE_COLOR"] = "1"
    tail: deque[str] = deque(maxlen=TAIL_LINES)
    proc = subprocess.Popen(
        stage.cmd,  # noqa: S603
        cwd=_ROOT,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    assert proc.stdout is not None
    for line in proc.stdout:
        tail.append(line.rstrip("\n"))
        if show:
            print(line, end="")
    code = proc.wait()
    return StageResult(stage, code, time.monotonic() - start, list(tail))


def banner(stage: Stage, total: int) -> str:
    where = f", {stage.use_case}" if stage.use_case else ""
    line = f"Stage {stage.number} of {total}: {stage.name}{where}"
    bar = "=" * max(len(line) + 4, 60)
    return f"\n{bar}\n  {line}\n{bar}"


def execute(
    stages: Sequence[Stage],
    total: int,
    runner: Runner = run_stage,
    *,
    capture: bool,
    show: bool,
    out: Callable[[str], None] = print,
) -> tuple[list[StageResult], StageResult | None]:
    """Run the stages in order. Returns (results, the failed result or None)."""
    results: list[StageResult] = []
    for stage in stages:
        out(banner(stage, total))
        result = runner(stage, capture, show)
        results.append(result)
        out(
            f"  -> {stage.name}{', ' + stage.use_case if stage.use_case else ''} "
            f"finished in {result.seconds:.0f} s (exit code {result.code})"
        )
        if result.code != 0:
            return results, result
    return results, None


# --------------------------------------------------------------------------------------------
# summary from the state file (read only)
# --------------------------------------------------------------------------------------------
def _records(state: dict[str, Any], key: str) -> list[dict[str, Any]]:
    raw = state.get(key) or {}
    items = raw.values() if isinstance(raw, dict) else raw
    return [r for r in items if isinstance(r, dict)]


def summarise_state(
    state_path: Path, use_cases: Sequence[str | None], report_dir: Path
) -> list[dict[str, Any]]:
    """Counts per use case, read from the shared state file. Nothing is inferred or invented."""
    state = json.loads(state_path.read_text(encoding="utf-8"))
    threats = _records(state, "threat_scenarios")
    risks = _records(state, "risk_assessments")
    records = _records(state, "compliance_records")
    rows: list[dict[str, Any]] = []
    for uc in use_cases:

        def mine(items: list[dict[str, Any]], uc: str | None = uc) -> list[dict[str, Any]]:
            return [r for r in items if uc is None or r.get("use_case_id") == uc]

        uc_risks = mine(risks)
        source = [str(r.get("suggestion_source") or "unknown") for r in uc_risks]
        uc_records = mine(records)
        report = report_dir / (f"tara_report_{uc}.md" if uc else "tara_report.md")
        rows.append(
            {
                "use_case": uc or "-",
                "threats": len(mine(threats)),
                "risks": len(uc_risks),
                "llm": source.count("llm"),
                "rule": source.count("rule"),
                "expert": source.count("expert"),
                "compliance": len(uc_records),
                "ai_rationale": sum(1 for r in uc_records if r.get("ai_rationale")),
                "report": str(report) if report.exists() else "(not written)",
            }
        )
    return rows


def print_summary(
    rows: Sequence[dict[str, Any]], results: Sequence[StageResult], started: float, auto: bool
) -> None:
    print("\n" + "=" * 78)
    print("  Pipeline finished")
    print("=" * 78)
    head = f"{'use case':<9}{'threats':>8}{'risks':>7}{'model':>7}{'rule':>6}{'expert':>8}"
    print(head + f"{'compliance':>12}{'AI text':>9}")
    for r in rows:
        print(
            f"{r['use_case']:<9}{r['threats']:>8}{r['risks']:>7}{r['llm']:>7}{r['rule']:>6}"
            f"{r['expert']:>8}{r['compliance']:>12}{r['ai_rationale']:>9}"
        )
    print("\nReports:")
    for r in rows:
        print(f"  {r['use_case']}: {r['report']}")
    print("\nTime per stage:")
    for res in results:
        uc = f" {res.stage.use_case}" if res.stage.use_case else ""
        print(f"  {res.stage.number}  {res.stage.name}{uc}: {res.seconds:.0f} s")
    print(f"Total: {time.monotonic() - started:.0f} s")
    if auto:
        print("\nAll approvals in this run were SCRIPTED (--auto): not a human review.")
    print(f"State file: {STATE_FILE}")


# --------------------------------------------------------------------------------------------
def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("--input", required=True, help="project JSON, e.g. .../CSDL-100_project.json")
    p.add_argument("--use-case", default="all", help="'all' (default) or one id, e.g. UC-02")
    p.add_argument(
        "--mode",
        choices=["live", "replay", "auto"],
        default="live",
        help="Threat Agent: live model, recorded replay, or auto (default: live)",
    )
    p.add_argument("--approver", help="name that signs the approvals (risk and compliance)")
    p.add_argument(
        "--auto",
        action="store_true",
        help="scripted approvals, not a human review (clears the state in stage 1)",
    )
    p.add_argument(
        "--fresh", action="store_true", help="stage 1 starts a clean state (--auto does this too)"
    )
    p.add_argument(
        "--coverage",
        action="store_true",
        help="stage 1: one threat per required (asset, property) pair with a matching candidate, "
        "no cap; pairs without a candidate are saved as coverage gaps",
    )
    p.add_argument(
        "--max-paths", type=int, default=12, help="scenarios per use case in stage 1 (default 12)"
    )
    p.add_argument("--no-export", action="store_true", help="skip stage 5")
    p.add_argument("--session-id", help="Team 1 session id for the export files")
    p.add_argument("--import-report", help="import_report.json (default: next to the input file)")
    p.add_argument(
        "--quiet-agents",
        action="store_true",
        help="short output from the Threat Agent (it is --quiet)",
    )
    shown = p.add_mutually_exclusive_group()
    shown.add_argument(
        "--summary-only",
        action="store_true",
        help="with --auto: hide each agent's output, show only banners, times and the table "
        "(the default with --auto; the output is still captured for a failure message)",
    )
    shown.add_argument(
        "--verbose",
        action="store_true",
        help="with --auto: also show each agent's full output",
    )
    return p.parse_args(argv)


def main(argv: Sequence[str] | None = None, runner: Runner = run_stage) -> int:
    args = parse_args(argv)
    project = Path(args.input)
    if not project.exists():
        print(f"STOPPED before stage 1: input file not found: {project}")
        return 2
    try:
        use_cases = choose_use_cases(args.use_case, use_cases_of(project))
    except (ValueError, OSError) as exc:
        print(f"STOPPED before stage 1: {exc}")
        return 2
    args.use_case = "all" if args.use_case.lower() == "all" else use_cases[0] or "all"
    stages, notes = build_plan(args, use_cases)
    total = total_stages(args)

    print(
        "TRC pipeline: Threat -> Risk -> Compliance -> TARA report"
        + ("" if args.no_export else " -> export")
        + (" -> session database" if session_db_enabled() else "")
    )
    print(f"  input     : {project}")
    print(f"  use cases : {', '.join(str(u) for u in use_cases)}")
    size = (
        "one scenario per required (asset, property) pair with a matching candidate, no cap"
        if args.coverage
        else f"up to {args.max_paths} scenarios per use case"
    )
    print(f"  mode      : {args.mode}, {size}")
    if args.auto:
        print(
            "  approvals : SCRIPTED (--auto), signed '"
            f"{args.approver or 'Demo expert'}'. This is not a human review."
        )
    else:
        print("  approvals : interactive, each agent asks you in this terminal")
    for note in notes:
        print(f"  note      : {note}")

    started = time.monotonic()
    results, failed = execute(stages, total, runner, capture=args.auto, show=args.verbose)
    if failed is not None:
        st = failed.stage
        where = f", {st.use_case}" if st.use_case else ""
        print("\n" + "!" * 78)
        print(f"  STOPPED at stage {st.number} of {total}: {st.name}{where}")
        print(f"  exit code {failed.code}; the following stages were not started")
        print("!" * 78)
        if failed.tail:
            print("Last lines of that stage:")
            for line in failed.tail:
                print("  | " + line)
        else:
            print("(this stage ran interactively: see its output above)")
        print(f"The state so far is kept in {STATE_FILE}")
        return 1
    if STATE_FILE.exists():
        rows = summarise_state(STATE_FILE, use_cases, STATE_FILE.parent)
        print_summary(rows, results, started, args.auto)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

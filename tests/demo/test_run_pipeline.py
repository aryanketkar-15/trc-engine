"""The chained runner: order of the stages, stopping on a failure, input file per use case.

No agent, model or database is started: the stage commands are replaced by a fake runner.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType

import pytest

_SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "run_pipeline.py"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("run_pipeline_under_test", _SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses look the module up by name
    spec.loader.exec_module(module)
    return module


rp = _load()


def _project(tmp_path: Path, per_use_case: bool = True) -> Path:
    project = tmp_path / "CSDL-100_project.json"
    project.write_text("{}", encoding="utf-8")
    if per_use_case:
        for uc in ("UC-01", "UC-02"):
            (tmp_path / f"CSDL-100_{uc}.json").write_text("{}", encoding="utf-8")
    return project


def _args(project: Path, *extra: str):  # noqa: ANN202
    return rp.parse_args(["--input", str(project), *extra])


class FakeRunner:
    """Records the commands; a stage fails when its script name is in ``fail_on``."""

    def __init__(self, fail_on: str | None = None) -> None:
        self.fail_on = fail_on
        self.seen: list = []
        self.modes: list[tuple[bool, bool]] = []  # (capture, show) per stage

    def __call__(self, stage, capture: bool, show: bool):  # noqa: ANN001, ANN204
        self.seen.append(stage)
        self.modes.append((capture, show))
        failing = self.fail_on is not None and any(self.fail_on in part for part in stage.cmd)
        tail = ["boom: something went wrong"] if failing else []
        return rp.StageResult(stage, 3 if failing else 0, 0.0, tail)


def _script_names(stages) -> list[str]:  # noqa: ANN001
    return [Path(s.cmd[1]).name for s in stages]


def test_stages_run_in_the_documented_order(tmp_path: Path) -> None:
    args = _args(_project(tmp_path), "--auto", "--approver", "Aryan")
    stages, notes = rp.build_plan(args, ["UC-01", "UC-02"], python="py")
    assert notes == []
    assert _script_names(stages) == [
        "scrp_demo.py",
        "risk_demo.py",
        "risk_demo.py",
        "compliance_demo.py",
        "tara_report.py",
        "tara_report.py",
        "export_team1.py",
        "export_team1.py",
    ]
    assert [s.number for s in stages] == [1, 2, 2, 3, 4, 4, 5, 5]
    assert [s.use_case for s in stages if s.name == "Risk Agent"] == ["UC-01", "UC-02"]


def test_no_export_drops_stage_five(tmp_path: Path) -> None:
    stages, _ = rp.build_plan(_args(_project(tmp_path), "--no-export"), ["UC-01"], python="py")
    assert "export_team1.py" not in _script_names(stages)


def test_risk_stage_gets_the_matching_use_case_file(tmp_path: Path) -> None:
    project = _project(tmp_path)
    stages, _ = rp.build_plan(_args(project), ["UC-01", "UC-02"], python="py")
    risk = {s.use_case: s.cmd for s in stages if s.name == "Risk Agent"}
    assert risk["UC-01"][risk["UC-01"].index("--input") + 1].endswith("CSDL-100_UC-01.json")
    assert risk["UC-02"][risk["UC-02"].index("--input") + 1].endswith("CSDL-100_UC-02.json")
    assert risk["UC-02"][risk["UC-02"].index("--use-case") + 1] == "UC-02"
    threat = stages[0].cmd
    assert threat[threat.index("--input") + 1] == str(project)  # threats read the project file
    compliance = next(s.cmd for s in stages if s.name == "Compliance Agent")
    assert compliance[compliance.index("--input") + 1] == str(project)


def test_a_missing_use_case_file_is_reported_and_the_project_file_is_used(tmp_path: Path) -> None:
    project = _project(tmp_path, per_use_case=False)
    stages, notes = rp.build_plan(_args(project), ["UC-01"], python="py")
    assert any("UC-01" in n and "no per-use-case file" in n for n in notes)
    risk = next(s.cmd for s in stages if s.name == "Risk Agent")
    assert risk[risk.index("--input") + 1] == str(project)


def test_auto_and_fresh_reach_only_the_commands_that_take_them(tmp_path: Path) -> None:
    stages, _ = rp.build_plan(
        _args(_project(tmp_path), "--auto", "--approver", "Aryan"), ["UC-01"], python="py"
    )
    by_name = {s.name: s.cmd for s in stages}
    assert "--auto" in by_name["Threat Agent"]
    assert "--auto" in by_name["Risk Agent"] and "--auto" in by_name["Compliance Agent"]
    assert "--auto" not in by_name["TARA report"]
    assert "--fresh" not in by_name["Threat Agent"]  # only when asked
    # nothing after stage 1 can clear the state
    for s in stages[1:]:
        assert "--fresh" not in s.cmd
        assert Path(s.cmd[1]).name != "scrp_demo.py"


def test_without_auto_the_agents_are_interactive(tmp_path: Path) -> None:
    stages, _ = rp.build_plan(_args(_project(tmp_path)), ["UC-01"], python="py")
    assert all("--auto" not in s.cmd for s in stages)


def test_chain_runs_every_stage_when_all_succeed(tmp_path: Path) -> None:
    stages, _ = rp.build_plan(_args(_project(tmp_path)), ["UC-01", "UC-02"], python="py")
    runner = FakeRunner()
    results, failed = rp.execute(stages, 5, runner, capture=True, show=False, out=lambda _: None)
    assert failed is None
    assert [r.stage for r in results] == stages == runner.seen


def test_a_failing_stage_stops_the_chain(tmp_path: Path) -> None:
    stages, _ = rp.build_plan(_args(_project(tmp_path)), ["UC-01", "UC-02"], python="py")
    runner = FakeRunner(fail_on="risk_demo.py")
    lines: list[str] = []
    results, failed = rp.execute(stages, 5, runner, capture=True, show=False, out=lines.append)
    assert failed is not None and failed.code == 3
    assert failed.stage.name == "Risk Agent" and failed.stage.use_case == "UC-01"
    # stage 1 and the failing risk stage ran; nothing after it
    assert _script_names(runner.seen) == ["scrp_demo.py", "risk_demo.py"]
    assert len(results) == 2
    assert any("Stage 2 of 5: Risk Agent, UC-01" in line for line in lines)


def test_main_stops_with_a_message_naming_the_stage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    project = _project(tmp_path)
    monkeypatch.setattr(rp, "use_cases_of", lambda _p: ["UC-01", "UC-02"])
    code = rp.main(["--input", str(project), "--auto"], runner=FakeRunner(fail_on="compliance"))
    out = capsys.readouterr().out
    assert code == 1
    assert "STOPPED at stage 3 of 5: Compliance Agent" in out
    assert "exit code 3" in out and "boom: something went wrong" in out
    assert "tara_report" not in out.split("STOPPED")[1]


def test_main_with_a_wrong_input_path_stops_before_stage_one(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    runner = FakeRunner()
    code = rp.main(["--input", str(tmp_path / "nope.json")], runner=runner)
    assert code == 2 and runner.seen == []
    assert "input file not found" in capsys.readouterr().out


def test_main_rejects_an_unknown_use_case(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(rp, "use_cases_of", lambda _p: ["UC-01"])
    code = rp.main(["--input", str(_project(tmp_path)), "--use-case", "UC-09"], runner=FakeRunner())
    assert code == 2 and "UC-09" in capsys.readouterr().out


def test_use_case_selection() -> None:
    assert rp.choose_use_cases("all", ["UC-01", "UC-02"]) == ["UC-01", "UC-02"]
    assert rp.choose_use_cases("uc-02", ["UC-01", "UC-02"]) == ["UC-02"]


def test_summary_counts_come_from_the_state_file(tmp_path: Path) -> None:
    state = {
        "threat_scenarios": {
            "T1": {"use_case_id": "UC-01"},
            "T2": {"use_case_id": "UC-01"},
            "T3": {"use_case_id": "UC-02"},
        },
        "risk_assessments": {
            "T1": {"use_case_id": "UC-01", "suggestion_source": "llm"},
            "T2": {"use_case_id": "UC-01", "suggestion_source": "rule"},
            "T3": {"use_case_id": "UC-02", "suggestion_source": "expert"},
        },
        "compliance_records": {
            "T1": {"use_case_id": "UC-01", "ai_rationale": "text"},
            "T2": {"use_case_id": "UC-01", "ai_rationale": ""},
        },
    }
    path = tmp_path / "SCRS_demo.json"
    path.write_text(json.dumps(state), encoding="utf-8")
    (tmp_path / "tara_report_UC-01.md").write_text("x", encoding="utf-8")
    rows = {r["use_case"]: r for r in rp.summarise_state(path, ["UC-01", "UC-02"], tmp_path)}
    assert rows["UC-01"]["threats"] == 2 and rows["UC-01"]["risks"] == 2
    assert (rows["UC-01"]["llm"], rows["UC-01"]["rule"], rows["UC-01"]["expert"]) == (1, 1, 0)
    assert rows["UC-01"]["compliance"] == 2 and rows["UC-01"]["ai_rationale"] == 1
    assert rows["UC-01"]["report"].endswith("tara_report_UC-01.md")
    assert rows["UC-02"]["expert"] == 1 and rows["UC-02"]["report"] == "(not written)"


def _run_main(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *extra: str) -> FakeRunner:
    monkeypatch.setattr(rp, "use_cases_of", lambda _p: ["UC-01"])
    runner = FakeRunner()
    assert rp.main(["--input", str(_project(tmp_path)), *extra], runner=runner) == 0
    return runner


def test_auto_hides_the_agents_output_by_default_but_still_captures_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = _run_main(tmp_path, monkeypatch, "--auto")
    assert runner.modes and all(mode == (True, False) for mode in runner.modes)


def test_summary_only_is_the_same_as_the_auto_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = _run_main(tmp_path, monkeypatch, "--auto", "--summary-only")
    assert all(mode == (True, False) for mode in runner.modes)


def test_verbose_shows_the_full_output_with_auto(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = _run_main(tmp_path, monkeypatch, "--auto", "--verbose")
    assert all(mode == (True, True) for mode in runner.modes)


def test_without_auto_the_agents_keep_the_terminal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = _run_main(tmp_path, monkeypatch)
    assert all(capture is False for capture, _ in runner.modes)


def test_summary_only_and_verbose_exclude_each_other(tmp_path: Path) -> None:
    with pytest.raises(SystemExit):
        rp.parse_args(["--input", str(_project(tmp_path)), "--summary-only", "--verbose"])


def test_a_failure_in_the_default_quiet_mode_still_shows_the_last_lines(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(rp, "use_cases_of", lambda _p: ["UC-01"])
    code = rp.main(
        ["--input", str(_project(tmp_path)), "--auto"], runner=FakeRunner(fail_on="risk_demo.py")
    )
    out = capsys.readouterr().out
    assert code == 1 and "Last lines of that stage" in out and "boom: something went wrong" in out


def test_without_a_session_database_the_plan_is_exactly_as_before(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SESSION_DATABASE_URL", raising=False)
    monkeypatch.delenv("SESSION_ID", raising=False)
    stages, _ = rp.build_plan(_args(_project(tmp_path)), ["UC-01", "UC-02"])
    assert rp.total_stages(_args(_project(tmp_path))) == 5
    assert all("save_to_session_db" not in " ".join(st.cmd) for st in stages)
    assert max(st.number for st in stages) == 5


def test_with_a_session_database_one_last_stage_saves_the_results(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SESSION_DATABASE_URL", "postgresql://u:p@localhost/x")
    monkeypatch.setenv("SESSION_ID", "S-1")
    args = _args(_project(tmp_path), "--auto", "--approver", "Chetan")
    stages, _ = rp.build_plan(args, ["UC-01"])
    last = stages[-1]
    assert rp.total_stages(args) == 6 and last.number == 6 and last.name == "Session database"
    assert "save_to_session_db.py" in " ".join(last.cmd)
    assert "--scripted" in last.cmd and last.cmd[last.cmd.index("--sign-off-by") + 1] == "Chetan"
    assert "postgresql" not in " ".join(last.cmd)  # the address never appears on a command line


def test_a_human_run_does_not_mark_the_save_as_scripted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SESSION_DATABASE_URL", "postgresql://u:p@localhost/x")
    monkeypatch.setenv("SESSION_ID", "S-1")
    stages, _ = rp.build_plan(_args(_project(tmp_path), "--approver", "Chetan"), ["UC-01"])
    assert "--scripted" not in stages[-1].cmd

"""``TRC_DEMO_OUTPUT_DIR`` moves where the demo scripts keep their state; unset, nothing changes."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"
ROOT = SCRIPTS.parent


def load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(f"{name}_override_test", SCRIPTS / f"{name}.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_unset_the_default_is_still_demo_output(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TRC_DEMO_OUTPUT_DIR", raising=False)
    assert load("run_pipeline").STATE_FILE == ROOT / "demo_output" / "SCRS_demo.json"
    assert load("scrp_demo").OUT_DIR == ROOT / "demo_output"
    assert load("risk_demo").DEFAULT_SCRS == ROOT / "demo_output" / "SCRS_demo.json"
    assert load("compliance_demo").DEFAULT_SCRS == ROOT / "demo_output" / "SCRS_demo.json"


def test_set_every_script_uses_the_other_folder(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("TRC_DEMO_OUTPUT_DIR", str(tmp_path / "run"))
    state = tmp_path / "run" / "SCRS_demo.json"
    assert load("run_pipeline").STATE_FILE == state
    assert load("scrp_demo").OUT_DIR == tmp_path / "run"
    assert load("risk_demo").DEFAULT_SCRS == state
    assert load("compliance_demo").DEFAULT_SCRS == state

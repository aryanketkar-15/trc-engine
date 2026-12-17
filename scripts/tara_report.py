"""Write the consolidated TARA report (Markdown + CSV + JSON) from the shared state.

python scripts/tara_report.py                       # all use cases in demo_output/SCRS_demo.json
python scripts/tara_report.py --use-case UC-01
python scripts/tara_report.py --scrs SCRS_state.json --out reports
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parent.parent
_DEFAULT_SCRS = (
    Path(os.environ.get("TRC_DEMO_OUTPUT_DIR") or _ROOT / "demo_output") / "SCRS_demo.json"
)
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from agents.risk_agent import report
from agents.threat_agent.project import AssetLookupError, load_inputs
from scrp.state_manager import StateManager


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scrs", default=str(_DEFAULT_SCRS))
    parser.add_argument("--project-id")
    parser.add_argument("--use-case")
    parser.add_argument("--input", help="project JSON, so attack chains can link across assets")
    parser.add_argument(
        "--out", help="folder for the report files (default: next to the SCRS file)"
    )
    args = parser.parse_args()

    scrs = Path(args.scrs)
    if not scrs.exists():
        print(f"No shared state at {scrs}. Run scripts/scrp_demo.py first.")
        return 1
    assets: list[Any] = []
    use_case_assets: list[Any] = []
    if args.input:
        # Asset ids repeat across use cases (AS-1 of UC-01 is not AS-1 of UC-02), so the assets of
        # one report are those of its own use case. All use cases at once only works if no id
        # repeats.
        runs = load_inputs(Path(args.input), "REPORT")
        if args.use_case:
            runs = [r for r in runs if r.use_case_id == args.use_case]
        assets = [a for run in runs for a in run.assets]
        use_case_assets = list(assets) if args.use_case else []
    try:
        data = report.build_report(
            StateManager(scrs), args.project_id, args.use_case, assets, use_case_assets
        )
    except AssetLookupError as exc:
        print(f"{exc}. Run the report with --use-case.")
        return 2
    if not data["summary"]["approved_threats"]:
        print("No approved threats found for this selection.")
        return 1
    out = Path(args.out) if args.out else scrs.parent
    out.mkdir(parents=True, exist_ok=True)
    stem = "tara_report" + (f"_{args.use_case}" if args.use_case else "")
    title = "TARA report" + (f" - {args.use_case}" if args.use_case else "")
    (out / f"{stem}.md").write_text(report.to_markdown(data, title), encoding="utf-8")
    (out / f"{stem}.csv").write_text(report.to_csv(data), encoding="utf-8")
    (out / f"{stem}.json").write_text(json.dumps(data, indent=2), encoding="utf-8")
    s = data["summary"]
    if s["assets_without_threat"]:
        count = s["assets_without_threat"]
        print(f"{count} asset(s) have no approved threat: see 'Asset coverage' in the report.")
    print(
        f"{s['scored']} of {s['approved_threats']} approved threats scored; "
        f"{s['to_reduce_requirements']} need requirements, {s['residual_items']} residual."
    )
    print(f"Written: {out / (stem + '.md')} (+ .csv, .json)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

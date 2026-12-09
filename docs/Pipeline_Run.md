# One command for the whole chain

`scripts/run_pipeline.py` runs the three agents, the TARA report and the export one after the other. The next stage starts by
itself when the previous one has finished with exit code 0. It uses the existing scripts as they are (each one is started as a
subprocess with the same Python); no logic is copied.

| Stage | Script | Per use case? |
|---|---|---|
| 1 Threat Agent | `scrp_demo.py` | once, for the chosen use cases (it can clear the state, see below) |
| 2 Risk Agent | `risk_demo.py` | yes |
| 3 Compliance Agent | `compliance_demo.py` | once; it maps every approved Reduce risk in the state |
| 4 TARA report | `tara_report.py` | yes |
| 5 Export for Team 1 / Team 3 | `export_team1.py` | yes (skip with `--no-export`) |

## Before you start

* Docker Desktop running, container `trc-postgres` healthy (port 5433), the full knowledge base loaded.
* Ollama running with `llama3.1:8b` for `--mode live`. Run `python scripts/check_llm.py` once first, so that the model is loaded
  and the first real call does not run into the timeout.

## The command

```bash
python scripts/run_pipeline.py --input projects/imported_run_20261210/CSDL-100_project.json --use-case all --mode live --approver "Aryan" --auto --max-paths 12
```

| Option | Meaning |
|---|---|
| `--input` | the project file (all use cases). The Risk Agent uses the matching `CSDL-100_UC-0n.json` next to it when it exists; if not, the runner says so and uses the project file |
| `--use-case` | `all` (default) or one id such as `UC-02` |
| `--mode` | Threat Agent: `live` (model), `replay` (recorded output) or `auto` |
| `--auto` | scripted approvals. **Not a human review.** The name from `--approver` is only a signature |
| `--fresh` | stage 1 starts a clean state (`--auto` does this too, because `scrp_demo.py` does) |
| `--max-paths` | scenarios per use case (default 12, so every asset of the sample gets a threat) |
| `--no-export` | skip stage 5; `--session-id` and `--import-report` add Team 1's ids to the export |
| `--summary-only` | with `--auto` (this is the default): the agents' output is hidden, only the stage banners, times and the final table are shown. The output is still captured, so a failure shows its last lines |
| `--verbose` | with `--auto`: also show each agent's full output (the Threat Agent alone prints thousands of lines) |

Without `--auto` each agent asks its normal questions in this terminal, so a presenter can approve live. In that mode the
agents own the terminal, and a failure is shown by the agent itself.

## What you see

A banner per stage ("Stage 2 of 5: Risk Agent, UC-02"), the time of each stage, and at the end a table per use case read from
`demo_output/SCRS_demo.json`: threats, risks (model, rule default, expert), compliance records and how many have an AI
rationale, the path of each TARA report, and the total time.

## When something fails

The chain stops at once. It names the stage, the use case and the exit code, shows the last lines of that stage's output and says
that the following stages were not started. The state file is kept as it is. A wrong input path or an unknown use case stops
before stage 1 (exit code 2).

## State and safety

* Only stage 1 can start a clean state (`--fresh`, or `--auto`). Stages 2 to 5 only read and add to it.
* `demo_output/` is the fixed location of the state; the next `--auto` or `--fresh` run clears it. Copy what you want to keep.
* Scripted approvals are printed as such at the start and at the end of the run.
* The runner has a unit test (`tests/demo/test_run_pipeline.py`) that fakes the stage commands.

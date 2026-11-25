# Scripts

Run every script from the `trc_agents` folder. `--help` lists the options of each one.

## Run the agents (interactive, a named person approves each step)

| Script | Does |
|---|---|
| `scrp_demo.py` | Threat Agent: choose a project and use case, review each proposed scenario, approve, reject (with a reason), prune or add your own |
| `risk_demo.py` | Risk Agent: rate impact and feasibility, adjust the risk, choose the treatment and the residual risk |
| `compliance_demo.py` | Compliance Agent: confirm, override or reject the required attack resistance |
| `tara_report.py` | Writes the TARA report (Markdown, CSV, JSON) from the shared state |

`--auto --approver "Name"` runs a scripted pass without questions. It is meant for rehearsal and tests: the approval is the script's, not an expert's.

## Exchange with Team 1 and Team 3

| Script | Does |
|---|---|
| `import_team1.py` | Reads Team 1's approved asset tables (a file or their API) and writes one Threat Agent input per use case |
| `export_team1.py` | Writes the approved threats, risks and resistance levels per use case in Team 1's and Team 3's field names |
| `verify_audit.py` | Checks the audit hash chain and that approved records still match what was approved |

## Local model

| Script | Does |
|---|---|
| `check_llm.py` | Checks that the configured model answers, and how fast |
| `live_agents_check.py` | Checks that the model is really used by all three agents |

## Operation

| Script | Does |
|---|---|
| `manage_users.py` | Creates API users with roles (the key is shown once; only its hash is kept) |
| `migrate_run_store.py` | Creates the `threat_agent_runs` table (the run registry) in PostgreSQL |

Guides: `docs/Setup.md`, `docs/Ollama_Setup_and_Test.md`, `docs/Operations_Guide.md`.

# trc_agents: Threat, Risk and Compliance agents (Team 2)

Three agents that continue Team 1's asset analysis and feed Team 3's requirements, trace and consistency agents.

```
Team 1: approved asset table per use case
        |  import (file or API, approved only)
        v
 +--------------+   +------------+   +------------------+
 | Threat Agent |-->| Risk Agent |-->| Compliance Agent |
 +------+-------+   +-----+------+   +---------+--------+
        | knowledge base  | fixed rating tables | rule base + cited rationale
        v                 v                     v
   SCRS: shared state with versions, a hash-chained audit log, traceability and stale flags
        |  export (approved only, in Team 1's and Team 3's field names)
        v
Team 3: requirements, trace and audit, consistency
```

| Agent | Input | Output |
|---|---|---|
| **Threat Agent** | Team 1's approved assets of one use case | STRIDE threat scenarios, each citing a real CAPEC, ATT&CK, CWE or STRIDE entry with evidence |
| **Risk Agent** | Approved threats | Impact, attack feasibility, risk, rank per asset, treatment and residual risk |
| **Compliance Agent** | Risks treated with "Reduce" | Required attack resistance: JIL attack potential, assurance component, SESIP level, CC EAL, each with the rule and the standard it comes from |

A language model (a hosted one, or a local one through Ollama) drafts scenarios, suggests ratings and writes rationales. It never
sets a risk level, a resistance level or an approval. Every step is approved by a named person, and only approved results move on.

## Start here

| You are | Read |
|---|---|
| Setting it up (database, knowledge base, model) | [docs/Setup.md](docs/Setup.md) |
| Team 3, receiving the results | [docs/Handover_For_Team3.md](docs/Handover_For_Team3.md) |
| Team 1, exchanging data with us | [docs/Team1_Integration.md](docs/Team1_Integration.md) |
| Looking up a field of any output | [docs/Data_Reference.md](docs/Data_Reference.md) (JSON schemas in `docs/schemas/`) |
| Wanting to see real output | [docs/handover_samples/](docs/handover_samples/README.md) |

More: [Threat Agent](docs/Threat_Agent.md), [Risk Agent](docs/Risk_Agent.md), [Compliance Agent](docs/Compliance_Agent.md),
[several use cases and re-running](docs/Multi_UseCase_and_Rerun.md), [local model](docs/Ollama_Setup_and_Test.md),
[operations: users, roles, audit, recovery](docs/Operations_Guide.md), [scripts](scripts/README.md).
Diagrams are in `docs/diagrams/`.

## Quickstart

```bash
cd trc_agents
pip install -e ".[dev]"
cp .env.example .env            # then edit it: see docs/Setup.md
docker compose up -d            # PostgreSQL with pgvector (our own, container trc-postgres)
DATABASE_URL=postgresql://trc_user:trc_password@localhost:5432/trc_engine python -m kb.scripts.build_index
                                   # the 24-entry seed knowledge base used by the tests (PowerShell: see docs/Setup.md)
pytest -q                          # unit tests
TRC_INTEGRATION_TESTS=1 pytest -q  # also the database tests (the database must be running)
```

The full knowledge base (CAPEC, ATT&CK, CWE, the STRIDE rules and the standards passages) is built or restored separately:
see [docs/Setup.md](docs/Setup.md). Then:

```bash
python scripts/scrp_demo.py --input projects/smart_door_lock_multi_use_case.json --use-case UC-01 --mode live
python scripts/risk_demo.py --input projects/smart_door_lock_multi_use_case.json
python scripts/compliance_demo.py --input projects/smart_door_lock_multi_use_case.json
python scripts/tara_report.py --use-case UC-01
```

The API starts with `uvicorn main:app` (or `docker compose --profile app up --build`); interactive docs are at `/docs` outside production.

## Layout

| Folder | Content |
|---|---|
| `agents/threat_agent`, `risk_agent`, `compliance_agent` | The three agents, each with its router (API) |
| `scrp/` | The shared state (SCRS): storage, versions, audit chain, traceability, export for Team 1 and Team 3 |
| `common/` | Model client, JSON reading of model answers, database pool, PII redaction, start-up checks |
| `config/` | Settings read from `.env` |
| `kb/` | Knowledge-base loaders and index builders, with the licence notices of the data |
| `scripts/` | Command-line tools (see [scripts/README.md](scripts/README.md)) |
| `tests/` | Automated tests |
| `projects/` | The shared smart-door-lock example (one product, several use cases) |
| `docs/` | Guides, reference, diagrams and sample output |

## Notes

* This folder is self-contained and has its own `pyproject.toml`, `Dockerfile` and `docker-compose.yml`. It does not import Team 1's
  code and does not touch their tables. Its PostgreSQL container publishes port 5432 by default; if Team 1's database runs on the
  same machine, set `POSTGRES_PORT=5433` in `.env` and use port 5433 in `DATABASE_URL`.
* The data contract between the agents is `agents/threat_agent/schemas.py`, `agents/risk_agent/schemas.py` and the compliance
  record in `agents/compliance_agent/engine.py`. All modules depend on them, never the reverse.
* Commit messages follow `type(scope): message`. Run `ruff check .` and the tests before pushing.
* The MITRE catalogue data is used under MITRE's royalty-free licence (`kb/NOTICE_MITRE.md`); the standards texts follow
  `kb/NOTICE_STANDARDS.md`.

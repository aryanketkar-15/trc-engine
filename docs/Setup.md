# Setup

Everything below is run from the `trc_agents` folder.

## 1. Requirements

* Python 3.11 or newer
* Docker Desktop (for PostgreSQL with pgvector)
* A language model: a hosted one (any OpenAI-compatible API) or a local one through Ollama. Every agent also works without a model
  (`USE_LIVE_LLM=false`): it then uses its rule-based result and says so.

## 2. Install

```bash
pip install -e ".[dev]"
```

The first run downloads the embedding model `all-MiniLM-L6-v2` (a few hundred MB). The Docker image bakes it in.

## 3. Settings

```bash
cp .env.example .env
```

| Setting | Meaning |
|---|---|
| `OPENAI_API_KEY` | Required by the client. For Ollama any text works (`ollama`). Never commit a real key |
| `OPENAI_BASE_URL`, `OPENAI_MODEL` | Which model to call. Empty base URL means the hosted default |
| `USE_LIVE_LLM` | `false` runs every agent without a model |
| `DATABASE_URL` | Defaults to `postgresql://trc_user:trc_password@localhost:5432/trc_engine_fullkb` |
| `THREAT_AGENT_API_KEY` | Key for the state-changing API endpoints (header `X-API-Key`) |
| `SCRS_STATE_PATH` | Where the shared state file is kept |
| `TRC_USERS_FILE`, `AUDIT_HMAC_KEY`, `REQUIRE_AUTH_FOR_READS` | Named users and audit signing; required in production (see `docs/Operations_Guide.md`) |

`.env` is git-ignored. The comments in `.env.example` explain the rest.

## 4. Database

```bash
docker compose up -d
```

This starts the container `trc-postgres` (PostgreSQL 16 with pgvector) with the user and password of `.env.example`. It is separate
from Team 1's database. If Team 1's database runs on the same machine and uses port 5432, start ours on another port:

```bash
POSTGRES_PORT=5433 docker compose up -d      # PowerShell: $env:POSTGRES_PORT=5433; docker compose up -d
```

and use `localhost:5433` in `DATABASE_URL`.

Two databases are used:

| Database | Content | Used by |
|---|---|---|
| `trc_engine_fullkb` | The full knowledge base | The application (default) |
| `trc_engine` | A 24-entry seed knowledge base | The automated tests |

The seed database is created by `docker compose`. Fill it with the seed entries, pointing `DATABASE_URL` at it for this one command
(the script refuses to write into the full knowledge base):

```bash
DATABASE_URL=postgresql://trc_user:trc_password@localhost:5432/trc_engine python -m kb.scripts.build_index
```

PowerShell:

```powershell
$env:DATABASE_URL="postgresql://trc_user:trc_password@localhost:5432/trc_engine"; python -m kb.scripts.build_index; Remove-Item Env:DATABASE_URL
```

## 5. The full knowledge base

It holds about 2,300 catalogue entries (CAPEC, ATT&CK Enterprise and ICS, CWE and the six STRIDE rules) and about 5,100 standards
passages (Common Criteria with the CEM, JIL attack potential, EU Cyber Resilience Act). It is not stored in Git. Use one of two ways.

**A. Build it from the public sources** (needs internet; takes a while because every entry is embedded):

```bash
docker exec trc-postgres psql -U trc_user -d postgres -c "CREATE DATABASE trc_engine_fullkb"
docker exec trc-postgres psql -U trc_user -d trc_engine_fullkb -c "CREATE EXTENSION IF NOT EXISTS vector"
python -m kb.scripts.fetch_full_kb
python -m kb.scripts.build_full_index
python -m kb.scripts.fetch_standards_kb
python -m kb.scripts.build_standards_index
```

**B. Restore a dump** (`TRC_KB_Package.zip`, about 27 MB, from Team 2). Unzip it, open a shell in the unzipped folder and run:

```bash
docker exec trc-postgres psql -U trc_user -d postgres -c "CREATE DATABASE trc_engine_fullkb"
docker exec trc-postgres psql -U trc_user -d trc_engine_fullkb -c "CREATE EXTENSION IF NOT EXISTS vector"
gunzip -c db/trc_kb_tables.sql.gz | docker exec -i trc-postgres psql -U trc_user -d trc_engine_fullkb -q
```

The licence notices of the data are `kb/NOTICE_MITRE.md` and `kb/NOTICE_STANDARDS.md`. ISO/SAE 21434 and IEC 62443 are paid
standards and are not part of the knowledge base.

## 6. A local model (Ollama)

See [Ollama_Setup_and_Test.md](Ollama_Setup_and_Test.md). In short: install Ollama, `ollama pull llama3.1:8b`, set the Windows
variable `OLLAMA_CONTEXT_LENGTH=8192`, restart Ollama, and put these lines in `.env`:

```
USE_LIVE_LLM=true
OPENAI_BASE_URL=http://localhost:11434/v1
OPENAI_API_KEY=ollama
OPENAI_MODEL=llama3.1:8b
LLM_TIMEOUT_SECONDS=180
```

Then `python scripts/check_llm.py` and `python scripts/live_agents_check.py`.

## 7. Run it

Command line (a named person approves every step):

```bash
python scripts/scrp_demo.py --input projects/smart_door_lock_multi_use_case.json --use-case UC-01 --mode live
python scripts/risk_demo.py --input projects/smart_door_lock_multi_use_case.json
python scripts/compliance_demo.py --input projects/smart_door_lock_multi_use_case.json
python scripts/tara_report.py --use-case UC-01
python scripts/verify_audit.py --scrs demo_output/SCRS_demo.json
```

Do not use `--fresh` or `--auto` between use cases: both delete or overwrite the demo state.

API:

```bash
uvicorn main:app --port 8000                       # or: docker compose --profile app up --build -d
```

`GET /health` says the process is up, `GET /ready` checks the database, knowledge base, tables, rule base and audit chain.
Interactive API docs are at `/docs` (switched off in production). Endpoints are under `/api/v1/`.

## 8. Tests

```bash
pytest -q                            # tests that need no database
TRC_INTEGRATION_TESTS=1 pytest -q    # also the database tests (the container must be running and the seed knowledge base built)
ruff check .
```

The tests use the seed database `trc_engine`; set `TRC_TEST_DATABASE_URL` to use another.

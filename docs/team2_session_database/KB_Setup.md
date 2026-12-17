# Knowledge base setup for Team 3 (one page)

## What it is
`TRC_KB_Package.zip` is Team 2's read-only reference library: **2,300 attack patterns** (CAPEC 556, CWE 944, ATT&CK 794, STRIDE 6) in table `threat_patterns`, and **5,097 passages of standards text** (Common Criteria Parts 1 to 5, CEM, one JIL document, the EU Cyber Resilience Act) in table `standards_chunks`. Every row has a 384-number vector. The Threat Agent searches it by meaning; the Compliance Agent quotes passages of it. It is separate from Team 1's session database and must not be mixed into it.

- File: `TRC_KB_Package.zip`, 28,009,552 bytes
- SHA-256: `1d520e59d0b0dda4fc77271df91791d44fd742142f5d499216c1cd877769d0c1`
- Contents: 4 guide files, `data/` (JSONL and NPY files, MANIFEST.json), `db/trc_kb_tables.sql.gz` (16 MB dump of the two tables), `sql/schema.sql`, `tools/` (4 scripts), `legal/` (2 notices).

## One-time setup (tested on Windows with Docker and Git Bash on 2026-12-17)
1. **Image:** `pgvector/pgvector:pg16` (PostgreSQL 16.15, pgvector 0.8.6 in the tested image). The dump was made with PostgreSQL 16.15. The package says PostgreSQL 14 or newer with pgvector.
2. **Start a new container on a free port** (the tested example used 5441; choose any port that nothing else on your machine uses. The package's own text names a port for Team 1's database; that depends on each team's setup and is not needed for this package):
   `docker run -d --name trc-kb -p 127.0.0.1:5441:5432 -e POSTGRES_USER=kb -e POSTGRES_PASSWORD=<choose> pgvector/pgvector:pg16`
3. **Create the database and enable pgvector** (steps from the package's README_START_HERE.md, Route B):
   `docker exec trc-kb psql -U kb -d postgres -c "CREATE DATABASE trc_kb"`
   `docker exec trc-kb psql -U kb -d trc_kb -c "CREATE EXTENSION IF NOT EXISTS vector"`
4. **Load the dump** (takes about 3 seconds):
   `gunzip -c db/trc_kb_tables.sql.gz | docker exec -i trc-kb psql -U kb -d trc_kb -q`
5. **Check the counts:** `docker exec trc-kb psql -U kb -d trc_kb -c "SELECT source, count(*) FROM threat_patterns GROUP BY 1"` must show ATT&CK 794, CAPEC 556, CWE 944, STRIDE 6; `SELECT count(*) FROM standards_chunks` must show 5097.

(A PowerShell form of step 4 was not tested. Routes A and C of the package, which use the files without the dump, were not run; only `tools/verify_package.py` was, and it reports "package is intact".)

## Settings the agents read
- `DATABASE_URL`: the connection string of this database, for example `postgresql://kb:<password>@127.0.0.1:5441/trc_kb` (`config/settings.py` line 110; used by `common/db.py`). Without it the default points to `localhost:5432/trc_engine_fullkb`.
- Embedding model: **`all-MiniLM-L6-v2`**, 384 numbers, unit length. It is fixed in code at `agents/threat_agent/retrieval.py` line 236 (`_DEFAULT_MODEL_NAME`). The setting `EMBEDDING_MODEL_NAME` (`config/settings.py` lines 173 to 176) exists but is **not read** by retrieval, so changing it has no effect. The package records the model name `all-MiniLM-L6-v2` but **no revision**, so the exact model files that built the vectors cannot be confirmed from the package. The version of sentence-transformers used in the test was 6.3.0, with a local copy of the model. The model must be downloaded once; after that set `HF_HUB_OFFLINE=1` and `TRANSFORMERS_OFFLINE=1`, otherwise the start can wait on a network check.

## Confirm the snapshot versions
Run from the repository root with `DATABASE_URL` set as above:
`python -c "from common.kb_version import kb_fingerprint, standards_fingerprint; print(kb_fingerprint(), standards_fingerprint())"`
Expected: `kb-2300-31033c66edc7 standards-5097-dc4730d6c277`. These are the two values stored on every Team 2 record. On 2026-12-17 the restored copy gave exactly these values, the same as Team 2's own knowledge base (checked by the same code on both).

## One small call
`python small_agent_call.py` (kept next to this file; it expects to sit two folders below the repository root, for example `scratch/kb_package_check/`, and `DATABASE_URL` set) prints the two versions, the top five patterns the Threat Agent retrieves for one example asset, and confirms that the Compliance Agent finds its CEM passage (`CEM:2022 R1`, `p. 464.1`). It calls no language model. Both databases gave the same five patterns. It is a connection check, not a quality check.

## Use and licence
Treat the tables as read-only. Keep the two notices in `legal/` with any copy.
- **No ISO/SAE 21434 or SESIP text is inside.** A search of all 7,397 rows found no mention of 21434 or SESIP.
- **For the project teams only.** CAPEC, CWE and ATT&CK are used under MITRE's royalty-free terms, with its notice kept. For CEM and the JIL document the package itself says the reuse terms are **not confirmed**. Therefore share the package among Team 1, Team 2 and Team 3 only, and do not post it publicly or republish those two documents.

## Not checked
The licence texts on the source websites (only what the package states); the CRA reuse terms; Route A and Route C; any language other than English; whether the model snapshot used to build the vectors is the one used in the test.

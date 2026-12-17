# Team 2 session database: Threat, Risk and Compliance results in Team 1's tables

This file is for Team 1, Team 3 and the mentor. It explains one PostgreSQL dump, `Option_B_team2_session_database.dump`, how to restore it, how to read it, and, just as important, what it does not prove. Please read the correction note at the start of section (a), and sections (g) and (h), before using any number from this database.

---

## (a) What this database is

**Correction note: take the latest approved version of each compliance row.** The first version (version 1) of the compliance rows had 12 of its 85 items with a wrong value because of a bug in how the Compliance stage looked up an asset. Asset ids such as `AS-1` repeat in every use case, and the stage kept one asset per id for the whole project, so these items were rated with the `AS-1`, `AS-2` or `AS-3` of another use case. In 10 items `authenticity_required` was false although the approved asset table of the item's own use case says authenticity is required (UC-01 T1, T2, T3, T4, T5 and UC-02 T1, T2, T3, T4, T5). In 6 items `asset_criticality` was wrong (UC-01 T30: High, correct Medium; UC-02 T2, T3, T4, T5: High, correct Medium; UC-02 T26: Medium, correct High). Four items of UC-02 (T2, T3, T4, T5) had both wrong. The attacker class (Moderate on all 85) and the rule ids did not change, and the threat and risk rows were not affected (the saved risk records were checked against the correct lookup and match on all 85). The bug is fixed and version 2 of the UC-01 and UC-02 compliance rows holds the corrected items. Version 1 is kept on purpose, with its audit entries, so that the correction can be read: the earlier row is never edited. UC-03 had no wrong item, so its compliance row has only version 1. **Readers: use the latest approved version of each row** (the query in section (c) does this). Use of the version 1 values of those 12 items is not recommended.

- It is Team 1's own database schema (18 tables, Alembic head `9f3c1d04b7a2`) holding **one session**: `4a3ef5b1-43f2-4815-b3bc-f62791c8f695`, the smart door lock product with 3 use cases (UC-01, UC-02, UC-03) and 55 assets (21, 15 and 19).
- Team 1's rows are exactly as Team 1 gave them. Team 2 added rows only in three tables: `threat_artefacts`, `risk_artefacts` and `compliance_artefacts` (3 rows each in the threat and risk tables, one per use case, all at version 1; 5 rows in the compliance table: UC-01 and UC-02 at versions 1 and 2, UC-03 at version 1), and 301 entries in `audit_log`, which continue Team 1's hash chain (Team 1 wrote entries 1 to 100, Team 2 wrote 101 to 401).
- Team 2's results were produced by the Threat, Risk and Compliance agents of Team 2 on a local model (Ollama, `llama3.1:8b`) and saved by `scripts/save_to_session_db.py`.
- **Every approval in this database was made by a script** (see section e). Nobody reviewed these results as a human expert.

Dump details: PostgreSQL custom format (`pg_dump -Fc --no-owner --no-acl`), 1,487,553 bytes, SHA-256 `75f39def7daa9b776e62b8ed7b40323da1bd068d019efe1e07b9d8409ea672f5`. This replaces the earlier dump of 1,477,110 bytes (SHA-256 `e9fe78f4565818079c4bd2fd92e8df03d35d8012f765982fd1609eddaecd2e62`), which holds version 1 of the compliance rows only; please discard that one.

## (b) How to restore it

You need PostgreSQL 16 with the `pgvector` extension available (Team 1's `kb_entries` table has a vector column). The simplest way is the same image Team 1 uses, `pgvector/pgvector:pg16`.

With Docker (container name `trc-session-db`, user and password are yours; do not put the password in a file that is shared):

```powershell
docker cp Option_B_team2_session_database.dump trc-session-db:/tmp/team2.dump
docker exec trc-session-db psql -U <your_user> -d postgres -c "CREATE DATABASE trc_session_team2"
docker exec trc-session-db pg_restore -U <your_user> -d trc_session_team2 --no-owner --no-acl /tmp/team2.dump
```

Without Docker, on any PostgreSQL 16 with pgvector:

```powershell
psql -h localhost -U <your_user> -d postgres -c "CREATE DATABASE trc_session_team2"
pg_restore -h localhost -U <your_user> -d trc_session_team2 --no-owner --no-acl Option_B_team2_session_database.dump
```

Then check the restore. The check is read-only (the connection is opened in read-only mode) and the address is read from the environment only:

```powershell
$env:SESSION_DATABASE_URL = "postgresql+psycopg2://<your_user>:<your_password>@localhost:5435/trc_session_team2"
python scripts/verify_session_db.py
```

It must end with `ALL CLEAN`. It checks: 18 tables, Alembic head, the audit trigger, 3 rows at version 1 in the threat and risk tables, 5 rows in the compliance table (versions 1 and 2, the latest approved version of each use case), the audit chain over 401 entries (with Team 1's own `verify_audit_chain`), and four checksums over Team 1's rows:

| Team 1 rows | Value |
|---|---|
| assets of the session | `3:7a327af7fb729276a5d2da4d46450519` |
| audit entries 1 to 100 | `100:c41299ae7ed0b9914e747ffd9aaa1ba2` |
| the session row | `1:2d18bcfac43c3a716f160ca8daa70f5a` |
| use case tracks | `3:610bfe53ddfdd224e1d8582aeecb8a65` |

(The checksum is the row count, a colon, and an MD5 over the rows as text in sorted order.)

## (c) Table by table: what Team 2 writes, and how to read it

Each of the three tables has Team 1's usual columns: `id`, `session_id`, `usecase_id`, `content_json`, `version`, `parent_version_id`, `diff_from_parent`, `approval_status`, `approved_by`, `approved_at`, `rejected_*`, `confidence`, `needs_review`, and one count column (`total_threats`, or `total_risks` and `high_risks`). **The row's own columns are the truth for approval and for the version:** `version` and `parent_version_id` inside `content_json` are not updated when a row gets a new version (they stay 1 and null in version 2 of the compliance rows), so read them from the row's columns. `content_json` carries one list of items, and each item carries its own decision.

Item numbers (`T1`, `T2` and so on) are per use case and never change. The long id `THR-PATH-…` (field `team2_tid`) is the id inside Team 2's own JSON state file.

### Threats: `threat_artefacts.content_json`

Top-level keys include `threats` (the list), `coverage_gaps`, `provenance` (which model, temperature 0.1, seed 20260101, how many model calls, knowledge-base version) and `validation_status`. Each item has: `id`, `team2_tid`, `asset_ids` (a list, for example `["AS-1"]`), `stride` (Team 1's letters: `["S"]`, `["T"]`, `["I"]`, `["D"]`), `scenario`, `attack_vector`, `kb_reference`, `matched_pattern`, `citation`, `applicability_reason`, `confidence`, `item_status`, `decided_by`, `decided_at`, `decision_reason`, `kb_snapshot_version`.

```sql
-- the first five threats of UC-01
SELECT t->>'id' AS threat, t->'asset_ids' AS assets, t->>'stride' AS stride,
       t->>'kb_reference' AS pattern, t->>'item_status' AS item_status
FROM threat_artefacts a, jsonb_array_elements(a.content_json->'threats') t
WHERE a.usecase_id = 'UC-01' ORDER BY (substr(t->>'id', 2))::int LIMIT 5;

-- threats per STRIDE class
SELECT t->>'stride' AS stride, count(*)
FROM threat_artefacts a, jsonb_array_elements(a.content_json->'threats') t
GROUP BY 1 ORDER BY 2 DESC;

-- coverage gaps per use case (required asset and property pairs with no threat)
SELECT usecase_id, jsonb_array_length(content_json->'coverage_gaps') AS gaps
FROM threat_artefacts ORDER BY 1;
```

### Risks: `risk_artefacts.content_json`

Top-level keys include `risks`, `ratings_version` (`v3`), `data_gaps` and `data_gaps_note`, and `provenance` (model temperature 0, seed 20260101). Each item has the impact per axis (`impact`, `overall_impact`), the five feasibility factors and points, `attack_feasibility`, `risk`, `justification`, the baseline the rules gave (`baseline_impact`, `baseline_factors`, `baseline_rule_ids`), every change the model proposed (`rating_adjustments`, each with `accepted`, `reason`, and for an applied change the quoted words in `span` and `span_field`), the model's notes on items without evidence (`model_view_note`), `suggested_treatment`, `suggested_treatment_rule`, `treatment_hints`, `treatment`, `residual_risk`, `residual_detail`, `status`, `approved_by`.

```sql
-- risk of the first threats of UC-01
SELECT r->>'threat_id' AS threat, r->>'overall_impact' AS impact,
       r->>'attack_feasibility' AS feasibility, r->>'risk' AS risk,
       r->>'suggested_treatment_rule' AS rule
FROM risk_artefacts a, jsonb_array_elements(a.content_json->'risks') r
WHERE a.usecase_id = 'UC-01' ORDER BY (substr(r->>'threat_id', 2))::int LIMIT 5;

-- the model changes that were applied, with the quoted words
SELECT r->>'threat_id' AS threat, adj->>'item' AS item, adj->>'from_value' AS from_value,
       adj->>'to_value' AS to_value, adj->>'span' AS quoted_words, adj->>'span_field' AS from_field
FROM risk_artefacts a, jsonb_array_elements(a.content_json->'risks') r,
     jsonb_array_elements(r->'rating_adjustments') adj
WHERE adj->>'accepted' = 'true' ORDER BY 1;

-- residual risk and the assumption behind it
SELECT r->>'risk' AS risk, r->>'residual_risk' AS residual,
       r->'residual_detail'->>'assumption_id' AS assumption,
       r->'residual_detail'->>'scripted' AS scripted, count(*)
FROM risk_artefacts a, jsonb_array_elements(a.content_json->'risks') r
GROUP BY 1, 2, 3, 4 ORDER BY 5 DESC;
```

### Compliance: `compliance_artefacts.content_json`

This table has **two versions** for UC-01 and UC-02 (see the correction note in section (a)): always read the latest approved version of each use case. Top-level keys include `mappings`, `rules_version` (`v3`), `standards_snapshot_version` and `provenance`. Each item has `attacker_class`, `suggested_attacker_class`, `rule_id`, `required_resistance`, `jil_attack_potential`, `assurance_component`, `sesip_level`, `cc_eal`, `asset_criticality`, `authenticity_required`, `justification` (a sentence built from the rule, followed by a verbatim passage of the standard), `standards_quote` (document, locator, table row and sentence, word for word), `confirmed_by`, `status`. There is no model-written text in this table in this run.

```sql
-- the versions of the compliance rows (UC-01 and UC-02 have versions 1 and 2)
SELECT usecase_id, version, approval_status, approved_by, parent_version_id IS NOT NULL AS has_parent
FROM compliance_artefacts ORDER BY usecase_id, version;

-- the latest approved version of each use case: use this in place of the table in the queries below
-- (SELECT DISTINCT ON (usecase_id) * FROM compliance_artefacts
--  WHERE approval_status = 'approved' ORDER BY usecase_id, version DESC)

-- attacker class and required level per threat of UC-02 (latest approved version)
SELECT m->>'threat_id' AS threat, m->>'attacker_class' AS class, m->>'rule_id' AS rule,
       m->>'assurance_component' AS component, m->>'sesip_level' AS sesip, m->>'cc_eal' AS eal
FROM (SELECT DISTINCT ON (usecase_id) * FROM compliance_artefacts
      WHERE approval_status = 'approved' ORDER BY usecase_id, version DESC) a,
     jsonb_array_elements(a.content_json->'mappings') m
WHERE a.usecase_id = 'UC-02' ORDER BY (substr(m->>'threat_id', 2))::int LIMIT 5;

-- the passage of the standard that each record quotes (latest approved version)
SELECT m->'standards_quote'->>'doc' AS doc, m->'standards_quote'->>'locator' AS locator, count(*)
FROM (SELECT DISTINCT ON (usecase_id) * FROM compliance_artefacts
      WHERE approval_status = 'approved' ORDER BY usecase_id, version DESC) a,
     jsonb_array_elements(a.content_json->'mappings') m GROUP BY 1, 2;

-- the 12 items that version 2 corrected: what version 1 had and what version 2 has
SELECT v1.usecase_id, m1->>'threat_id' AS threat, m1->>'asset_id' AS asset,
       m1->>'asset_criticality' AS criticality_v1, m2->>'asset_criticality' AS criticality_v2,
       m1->>'authenticity_required' AS authenticity_v1, m2->>'authenticity_required' AS authenticity_v2
FROM compliance_artefacts v1
JOIN compliance_artefacts v2 ON v2.usecase_id = v1.usecase_id AND v1.version = 1 AND v2.version = 2,
     jsonb_array_elements(v1.content_json->'mappings') m1,
     jsonb_array_elements(v2.content_json->'mappings') m2
WHERE m1->>'threat_id' = m2->>'threat_id'
  AND (m1->>'asset_criticality', m1->>'authenticity_required')
      IS DISTINCT FROM (m2->>'asset_criticality', m2->>'authenticity_required')
ORDER BY 1, (substr(m1->>'threat_id', 2))::int;
```

### The audit log

`audit_log` is Team 1's append-only, hash-chained table. Each entry has `seq`, `prev_hash`, `entry_hash`, `event_type`, `artefact_type`, `actor`, and `detail_json`. An update trigger (`audit_log_immutable`) refuses changes. Entries 1 to 100 are Team 1's. Entries 101 to 401 are Team 2's: `agent_started` and `agent_output` (once per artefact), `human_approval` and `human_rejection` (one per decision on one item), `human_approval` with `detail_json.level = 'artefact'` (the sign-off of one row) and, entries 386 to 401, the corrected compliance rows of UC-01 and UC-02: one `artefact_versioned` entry per row (386 and 394), six `human_approval` entries for the changed items of the row, and the sign-off of the new version (393 and 401). The six items per row are the changed items only; the other items are unchanged and keep their version 1 approvals.

```sql
-- Team 2's entries by event
SELECT event_type, artefact_type, count(*) FROM audit_log WHERE seq > 100 GROUP BY 1, 2 ORDER BY 1, 2;

-- the sign-off of each row
SELECT seq, artefact_type, detail_json->>'usecase_id' AS usecase, detail_json->>'items' AS items,
       detail_json->>'identity_checked' AS identity_checked, actor
FROM audit_log WHERE detail_json->>'level' = 'artefact' ORDER BY seq;
```

**Model-call keys in the saved entries.** In this dump the `agent_output` entries carry `llm_calls` (answered calls; retries are not counted) and `llm_seconds`. They carry no `redactions` and no `llm_attempts` key: none of the 301 entries of Team 2 and none of the 9 `provenance` blocks has either of them. Where Team 2's agent classes reported their own summary (`audit_meta()`) before the fix, `redactions` meant personal data still found in the prompt the model saw (a non-zero value means something got through) and `llm_attempts` counted answered calls. Runs after the fix use Team 1's meanings: `llm_attempts` is every try the client made, retries included; `redactions` is the total number of items the engines masked before the prompt was sent (a total, no per-label counts); and the new key `personal_data_left_in_prompt` holds what `redactions` used to hold. The Compliance Agent calls no model in this run, so it has no redactions.

To check the chain, run `scripts/verify_session_db.py` (above) or call Team 1's `verify_audit_chain(db, session_id)`.

## (d) How Team 2's rows relate to Team 1's rows, and how Team 3 should read them

- **Session:** every Team 2 row has the same `session_id` as Team 1's `tara_sessions` row.
- **Use case:** `usecase_id` is the key. Each use case has one Team 1 asset row (`asset_artefacts`) and one current row in each of Team 2's three tables (the compliance table also keeps version 1 of UC-01 and UC-02).
- **Asset ids repeat across use cases.** `AS-1` exists in UC-01, UC-02 and UC-03 and means three different assets. Always join on the pair (`usecase_id`, asset id). A threat points to its asset in `asset_ids`, and the id is found in `asset_artefacts.content_json->'assets'` under the key `id`.
- **Threat, risk and compliance of the same threat share the item number:** `T4` in the threat list, `threat_id = 'T4'` in the risk list and in the compliance list, within the same use case.

```sql
-- every threat of every use case finds its asset in Team 1's list (the counts must match)
SELECT t.usecase_id, count(*) AS threats,
       count(*) FILTER (WHERE EXISTS (
         SELECT 1 FROM jsonb_array_elements(a.content_json->'assets') x
         WHERE x->>'id' = th->'asset_ids'->>0)) AS asset_found
FROM threat_artefacts t
JOIN asset_artefacts a ON a.session_id = t.session_id AND a.usecase_id = t.usecase_id,
     jsonb_array_elements(t.content_json->'threats') th
GROUP BY 1 ORDER BY 1;
```

For Team 3: read only items whose own status is approved, inside rows whose `approval_status` column is `approved`. Take security requirements from threats whose treatment is `Reduce` (all 85 in this run). Please also read the limits in sections (g) and (h) before turning any value into a requirement.

### Reading rules agreed with Team 1

1. **Sign off only when every item is decided.** A row is signed off once per use case, after each of its threats, risks or resistance records has been approved or rejected. A row that still has an undecided item is not signed off.
2. **A change after sign-off makes a new version.** A signed-off row is never edited. The change is saved as a new version of the row, linked to its parent, so the earlier version stays readable. This has happened once in this database: the compliance rows of UC-01 and UC-02 (section (a)).
3. **Read only rows whose `approval_status` column is `approved`, and inside them only the items that are approved.** The column is the truth for approval; `content_json` carries no copy of it.
4. **Take the latest approved version of each row.** An older version is history, not a second opinion.

### Team 1's answers (resolved)

- **One approval per use case:** accepted by Team 1.
- **Adapter:** a thin adapter is enough. Team 1 writes `run_threat`, `run_risk` and `run_compliance`, and Team 2's three agent classes are used as they are.
- **Steps 10 to 15:** Team 1 sets them. Team 2 does not move `usecase_tracks.current_step`.
- **H1** (approving the asset step marks the whole session `completed`): Team 1 will fix it. The saved session in this dump still shows `completed` at step 8, because the audit log is append-only and the earlier entry cannot be changed.
- **Approval status:** the table column is the truth for approval. This settles the difference in Team 1's asset rows, where `content_json` still says `pending` and the column says `approved`.
- **Damage severity:** it will be at `content_json.assets[].damage_scenarios[]`, one entry per axis. The Risk Agent uses the highest severity per axis; when it is empty the Risk Agent keeps its default. In this dump it is empty on all 55 assets, so no number in this database depends on it.
- **Attacker time, skill and knowledge:** they are rated per threat at the Risk gate. In this dump they stay at their neutral baseline value (section g).
- **Expert rating sheet:** planned after this submission.

## (e) How approvals are stored

- **Per item:** each threat, risk and compliance item carries its own decision inside `content_json` (`item_status` or `status`, who, when, reason) and one `human_approval` or `human_rejection` entry in `audit_log`. This run has 267 item approvals (85 threats, 85 risks, 85 compliance records of version 1 and 12 corrected compliance records of version 2) and 3 item rejections (threats rejected by the script).
- **Per row:** one sign-off per use case and per table and version (11 in total: 9 for version 1 and 2 for the compliance rows of version 2), written as a `human_approval` entry with `detail_json.level = 'artefact'`. The row is not edited after the sign-off. A later change makes a new version.
- `content_json` holds no copy of the row's approval status. The row's columns (`approval_status`, `approved_by`, `approved_at`, `needs_review`) are the truth.
- **Every approval and rejection in this dump is scripted.** The run used `--auto`, the audit entries are marked `"scripted": true`, and the name `Chetan` was typed on the command line as a signature. It was not checked (`identity_checked: false`). **Please never describe these results as reviewed by a human expert.** The 278 approvals (267 item and 11 row sign-offs) and the 3 rejections say only that the script ran.

## (f) The knowledge base

Team 1's knowledge base rows in this database are unchanged: `kb_entries` (1,932 rows: 1,317 ATT&CK and 615 CAPEC), `kb_relationships` (5,018) and `kb_releases` (2). Their row counts and checksums are the same as in the dump Team 1 gave. Team 2 never writes to these tables.

Team 2's own knowledge base, the pgvector database used by the Threat and Compliance agents, is **not** in this dump. It is a separate database (`trc_engine_fullkb`) with a different schema (`threat_patterns`: 2,300 patterns from ATT&CK, CAPEC, CWE and STRIDE; `standards_chunks`: 5,097 passages of Common Criteria, CEM, JIL and EU CRA, with embeddings). It is large, it has its own index and embedding model, and joining it into Team 1's schema would need a decision by Team 1 and Team 2 together (see section h). To make the link visible, each payload stores the version of the knowledge base it used: `kb_snapshot_version` = `kb-2300-31033c66edc7` on every item, and `standards_snapshot_version` = `standards-5097-dc4730d6c277` on the compliance rows. The ISO/SAE 21434 text is in neither knowledge base.

## (g) Honest numbers of this run, and the limits

All numbers below are from this one run (total 475 seconds); the corrected compliance rows (version 2) were recomputed afterwards from the saved risks, without a model call. Nothing here has been tuned to look better. Compliance numbers are those of the latest approved version.

**Threats.** 85 threats on 53 of the 55 assets (23 assets have 1 threat, 28 have 2, 2 have 3; 2 assets have none). STRIDE: Tampering 45, Spoofing 34, Information Disclosure 4, Denial of Service 2. Sources: ATT&CK 35, CAPEC 33, CWE 11, STRIDE table 6. **87 coverage gaps**: required asset and property pairs for which no retrieved pattern matched the property (availability 39, confidentiality 20, authenticity 18, integrity 10; UC-01 35, UC-02 20, UC-03 32). They are listed in `coverage_gaps`; no threat was generated for them. This is a gap in coverage, not a finding that those assets are safe.

**Impact is Major on all 85 records.** Operational is Major on 81 records and not rated on 4; privacy is Major on 4; Safety and Financial are never rated. This is a limit of the input, not something to hide: Team 1's records carry no damage severity, and the 9 distinct damage texts do not give a severity either. The model may propose an impact change, but the rules do not apply it (no evidence in the record); its view is stored as a note (49 records have one).

**Feasibility and risk.** Feasibility High 61, Medium 9, Low 15, from only 4 different point totals (11, 14, 18, 24). Elapsed time (1 month), expertise (proficient) and knowledge (restricted) are the same on all 85, because no field in the records carries them (listed in `data_gaps`). Window is easy on 61, difficult on 15, moderate on 9; equipment is standard on 64 and specialized on 21. Risk: **High 70, Medium 15**.

**Model changes.** The model proposed 238 changes: 5 were applied (window easy to moderate on 4 records, equipment standard to specialized on 1; each stores the words it quoted word for word from the record, with the field), 87 were kept only as notes (no evidence in the record), and 146 were rejected. The rule is: one step, up or down, only for window and equipment, and only with a quoted run of at least 4 words from a record field the baseline did not use.

**Treatment and residual risk.** Treatment is Reduce on all 85, from rule TR-4 (the risk is above Low). No record is Retain, Share or Avoid. **Residual risk is computed under assumption AUTO-R1** in this scripted run: the control is assumed to make the attack one feasibility level harder, with impact unchanged. This is an assumption, not an expert finding. Under it, 61 records stay High, 24 become or stay Medium. The assumption is written on every record (`residual_detail`, `scripted: true`).

**Attacker class (Compliance).** Moderate on all 85 (rule CR-1 on 70; CR-2 raised by CR-4 on 15; CR-5 decided nothing). Asset criticality (rules v3, from confidentiality, integrity and availability): High 11, Medium 74 (version 1 had High 15, Medium 70). Authenticity is kept as a separate flag and is required on 83 of 85 (version 1 had 73 of 85); the 2 that are not required are assets whose approved record does not ask for authenticity. All 85 records quote the standard word for word (CEM:2022 R1, p. 464.1), and the sentence built from the rule has no unsupported claim (0 of 85, checked by `agents/compliance_agent/claims.py`). The required level is a requirement. Nothing has been tested against it.

**Stability.** The same 72 threats were rated 3 times. The same feasibility level came out in 71 of 72, the same risk in 72, the same overall impact in 72, the same factors in 71. One record changed its window between two runs although temperature 0 and a fixed seed were used, so the model is not fully deterministic.

**Check against the SRS example rows (T1 to T6), check only.** The model with the current rules matched the SRS feasibility on 9 of 18 answers and the risk on 9 of 18 (all six come out High; the SRS has three Medium). The overall impact is Major on all six, while the SRS shows Severe or Moderate. Six rows are too few to decide a rule.

**Other limits.**
- The window and equipment baseline comes from keywords in the zone, interfaces and location (see section h).
- Local model, one product, one session, 55 assets.
- Approvals are scripted, not reviewed.
- Team 2's knowledge base is not in this database.
- The ISO/SAE 21434 text is not available to Team 2, so no clause number is quoted for treatment options. The names Reduce, Share, Retain and Avoid come from the project SRS.

## (h) Open points for Team 1 and the mentor

For Team 1:

1. **No damage severity and no attacker time, skill or knowledge in Team 1's records.** Because of this, impact and three feasibility factors cannot vary. Answered by Team 1: damage severity will be read from `content_json.assets[].damage_scenarios[]` when it is filled, and attacker time, skill and knowledge are rated per threat at the Risk gate (see section d).
2. **Proposed fix:** an expert rating sheet for the 9 distinct damage scenarios, with the severity per impact axis. Every rating on it must be labelled as an expert decision, with the name of the expert and the date. Team 1 plans this sheet after this submission (see section d).
3. **Coverage gaps (87):** please look at the list and tell us which pairs matter, and whether Team 1's knowledge base can supply patterns for availability and confidentiality, which are the weakest (39 and 20 pairs).
4. **One approval per use case, and who owns steps 10 to 15.** Team 2 writes one row per use case and one sign-off per row. It has not changed Team 1's step table, the gates, or who moves `usecase_tracks.current_step`. In this dump the tracks stay at step 8 (complete) and the session status is `completed`, because Team 1 set them. Resolved with Team 1: one approval per use case is accepted and Team 1 sets steps 10 to 15 (see section d).
5. **Asset status mismatch in Team 1's rows.** In `asset_artefacts`, `content_json` still says `approval_status: pending` while the table column says `approved`. Resolved with Team 1: the column is the truth for approval (see section d). This is why Team 2 does not copy the status into `content_json`.
6. **The H1 trap** (hazard H1 in Team 1's integration guide): approving the asset step marks the whole session `completed`. A reader who sees `completed` in this database must not conclude that Threat, Risk and Compliance are done. Look at the three Team 2 tables instead. Team 1 will fix this (see section d); the saved session still shows `completed` because the audit log is append-only.

For the mentor:

7. **SRS questions:**
   - The SRS example rows show SESIP 2, 3, 3 for T1, T3 and T6; rules v3 gives SESIP 3, 4, 4 (checked against SESIP Methodology v1.2).
   - For T1 the SRS gives attacker class Enhanced-Basic, rule CR-1 gives Moderate.
   - For T4 and T5 the SRS overall impact is Moderate although one axis is Severe, and the rule takes the highest axis.
   - **The ISO/SAE 21434 text is not in the knowledge base**, so treatment options are named from the SRS only.
8. **Attacker class stays Moderate** on all records through CR-1 and CR-4 (a Low feasibility raises the class to at least Moderate). CR-5 never changed a result. Please say whether CR-4 and CR-1 should stay as they are.
9. **Residual risk uses the AUTO-R1 assumption** in scripted runs. A real review needs the expert to state what each control changes.

For both:

10. **Exposure keywords are a heuristic.** Words such as cloud, HTTPS, TLS, OTA and "outside all zones" in the zone, interfaces or location make 40 assets "remote". This pushes window to easy and feasibility to High on 61 of 85 records. It should be reviewed with real exposure data.
11. **The model is not fully deterministic** (1 of 72 records differed between runs at temperature 0 with a fixed seed).
12. **Knowledge base:** Team 1 and Team 2 hold separate knowledge bases. Please decide whether to merge them.

---

*Files: `Option_B_team2_session_database.dump` (this database), `verify_session_db.py` (read-only check), this README.*

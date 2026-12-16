# Team 2 agents in the session database: what Team 2 provides and what Team 1 confirms

This is the Team 2 side of section 7 of Team 1's integration guide. Nothing of Team 1's code or rows is changed.

## Where the code is

`agents/team2_contract/` (Team 2's own code, beside the three engines):

| File | What it holds |
|---|---|
| `agents.py` | `ThreatAgent`, `RiskAgent`, `ComplianceAgent`. Each wraps an engine that already exists. |
| `base.py` | `reset_calls()`, `audit_meta()`, and the call record, filled from the calls our model client makes. |
| `schemas.py` | What goes into `content_json` of `threat_artefacts`, `risk_artefacts` and `compliance_artefacts`. |
| `crud.py` | `create_`, `get_`, `get_current_`, `get_latest_..._for_session`, `approve_`, `reject_` and `version_` for the three tables, with the same parameter names as the asset functions. |

The agents are pure: they take dictionaries and return a validated record. They write no file or database row, do not approve, version or audit anything, and reach the model only through Team 2's own client.
The database functions use Team 1's ORM models and Team 1's own helper functions, which are imported and not copied, so a row is created, approved, rejected and versioned by the same code as Team 1's asset rows. They are loaded only when a database is used.

## How an agent is called

| Agent (`name`) | `run(...)` keyword arguments | Returns |
|---|---|---|
| `threat_agent` | `session_id, usecase, assets, diagrams, item_definition, versions, previous` | threats of one use case, all `pending` |
| `risk_agent` | `session_id, usecase, assets, diagrams, threats, versions, previous` | risks with computed scores, no treatment yet |
| `compliance_agent` | `session_id, usecase, assets, diagrams, threats, risks, versions` | resistance records for approved risks treated with Reduce |

Each argument is the `content_json` of the newest approved artefact. `versions` is `{"asset": 1, "threat": 1, "risk": 1}`. `llm_meta` for the audit entry is `agent.audit_meta()`, and `prompt_template_version` is a property of the agent.

## How approval works (for Team 1 to confirm)

Decisions about one item (approve, reject or edit one threat, one risk or one resistance record) are written on that item inside `content_json` (`item_status` or `status`, the person, the time and the reason) and in the audit log, one entry per decision. The approval of the artefact row, which is one per use case, is the final sign-off after every item has been decided: nothing downstream reads an artefact that is not approved at row level, and an agent reads only items whose own status is approved. A new version of the row is made when any item changes after sign-off, so the earlier version stays as it was.

## What Team 1 has to add

The gates and states for steps 10 to 15, the `_STEPS` entries, who moves `usecase_tracks.current_step`, and the choice of one approval per use case against the session-wide `approve?step=` call. Team 2 has not made any of these changes.

## How results get into the database (storage layer)

`agents/team2_contract/store.py`, called by `scripts/save_to_session_db.py` and, when a session database is configured, as a last stage of `scripts/run_pipeline.py`. It sits in front of the existing JSON state: the state manager, the JSON file and Team 2's own audit chain are not changed, and without `SESSION_DATABASE_URL` and `SESSION_ID` in the environment nothing of it runs.

- **One transaction per use case.** Either the three artefacts and all their audit entries are saved, or none. A second save of the same state changes nothing.
- **Versions.** No row yet: version 1. Same content: nothing. Changed content: a new version through Team 1's own `_version_artefact` (parent link and diff stored); an approved row is never edited.
- **Audit entries** are written with Team 1's `write_audit_log`, so the session's chain continues (the next `seq`, `prev_hash` = the last `entry_hash`). Event types: `agent_started` and `agent_output` for a new artefact, `artefact_versioned` for a new version, `human_approval` or `human_rejection` for each decision on one item (once each, marked with the hash of Team 2's own entry), and `human_approval` for the sign-off of the row. A decision made by a script carries `"scripted": true`. The time a decision was made is `detail_json.decided_at`; `created_at` is the time of saving.
- **Sign-off** happens only when a named person is given and no item is still undecided. The name is typed and not checked (`identity_checked: false`).
- **`content_json` holds no approval status.** The row's own columns (`approval_status`, `approved_by`, `approved_at`, `needs_review`) are the truth; a copy inside the JSON would still say "pending" after the sign-off, because the row is never edited.
- `tara_sessions` (step and status) is never touched. What it needs for steps 10 to 15 is for Team 1 to decide.

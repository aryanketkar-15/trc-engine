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

Each argument is the `content_json` of the newest approved artefact. `versions` is `{"asset": 1, "threat": 1, "risk": 1}`.

Optional arguments that change what an agent returns:

| Agent | Argument | Default | Meaning |
|---|---|---|---|
| `threat_agent` | `coverage` | `True` | One attack path for every required (asset, property) pair that has a retrieved candidate whose STRIDE hint matches the property (confidentiality: InformationDisclosure, integrity: Tampering, availability: DenialOfService, authenticity: Spoofing). Pairs with no such candidate are not turned into threats: they are written to `coverage_gaps` in the payload as `{"asset_id", "property", "wanted_stride"}`, so a missing threat is not read as "the asset is safe". Assets that got no threat at all are also listed in `uncovered_assets` (`asset_id`, `name`, `missing_properties`, `reason`): they were analysed and no retrieved pattern carried a matching STRIDE hint, so a person decides what to do (add a pattern, add a threat by hand, or record that none applies). There is no fixed number of threats per asset or per use case in this mode, and `max_paths` is ignored. This is the selection the stand-alone pipeline and the published results use. |
| `threat_agent` | `coverage=False` | | The old selection for stand-alone use: the best `max_paths` paths (default 12) taken in turn from each asset, with no property check and no `coverage_gaps` (`null`). A path can then be a threat on a property the asset does not require. |
| `compliance_agent` | `quote_standard` | `True` | Attaches the standard's passage, word for word with its locator, to each record (`standards_quote`). No model is called. `quote_standard=False` leaves it out. |
| `compliance_agent` | `explain_with_model` | not passed | Deprecated old name of `quote_standard`. It is ignored (it no longer turns the quotation off) and passing it emits a `DeprecationWarning`. |

`personal_data_left_in_prompt` in `audit_meta()` counts personal data still found in a prompt. Decimal numbers such as retrieval scores are neither masked nor counted (the phone pattern in `common/pii_redaction.py` no longer reads them as phone numbers), so the stored prompt digest is the digest of the text the model received.

## Optional: keep the prompt text and the retrieved passages in the audit meta

By default `audit_meta()` holds only a SHA-256 digest of each prompt, so nothing extra is stored. A switch turns on a fuller record for an audit that needs it:

| Setting | Effect |
|---|---|
| environment variable `TRC_AUDIT_STORE_PROMPT_TEXT` set to `1`, `true`, `yes` or `on` (unset or anything else: off) | the audit meta also carries `prompt_texts` (per model call: `purpose`, `sha256`, `system`, `user`) and, for the Threat Agent, `retrieved_kb` (per retrieved pattern: `asset_id`, `pattern_id`, `source`, `title`, `retrieval_score`, `stride_hint`, `used_in_a_prompt`, and the `description` of the patterns that went into a prompt) |
| `agent.store_prompt_text = True` or `False` on one agent | overrides the environment variable for that agent |

The stored text is redacted the same way as the prompt the model receives, and `sha256` is the hash of exactly the stored `system`, a newline and `user`, so a reader can check them. The keys sit only in the audit meta (`agent_output` entries), never in the artefact payload, so the payload is the same with the switch on or off. Saved runs and databases are not touched. Size: roughly 10 KB of text per Threat call, so a use case adds a few hundred KB to its `agent_output` entry; leave the switch off unless an audit needs the text.

## A reviewer adds a threat

`agents.team2_contract.add_threat.add_threat_scenario(content, *, assets, usecase_id, asset_id, property, stride_category, title, description, reason, reviewer, step_status, ...)` returns `(new content, audit decision)` and writes nothing itself; the caller saves the new content as a new version.

- Allowed only while the Threat step is awaiting approval (`step_status == "awaiting_approval"`). Otherwise it raises `AddThreatError("A threat can be added only while the Threat step is awaiting approval. To add a threat now, send the step back for review first.")`.
- Checks: the asset is in the approved asset table of that use case (asset ids repeat across use cases, so the pair is always use case and asset id), the property is one the asset requires, the category is one of the six STRIDE categories, the texts are long enough, and the scenario is not a duplicate (same asset, same category, same text or title as a threat that is not rejected).
- The new item gets the next number `T<n>` (one above the highest ever used; a rejected threat keeps its number, no existing number changes), `source` "expert (added by reviewer)", the reviewer's name with `identity_checked` false, and starts as `pending` ("to decide"): the reviewer decides it like any other threat before the step is approved.
- It closes the `coverage_gaps` entry for that asset and property and removes the asset from `uncovered_assets`. Every existing threat is returned unchanged. The audit decision has `action` "threat_add" and carries the reason and what changed.
- Risk and Compliance read only approved threats and run after the Threat step is approved, so nothing downstream needs a re-run when a threat is added before approval.

## Helpers for a screen that explains a result

These are plain functions (no database, no model, nothing written). They use the same rating tables and rule base as the agents.

| Function | Gives | For |
|---|---|---|
| `agents.team2_contract.explain.rating_tables()` | the risk matrix, the factor values with their points, the feasibility thresholds, the ratings version | "Risk matrix" and "Why this rating" |
| `agents.team2_contract.explain.rule_sentences()` | one plain sentence per compliance rule (CR-1 to CR-5), the attacker classes and the class table | "Required attacker class" and "Why this rule" (a record's `rule_id` can join rules, for example `CR-2+CR-4`) |
| `agents.team2_contract.reassess.reassess_risk(item, reviewer=, reason=, impact=, factors=)` | the item re-rated by the tables with the expert's changed impact axes or factors, and an audit entry with the old and the new rating | "Reassess" |
| `agents.team2_contract.reassess.reassess_in_content(content, threat_id, ...)` | the same for one risk inside a Risk artefact's content; the ranks of that asset's risks are renumbered | "Reassess" |

A reassessment keeps the rule baseline (`baseline_impact`, `baseline_factors`, `baseline_rule_ids`) and the model's earlier changes (`rating_adjustments`, `model_view_note`) on the item. It sets `suggestion_source` to `expert` and `ai_suggested` to false, writes the person's name, reason and what changed into `suggestion_basis`, clears the treatment, the residual risk and the approval, and puts the item back to `pending_human`, because a new rating needs a new treatment decision. It adds no field to the payload. The caller writes the returned audit entry to the audit log; whether a risk that is already approved may be reassessed is decided by the orchestrator (Team 1), not here. `llm_meta` for the audit entry is `agent.audit_meta()`, and `prompt_template_version` is a property of the agent.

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

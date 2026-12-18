# Field reference: Team 2 tables and their `content_json`

For Team 3 and Team 1. Written from `agents/team2_contract/schemas.py` (the three payload classes), `agents/risk_agent/schemas.py` (one risk), `agents/compliance_agent/engine.py` (one compliance record) and `agents/threat_agent/schemas.py` (status values), and then compared with the real saved rows of session `4a3ef5b1-43f2-4815-b3bc-f62791c8f695` (database `trc_session_6c_clean`, read only: 3 rows per table, 85 items per table, and again on the corrected copy `trc_session_v2`, where the compliance table has 5 rows, 144 items, because UC-01 and UC-02 also have a version 2). The comparison script is `scratch/field_reference/compare_fields.py`; its output is `field_check.json`.

Conventions: times are ISO 8601 UTC strings; "null" means the key is always present and may hold null. A missing key never means "not applicable"; all keys below are present in every saved row.

## 1. The three tables (the row, outside `content_json`)

One row per use case and artefact. Team 1's columns, same names in all three tables:

| Column | Type | Who fills it | Meaning |
|---|---|---|---|
| `id` | varchar | Team 2 | `THREATS-UC-01`, `RISKS-UC-01`, `COMPLIANCE-UC-01` |
| `session_id` | varchar | Team 2 | the session |
| `usecase_id` | varchar | Team 2 | `UC-01` and so on |
| `content_json` | jsonb | Team 2 | the payload (sections 2 to 5) |
| `version` | int | Team 2 | 1, 2, 3 ... one new row per new version. **The column is the truth:** the compliance rows of UC-01 and UC-02 have versions 1 and 2 |
| `parent_version_id` | varchar, null | Team 2 | id of the version this one replaces; null for version 1 (set on the two version 2 compliance rows) |
| `diff_from_parent` | jsonb, null | Team 2 | what changed against the parent; null for version 1 |
| `approval_status` | varchar | the sign-off | `pending`, `approved` or `rejected`; one sign-off for the whole use case |
| `approved_by`, `approved_at` | varchar, timestamptz | the sign-off | who and when |
| `rejected_by`, `rejected_at`, `rejection_reason` | | the sign-off | filled on a rejection |
| `confidence` | float 0 to 1 | Team 2 | mean of the items' own scores, capped at 0.95 (`mean_confidence`). The Compliance table holds 0.0 because its items carry no score (no model is called) |
| `needs_review` | bool | Team 2, then the sign-off | true until a named person has approved |
| `created_at`, `updated_at` | timestamptz | the database | |

Columns that exist in one table only, and that we fill:

| Table | Column | Meaning | Saved values (UC-01 / UC-02 / UC-03) |
|---|---|---|---|
| `threat_artefacts` | `total_threats` | number of threats in `content_json.threats` | 32 / 27 / 26 (sum 85) |
| `risk_artefacts` | `total_risks` | number of risks in `content_json.risks` | 32 / 27 / 26 (sum 85) |
| `risk_artefacts` | `high_risks` | risks whose effective risk is High (`count_high_risks`: the expert's adjusted risk if there is one, else the computed risk) | 27 / 24 / 19 (sum 70) |
| `compliance_artefacts` | none | no count column in Team 1's table | |

`approval_status`, `approved_by`, `approved_at` and `needs_review` are columns only. They are removed from the JSON on purpose (`ROW_COLUMNS` in `schemas.py`), because a copy inside the JSON would stay "pending" after the sign-off.

## 2. Keys shared by all three payloads (top level of `content_json`)

| Field | Type | Meaning / allowed values |
|---|---|---|
| `id` | string | same as the row id |
| `session_id` | string | |
| `usecase_id` | string | |
| `project_id` | string, null | for example `CSDL-100` |
| `run_id` | string | the run that made this version, for example `CSDL-100-UC-01-C3B167` |
| `confidence` | float 0 to 1 | as in the row |
| `ai_rationale` | string | one sentence summary written by the engine (counts, how many were rejected or retired) |
| `open_questions` | list of `{field, question, srs_ref, asked_at, answer}` | always `[]` in the saved run |
| `version` | int | **not reliable after version 1:** it stays 1 in the JSON of the version 2 compliance rows. Read the row column |
| `parent_version_id` | string, null | stays null in the JSON of the version 2 compliance rows. Read the row column |
| `created_at` | datetime | |
| `provenance` | object | section 6 |

Upstream version keys (which approved version of the earlier artefact this one was built on): Threat `asset_version`; Risk `threat_version`; Compliance `risk_version`. All are 1 in the saved run.

## 3. Threat payload (`threat_artefacts.content_json`)

Extra top-level keys: `asset_version` (int, null), `validator_retries` (int, null; null in the saved run, meaning the run did not report it), `validation_status` (string: `passed` or `escalated_after_retries`; `passed` in the saved run), `coverage_gaps` (list of `{asset_id, property, wanted_stride, ...}` or null: required asset and property pairs for which no retrieved pattern had a matching STRIDE hint, so no threat was generated; null means "not measured"), and `threats` (list).

Runs made after 18 Dec 2026 also carry `uncovered_assets` (list; absent in the saved run): the assets that got no threat at all, each with `asset_id`, `name`, `missing_properties` and `reason`. A reader must treat the key as optional.

One item of `threats` (29 keys, all present in all 85):

| Field | Type | Meaning / allowed values |
|---|---|---|
| `id` | string | `T1`, `T2` ... number inside the use case. Never renumbered or reused (`carry_numbers`). **Not unique across use cases** (each use case has its own `T12`); the pair (`usecase_id`, `id`) is |
| `team2_tid` | string | the engine's own id, for example `THR-PATH-433C3A0B-001`; unique, and the key the Risk and Compliance items use as `tid` |
| `scenario` | string | the attack text, one phrase |
| `attack_vector` | string | the exposure, for example `internal API` (the export's name; in the engine it is `evidence_chain.exposure`) |
| `asset_ids` | list of string | one asset id in practice |
| `stride` | list of letter | `S T R I D E`; one letter in practice (saved: S 34, T 45, I 4, D 2) |
| `stride_category` | string | the same in words: `Spoofing`, `Tampering`, `Repudiation`, `InformationDisclosure`, `DenialOfService`, `ElevationOfPrivilege` |
| `references` | list of `{source, reference_id}` | `source` is `ATT&CK`, `CAPEC`, `CWE`, `STRIDE` or `OTHER` |
| `kb_reference` | string | the catalogue id the threat rests on, for example `ATT&CK-T1021.007` |
| `matched_pattern` | string, null | the matched pattern (same as `kb_reference` in the saved run) |
| `citation` | string, null | id and title of the pattern |
| `applicability_reason` | string, null | why the pattern applies to this asset; model written text |
| `confidence` | float, null | evidence match strength 0 to 1 |
| `validation_status` | string, null | per item: `passed`, `escalated_after_retries`, or `expert_added` (a threat an expert added by hand) |
| `engine_status` | string, null | the engine's life cycle: `pending_test`, `pending_human`, `approved`, `rejected` |
| `item_status` | string | the decision on this item: `pending`, `approved`, `rejected`, `edited` (saved: all `approved`) |
| `approved_by`, `approved_at` | string, datetime; null | who approved this item and when |
| `decided_by`, `decided_at`, `decision_reason` | string, datetime, string; null | used for a rejection or an edit; null in all 85 saved items |
| `title`, `property` | string; absent on the agent's own threats | only on a threat a reviewer added: its short title and the required asset property it addresses |
| `source`, `added_by`, `added_at` | string, string, datetime; absent on the agent's own threats | only on a reviewer-added threat: `source` is "expert (added by reviewer)", `added_by` the name typed on the screen, `added_at` the time |
| `identity_checked`, `scripted` | boolean; absent on the agent's own threats | only on a reviewer-added threat: `identity_checked` is false while login is off (the name is unverified); `scripted` is true if a script added it |
| `asset_version`, `asset_fingerprint`, `context_fingerprint` | string, null | what the threat was generated from; a change means the threat is stale |
| `kb_snapshot_version` | string, null | knowledge base version, `kb-2300-31033c66edc7` in the saved run |
| `run_id`, `project_id`, `use_case_id` | string, null | |
| `created_at` | datetime, null | |

## 4. Risk payload (`risk_artefacts.content_json`)

Extra top-level keys: `threat_version` (int), `ratings_version` (string, `v3`), `data_gaps` (list of strings: rated items for which the records hold no data, `["elapsed_time","expertise","knowledge"]` in the saved run), `data_gaps_note` (string, null), `risks` (list).

One item of `risks` (47 keys, all present in all 85). Links: `tid` equals the threat's `team2_tid`; `threat_id` equals the threat's `id` (`T1`).

| Field | Type | Meaning / allowed values |
|---|---|---|
| `risk_id`, `tid`, `threat_id`, `asset_id` | string | `RISK-<tid>`; the threat's engine id; the threat's number; the asset |
| `project_id`, `use_case_id`, `run_id` | string, null | |
| `impact` | object `{safety, financial, operational, privacy}` | each `Negligible`, `Moderate`, `Major`, `Severe` or null (null means the axis does not apply) |
| `overall_impact` | string | highest axis: `Negligible`, `Moderate`, `Major`, `Severe` |
| `feasibility_factors` | object, null | `elapsed_time`, `expertise`, `knowledge`, `window`, `equipment`; keys of the points table in `ratings_v3.json` |
| `feasibility_points` | int, null | sum of the points of the five factors |
| `attack_feasibility` | string | `Low`, `Medium`, `High` |
| `risk` | string | computed risk: `Low`, `Medium`, `High` |
| `adjusted_risk`, `adjustment_reason` | string, null | an expert's override of the computed risk; the reason is required with it |
| `effective_risk` | string | `adjusted_risk` if set, otherwise `risk`. Everything downstream uses this one |
| `rank_in_asset` | int, null | 1 is the highest risk on that asset |
| `justification` | string | the written reason of the computed numbers |
| `treatment` | string, null | `Reduce`, `Share`, `Retain`, `Avoid` |
| `treatment_rationale` | string, null | |
| `residual_risk` | string, null | `Low`, `Medium`, `High`; computed from the control effect, never taken on trust |
| `residual_basis` | string, null | the rule and the assumption used (for scripted runs `RR-3` with assumption `AUTO-R1`) |
| `residual_detail` | object, null | the control, the rule id, what changed and what the tables computed |
| `suggested_treatment`, `suggested_treatment_rule`, `suggested_treatment_reason` | string, null | the rule based suggestion (`TR-1`, `TR-2`, `TR-4`) |
| `treatment_hints` | list of string | |
| `ai_suggested` | bool | true unless the expert supplied the ratings |
| `suggestion_source` | string, null | `rule`, `rule+llm`, `llm`, `expert` (saved: `rule` 81, `rule+llm` 4) |
| `suggestion_basis` | string, null | the rule ids and reasons behind the baseline |
| `baseline_impact`, `baseline_factors`, `baseline_rule_ids` | object, object, list | the rule baseline before any model adjustment |
| `rating_adjustments` | list of `{item, from_value, to_value, reason, accepted, rejected_because, span, span_field, note_only}` | every change the model proposed and what the checks decided |
| `model_view_note` | string, null | what the model thought about items without evidence; a note, never a rating |
| `data_gaps` | list of string | items the record has no field for |
| `rating_settings` | object, null | `{model, temperature, seed, prompt_version}` of the rating call |
| `evidence_confidence` | float, null | evidence strength of the threat this rests on |
| `status` | string | `pending_human`, `approved`, `rejected`, `stale` (saved: all `approved`) |
| `needs_review` | bool | true unless `status` is `approved` (computed; not a stored input) |
| `approved_by` | string, null | who approved this item |
| `decided_at` | datetime, null | when |
| `rejections_before_approval` | int | how many times this item was rejected first |
| `threat_fingerprint` | string, null | what the risk depends on; a change means stale |
| `ratings_version` | string | `v3` |
| `kb_snapshot_version` | string, null | copied from the threat |
| `created_at` | datetime | |

## 5. Compliance payload (`compliance_artefacts.content_json`)

Extra top-level keys: `risk_version` (int), `rules_version` (string, `v3`), `standards_snapshot_version` (string, null; `standards-5097-dc4730d6c277`), `mappings` (list).

One item of `mappings` (39 keys, all present in all 85):

| Field | Type | Meaning / allowed values |
|---|---|---|
| `compliance_id` | string | `CMP-<tid>` |
| `tid`, `threat_id`, `risk_id`, `asset_id` | string | links as in section 4 |
| `project_id`, `use_case_id`, `run_id` | string, null | |
| `effective_risk` | string | `Low`, `Medium`, `High`, taken from the risk |
| `suggested_attacker_class` | string | the rule's class: one of `Basic`, `Enhanced-Basic`, `Moderate`, `High` (the list is in `rules_v3.json`) |
| `attacker_class` | string | the confirmed class (same as suggested unless `overridden`) |
| `required_resistance`, `jil_attack_potential`, `assurance_component`, `sesip_level`, `cc_eal` | string | the table row of the class, for example `Resistant to Moderate attackers`, `High`, `AVA_VAN.4`, `SESIP 4`, `EAL4+` |
| `rule_id` | string | the rule that gave the class: `CR-1` to `CR-5`, or two joined with `+` (saved: `CR-1` 70, `CR-2+CR-4` 15) |
| `asset_criticality` | string | `High`, `Medium`, `Low`, `Unknown`; counted from confidentiality, integrity and availability only (rules v3) |
| `authenticity_required` | bool, null | whether the asset requires authenticity; a separate flag that does not count in the criticality. Null means not known |
| `standards_quote` | object, null | `{doc, locator, sentence}`: a verbatim passage of the standard (saved: `CEM:2022 R1`, `p. 464.1`) |
| `citations` | list of `{standard, doc, locator, supports}` | where the rule base takes its table from |
| `rationale_source` | string | `rule` in the saved run (no model text) |
| `justification` | string | the deterministic sentence from the rule |
| `overridden`, `override_reason`, `notes` | bool, string, string | an expert's different class needs a reason |
| `ai_rationale`, `ai_evidence`, `ai_confidence`, `ai_model`, `ai_prompt_version` | | model explanation fields; empty or null in the saved run because no model is called |
| `status` | string | `pending_human`, `confirmed`, `rejected`, `stale` (saved: all `confirmed`) |
| `confirmed_by`, `confirmed_at` | string, datetime; null | who confirmed this item |
| `needs_review` | bool | true unless `status` is `confirmed` (computed) |
| `risk_fingerprint` | string | `<risk_id>|<effective risk>|<feasibility>|<treatment>`; a change means the mapping must be redone |
| `rules_version` | string | `v3` |
| `kb_snapshot_version` | string, null | copied from the threat |
| `created_at` | datetime | |

Compliance items exist only for approved risks whose treatment is `Reduce`. Without one, the risk gets no record.

## 6. `provenance` (13 keys, same in all three payloads)

| Field | Type | Meaning |
|---|---|---|
| `source` | string | `TRC engine (threat, risk and compliance agents)` (saved runs made before 18 Dec 2026 hold `Team 2 (TRC engine)`) |
| `agent` | string | `threat_agent`, `risk_agent`, `compliance_agent` |
| `prompt_template_version` | string | `v1.0.0` (Threat), `risk-suggest-v3` (Risk), `deterministic-rationale-v1` (Compliance) |
| `llm_provider`, `llm_model` | string, null | `ollama`, `llama3.1:8b`; null for Compliance |
| `llm_calls` | int | model calls of the run (saved UC-01: 33 Threat, 32 Risk, 0 Compliance) |
| `llm_seconds` | float, null | |
| `llm_temperature`, `llm_seed` | float, int; null | Threat 0.1 and Risk 0.0, both seed 20260101 |
| `prompts` | list of `{sha256, ...}` | SHA-256 digests of the redacted prompts; the text is never stored |
| `kb_snapshot_version` | string, null | |
| `upstream_versions` | object | for example `{"asset":1,"threat":1}` |
| `generated_at` | datetime | |

## 7. Audit meta keys (code and saved rows)

Defined in `agents/team2_contract/base.py` lines 106 to 121 and `store.py` line 135. Keys: `agent`, `prompt_template_version`, `llm_calls` (always); and, when the agent made model calls, `llm_attempts` (every try including retries), `redactions` (integer: items the engines removed), `personal_data_left_in_prompt` (integer). Compliance makes no call, so it carries the first three only.

In the saved run these three newer keys are **not** present: the saved `agent_output` entries carry `agent`, `usecase_id`, `items`, `version`, `llm_calls`, `llm_seconds`, `confidence` in `detail_json`, and the provenance blocks have `llm_calls` and `llm_seconds` only. A reader must treat `llm_attempts`, `redactions` and `personal_data_left_in_prompt` as optional. Human decisions in the audit log (`human_approval`, `human_rejection`) carry `level`, `action`, `reason`, `item_id`, `scripted`, `team2_tid`, `decided_at`, `usecase_id`, `team2_entry_hash`; the sign-off entry per use case carries `items`, `version`, `identity_checked`.

Optional keys, absent unless a switch is on: `prompt_texts` and `retrieved_kb` in `agent_output` entries. They appear only when the environment variable `TRC_AUDIT_STORE_PROMPT_TEXT` is set (default off) and hold the redacted prompt text of each model call (`purpose`, `sha256`, `system`, `user`) and the knowledge-base passages the Threat Agent retrieved (`asset_id`, `pattern_id`, `source`, `title`, `retrieval_score`, `stride_hint`, `used_in_a_prompt`, `description` for the patterns used). The saved run and every run made with the switch off do not have them; a reader must treat them as optional.

## 8. Check against the saved rows

Compared key by key: 3 rows and 85 items per table in `trc_session_6c_clean`; the same result on `trc_session_v2` (compliance: 5 rows, 144 items: no key in the rows but not in the schema, none in the schema but not in the rows).

| Level | In rows but not in schema | In schema but not in rows |
|---|---|---|
| Top level of the three payloads | none | none |
| Threat items (29 keys) | none | none |
| Risk items (47 keys) | none | none |
| Compliance items (39 keys) | none | none |
| `provenance` (13 keys) | none | none |
| Row columns | none | none |

Every schema field is present in every saved item (even when its value is null), so a reader can rely on the key being there.

Notes from the check (these are not field-list differences):

1. **`approved_by` differs in form between levels.** Threat items hold the name followed by `(command line, unverified)`, for example `Chetan (command line, unverified)`. Risk and Compliance items, and the row columns, hold the plain name `Chetan`. Do not compare these as strings; strip the bracket text first.
2. **Compliance `confidence` of 0.0 in the row** means that no model confidence exists, because the Compliance Agent calls no model and its items carry no score. It does not mean "zero confidence" in the result.
3. **Audit keys `llm_attempts`, `redactions` and `personal_data_left_in_prompt` are absent from the saved entries** (see section 7). They are optional for readers.
4. **`authenticity_required` and `asset_criticality` in compliance items: resolved in version 2.** In version 1 of the compliance rows, 12 of 85 items had a wrong value: `authenticity_required` was false in 10 items although the approved asset table of the item's own use case says authenticity is required (UC-01 T1, T2, T3, T4, T5; UC-02 T1, T2, T3, T4, T5), and `asset_criticality` was wrong in 6 items (UC-01 T30; UC-02 T2, T3, T4, T5, T26). Cause: the Compliance stage looked up each asset by asset id alone across all use cases (`scripts/compliance_demo.py`), so the asset of the use case read last was used. The lookup is now keyed by use case and asset id. `attacker_class` and `rule_id` did not change in any item, and the Threat and Risk rows were not affected. Version 2 of the UC-01 and UC-02 compliance rows holds the corrected values (version 1 stays in the database, with its audit entries); UC-03 has only version 1. **Take the latest approved version of each compliance row.** In `trc_session_v2`: `authenticity_required` is true on 83 of 85 items, and `asset_criticality` is High on 11 and Medium on 74.
5. **Threat `id` repeats across use cases** (see section 3).
6. **`validator_retries` is null** in all three Threat rows and `coverage_gaps` is a list.

## 9. Which names are stable, and which version field says the format changed

Stable (fixed names, Team 1's kit and Team 3 read them): all row columns; the shared top-level keys; for threats `id`, `scenario`, `asset_ids`, `stride`, `attack_vector`, `references`, `team2_tid`, `confidence`, `item_status`; for risks `risk_id`, `tid`, `threat_id`, `asset_id`, `impact`, `overall_impact`, `attack_feasibility`, `risk`, `effective_risk`, `treatment`, `residual_risk`, `status`; for compliance `compliance_id`, `tid`, `threat_id`, `risk_id`, `attacker_class`, `required_resistance`, `rule_id`, `status`. These follow the export in `scrp/team_export.py`.

May still grow (new keys are added, none removed): the rating detail of risks (`baseline_*`, `rating_adjustments`, `rating_settings`, `residual_detail`, `treatment_hints`), the compliance `ai_*` fields, `provenance`, and the audit meta keys. Read them if present and ignore unknown keys.

Version fields and what each one tells a reader:

| Field | Where | Changes when |
|---|---|---|
| `version` (and `parent_version_id`) | row and payload | the content of one artefact is replaced (new run or new decision). Not a format change |
| `ratings_version` (`v3`) | Risk payload and every risk item | the rating rules change: the points tables, the evidence table, the baseline rules. Numbers from two values are not comparable |
| `rules_version` (`v3`) | Compliance payload and every item | the compliance rule base changes (class table, CR rules, criticality counting). v3 moved authenticity out of the criticality count |
| `kb_snapshot_version` (`kb-2300-31033c66edc7`) | Threat, Risk, Compliance items and `provenance` | the attack pattern table changes (count or any row's metadata) |
| `standards_snapshot_version` (`standards-5097-dc4730d6c277`) | Compliance payload | the standards passages change (count or text) |
| `prompt_template_version` | `provenance` | the prompt text changes |

This reference describes **format 1**: the shape of `content_json` that carries `ratings_version` `v3`, `rules_version` `v3`, `kb_snapshot_version` `kb-2300-31033c66edc7` and `standards_snapshot_version` `standards-5097-dc4730d6c277`. A reader can recognise this format by those four fields. When one of them changes, check this reference again.

None of these is a general "schema version" for the JSON shape. The payload has no field that names the format itself. A change in the shape of `content_json` is visible only as a changed key list, so a reader that must detect a format change today has to compare the key set (for example with `compare_fields.py`) or read `ratings_version` and `rules_version`, which have changed together with the item fields in each earlier step. If Team 1 or Team 3 needs an explicit format number, it is a field to add; it does not exist yet.

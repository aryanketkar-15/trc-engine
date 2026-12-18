# Update note: Team 2 agents for the integrated pipeline

For Team 1 and Team 3 (internal note: team names are used here on purpose).

## What changed (Team 2's agents, all under `trc_agents/`)
- **Threat Agent:** `ThreatAgent.run` now picks one threat per required asset property and writes the coverage gaps (`coverage=False` keeps the old selection). The per-asset cap of 2 no longer applies, so the count falls from 110 to 85.
- **Compliance Agent:** `quote_standard` (default on) puts the standard's passage on every record; `explain_with_model` is a deprecated alias that no longer switches it off.
- **Audit:** the personal-data counter ignores decimals (retrieval scores were counted as phone numbers).
- **Panels:** `reassess_risk` re-rates one risk (baseline and audit entry kept); `rating_tables` and `rule_sentences` give the matrix and the rule sentences.
- **Wording:** no team names in anything a user sees (artefact `source`, export `_source`, errors).
- Pushed: our repo, branch `integration-fixes`; Team 1's repo, branch `team2/session-database` (commit `ebe8ba7`, only `trc_agents/` changed).

## Files (SHA-256, line ends normalised; as on `team2/session-database` at `ebe8ba7`)
| File | SHA-256 (first 16) |
|---|---|
| `trc_agents/agents/team2_contract/agents.py` | `f357ca24418d88af…` |
| `trc_agents/agents/team2_contract/base.py` | `d2c6a6d09a0bc324…` |
| `trc_agents/agents/team2_contract/schemas.py` | `729e7ba7f963a284…` |
| `trc_agents/agents/team2_contract/crud.py` | `a1518a1dd3cc975c…` |
| `trc_agents/agents/team2_contract/reassess.py` | `2f1df8b8f825773c…` |
| `trc_agents/agents/team2_contract/explain.py` | `8e21c427f82c8b76…` |
| `trc_agents/agents/threat_agent/coverage.py` | `2f5799bef4a9f987…` |
| `trc_agents/agents/threat_agent/project.py` | `5bd3ae7ce21a1c36…` |
| `trc_agents/agents/risk_agent/ratings_v2.json` | `85eaba497a0dc73a…` |
| `trc_agents/agents/risk_agent/ratings_v3.json` | `93329eeb8be3fb8a…` |
| `trc_agents/scrp/team_export.py` | `7618d1d76aec17a9…` |
| `trc_agents/docs/Team2_Session_Contract.md` | `2c819288e707ab88…` |
| `trc_agents/docs/team2_session_database/Field_Reference.md` | `ad46419f95401b83…` |
| `trc_agents/tests/session_contract/test_agents.py` | `c142d6edce1ece6f…` |
| `trc_agents/tests/session_contract/test_audit_meta.py` | `a2bf9ded81ccea03…` |
| `trc_agents/tests/session_contract/test_reassess.py` | `f0e04931af525214…` |
| `trc_agents/tests/session_contract/test_explain.py` | `8bacfc41dd3e98b0…` |
| `trc_agents/tests/session_contract/test_neutral_wording.py` | `d5e7e9ae6c3d2bcf…` |
| `trc_agents/tests/risk_agent/unit/test_team_export.py` | `2ff094d31f125173…` |

Full hashes: `EXPECTED_FILES_SHA256.txt`. `scripts/scrp_demo.py` is not included: that branch holds an older copy without the coverage mode, and the integrated run does not use it.

## Patches, in this order (`git apply --ignore-whitespace <file>` from the repository root, on a copy first; `--check` first)
| # | Patch | Owner | Fixes | Needed? |
|---|---|---|---|---|
| 1 | `T2-00_team2_agents_into_trc_agents` | Team 2 | the agent changes above, without the two rating-table files (reference text only, no values: take them from `team2/session-database`); skip the patch if `trc_agents/` is taken from that branch | yes |
| 2 | `T1-12_backend_reassess_rating_tables_and_neutral_wording` | Team 1 / Team 3 | matrix and rule API, reassess endpoint, neutral labels and messages | yes, for the panels |
| 3 | `T3-14_agents_and_loader_neutral_wording` | Team 3 | team names in reasons, fixes, report and loader errors | yes, for no team names |
| 4 | `T3-11_frontend_panels_neutral_wording_and_narrow_sidebar` | Team 3 | Why this threat, Why this rating, Risk matrix, Reassess, Required attacker class, Why this rule; neutral console text; narrow-window sidebar | yes |
| 5 | `T3-01_trace_requirement_links` | Team 3 | Trace table shows a raw address instead of the requirement links | cosmetic |
| 6 | `T3-02_compliance_quote_standard` | Team 3 | drops the old flag from the Compliance call | optional |
| 7 | `T3-03_consistency_approval_message` | Team 1 | "... nothing: the TARA is complete ... unlocked." | cosmetic |
| 8 | `T3-08_compliance_confidence_not_applicable` | Team 3 | "Model confidence 0%" on a step with no model | cosmetic |
| 9 | `T3-10_threat_agent_no_fixed_cap_apply_after_T3-02` | Team 3 | per-asset cap that the agent now ignores | optional |

Checked: all nine apply in this order to a fresh copy of Integrated-Pipeline (`d0267730`). The console was not run for this note.

## Expected result (measured earlier on the patched copy, one full run, not repeated for this note)
85 threats (32 / 27 / 26) on 53 of 55 assets, 87 coverage gaps, 85 risks, 85 compliance records with the standard's quotation, `personal_data_left_in_prompt` 0, audit chain intact, no team names on screen. Ratings and wording can differ a little between runs because a model is used.

## Later additions (all optional for readers, no change to the expected counts)
- **`uncovered_assets` (new optional key in the Threat payload):** assets that got no threat at all, each with `asset_id`, `name`, `missing_properties` and a `reason` (no retrieved pattern carries a STRIDE hint that matches a required property). It is a gap record for a person to decide on, not a finding that the asset is safe. In the demo session UC-03 lists AS-1 and AS-2. It is absent when `coverage=False`, and absent in saved runs.
- **Redactor:** a long retrieval score such as `0.7886752572260876` is no longer masked as a phone number (`common/pii_redaction.py`). A new run's prompts can therefore differ slightly from earlier runs, and the stored prompt digest is now the digest of the text the model actually received.
- **Optional switch `TRC_AUDIT_STORE_PROMPT_TEXT` (off by default):** set to `1`, `true`, `yes` or `on` to keep the redacted prompt text (`prompt_texts`) and the retrieved knowledge-base passages (`retrieved_kb`, Threat Agent) in the `agent_output` audit meta. Redacted like the prompt the model receives, never in the artefact payload, and nothing extra is stored while it is off. Details: `docs/Team2_Session_Contract.md` and `docs/team2_session_database/Field_Reference.md`.

## A reviewer can add a threat (add_threat_scenario)
- **New function `add_threat_scenario`** (`agents/team2_contract/add_threat.py`): a reviewer can add a threat scenario only while the Threat step is awaiting approval. The new threat starts as "to decide", gets the next `T<n>`, is marked "expert (added by reviewer)" with the reviewer's (unverified) name, closes the coverage gap for its asset and property, and writes one audit entry (`threat_added`). Optional new fields on a threat item: `title`, `property`, `source`, `added_by`, `added_at`, `identity_checked`, `scripted`.
- **Console patches** (in `patches/`): `T3-15_add_threat_scenario` (API, orchestrator and screen: button, form, "Added by reviewer" tag, reviewer's reason in the panel) and `T3-16_sidebar_nine_agents` (sidebar text). Each has a short note beside it. Both pass `git apply --check` on Integrated-Pipeline `d9fe2d4`.

## Open points
- **Reopening an approved Threat step** (to add a threat after approval) is not built; it needs Team 1. Today the step must be sent back first.
- **The Trace decision log does not list `threat_added` yet** (optional for Team 3).
- **The session title in the dump** ("CSDL-100 demo - Team 1 + Team 2") is data in Team 1's dump; the database was not changed.
- **Reject and send back on an approved step returns 409** (patch idea T3-04): needs a decision and a fix by Team 1.
- **A killed server leaves a step stuck** (T1-05): Team 1.
- **Redactor:** it masks a long retrieval score as a phone number, while the model still sees the real scores; the stored prompt digest is the hash of the redacted text. Not fixed.
- **Demo approvals are test decisions**, recorded as "Integration test run (not an expert review) (unverified)"; they are not an expert review.

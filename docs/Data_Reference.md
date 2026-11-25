# Data reference: what the agents produce

Every record below is a Pydantic model; the JSON Schemas are in `docs/schemas/` (generated from the models). Real examples are in
`docs/handover_samples/`. Only **approved** records are in the shared state (SCRS) and in the export.

## 1. The chain and its keys

```
UC-n  ->  AS-n (+ asset_version)  ->  THR-...  ->  RISK-THR-...  ->  CMP-THR-...  ->  SR-n (Team 3)
use case   asset (Team 1)            threat        risk              resistance        requirement
```

| Key | On | Use it to |
|---|---|---|
| `project_id` + `use_case_id` | every threat, risk and resistance record | link to Team 1's use case. A product has several use cases: always use the pair |
| `asset_id` + `asset_version` | every threat | link to the exact asset row; a later asset version may make the threat stale |
| `tid` | threat, risk and resistance record | the key your requirements point to. Risk and resistance records have the same `tid` as their threat |
| `asset_fingerprint`, `context_fingerprint` | every threat | detect that the asset, or the use case or system model, changed after approval |
| `threat_fingerprint`, `risk_fingerprint` | risk, resistance record | detect that the record behind it changed |
| `kb_reference`, `kb_snapshot_version` | every threat | the catalogue entry used, and which knowledge-base build |
| `run_id` | threat, audit entry | group everything one run produced |

A requirement can cover several threats and a threat can lead to several requirements: use a link table `(requirement_id, tid)`.
`GET /api/v1/scrs/trace` returns the backward and forward links of every approved threat, and the gaps.

## 2. ThreatScenario (SCRS key `threat_scenarios[tid]`)

| Field | Meaning |
|---|---|
| `tid` | `THR-PATH-<8 hex>-<seq>` for generated scenarios, `THR-EXP-<8 hex>` for an expert's own |
| `asset_id` | `AS-n` of the attacked asset (Team 1's `SecurityAsset.id`) |
| `stride_category` | `Spoofing`, `Tampering`, `Repudiation`, `InformationDisclosure`, `DenialOfService`, `ElevationOfPrivilege` |
| `attack_vector` | the attack, in words, about that asset |
| `kb_reference` | the catalogue entry it rests on: `CAPEC-<n>`, `ATT&CK-T<nnnn>[.<nnn>]`, `CWE-<n>` or `STRIDE-<X>-001`. Checked in code against what was retrieved |
| `evidence_chain` | `exposure` (what of the asset is exposed), `matched_pattern` (= `kb_reference`), `applicability_reason` (why it applies, at least 20 characters), `citation` (formal citation text) |
| `confidence_score` | 0 to 1: the average similarity between the asset description and the pattern(s). Evidence-match strength, not a probability. An expert's own scenario is 1.0 |
| `status` | `pending_test`, `pending_human`, `approved`, `rejected`. Only `approved` is used downstream |
| `validation_status` | `passed`, `escalated_after_retries` (a person approved after three failed automatic attempts) or `expert_added` |
| `run_id`, `project_id`, `use_case_id`, `asset_version`, `asset_fingerprint`, `context_fingerprint`, `kb_snapshot_version` | traceability (section 1) |
| `created_at` | UTC time |

Lifecycle: `pending_test` -> (automatic checks pass) -> `pending_human` -> (a person approves) -> `approved`. A person's rejection
moves it to the revision history. A scenario replaced after a rejection may get a new `tid`; the audit entry `revise` links the old
(`previous_tid`) to the new.

## 3. RiskAssessment (SCRS key `risk_assessments[tid]`)

| Field | Meaning |
|---|---|
| `risk_id` | `RISK-<tid>` |
| `tid`, `project_id`, `use_case_id`, `asset_id` | links |
| `impact` | `safety`, `financial`, `operational`, `privacy`: Negligible / Moderate / Major / Severe, or null when the axis does not apply |
| `overall_impact` | the highest of the four axes (rule) |
| `feasibility_factors`, `feasibility_points` | the five ISO/SAE 21434 factors and their CEM points (null if the expert gave the feasibility directly) |
| `attack_feasibility` | Low / Medium / High |
| `risk` | Low / Medium / High from the risk matrix (computed) |
| `justification` | the reasons for the score in plain words |
| `adjusted_risk`, `adjustment_reason` | the expert's override of the computed risk, with a mandatory reason |
| `effective_risk` | **use this one**: the adjusted risk if present, else `risk` |
| `rank_in_asset` | 1 = highest risk of that asset |
| `treatment`, `treatment_rationale` | Reduce / Share / Retain / Avoid, and why |
| `residual_risk`, `residual_basis` | the risk that remains after the treatment, and how it was decided |
| `ai_suggested`, `suggestion_basis` | whether the ratings were a model or rule suggestion, or the expert's own, and the basis |
| `evidence_confidence` | the `confidence_score` of the threat the risk rests on |
| `status`, `approved_by` | `approved` and the approver's name |
| `rejections_before_approval` | how often the expert rejected the suggestion first |
| `needs_review` | computed: true until a named person has approved the record (false for every record in the shared state) |
| `threat_fingerprint`, `ratings_version`, `run_id`, `created_at` | staleness check and traceability |

What Team 3 does with `treatment`:

| `treatment` | Requirements |
|---|---|
| Reduce | derive a security requirement (key `tid`, also `risk_id`); the resistance record says how strong |
| Share | none by default; record the party it moves to |
| Retain | none; list it under residual risk with `residual_risk` and `treatment_rationale` |
| Avoid | the feature or asset changes upstream; the threat becomes inactive when Team 1 updates the input |

## 4. ComplianceRecord (SCRS key `compliance_records[tid]`)

Created for threats treated with Reduce (`--all` or `include_all=true` maps the others too).

| Field | Meaning |
|---|---|
| `compliance_id` | `CMP-<tid>` |
| `tid`, `risk_id`, `asset_id`, `use_case_id`, `project_id` | links |
| `effective_risk` | the risk the mapping is based on |
| `suggested_attacker_class`, `attacker_class` | the class by rule, and the class the expert confirmed (Basic, Enhanced-Basic, Moderate, High) |
| `required_resistance` | for example "Resistant to Moderate attackers" |
| `jil_attack_potential`, `assurance_component`, `sesip_level`, `cc_eal` | from the rule base (`docs/Compliance_Agent.md`) |
| `rule_id` | `CR-1` to `CR-5`, joined with `+` when several apply, or `EXPERT-OVERRIDE` |
| `asset_criticality` | High / Medium / Low / Unknown, from the asset's required properties |
| `citations` | the standards the table comes from: `standard`, `doc`, `locator`, `supports` |
| `ai_rationale`, `ai_evidence`, `ai_confidence`, `ai_model`, `ai_prompt_version` | the model's checked rationale, the passages it cited, and the audit of the call; null if none was kept |
| `overridden`, `override_reason`, `notes` | the expert changed the class (a reason is mandatory) |
| `justification` | plain-language explanation by rule |
| `status`, `confirmed_by` | `confirmed` and the expert's name |
| `needs_review` | computed: true until a named expert has confirmed the record |
| `risk_fingerprint`, `rules_version`, `run_id`, `created_at` | staleness and traceability |

## 5. The shared state file (SCRS)

```jsonc
{
  "state_version": 15,               // goes up on every save; detects two writers
  "threat_scenarios": { "THR-...": { /* ThreatScenario */ } },       // approved only
  "risk_assessments": { "THR-...": { /* RiskAssessment */ } },
  "compliance_records": { "THR-...": { /* ComplianceRecord */ } },
  "audit_log": [ /* one entry per action, oldest first */ ],
  "revision_history": { "<run_id>": [ /* everything not kept as is */ ] }
}
```

Nothing is deleted: rejected, pruned, retired and replaced scenarios stay in `revision_history` with the reason and the time.

### Audit log entry

| Field | Meaning |
|---|---|
| `run_id`, `tid`, `timestamp` | which run, which threat, when (UTC) |
| `action` | see below |
| `reason` | the person's reason, required for reject, prune and adjust |
| `previous_tid` | the replaced threat, for `revise` |
| `actor` | the logged-in user, or a typed name marked `(unverified)` |
| `content_hash` | digest of the approved record, to detect later edits |
| `prev_hash`, `entry_hash` | the hash chain: each entry holds the previous entry's hash, so a change, removal or reordering breaks every later hash. With `AUDIT_HMAC_KEY` the hashes are keyed |

`python scripts/verify_audit.py --scrs <file>` or `GET /api/v1/scrs/audit/verify` checks the chain and that approved records still
match what was approved.

| `action` | Meaning |
|---|---|
| `write`, `approve` | an approved scenario was stored, and who approved it |
| `reject` | a person rejected scenario(s) of a run, with a reason |
| `revise` | a scenario replaced an earlier one |
| `prune` | a person discarded a scenario, with a reason |
| `add` | an expert added their own scenario |
| `stale` | an approved scenario was retired because its asset, use case or system model changed |
| `risk_reject`, `risk_edit`, `risk_adjust`, `risk_approve`, `risk_stale` | Risk Agent decisions |
| `compliance_confirm`, `compliance_override`, `compliance_reject`, `compliance_stale` | Compliance Agent decisions |

## 6. Rules for reading the data

1. **Use only approved records.** The shared state holds only approved ones; other sources (the API before approval, files) may hold drafts.
2. **Never treat missing as zero.** A missing risk, requirement or asset fact is "unknown".
3. **Carry the quality flag.** `escalated_after_retries` is "approved with an automatic-check warning"; `expert_added` is "expert-authored".
4. **Reference our records by `tid`; do not overwrite them.** To change one, reject or revise it on our side so the history stays intact.
5. **Re-check when a version changes.** A new `asset_version`, `kb_snapshot_version` or `rules_version` means earlier results may need review.
6. **`confidence_score` is not a likelihood.** It is how well the evidence matches.

## 7. Where to read it

| Method | Detail |
|---|---|
| Files | the export folder per use case (`docs/Team1_Integration.md`, Part 2), or the shared state file |
| API | `/api/v1/threat-agent/...`, `/api/v1/risk-agent/...`, `/api/v1/compliance-agent/...`, `/api/v1/scrs/{export,trace,audit/log,audit/verify}`; header `X-API-Key` for changes |
| Reports | the TARA report (Markdown, CSV, JSON): `python scripts/tara_report.py` |

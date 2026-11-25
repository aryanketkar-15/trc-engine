# Team 2 to Team 3: what you receive and how to use it

From Team 2 (threat, risk and compliance agents). For Team 3 (requirements, trace and audit, consistency).

## 1. What Team 2 delivers

Three agents. The AI proposes, a named person approves, and only approved results move on.

| Agent | Input | Output |
|---|---|---|
| Threat Agent | Team 1's approved asset table, per use case | Approved threats: STRIDE class, attack, cited catalogue pattern, evidence, confidence |
| Risk Agent | Approved threats | Impact, attack feasibility, risk, rank per asset, treatment (Reduce, Share, Retain, Avoid), residual risk |
| Compliance Agent | Risks treated with "Reduce" | Required attack resistance: JIL attack potential, assurance component, SESIP level, Common Criteria EAL, with the rule that produced it and the standard it comes from |

Every record carries the approver's name and the time, and every decision is in a tamper-evident audit log. The agent guides are
`docs/Threat_Agent.md`, `docs/Risk_Agent.md` and `docs/Compliance_Agent.md`.

## 2. Where it is

The code is the folder `trc_agents/` of this repository (branch `team2/threat-risk-compliance`). It does not import Team 1's code and
does not touch their tables. Setup: `docs/Setup.md`.

## 3. How you get the data

One folder per use case, in Team 1's and your field names.

```bash
python scripts/export_team1.py --use-case UC-01 --session-id <Team 1 session id> --import-report projects/imported/import_report.json
```

Or over HTTP: `GET /api/v1/scrs/export?use_case_id=UC-01`. The links between threats, risks and resistance records are at
`GET /api/v1/scrs/trace` (and `/trace/{tid}`).

| File | Content |
|---|---|
| `threats.json` | `id` (`T1`...), `scenario`, `asset_ids`, `stride`, `attack_vector`, `references[{source, reference_id}]` |
| `risks.json` | `threat_id`, `impact`, `overall_impact`, `attack_feasibility`, `risk_level`, `treatment`, `treatment_source` |
| `compliance.json` | `threat_id`, `required_resistance`, `jil_attack_potential`, `sesip_level`, `cc_eal` |
| `versions.json` | version of each artefact (asset, use case, diagram, item definition, threat, risk, compliance) |
| `audit_trail.json` | `event_type`, `actor`, `artefact_type`, `detail`, `created_at` |
| `export_notes.json` | problems (gaps) and retired threat numbers |

Our own detail travels in extra fields (`team2_tid`, `confidence`, `justification`, `residual_risk`, `rank_in_asset`,
`assurance_component`, `approved_by`). A reader that does not know them can ignore them. Field by field: `docs/Data_Reference.md`.
The exchange with Team 1 is described in `docs/Team1_Integration.md`.

## 4. Rules you can rely on

* **Threat numbers never change.** `T1`, `T2`... follow the order of first approval. A retired threat keeps its number and is listed in `export_notes.json`, so links you made stay valid.
* **Versions rise only when the artefact really changed.** Compare them with the versions you used to find stale results.
* **Only approved results are exported.** Anything unapproved or stale is left out and listed in the notes.
* **Gaps are stated.** A threat with no risk yet, or a "Reduce" decision with no resistance level, is listed under `problems`.
* **A threat without a requirement is visible.** Every "Reduce" threat needs a security requirement from you; the trace endpoint shows which have none.
* **Field names will not change without notice.**

## 5. Checked against Team 1's kit

Team 1's `handover/team3_starter/contract/check_contract.py` was run with our exported files in place of its fixtures, for each of
the three smart-door-lock use cases of a live Team 1 session. It reports CONTRACT PASSED for all three, and its stub agents derived
one requirement per "Reduce" threat. The kit has no option to point at other files: copy the kit, put our files in
`fixtures/csdl100/` under the same names (our `audit_trail.json` as `audit_trail_sample.json`), and run it from the copy. The output
of those three runs is in `docs/handover_samples/team1_contract_check/`.

The kit's agents are stubs, so this checks the shape of the data. Your own agents decide what a requirement says.

## 6. Sample data

`docs/handover_samples/` holds the output of one complete run on the smart door lock (use cases UC-01, UC-02, UC-03): the shared
state, the export in the field names above and the TARA reports. The decisions in it were scripted
(an approver name was supplied by the run), so it is demo data. Use it to build against; do not treat it as reviewed results.
`docs/handover_samples/README.md` explains each file.

The TARA report has an "Asset coverage" table that lists, for each asset of the use case, how many threats were approved and why an
asset has none: `python scripts/tara_report.py --use-case UC-01 --input <project file>`.

## 7. Running it yourself

```bash
docker compose up -d
python scripts/scrp_demo.py --input projects/smart_door_lock_multi_use_case.json --use-case all --mode live
python scripts/risk_demo.py --input projects/smart_door_lock_multi_use_case.json
python scripts/compliance_demo.py --input projects/smart_door_lock_multi_use_case.json
python scripts/tara_report.py --use-case UC-01
```

The risk and compliance scripts ask for an approver's name and for each decision. `--auto --approver "Name"` runs them without
questions for a rehearsal. Do not use `--auto` or `--fresh` between use cases: both overwrite or delete the demo state. Users,
roles and the audit check: `docs/Operations_Guide.md`.

## 8. Rule versions

* Rating tables: `ratings_version` `v1` (`agents/risk_agent/ratings.json`).
* Compliance rules: `rules_version` `v2` (`agents/compliance_agent/rules.json`). The SESIP column was checked against the GlobalPlatform
  SESIP Methodology v1.2 (Table B-2) and the other columns against the Common Criteria text. Every record carries the version it was
  made with. Records made with `v1` have SESIP levels one lower: re-run the compliance step to refresh them.

## 9. Agreed with Team 1, and still to do

* **Storage on their side.** Team 1 writes the functions and pipeline steps that store our files in their database. The format is
  Part 2 of `docs/Team1_Integration.md`.
* **Approvals.** An approval made in our tool is carried in each exported record (`approved_by`, the time) and in `audit_trail.json`.
  Team 1's orchestrator does not record Team 2 steps yet; until it does, our shared state is the record.
* **Their next hand-off.** After Team 1's duplicate-flow fix is merged, we re-run the import and the contract check.

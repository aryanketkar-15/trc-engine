# T3-15: a reviewer can add a threat scenario (Threats screen)

Owner: Team 3 (console and API), with Team 1 (orchestrator file). The agent-side file is Team 2's.
Written against Integrated-Pipeline commit d9fe2d4. Not pushed anywhere; check it on a copy first.

## What it adds
- A button "Add threat scenario" above the Threats table. It works only while the Threat step is
  awaiting approval. In every other state it is greyed out and the screen says: "A threat can be added only
  while the Threat step is awaiting approval. To add a threat now, send the step back for review first."
- A form: asset (only this use case's assets), required property (only the ones that asset requires),
  STRIDE category, title, description or attack path, and the reason.
- The new threat gets the next number (T<n>, no existing number changes), starts as "to decide", is tagged
  "Added by reviewer", and its panel shows "Why the reviewer added this threat" with the reviewer's reason,
  name and "(unverified)". Source is "expert (added by reviewer)".
- It closes the coverage gap for that asset and property, and removes the asset from the list of assets
  with no threat. Every other threat stays as it was.
- One audit entry "threat_added" (who, what, why, which gap it closed); the audit chain still verifies.

## Files
- app/api/pipeline.py: new POST /sessions/{id}/steps/threat/scenarios (needs the approver role, like the decisions).
- app/orchestrator/downstream.py: add_threat_scenario(), and the audit event name for the new action.
- trc_agents/agents/team2_contract/add_threat.py (new) and schemas.py (optional fields): Team 2's rules and checks.
- frontend/js/artefacts.js, views/step.js, views/timeline.js, css/screens/pipeline.css: button, form, row tag, panel, audit text.

## Apply
From the repository root, on a copy or a new branch:
    git apply --check --ignore-whitespace T3-15_add_threat_scenario.patch
    git apply --ignore-whitespace T3-15_add_threat_scenario.patch
Restart the console and reload the page (Ctrl+F5).

## Test
1. Run the Threat agent for a use case and leave it awaiting approval. Open Threats: the button is active.
2. Add a threat for an asset. The row appears at the end with the tag; click it to see the reason.
3. Approve the step, reload: the button is greyed out with the message.
4. Audit log: one "Threat added" entry; "Verify now" still says intact.
5. Unit tests (Team 2 side): tests/session_contract/test_add_threat.py (24 tests).

## Open decisions (not decided here)
- An added threat starts as "to decide" (the reviewer who wrote it decides it too). Alternative: approved at once.
- Duplicate means: same asset, same STRIDE category, and the same description or title as a threat that is not rejected.
- Adding to an already approved Threat step needs the step sent back first (as the message says); whether it can be reopened directly is open.
- The trace/audit agent's decision log does not list "threat_added" yet (it lists approvals, rejections and re-ratings).

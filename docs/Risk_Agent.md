# Risk Agent

For every **approved** threat of the Threat Agent: rate the **impact**, rate how **feasible** the attack is, compute the **risk**, rank
the threats **per asset**, record the expert's **treatment** decision and the **residual risk**. A language model only suggests the
ratings; every number after that comes from fixed rules in a configuration file, and every step needs a named expert.

Where it sits: `Use case -> Asset -> Threat -> Risk -> Resistance -> Requirement`. The key between the agents is the threat id (`tid`).
The tables are in `agents/risk_agent/ratings.json` (`ratings_version` `v1`) and can be changed without code.

## Rules

**Impact.** Four axes (safety, financial, operational, privacy), each Negligible / Moderate / Major / Severe, or not applicable. The
overall impact is the highest axis. At least one axis must be rated.

**Attack feasibility.** The five ISO/SAE 21434 section 15.5 factors, scored with the Common Criteria CEM:2022 R1 Table B.2 points:
elapsed time 0 to 19 in ten steps, expertise 0/3/6/8, knowledge 0/3/7/11, window of opportunity 0/1/4/10, equipment 0/4/7/9. A total
of 0 to 13 is High feasibility, 14 to 19 Medium, 20 and above Low (a higher total means a harder attack). The expert can also give
the feasibility level directly.

**Risk matrix (overall impact by feasibility).**

| Impact \ Feasibility | Low | Medium | High |
|---|---|---|---|
| Negligible | Low | Low | Low |
| Moderate | Medium | Medium | Medium |
| Major | Medium | High | High |
| Severe | Medium | High | High |

**Ranking.** Per asset: High risk first, then impact, then feasibility, then `tid` (a stable order). The expert's adjusted risk, if
any, is used.

**Treatment and residual risk.**

| Decision | Meaning | Next |
|---|---|---|
| Reduce | add a control | goes to Team 3 as a security requirement; the expert states the residual risk and why it remains |
| Share | transfer (supplier, insurance) | recorded with the residual risk |
| Retain | accept | the residual risk equals the current risk; a written rationale and the approver are required |
| Avoid | remove the cause | the asset or the use case changes upstream |

## The suggestion

`agents/risk_agent/suggester.py` asks the model for the five feasibility values and the impact axes of one threat. The prompt carries
the scales, the thresholds, worked examples, the asset's interfaces and trust zone, and the severity and impact categories Team 1
approved for the asset's damage scenarios. The suggestion may not rate an axis above that approved severity.

Without a usable model answer the **rule-based default** is used and labelled as such in `suggestion_basis`. That happens when the
model is off or unreachable, when its answer is not JSON, when a feasibility value is not in the scale, and when it rates no impact
axis at all. The default takes the impact from the asset's approved severity and categories when Team 1 gave them; otherwise from
the attacked security property (the STRIDE class decides which axes are hit). The feasibility is a neutral starting value that the
expert reviews.

An expert can accept, edit or reject a suggestion with a reason. After three rejections the agent stops suggesting and the expert
enters the ratings.

## Human in the loop

| Step | The expert can | Recorded in the audit log |
|---|---|---|
| Ratings | accept, edit, reject with a reason, skip | `risk_reject`, `risk_edit` |
| Risk | accept, or adjust with a mandatory reason | `risk_adjust` |
| Treatment | choose, with the rationale and the residual risk | `risk_approve` (with the approver) |

Nothing reaches the shared state without a named approver. If an approved threat is retired or regenerated, its risk is flagged stale;
if a risk, its feasibility or its treatment changes, the resistance record is flagged stale (`docs/Compliance_Agent.md`).

## Output

A `RiskAssessment` per approved threat, kept in the shared state under `risk_assessments[tid]`: field by field in
`docs/Data_Reference.md`. `effective_risk` is the adjusted risk if there is one, otherwise the computed risk: use it.

* **TARA report** per asset (Markdown, CSV, JSON): `python scripts/tara_report.py --use-case UC-01` or
  `GET /api/v1/risk-agent/report?format=markdown|csv|json`. It lists the ranked threats with risk, treatment, residual risk and
  resistance, the threats that need requirements, the residual risks, the approved threats not yet scored, and an **Asset coverage**
  table: for each asset of the use case, how many threats were approved and, if none, why.
* **Command line:** `scripts/risk_demo.py`.
* **API** (`/api/v1/risk-agent/`): `ratings`, `suggest`, `score`, `approve`, `reject`, `assessments`, `report`, `staleness`,
  `retire-stale`. State-changing calls need the `X-API-Key` header and an approver.
* **Diagrams:** `docs/diagrams/agent_architecture.svg`, `docs/diagrams/security_flow.svg`.

Without `TRC_USERS_FILE` the approver is a typed name and is marked unverified; see `docs/Operations_Guide.md`.

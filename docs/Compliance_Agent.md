# Compliance Agent: required attack resistance

The third agent in the chain `Threat Agent -> Risk Agent -> Compliance Agent`. For every threat treated with "Reduce" it derives
how strong an attacker the product has to resist, and the matching JIL attack potential, assurance component, SESIP level and Common
Criteria EAL. The levels come from a **rule base**, `agents/compliance_agent/rules.json` (`rules_version` `v2`). The model never decides
a value. Steps after this one (requirements, trace and audit, consistency) belong to Team 3.

| Need | How it is met |
|---|---|
| Input: risk and asset criticality | The approved risk, plus the criticality from the asset's required security properties |
| Output: required protection level | Per threat, per asset and for the product |
| Rule base for the standards mappings | `rules.json`; no model ever decides a value |
| Model only for reasoning | An optional written rationale, checked before it is kept |
| Citations on every record | Every record cites CEM Table B.3, JIL Table 14 and SESIP Table B-2; each rationale lists the text it used |
| Expert confirms | Confirm, override with a reason, or reject with a reason; all are audited with the person's name |
| Audit of AI use | Each record keeps the evidence, the match score, the model and the prompt version |
| Change handling | A record goes stale if its risk, feasibility or treatment changes |

## Rules

| Rule | Condition | Attacker class to resist |
|---|---|---|
| CR-1 | effective risk High | Moderate |
| CR-2 | effective risk Medium | Enhanced-Basic |
| CR-3 | effective risk Low | Basic |
| CR-4 | attack feasibility Low | at least Moderate |
| CR-5 | asset criticality High and effective risk Medium | at least Moderate |

Asset criticality: 3 or 4 required properties (confidentiality, integrity, availability, authenticity) is High, 2 is Medium, and 0
or 1 is Low. Without asset facts it is Unknown and CR-5 does not apply. When several rules apply the strongest class wins and
`rule_id` lists them (for example `CR-2+CR-4`).

| Class | JIL attack potential | Assurance component | SESIP | CC EAL |
|---|---|---|---|---|
| Basic | Enhanced-Basic | AVA_VAN.2 | SESIP 2 | EAL2 |
| Enhanced-Basic | Moderate | AVA_VAN.3 | SESIP 3 | EAL2+ |
| Moderate | High | AVA_VAN.4 | SESIP 4 | EAL4+ |
| High | Beyond High | AVA_VAN.5 | SESIP 5 | EAL5+ |

The protection target of an asset or of the product is the strongest class among its confirmed records.

Sources of the table: the AVA_VAN column and the attacker classes are Common Criteria CEM:2022 R1 Table B.3; the JIL column is the
JIL attack-potential table (v3.2.1, Table 14); the SESIP column is GlobalPlatform SESIP Methodology v1.2, Table B-2 (SESIP2 =
AVA_VAN.2 ... SESIP5 = AVA_VAN.5). Records made with rules `v1` carry SESIP levels one lower than `v2`: re-run the step to
refresh them. Per the methodology (p. 55) SESIP 4 and 5 are obtained as a complement to an existing SOG-IS/EUCC certificate.
The mapping from risk to attacker class (CR-1 to CR-5) is the project's own rule set.

## The model's rationale

`agents/compliance_agent/explainer.py` retrieves the closest standards text from the knowledge base and asks the model to explain the
decision. The answer is dropped, and the rule-based justification stays, if it:

* names an EAL, SESIP or AVA_VAN level the record does not hold;
* cites text that was not retrieved, or cites nothing;
* is not valid JSON, or the model or the knowledge base is unavailable.

These checks cover levels and citations, not meaning, so the expert reads the rationale before confirming.

## Use it

```bash
python scripts/compliance_demo.py --input projects/smart_door_lock_multi_use_case.json
```

`--no-ai` skips the rationale; `--auto --approver "Name"` is a scripted rehearsal.

API under `/api/v1/compliance-agent/`: `rules`, `propose` (body: `assets`, `explain`), `confirm`\*, `reject`\*, `records`, `targets`,
`staleness`, `retire-stale`\* (\* needs an approver). Changing a confirmed record needs a `supersede_reason`. The protection targets
are also in the TARA report. Field by field: `docs/Data_Reference.md`.

To change the rules, edit `rules.json` and raise `rules_version`; see `docs/Operations_Guide.md`.

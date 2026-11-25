# Threat Agent

For every use case of a product, the Threat Agent turns Team 1's approved assets into threat scenarios that a named expert approves.
Each scenario names one asset, one STRIDE class and one real catalogue entry, with the evidence that links them.

## Pipeline

| Step | What happens | Where |
|---|---|---|
| 1. Input | One `ThreatAgentInput` per use case: the assets (four yes/no security properties, damage scenario, interfaces, trust zone, data flows), the use-case text and the system model | `agents/threat_agent/schemas.py`, `project.py`, `team1_import.py` |
| 2. Retrieval plan | Per asset, the STRIDE classes implied by the properties the asset must protect (confidentiality, integrity, availability, authenticity) | `retrieval.py`, `rerank.py` |
| 3. Search | Vector search (pgvector, `all-MiniLM-L6-v2`) in the knowledge base, then a deterministic re-ranking by domain tags (hardware, firmware, physical, ICS, automotive) | `retrieval.py`, `rerank.py` |
| 4. Attack paths | The retrieved candidates are linked into attack paths by rules (`chain_links.json`) | `attack_chain.py` |
| 5. Scenario | The model writes the attack for each path; if it fails, a deterministic scenario is used and the log says `llm_fallback_engaged` | `generator.py` |
| 6. Checks | The Protocol Invariant Validator runs five rule-based checks; a failed path is regenerated at most three times | `validator.py`, `grounding.py` |
| 7. Approval | A named person approves, rejects (with a reason; a new scenario is generated from it), prunes or adds a scenario of their own | `router.py`, `orchestrator.py` |
| 8. Shared state | Approved scenarios are written to the SCRS with the approver, a version and an audit entry | `scrp/state_manager.py` |

Across approved threats, multi-step chains are proposed by rules for an expert to review (`POST /api/v1/scrs/chains`, `agents/threat_agent/chains.py`). They are proposals, not approved results.

## Knowledge base

About 2,300 entries: CAPEC, ATT&CK Enterprise and ICS, CWE and six STRIDE rule entries. Setup and licences: `docs/Setup.md`.
A scenario's `kb_reference` is checked in code to be an entry that was really retrieved for that path (or, for an expert's own
scenario, an entry that exists in the catalogue).

## The five automatic checks

Citation present; schema complete; STRIDE fit (the attack wording matches the threat type); evidence specific to the asset; and
grounded (cites only a retrieved pattern, a real asset, and an exposure belonging to that asset). The result is in
`validation_status`: `passed`, `escalated_after_retries` (a check still failed after three attempts and a person approved anyway)
or `expert_added`.

## Confidence

`confidence_score` is the average similarity between the asset description and the pattern(s) used, from 0 to 1. It measures how
well the evidence matches, not the probability that an attack happens. Below 0.4 a "low confidence" warning is shown; a scenario
added by an expert has 1.0.

## Use it

```bash
python scripts/scrp_demo.py --input projects/smart_door_lock_multi_use_case.json --use-case UC-01 --mode live
```

API (prefix `/api/v1/threat-agent`, header `X-API-Key` on every state-changing call): `POST /analyze` starts a run,
`GET /{run_id}/status`, `GET /{run_id}/scenarios`, `POST /{run_id}/approve`, `POST /{run_id}/reject`,
`POST /{run_id}/scenarios/{tid}/prune`, `POST /{run_id}/scenarios` (expert add), `POST /expand-project` (one input per use case),
`POST /staleness`, `POST /retire-stale`.

Several use cases per product, and re-running after upstream data changed: `docs/Multi_UseCase_and_Rerun.md`. Every field of the output:
`docs/Data_Reference.md`.

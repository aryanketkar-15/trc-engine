# Sample output: smart door lock (CSDL-100), use cases UC-01, UC-02 and UC-03

Output of one complete run of the three agents. The decisions in it were scripted: an approver name was supplied by the run and no
security expert reviewed it, so treat it as demo data to build against. The approver in the records is `Aryan` (a team member), and
the Team 1 approvals are recorded as unverified because Team 1's authentication is off.

| Folder | Content |
|---|---|
| `shared_state/SCRS_demo_all_three_use_cases.json` | The shared state of the run: approved threats, risks and resistance records of all three use cases, the hash-chained audit log and the revision history. `python scripts/verify_audit.py --scrs <file>` reports it intact |
| `exports/<project>_UC-0x/` | The export for Team 1 and Team 3, one folder per use case: `threats.json`, `risks.json`, `compliance.json`, `versions.json`, `audit_trail.json`, `export_notes.json` (`docs/Team1_Integration.md`, Part 2) |
| `tara_reports/` | The TARA report per use case as Markdown, CSV and JSON, with the ranked threats per asset, the threats that need requirements and the "Asset coverage" table |
| `team1_contract_check/` | The output of Team 1's `contract/check_contract.py` run with these exports in place of its fixtures: CONTRACT PASSED for all three |

| | UC-01 | UC-02 | UC-03 |
|---|---|---|---|
| Assets | 11 | 8 | 6 |
| Approved threats, risks, resistance records | 5 | 4 | 2 |

The run used `llama3.1:8b` through Ollama, compliance rules `v2` and ratings `v1`. Team 1's asset tables were produced in a Team 1 session. An asset with no approved threat is listed, with the reason, in the "Asset coverage" table of its
TARA report.

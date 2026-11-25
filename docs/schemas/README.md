# JSON Schemas

Generated from the models in the code, so they match what the agents write.

| File | Model | Source |
|---|---|---|
| `threat_agent_input.schema.json` | `ThreatAgentInput` (input of the Threat Agent) | `agents/threat_agent/schemas.py` |
| `threat_scenario.schema.json` | `ThreatScenario` | `agents/threat_agent/schemas.py` |
| `risk_assessment.schema.json` | `RiskAssessment` | `agents/risk_agent/schemas.py` |
| `compliance_record.schema.json` | `ComplianceRecord` | `agents/compliance_agent/engine.py` |
| `audit_log_entry.schema.json` | `AuditLogEntry` | `scrp/schemas.py` |
| `scrs_state.schema.json` | `SCRSState` (the shared state file) | `scrp/schemas.py` |

To regenerate after a change to a model, run from `trc_agents`:

```bash
python - <<'PY'
import json
from agents.threat_agent.schemas import ThreatScenario, ThreatAgentInput
from agents.risk_agent.schemas import RiskAssessment
from agents.compliance_agent.engine import ComplianceRecord
from scrp.schemas import AuditLogEntry, SCRSState
for name, model in {"threat_agent_input": ThreatAgentInput, "threat_scenario": ThreatScenario,
                    "risk_assessment": RiskAssessment, "compliance_record": ComplianceRecord,
                    "audit_log_entry": AuditLogEntry, "scrs_state": SCRSState}.items():
    open(f"docs/schemas/{name}.schema.json", "w", encoding="utf-8").write(
        json.dumps(model.model_json_schema(mode="serialization"), indent=2, ensure_ascii=False) + "\n")
PY
```

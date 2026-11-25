# Connecting Ollama and testing all three agents

How to connect a local model (Ollama) to the three agents and check that it works. The machine setup (code, database, knowledge base) is in `docs/Setup.md`.

## 1. The idea, in five lines

- The TRC engine is Team 2's three agents for TARA: **Threat Agent**, **Risk Agent**, **Compliance Agent**.
- Every agent works without a language model. The model only drafts text or suggests values. **Humans approve everything.**
- Models are reached through one OpenAI-compatible client, `common/llm_client.py`. Ollama speaks that protocol, so no code change is needed to switch.
- A weak or unreachable model must never crash an agent. Each one falls back to its rule-based result and says so.
- The goal: a local model that works in all three agents, and a measurement of how well.

## 2. What each agent asks the model

| Agent | What the model does | If the model fails or answers badly |
|---|---|---|
| Threat (`agents/threat_agent/generator.py`) | Writes the attack scenario for each attack path found in the knowledge base. | That path falls back to a deterministic scenario; the log says `llm_fallback_engaged`. |
| Risk (`agents/risk_agent/suggester.py`) | Suggests impact and feasibility ratings for one threat. The risk number is computed by rules, never by the model. | The suggestion says `rule-based default`. |
| Compliance (`agents/compliance_agent/explainer.py`) | Writes a 2-3 sentence rationale citing standards excerpts. It cannot change any level. | No AI rationale is attached; the record keeps its rule-based text. |

All three read the answer through `common/llm_json.py`, which strips a Markdown fence, a `<think>` block and surrounding prose. Local models do all of these.

## 3. Settings (`.env`)

```
USE_LIVE_LLM=true
OPENAI_BASE_URL=http://localhost:11434/v1
OPENAI_API_KEY=ollama
OPENAI_MODEL=llama3.1:8b
LLM_TIMEOUT_SECONDS=180
```

- `OPENAI_API_KEY` must be present. Any dummy value works for Ollama; the word `ollama` is fine. Do not put a real key here.
- The base URL must end in `/v1`.
- Set the Windows environment variable `OLLAMA_CONTEXT_LENGTH=8192` and restart Ollama. Without it, Ollama silently cuts long prompts and the Threat Agent answers get worse.
- Model choice for 8 GB VRAM: start with `llama3.1:8b`. Team 1 uses `qwen3.5:9b` with thinking off; try it second. A model that spills out of VRAM is very slow. Change only `OPENAI_MODEL` to switch; never edit code for this.
- Never commit `.env`. Never paste API keys into chat, code, docs or commit messages.

## 4. Step by step

1. Set up the code, the database and the knowledge base as in `docs/Setup.md` (sections 2 to 5).
2. Install Ollama, run `ollama pull llama3.1:8b`, set `OLLAMA_CONTEXT_LENGTH`, restart Ollama.
3. Edit `.env` as in section 3.
4. Check the connection:

```bash
python scripts/check_llm.py
```

   Expect clean JSON and a time. If this fails, fix it before going on (section 6).

5. Check all three agents with the model, in one go (about 2 assets, a few minutes):

```bash
python scripts/live_agents_check.py
```

   It prints, per agent, how many model calls were made and how many answers were **used**, plus the latency, and writes `demo_output/live_check/report.json`.
   - Exit code 0 = all three agents used the model. 1 = at least one agent only fell back (the model is reachable but its answers are not usable). 2 = the setup is wrong (it prints why).
   - Bigger run: `python scripts/live_agents_check.py --assets 4 --paths 8`.

6. Run the full chain with the real model:

```bash
python scripts/scrp_demo.py --auto --quiet --project 3 --use-case UC-01 --mode live
```

   `--mode live` is required. Without it the demo may replay recorded output for some projects and never call the model.

```bash
python scripts/risk_demo.py --auto --approver "Your name" --use-case UC-01 --input projects/smart_door_lock_multi_use_case.json
```

```bash
python scripts/compliance_demo.py --auto --approver "Your name" --input projects/smart_door_lock_multi_use_case.json
```

```bash
python scripts/tara_report.py --use-case UC-01
```

7. Run the tests (Docker must be up):

```bash
python -m pytest tests -q -p no:cacheprovider
```

   `tests/risk_agent/unit/test_local_model_answers.py` uses a fake Ollama and needs no GPU. One database test, `test_build_index_is_idempotent`, is occasionally flaky and passes when run alone.

## 5. What good looks like

- `live_agents_check.py`: exit 0; Risk lines say `LLM suggestion`; Compliance shows an AI rationale; Threat has fewer "fell back" paths than paths. A few fallbacks with a small model are normal, all of them is not.
- Whole chain: the Threat Agent run is the slow part (roughly one model call per attack path). Expect minutes, not seconds.
- `scripts/verify_audit.py` reports the audit trail intact after the chain.
- Record: model name, seconds per call (from `report.json`), paths used vs fell back, and whether the scenarios read sensibly.

## 6. Troubleshooting

| What you see | Cause | Fix |
|---|---|---|
| `PROBLEM: USE_LIVE_LLM is off` | `.env` has false, or an environment variable overrides it | Set `USE_LIVE_LLM=true`; check `$env:USE_LIVE_LLM` in PowerShell |
| `Connection error` / refused | Ollama is not running, or the URL is wrong | Start Ollama; open `http://localhost:11434` (it says "Ollama is running"); URL must be `http://localhost:11434/v1` |
| HTTP 404 model not found | `OPENAI_MODEL` is not pulled | `ollama list`, then `ollama pull <name>` and match the name exactly |
| Validation error for `OPENAI_API_KEY` | The variable is missing or empty | Set it to any text, e.g. `ollama` |
| Timeout | First call loads the model into memory; model too big for 8 GB | Raise `LLM_TIMEOUT_SECONDS` to 300; use a smaller model; close other GPU programs |
| HTTP 402 / credit errors | `.env` still points at OpenRouter or OpenAI | Check `OPENAI_BASE_URL`; the check script prints the endpoint it is using |
| Everything "fell back", answers not JSON | Model too small or ignores instructions; thinking model | Try `qwen3.5:9b` or another instruction model; `report.json` shows the start of an unusable answer |
| Truncated JSON | Answer cut by `max_tokens` | Not a settings problem; report it, do not raise limits blindly |
| Threat Agent returns only 1-2 scenarios | Project has few assets, or the project id is the recorded demo one | Use `--mode live` and `projects/smart_door_lock_multi_use_case.json` |
| Compliance "NOT TESTED" | Knowledge base missing in the database | Build or restore `trc_engine_fullkb` (`docs/Setup.md`, section 5) |
| Very slow | Model running on CPU | `ollama ps` should say 100% GPU; update the NVIDIA driver |

## 7. Rules for changing things

Do not change these, they exist on purpose:

- The model never sets a risk level, resistance level or approval. Do not let it.
- Do not weaken the checks that drop answers (cited excerpt must exist, levels must match, PII redaction, schema validation).
- Do not add retries or longer prompts to hide a weak model; report the model as weak instead.
- Do not write secrets anywhere or commit `.env`, logs, `demo_output/` or `SCRS_state.json`.

If a real parsing problem turns up, fix it in `common/llm_json.py` and add a test case in `tests/risk_agent/unit/test_local_model_answers.py`.

## 8. Before you push

Run `ruff check .` and the tests (section 4, step 7). Normal pushes only; never force push.

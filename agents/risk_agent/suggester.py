"""Suggest impact and feasibility ratings for one approved threat.

The rating starts from a deterministic baseline (see baseline.py and ratings_v2.json). The model
may move each rated item by at most one step and must give a reason that passes a check; changes
without a valid reason are dropped and shown as rejected. The numbers that follow are computed by
engine.py. With the live LLM off, or when the call fails, the baseline alone is used and the
suggestion says so.
"""

from __future__ import annotations

import json
import logging
import os
from typing import Any

from agents.risk_agent.baseline import (
    IMPACT_SCALE,
    apply_adjustments,
    baseline_ratings,
    record_fields,
)
from agents.risk_agent.engine import Ratings
from agents.risk_agent.schemas import (
    FeasibilityFactors,
    ImpactRatings,
    RatingAdjustment,
    RiskInput,
)
from agents.threat_agent.schemas import AssetModel, ThreatScenario
from common import llm_audit
from common.llm_client import LLMClientError, chat_completion
from common.llm_json import extract_json_text
from common.pii_redaction import redact_pii_with_count
from config.settings import get_settings

logger = logging.getLogger(__name__)

PROMPT_VERSION = "risk-suggest-v3"

# A suggestion is a short JSON object; a small cap keeps the call cheap and within credit limits.
_MAX_TOKENS = 500

#: Fixed sampling settings for every rating call, recorded in the audit log and on each record.
RATING_TEMPERATURE = 0.0
RATING_SEED = int(os.environ.get("TRC_RATING_SEED", "20260101"))


def rating_settings() -> dict[str, Any]:
    return {
        "prompt_version": PROMPT_VERSION,
        "temperature": RATING_TEMPERATURE,
        "seed": RATING_SEED,
        "model": getattr(get_settings(), "OPENAI_MODEL", None),
    }


def deterministic_suggestion(scenario: ThreatScenario, asset: AssetModel | None) -> RiskInput:
    """The rule baseline alone (no model): impact from the attacked property, feasibility from where
    the asset sits."""
    ratings = Ratings.load()
    impact, factors, rule_ids, basis = baseline_ratings(scenario, asset, ratings)
    return RiskInput(
        tid=scenario.tid,
        impact=impact,
        feasibility_factors=factors,
        ai_suggested=True,
        suggestion_source="rule",
        suggestion_basis=f"rule baseline: {basis}",
        baseline_impact=impact,
        baseline_factors=factors,
        baseline_rule_ids=rule_ids,
        data_gaps=list(ratings.baseline["adjustment_policy"]["data_gap_factors"]["items"]),
        rating_settings=None,
    )


_FACTOR_MEANING = {
    "elapsed_time": "time to prepare and carry out the attack",
    "expertise": "skill the attacker needs",
    "knowledge": "knowledge of the item the attacker needs",
    "window": "how long and how easily the attacker can reach the target",
    "equipment": "tools the attacker needs",
}

#: Plain words for values whose name does not explain itself (the points come from ratings.json).
_VALUE_WORDS = {
    "expertise": {
        "layman": "no special skill",
        "proficient": "knows this kind of system",
        "expert": "deep skill in the exact technique",
        "multiple_experts": "several experts with different skills",
    },
    "knowledge": {
        "public": "openly documented",
        "restricted": "shared only with partners or owners",
        "sensitive": "internal design documents",
        "critical": "secrets only a few insiders hold",
    },
    "window": {
        "unlimited": "always reachable, e.g. a service on the internet",
        "easy": "reachable most of the time with little effort",
        "moderate": "only while near the device (e.g. in Bluetooth range) or for a limited time",
        "difficult": "only at a rare moment, or physical access under tight limits",
    },
    "equipment": {
        "standard": "everyday tools: phone, laptop, free software",
        "specialized": "low-cost special hardware or software, e.g. a radio sniffer",
        "bespoke": "custom-built or costly lab equipment",
        "multiple_bespoke": "several different bespoke tools",
    },
}

def _threshold_text(ratings: Ratings) -> str:
    parts: list[str] = []
    start = 0
    for max_points, level in ratings.thresholds:
        span = f"{start} or more" if max_points >= 1000 else f"{start}-{max_points}"
        parts.append(f"{span} points = {level.value} feasibility")
        start = max_points + 1
    return "; ".join(parts)


def _scale_text(valid: dict[str, list[str]], ratings: Ratings) -> str:
    """What each allowed value costs the attacker, from the rule tables, in plain words."""
    lines: list[str] = []
    for factor, values in valid.items():
        words = _VALUE_WORDS.get(factor, {})
        table = ratings.points.get(factor, {})
        entries = []
        for value in values:
            note = f" ({words[value]})" if value in words else ""
            entries.append(f"{value} = {table[value]} points{note}" if value in table else value)
        meaning = _FACTOR_MEANING.get(factor, factor)
        lines.append(f"- {factor} ({meaning}): " + "; ".join(entries))
    return "\n".join(lines)


def _system_prompt(valid: dict[str, list[str]]) -> str:
    ratings = Ratings.load()
    policy = ratings.baseline["adjustment_policy"]
    ev = policy["evidence_factors"]
    return (
        "You review a rule-based baseline rating for ONE threat for an automotive/IoT security "
        "expert (ISO/SAE 21434 risk assessment). The baseline impact and the five attack-"
        "feasibility factors are given with the facts. The default answer is NO change.\n"
        "What can be changed: ONLY "
        + " and ".join(ev["items"])
        + f", by at most {policy['max_steps']} step along the scale, up or down. A change is kept "
        f"only if your reason repeats, word for word, a run of at least {ev['min_span_words']} "
        "words from one of these facts: "
        + ", ".join(ev["span_fields"])
        + ". Impact axes and the factors "
        + ", ".join(policy["data_gap_factors"]["items"])
        + " cannot be changed: the record holds no evidence for them. You may still say what you "
        "think; it is stored as a note and is not a rating.\n"
        'Answer with JSON only, no prose: {"adjustments": [{"item": "<impact axis or factor>", '
        '"to": "<new value>", "reason": "..."}]}. Use {"adjustments": []} when the baseline '
        "fits.\n"
        f"Impact scale (low to high): {', '.join(IMPACT_SCALE)}.\n"
        "How the factors are scored: every value carries points, the points of the five factors "
        "are added, and a HIGHER total means a HARDER attack (lower feasibility). "
        f"Totals: {_threshold_text(ratings)}. Values are listed from easiest to hardest:\n"
        f"{_scale_text(valid, ratings)}\n"
        "Use only the facts given; do not invent facts about the product. "
        "Your answer is a proposal that a human will review."
    )


def _user_prompt(
    scenario: ThreatScenario,
    asset: AssetModel | None,
    baseline: tuple[ImpactRatings, Any],
    feedback: str | None = None,
    previous: RiskInput | None = None,
) -> str:
    impact, factors = baseline
    facts: dict[str, Any] = {
        "asset": asset.name if asset else scenario.asset_id,
        "asset_properties_required": (
            asset.security_attributes.model_dump() if asset else "unknown"
        ),
        "asset_damage_scenario": getattr(asset, "damage_scenario", None) if asset else None,
        "approved_damage_severity": (asset.damage_severity or None) if asset else None,
        "asset_interfaces": asset.dfd_context.interfaces if asset else "unknown",
        "asset_trust_zone": asset.dfd_context.trust_zone if asset else "unknown",
        "stride": scenario.stride_category.value,
        "attack": scenario.attack_vector,
        "why_applicable": scenario.evidence_chain.applicability_reason,
        "catalogue_reference": scenario.kb_reference,
        "baseline_impact": impact.model_dump(mode="json"),
        "baseline_feasibility": factors.model_dump(),
    }
    if feedback:
        facts["expert_rejected_previous_suggestion_because"] = feedback
        facts["previous_adjustments"] = (
            [a.model_dump(mode="json") for a in previous.rating_adjustments if a.accepted]
            if previous
            else None
        )
        facts["instruction"] = "Propose different adjustments that address the expert's reason."
    text, masked = redact_pii_with_count(json.dumps(facts, default=str))
    llm_audit.set_pending_redactions(masked)
    return text


def _parse_adjustments(raw: str) -> list[dict[str, Any]]:
    data = json.loads(extract_json_text(raw))
    items = data["adjustments"]
    if not isinstance(items, list) or not all(isinstance(i, dict) for i in items):
        raise ValueError("adjustments must be a list of objects")
    return items


def _fallback(base: RiskInput, feedback: str | None, why: str) -> RiskInput:
    if feedback:
        return base.model_copy(
            update={
                "suggestion_basis": (
                    f"could not produce a new suggestion ({why}); the expert's reason was "
                    f"recorded: {feedback[:200]}. Please enter the ratings manually"
                )
            }
        )
    if why == "live LLM is off":
        return base
    return base.model_copy(update={"suggestion_basis": f"{base.suggestion_basis} ({why})"})


def suggest(
    scenario: ThreatScenario,
    asset: AssetModel | None,
    valid_factor_values: dict[str, list[str]],
    *,
    feedback: str | None = None,
    previous: RiskInput | None = None,
) -> RiskInput:
    """Baseline plus checked model adjustments; never raises for model problems.

    With ``feedback`` (the expert's reason for rejecting ``previous``) the model is asked for
    different adjustments. Without the model the baseline is returned and labelled so.
    """
    base = deterministic_suggestion(scenario, asset)
    settings = get_settings()
    use_live = getattr(settings, "USE_LIVE_LLM", True)
    if os.environ.get("USE_LIVE_LLM", "").lower() in ("false", "0", "no"):
        use_live = False
    if not use_live:
        return _fallback(base, feedback, "live LLM is off")
    ratings = Ratings.load()
    assert base.baseline_impact is not None and base.baseline_factors is not None
    try:
        raw = chat_completion(
            system_prompt=_system_prompt(valid_factor_values),
            user_prompt=_user_prompt(
                scenario, asset, (base.baseline_impact, base.baseline_factors), feedback, previous
            ),
            model=getattr(settings, "OPENAI_MODEL", None),
            prompt_version=PROMPT_VERSION,
            max_tokens=_MAX_TOKENS,
            run_id=scenario.run_id,
            temperature=RATING_TEMPERATURE,
            seed=RATING_SEED,
        )
        proposed = _parse_adjustments(raw)
        impact, factors, adjustments = apply_adjustments(
            base.baseline_impact, base.baseline_factors, proposed,
            record_fields(scenario, asset), ratings,
        )
    except (LLMClientError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        logger.warning("risk suggestion fell back to the baseline for %s: %s", scenario.tid, exc)
        return _fallback(base, feedback, "LLM unavailable")
    return _with_adjustments(base, impact, factors, adjustments)


def _with_adjustments(
    base: RiskInput,
    impact: ImpactRatings,
    factors: FeasibilityFactors,
    adjustments: list[RatingAdjustment],
) -> RiskInput:
    accepted = [a for a in adjustments if a.accepted]
    notes = [a for a in adjustments if a.note_only]
    note = (
        f"the model proposed {len(adjustments)} change(s): {len(accepted)} applied, "
        f"{len(notes)} kept as a note (no evidence in record), "
        f"{len(adjustments) - len(accepted) - len(notes)} rejected"
    )
    if accepted:
        note += ": " + "; ".join(
            f"{a.item} {a.from_value} to {a.to_value} (quoted: \"{a.span}\" from {a.span_field})"
            for a in accepted
        )
    view = (
        "no evidence in record; model's view, not a rating: "
        + "; ".join(f"{a.item} {a.from_value} to {a.to_value}: {a.reason[:160]}" for a in notes)
        if notes
        else None
    )
    return base.model_copy(
        update={
            "impact": impact,
            "feasibility_factors": factors,
            "suggestion_source": "rule+llm" if accepted else "rule",
            "suggestion_basis": f"{base.suggestion_basis}; {note}",
            "rating_adjustments": adjustments,
            "model_view_note": view,
            "rating_settings": rating_settings(),
        }
    )

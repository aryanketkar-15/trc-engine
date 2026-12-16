"""Deterministic starting ratings and the checks on the model's adjustments (no AI in here).

The baseline comes from facts the approved asset table holds: where the asset sits (trust zone,
interfaces, location) sets the feasibility factors the table can see, and the attacked security
property sets the impact. The model may move each rated item by at most ``max_steps`` on its scale
and must give a reason that passes a check; otherwise the baseline stays. The rules and their ids
are in ``ratings_v3.json``.
"""

from __future__ import annotations

import re
from typing import Any

from agents.risk_agent.engine import Ratings
from agents.risk_agent.schemas import (
    Feasibility,
    FeasibilityFactors,
    ImpactLevel,
    ImpactRatings,
    RatingAdjustment,
    RiskAssessment,
    RiskLevel,
    Treatment,
)
from agents.threat_agent.schemas import AssetModel, ThreatScenario

IMPACT_SCALE = ["Negligible", "Moderate", "Major", "Severe"]
IMPACT_AXES = ("safety", "financial", "operational", "privacy")

def _asset_text(asset: AssetModel | None) -> str:
    if asset is None:
        return ""
    return " ".join(
        [asset.dfd_context.trust_zone, *asset.dfd_context.interfaces, asset.location]
    ).lower()


def exposure(asset: AssetModel | None, ratings: Ratings) -> dict[str, str]:
    """Exposure class of an asset. The easiest-to-reach class that matches wins."""
    spec = ratings.baseline["feasibility"]
    text = _asset_text(asset)
    for cls in spec["exposure_classes"]:
        if any(re.search(rf"\b{re.escape(k)}\b", text) for k in cls["keywords"]):
            return dict(cls)
    return dict(spec["unknown"])


def _upstream_impact(asset: AssetModel | None) -> ImpactRatings | None:
    """Impact as the upstream team's approved asset table states it, when it does (rule IB-3)."""
    if asset is None or not asset.damage_severity or not asset.damage_impact_categories:
        return None
    try:
        level = ImpactLevel(asset.damage_severity)
    except ValueError:
        return None
    values = {c.lower(): level for c in asset.damage_impact_categories}
    rated = ImpactRatings(**{k: v for k, v in values.items() if k in ImpactRatings.model_fields})
    return rated if rated.levels() else None


def attacked_property(scenario: ThreatScenario, ratings: Ratings) -> str:
    return str(
        ratings.baseline["impact"]["attacked_property"].get(
            scenario.stride_category.value, "integrity"
        )
    )


def baseline_ratings(
    scenario: ThreatScenario, asset: AssetModel | None, ratings: Ratings
) -> tuple[ImpactRatings, FeasibilityFactors, list[str], str]:
    """Baseline impact and feasibility factors, the rule ids used and a plain-words basis."""
    spec = ratings.baseline
    prop = attacked_property(scenario, ratings)
    required = bool(asset and getattr(asset.security_attributes, prop))
    rule_ids: list[str] = []
    upstream = _upstream_impact(asset)
    if upstream is not None:
        impact = upstream
        rule_ids.append(spec["impact"]["approved_severity"]["rule_id"])
        severity = asset.damage_severity if asset else ""
        impact_text = f"impact from the approved asset table ({severity})"
    else:
        key = "required" if required else "not_required"
        rule = spec["impact"][key]
        axis = spec["impact"]["axis_for_property"][prop]
        impact = ImpactRatings(**{axis: ImpactLevel(rule["level"])})
        rule_ids.append(rule["rule_id"])
        impact_text = (
            f"{scenario.stride_category.value} attacks {prop}, which the asset "
            f"{'requires' if required else 'does not require'}: {axis} {rule['level']} "
            f"({rule['rule_id']})"
        )
    exp = exposure(asset, ratings)
    neutral = spec["feasibility"]["neutral"]
    factors = FeasibilityFactors(
        elapsed_time=neutral["elapsed_time"],
        expertise=neutral["expertise"],
        knowledge=neutral["knowledge"],
        window=exp["window"],
        equipment=exp["equipment"],
    )
    rule_ids += [exp["rule_id"], neutral["rule_id"]]
    basis = (
        f"{impact_text}; exposure {exp['class']} gives window {exp['window']} and equipment "
        f"{exp['equipment']} ({exp['rule_id']}); the other three factors start neutral "
        f"({neutral['rule_id']})"
    )
    return impact, factors, rule_ids, basis


def data_gaps_note(items: list[str]) -> str:
    """Why these items do not vary, for the payload and the README."""
    return (
        f"No field of the asset or threat record carries {', '.join(items)}; they stay at their "
        "neutral baseline value. Impact is not varied either unless the asset table gives an "
        "approved damage severity (none of the records does)."
    )


def record_fields(scenario: ThreatScenario, asset: AssetModel | None) -> dict[str, str]:
    """The text fields of the record that a reason may quote, by name."""
    fields = {
        "attack_vector": scenario.attack_vector,
        "why_applicable": scenario.evidence_chain.applicability_reason,
        "catalogue_reference": scenario.kb_reference,
        "asset_name": "",
        "damage_scenario": "",
        "interfaces": "",
        "trust_zone": "",
        "location": "",
    }
    if asset is not None:
        fields.update(
            asset_name=asset.name,
            damage_scenario=asset.damage_scenario,
            interfaces=" ".join(asset.dfd_context.interfaces),
            trust_zone=asset.dfd_context.trust_zone,
            location=asset.location,
        )
    return fields


_TOKEN = re.compile(r"[a-z0-9_\-]+")


def longest_span(reason: str, text: str) -> list[str]:
    """The longest run of words that the reason repeats word for word from the text."""
    a, b = _TOKEN.findall(reason.lower()), _TOKEN.findall(text.lower())
    best: list[str] = []
    for i in range(len(a)):
        for j in range(len(b)):
            k = 0
            while i + k < len(a) and j + k < len(b) and a[i + k] == b[j + k]:
                k += 1
            if k > len(best):
                best = a[i : i + k]
    return best


def _step(scale: list[str], current: str | None, target: str | None) -> int | None:
    if current is None or target is None or current not in scale or target not in scale:
        return None
    return scale.index(target) - scale.index(current)


def apply_adjustments(
    impact: ImpactRatings,
    factors: FeasibilityFactors,
    proposed: list[dict[str, Any]],
    fields: dict[str, str],
    ratings: Ratings,
) -> tuple[ImpactRatings, FeasibilityFactors, list[RatingAdjustment]]:
    """Apply the model's proposed changes that the evidence table allows; record every one.

    Impact axes and the factors without a field in the record (elapsed_time, expertise,
    knowledge) cannot be changed: the proposal is kept as a note. Window and equipment may move
    one step, up or down, if the reason repeats at least ``min_span_words`` words word for word
    from a record field the baseline did not use; the span is stored.
    """
    policy = ratings.baseline["adjustment_policy"]
    max_steps = int(policy["max_steps"])
    gap_items = set(policy["data_gap_factors"]["items"])
    ev = policy["evidence_factors"]
    ev_items = set(ev["items"])
    eligible = [f for f in ev["span_fields"] if f not in set(ev["fields_used_by_baseline"])]
    imp = impact.model_dump()
    fac = factors.model_dump()
    done: list[RatingAdjustment] = []
    seen: set[str] = set()
    for entry in proposed:
        item = str(entry.get("item", "")).strip().lower()
        target = entry.get("to")
        target = None if target is None else str(target).strip()
        reason = str(entry.get("reason", "")).strip()
        if item in IMPACT_AXES:
            scale, current = IMPACT_SCALE, imp.get(item)
            target = target.title() if target else target
        elif item in fac:
            scale, current = list(ratings.points[item]), fac[item]
        else:
            done.append(
                RatingAdjustment(
                    item=item or "?", from_value=None, to_value=target, reason=reason,
                    accepted=False, rejected_because="not a rated item",
                )
            )
            continue
        current_str = str(current) if current is not None else None
        base = {"item": item, "from_value": current_str, "to_value": target, "reason": reason}
        if item in IMPACT_AXES:
            label = policy["impact"]["note_label"]
            done.append(
                RatingAdjustment(
                    **base, accepted=False, note_only=True,
                    rejected_because=f"{label}: an impact axis cannot be changed by the model",
                )
            )
            continue
        if item in gap_items or item not in ev_items:
            label = policy["data_gap_factors"]["note_label"]
            done.append(
                RatingAdjustment(
                    **base, accepted=False, note_only=True,
                    rejected_because=f"{label}: no field of the record carries {item}",
                )
            )
            continue
        step = _step(scale, current_str, target)
        why: str | None = None
        span: list[str] = []
        span_field: str | None = None
        if item in seen:
            why = "the item was already adjusted"
        elif step is None:
            why = f"'{target}' is not on the scale for {item}"
        elif step == 0:
            why = "no change"
        elif abs(step) > max_steps:
            why = f"more than {max_steps} step from the baseline ({current_str} to {target})"
        else:
            span_field, span = max(
                ((f, longest_span(reason, fields.get(f, ""))) for f in eligible),
                key=lambda pair: len(pair[1]),
            )
            need = int(ev["min_span_words"])
            if len(span) < need:
                why = (
                    f"the reason repeats at most {len(span)} words in a row from a record field "
                    f"the baseline did not use; {need} are needed"
                )
        accepted = why is None
        done.append(
            RatingAdjustment(
                **base,
                accepted=accepted,
                rejected_because=why,
                span=" ".join(span) if accepted else None,
                span_field=span_field if accepted else None,
            )
        )
        if accepted:
            seen.add(item)
            fac[item] = target
    return (
        ImpactRatings.model_validate(imp),
        FeasibilityFactors.model_validate(fac),
        done,
    )


# ----------------------------------------------------------------------------- treatment


_ORDER = {"Negligible": 0, "Moderate": 1, "Major": 2, "Severe": 3}


def _matches(when: dict[str, Any], facts: dict[str, Any]) -> bool:
    if "risk" in when and facts["risk"] not in when["risk"]:
        return False
    if "feasibility" in when and facts["feasibility"] not in when["feasibility"]:
        return False
    if "impact" in when and facts["impact"] not in when["impact"]:
        return False
    if "safety_at_least" in when:
        level = facts["safety"]
        if level is None or _ORDER[level] < _ORDER[when["safety_at_least"]]:
            return False
    if when.get("no_safety") and facts["safety"] is not None:
        return False
    if "zone_contains" in when and not any(
        re.search(rf"\b{re.escape(z)}\b", facts["zone"]) for z in when["zone_contains"]
    ):
        return False
    return True


def suggest_treatment(
    *,
    effective_risk: RiskLevel,
    feasibility: Feasibility,
    overall_impact: ImpactLevel,
    safety: ImpactLevel | None,
    trust_zone: str,
    ratings: Ratings,
) -> tuple[Treatment | None, str | None, str | None, list[str]]:
    """Suggested treatment, its rule id and reason, and hints (Share, Avoid: hints only)."""
    facts = {
        "risk": effective_risk.value,
        "feasibility": feasibility.value,
        "impact": overall_impact.value,
        "safety": safety.value if safety else None,
        "zone": (trust_zone or "").lower(),
    }
    spec = ratings.treatment
    chosen: tuple[Treatment | None, str | None, str | None] = (None, None, None)
    for rule in spec.get("rules", []):
        if _matches(rule["when"], facts):
            chosen = (Treatment(rule["treatment"]), rule["rule_id"], rule["reason"])
            break
    hints = [
        f"{h['text']} ({h['hint_id']})"
        for h in spec.get("hints", [])
        if _matches(h["when"], facts)
    ]
    return (*chosen, hints)


def annotate_treatment(
    assessment: RiskAssessment, asset: AssetModel | None, ratings: Ratings
) -> RiskAssessment:
    """Add the suggested treatment, its rule id and reason, and the hints to a scored risk."""
    zone = f"{asset.dfd_context.trust_zone} {asset.location}" if asset is not None else ""
    treatment, rule_id, reason, hints = suggest_treatment(
        effective_risk=assessment.effective_risk,
        feasibility=assessment.attack_feasibility,
        overall_impact=assessment.overall_impact,
        safety=assessment.impact.safety,
        trust_zone=zone,
        ratings=ratings,
    )
    return assessment.model_copy(
        update={
            "suggested_treatment": treatment,
            "suggested_treatment_rule": rule_id,
            "suggested_treatment_reason": reason,
            "treatment_hints": hints,
        }
    )

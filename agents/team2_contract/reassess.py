# ruff: noqa: E501
"""Reassess one risk: the expert changes impact axes or feasibility factors, the tables re-rate it.

Nothing here decides anything. The rating is recomputed by the same tables and rules as the first
rating (``engine.overall_impact``, ``engine.feasibility_from_factors``, ``engine.risk_from_matrix``,
``engine.build_justification``). What stays on the record:

* the rule baseline (``baseline_impact``, ``baseline_factors``, ``baseline_rule_ids``) and what the
  model proposed (``rating_adjustments``, ``model_view_note``), so a reader can still see where the
  first rating came from;
* the source of the new rating, ``suggestion_source = "expert"``, with ``ai_suggested = False``, and
  the name and the reason of the person in ``suggestion_basis``.

The treatment and the residual risk of the item are cleared and the item goes back to
``pending_human``: a new risk needs a new treatment decision. The returned audit entry names the old
and the new rating so the caller can write it to the audit log. No file or database is touched.
"""

from __future__ import annotations

from typing import Any

from agents.risk_agent import engine
from agents.risk_agent.baseline import annotate_treatment
from agents.risk_agent.engine import Ratings
from agents.risk_agent.schemas import (
    FeasibilityFactors,
    ImpactRatings,
    RiskAssessment,
    RiskInput,
    RiskStatus,
)
from agents.team2_contract.schemas import RiskItem

_MIN_REASON = 5


def _view(item: RiskAssessment) -> dict[str, Any]:
    return {
        "impact": item.impact.model_dump(mode="json"),
        "feasibility_factors": (
            item.feasibility_factors.model_dump(mode="json") if item.feasibility_factors else None
        ),
        "overall_impact": item.overall_impact.value,
        "feasibility_points": item.feasibility_points,
        "attack_feasibility": item.attack_feasibility.value,
        "risk": item.risk.value,
        "suggestion_source": item.suggestion_source,
    }


def reassess_risk(
    item: dict[str, Any],
    *,
    reviewer: str,
    reason: str,
    impact: dict[str, str | None] | None = None,
    factors: dict[str, str] | None = None,
    ratings: Ratings | None = None,
    asset: Any = None,  # noqa: ANN401 - an AssetModel when the caller wants the treatment suggestion redone
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Re-rate one risk item. Returns ``(new item, audit entry)``; raises ``ValueError`` or ``RatingsError``."""
    reviewer = (reviewer or "").strip()
    reason = (reason or "").strip()
    if len(reviewer) < 2:
        raise ValueError("a reassessment needs the name of the person who makes it")
    if len(reason) < _MIN_REASON:
        raise ValueError(f"a reassessment needs a reason ({_MIN_REASON} characters or more)")
    if not impact and not factors:
        raise ValueError("change at least one impact axis or one feasibility factor")
    ratings = ratings or Ratings.load()
    fields = set(RiskItem.model_fields)
    current = RiskItem.model_validate({k: v for k, v in item.items() if k in fields})
    if current.feasibility_factors is None and factors and len(factors) < 5:
        raise ValueError("this risk was rated without the five factors: give all five")

    new_impact = ImpactRatings(**{**current.impact.model_dump(), **(impact or {})})
    base_factors = current.feasibility_factors.model_dump() if current.feasibility_factors else {}
    new_factors = FeasibilityFactors(**{**base_factors, **(factors or {})}) if (
        base_factors or factors
    ) else None
    if new_impact == current.impact and new_factors == current.feasibility_factors:
        raise ValueError("nothing changed: the new ratings equal the current ones")

    overall = engine.overall_impact(new_impact, ratings)
    if new_factors is not None:
        points, feasibility = engine.feasibility_from_factors(new_factors, ratings)
    else:
        points, feasibility = None, current.attack_feasibility
    level = engine.risk_from_matrix(overall, feasibility, ratings)

    changed = [
        f"{axis} {getattr(current.impact, axis).value if getattr(current.impact, axis) else '-'}"
        f" to {getattr(new_impact, axis).value if getattr(new_impact, axis) else '-'}"
        for axis in ("safety", "financial", "operational", "privacy")
        if getattr(current.impact, axis) != getattr(new_impact, axis)
    ] + [
        f"{name} {base_factors.get(name, '-')} to {value}"
        for name, value in (new_factors.model_dump().items() if new_factors else [])
        if base_factors.get(name) != value
    ]
    basis = (
        f"Reassessed by {reviewer}: {reason}. Changed: {'; '.join(changed)}. "
        "The rule baseline and the model's earlier changes stay on the record."
    )
    rating_input = RiskInput(
        tid=current.tid,
        impact=new_impact,
        feasibility_factors=new_factors,
        attack_feasibility=None if new_factors else feasibility,
        ai_suggested=False,
        suggestion_source="expert",
        suggestion_basis=basis,
    )
    justification = engine.build_justification(rating_input, overall, points, feasibility, level, ratings)
    updated = current.model_copy(
        update={
            "impact": new_impact,
            "overall_impact": overall,
            "feasibility_factors": new_factors,
            "feasibility_points": points,
            "attack_feasibility": feasibility,
            "risk": level,
            "justification": justification,
            "ai_suggested": False,
            "suggestion_source": "expert",
            "suggestion_basis": basis,
            "adjusted_risk": None,
            "adjustment_reason": None,
            "treatment": None,
            "treatment_rationale": None,
            "residual_risk": None,
            "residual_basis": None,
            "residual_detail": None,
            "status": RiskStatus.PENDING_HUMAN,
            "approved_by": None,
            "decided_at": None,
        }
    )
    if asset is not None:
        updated = RiskItem(**annotate_treatment(updated, asset, ratings).model_dump(), **{
            "threat_id": current.threat_id,
            "kb_snapshot_version": current.kb_snapshot_version,
        })
    audit = {
        "item_id": current.threat_id,
        "team2_tid": current.tid,
        "action": "risk_reassess",
        "reason": reason,
        "reviewer": reviewer,
        "from": _view(current),
        "to": _view(updated),
        "approved": False,
    }
    return updated.model_dump(mode="json"), audit


def reassess_in_content(
    content: dict[str, Any], threat_id: str, **kwargs: Any  # noqa: ANN401
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Reassess the item of ``threat_id`` in a risk artefact's content and renumber its asset's ranks."""
    items = [dict(i) for i in content.get("risks", [])]
    index = next((n for n, i in enumerate(items) if str(i.get("threat_id")) == str(threat_id)), None)
    if index is None:
        raise ValueError(f"{threat_id} is not a risk of this artefact")
    new_item, audit = reassess_risk(items[index], **kwargs)
    items[index] = new_item
    fields = set(RiskItem.model_fields)
    same_asset = [
        n for n, i in enumerate(items)
        if i.get("asset_id") == new_item["asset_id"] and i.get("use_case_id") == new_item.get("use_case_id")
    ]
    ranked = engine.rank_per_asset(
        [RiskAssessment.model_validate({k: v for k, v in items[n].items() if k in fields}) for n in same_asset]
    )
    rank = {r.tid: r.rank_in_asset for r in ranked}
    for n in same_asset:
        items[n] = {**items[n], "rank_in_asset": rank.get(items[n]["tid"])}
    return {**content, "risks": items}, audit

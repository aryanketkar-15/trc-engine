# ruff: noqa: E501
"""A human reviewer adds a threat scenario to a Threat artefact that is awaiting approval.

The function is pure: it takes the current content of the use case's Threat artefact and the approved
asset table, and returns the new content and one audit decision. Nothing is written here; the caller
saves the new content as a new version (the same way it saves the reviewer's other item decisions).

What it does, and what it never does:

* It checks the asset (by use case *and* asset id, because asset ids repeat across use cases), that the
  property is one the asset requires, that the STRIDE category is one of the six, the texts, and that the
  scenario is not a duplicate of one already listed.
* It gives the scenario the next stable number ``T<n>``: one more than the highest number ever used in
  this artefact (rejected threats keep their number). Existing numbers never change.
* The new threat is marked ``source = "expert (added by reviewer)"``, carries the reviewer's name and the
  fact that the name is not verified, and starts as ``pending``: the reviewer decides it like any other
  threat before the step is approved.
* It closes the coverage gap for that asset and property, and removes the asset from ``uncovered_assets``
  because the asset now has a threat.
* Every existing threat is returned unchanged.
"""

from __future__ import annotations

import copy
import re
import uuid
from datetime import UTC, datetime
from typing import Any

from agents.team2_contract.agents import asset_models
from agents.threat_agent.coverage import PROPERTY_STRIDE
from scrp.team_export import STRIDE_LETTER

ADDED_SOURCE = "expert (added by reviewer)"
EXPERT_REFERENCE = "EXPERT-ADDED"
STRIDE_CATEGORIES = tuple(STRIDE_LETTER)
PROPERTIES = tuple(PROPERTY_STRIDE)
AWAITING = "awaiting_approval"
NOT_AWAITING = (
    "A threat can be added only while the Threat step is awaiting approval. "
    "To add a threat now, send the step back for review first."
)
ACTION = "threat_add"


class AddThreatError(ValueError):
    """The scenario cannot be added; the message says what to correct."""


def _text(value: object, label: str, minimum: int, maximum: int) -> str:
    text = " ".join(str(value or "").split())
    if len(text) < minimum:
        raise AddThreatError(f"{label} needs at least {minimum} characters")
    if len(text) > maximum:
        raise AddThreatError(f"{label} can have at most {maximum} characters")
    return text


def _norm(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", text.lower()).strip()


def next_number(threats: list[dict[str, Any]]) -> str:
    """``T<n>`` one above the highest number in the list (a rejected threat keeps its number)."""
    highest = 0
    for item in threats:
        number = str(item.get("id", ""))
        if number.startswith("T") and number[1:].isdigit():
            highest = max(highest, int(number[1:]))
    return f"T{highest + 1}"


def required_properties(
    assets: dict[str, Any],
    diagrams: dict[str, Any] | None,
    versions: dict[str, int] | None,
) -> dict[str, tuple[str, list[str]]]:
    """``{asset_id: (name, [required properties])}`` of the approved asset table of one use case."""
    out: dict[str, tuple[str, list[str]]] = {}
    for model in asset_models(assets, diagrams or {}, versions):
        flags = model.security_attributes
        out[model.asset_id] = (model.name, [p for p in PROPERTIES if getattr(flags, p)])
    return out


def add_threat_scenario(
    content: dict[str, Any],
    *,
    assets: dict[str, Any],
    usecase_id: str,
    asset_id: str,
    property: str,
    stride_category: str,
    title: str,
    description: str,
    reason: str,
    reviewer: str,
    step_status: str,
    diagrams: dict[str, Any] | None = None,
    versions: dict[str, int] | None = None,
    scripted: bool = False,
    new_tid: str | None = None,
    now: datetime | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """``(new content, audit decision)``. Raises ``AddThreatError`` with a message for the reviewer.

    ``assets`` is the approved asset table of ``usecase_id``; ``step_status`` is the Threat step's
    status for that use case (only ``awaiting_approval`` allows an addition).
    """
    if step_status != AWAITING:
        raise AddThreatError(NOT_AWAITING)
    if str(content.get("usecase_id") or "") != str(usecase_id):
        raise AddThreatError(
            f"this Threat artefact belongs to use case {content.get('usecase_id')}, not {usecase_id}"
        )
    known = required_properties(assets, diagrams, versions)
    if asset_id not in known:
        raise AddThreatError(f"asset {asset_id} is not in the asset table of use case {usecase_id}")
    asset_name, required = known[asset_id]
    if property not in PROPERTIES:
        raise AddThreatError(f"property must be one of {', '.join(PROPERTIES)}")
    if property not in required:
        raise AddThreatError(
            f"{asset_name} ({asset_id}) does not require {property}"
            + (f"; it requires {', '.join(required)}" if required else "; it has no required property")
        )
    if stride_category not in STRIDE_CATEGORIES:
        raise AddThreatError(f"STRIDE category must be one of {', '.join(STRIDE_CATEGORIES)}")
    title = _text(title, "the title", 3, 160)
    description = _text(description, "the description", 10, 2000)
    reason = _text(reason, "the reason", 3, 1000)
    reviewer = _text(reviewer, "the reviewer name", 1, 200)

    threats = list(content.get("threats") or [])
    for item in threats:
        if item.get("item_status") == "rejected" or asset_id not in (item.get("asset_ids") or []):
            continue
        same_text = _norm(str(item.get("scenario") or "")) == _norm(description) or (
            item.get("title") and _norm(str(item["title"])) == _norm(title)
        )
        if item.get("stride_category") == stride_category and same_text:
            raise AddThreatError(
                f"{item.get('id')} already describes this scenario for {asset_id} "
                f"({stride_category}); edit the decision on {item.get('id')} instead"
            )

    stamp = (now or datetime.now(UTC)).isoformat()
    number = next_number(threats)
    tid = new_tid or f"THR-EXP-{uuid.uuid4().hex[:8].upper()}"
    provenance = content.get("provenance") or {}
    item = {
        "id": number,
        "title": title,
        "scenario": description,
        "asset_ids": [asset_id],
        "stride": [STRIDE_LETTER[stride_category]],
        "stride_category": stride_category,
        "property": property,
        "attack_vector": description,
        "references": [{"source": "Expert", "reference_id": EXPERT_REFERENCE}],
        "kb_reference": EXPERT_REFERENCE,
        "matched_pattern": EXPERT_REFERENCE,
        "citation": "Added by the reviewer",
        "applicability_reason": reason,
        "team2_tid": tid,
        "confidence": None,
        "validation_status": "expert_added",
        "engine_status": "pending_test",
        "kb_snapshot_version": provenance.get("kb_snapshot_version"),
        "run_id": content.get("run_id"),
        "project_id": content.get("project_id"),
        "use_case_id": usecase_id,
        "asset_version": None if content.get("asset_version") is None else str(content["asset_version"]),
        "created_at": stamp,
        "item_status": "pending",
        # who wrote it: the name is the one typed on the screen, and it is not verified
        "source": ADDED_SOURCE,
        "added_by": reviewer,
        "added_at": stamp,
        "identity_checked": False,
        "scripted": scripted,
    }

    decided = copy.deepcopy(content)
    decided["threats"] = [*decided.get("threats", []), item]

    gaps = decided.get("coverage_gaps")
    closed = None
    if isinstance(gaps, list):
        keep = []
        for gap in gaps:
            if gap.get("asset_id") == asset_id and gap.get("property") == property and closed is None:
                closed = gap
            else:
                keep.append(gap)
        decided["coverage_gaps"] = keep
    uncovered = decided.get("uncovered_assets")
    removed_uncovered = None
    if isinstance(uncovered, list):
        removed_uncovered = next((u for u in uncovered if u.get("asset_id") == asset_id), None)
        decided["uncovered_assets"] = [u for u in uncovered if u.get("asset_id") != asset_id]

    entry = {
        "item_id": number,
        "team2_tid": tid,
        "action": ACTION,
        "reason": reason,
        "approved": False,
        "change": {
            "added": {
                "asset_id": asset_id,
                "property": property,
                "stride_category": stride_category,
                "title": title,
                "source": ADDED_SOURCE,
                "added_by": reviewer,
                "identity_checked": False,
                "scripted": scripted,
            },
            "coverage_gap_closed": closed,
            "uncovered_asset_removed": removed_uncovered,
        },
    }
    return decided, entry

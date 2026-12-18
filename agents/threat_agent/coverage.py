"""Which attack paths the Threat Agent turns into threats: one per required (asset, property) pair.

This is the selection the stand-alone pipeline (``scripts/scrp_demo.py``, coverage mode) uses,
and the saved run was made with it. A required pair with no retrieved candidate whose STRIDE
hint matches the property is returned as a gap: no threat is generated for it, and the gap is
saved on the threat row, so a reader does not take the absence of a threat as a finding that
the asset is safe.
"""

from __future__ import annotations

from typing import Any

NO_MATCHING_PATTERN = "no retrieved pattern has a STRIDE hint that matches a required property"

PROPERTY_STRIDE = {
    "confidentiality": "InformationDisclosure",
    "integrity": "Tampering",
    "availability": "DenialOfService",
    "authenticity": "Spoofing",
}


def stride_name(value: Any) -> str:  # noqa: ANN401
    return str(getattr(value, "value", value))


def coverage_paths(
    agent_input: Any,  # noqa: ANN401
    candidates: list[Any],
    per_asset: dict[str, list[Any]],
    skip: set[tuple[str, str]],
) -> tuple[list[Any], list[dict[str, str]]]:
    """One path per required (asset, property) pair that has a retrieved candidate whose STRIDE hint
    matches the property; the pairs without such a candidate are returned as gaps."""
    hint_of = {(c.asset_id, c.pattern_id): stride_name(c.stride_hint) for c in candidates}
    chosen: list[Any] = []
    gaps: list[dict[str, str]] = []
    for asset in agent_input.assets:
        for prop, stride in PROPERTY_STRIDE.items():
            if not getattr(asset.security_attributes, prop):
                continue
            options = [
                p
                for p in per_asset.get(asset.asset_id, [])
                if hint_of.get((asset.asset_id, p.steps[0].pattern_id)) == stride
                and p.path_id not in {c.path_id for c in chosen}
            ]
            if options:
                chosen.append(options[0])
            elif not any(
                a == asset.asset_id and hint_of.get((a, pid)) == stride for (a, pid) in skip
            ):
                gaps.append({"asset_id": asset.asset_id, "property": prop, "wanted_stride": stride})
    return chosen, gaps


def uncovered_assets(
    assets: list[Any], chosen: list[Any], gaps: list[dict[str, str]]
) -> list[dict[str, Any]]:
    """The assets that got no threat at all, with the required properties that found no pattern.

    A record for the reader: these assets were analysed and no retrieved pattern carried a matching
    STRIDE hint. That is a gap in the knowledge base, not a finding that the asset is safe. A person
    decides what to do: add a pattern, add a threat by hand, or record that none applies.
    """
    covered = {a for p in chosen for a in (p.target_asset_ids or [])}
    out: list[dict[str, Any]] = []
    for asset in assets:
        if asset.asset_id in covered:
            continue
        missing = [g["property"] for g in gaps if g["asset_id"] == asset.asset_id]
        out.append(
            {
                "asset_id": asset.asset_id,
                "name": asset.name,
                "missing_properties": missing,
                "reason": NO_MATCHING_PATTERN,
            }
        )
    return out

# ruff: noqa: E501
"""The tables and rules behind the explanations, in one place, for a screen that shows them.

* ``rating_tables()``: the risk matrix, the factor values with their points and the thresholds, for
  the "Risk matrix" and "Why this rating" panels (the same content ``GET /risk-agent/ratings`` returns,
  plus the points).
* ``rule_sentences()``: one plain sentence per compliance rule (CR-1 to CR-5), for "Why this rule".
  A record's ``rule_id`` can join rules, for example ``CR-2+CR-4``: look each part up.

Both read the rating tables and the rule base that the engines use, so a screen never carries its own
copy. Nothing is computed here and nothing is written.
"""

from __future__ import annotations

from typing import Any

from agents.compliance_agent.engine import Rules
from agents.risk_agent.engine import Ratings

#: Where the rating steps come from. The clause numbers are the ones the project requirements document gives
#: (section 2.6); the clause texts are not in the knowledge base, so none is quoted.
STANDARD_REFERENCE = (
    "ISO/SAE 21434 TARA methods: impact rating and attack feasibility rating (clauses 15.5 and 15.6 as numbered "
    "in the project requirements document, section 2.6). The clause texts are not in the knowledge base, so none is quoted."
)


def rating_tables(ratings: Ratings | None = None) -> dict[str, Any]:
    ratings = ratings or Ratings.load()
    return {
        "ratings_version": ratings.version,
        "standard_reference": STANDARD_REFERENCE,
        "impact_aggregation": ratings.aggregation,
        "risk_matrix": ratings.matrix,
        "factor_values": {name: list(table) for name, table in ratings.points.items()},
        "factor_points": {name: dict(table) for name, table in ratings.points.items()},
        "feasibility_thresholds": [
            {"up_to_points": points, "feasibility": level.value} for points, level in ratings.thresholds
        ],
    }


def rule_sentences(rules: Rules | None = None) -> dict[str, Any]:
    rules = rules or Rules.load()
    sentences: dict[str, str] = {}
    for risk, row in rules.risk_to_class.items():
        sentences[row["rule_id"]] = (
            f"A {risk} effective risk needs resistance to {row['attacker_class']} attackers."
        )
    for row in rules.floors:
        sentences[row["rule_id"]] = (
            f"When the attack feasibility is {row['attack_feasibility']}, the class is at least "
            f"{row['at_least']}. {row['reason']}."
        )
    for row in rules.criticality_floors:
        sentences[row["rule_id"]] = (
            f"When the asset criticality is {row['asset_criticality']} and the effective risk is "
            f"{row['effective_risk']}, the class is at least {row['at_least']}. {row['reason']}."
        )
    return {
        "rules_version": rules.version,
        "sentences": dict(sorted(sentences.items())),
        "attacker_classes": list(rules.classes),
        "class_table": rules.table,
    }

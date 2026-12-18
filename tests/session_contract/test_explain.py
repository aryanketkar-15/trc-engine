"""The tables and rule sentences a screen shows for "Risk matrix", "Why this rating" and "Why this rule"."""

from __future__ import annotations

from agents.compliance_agent.engine import Rules
from agents.risk_agent.engine import Ratings
from agents.risk_agent.router import ratings_info
from agents.team2_contract.explain import rating_tables, rule_sentences


class TestRatingTables:
    def test_it_matches_what_the_risk_router_returns_and_adds_the_points(self) -> None:
        ratings = Ratings.load()
        tables = rating_tables(ratings)
        router = ratings_info(ratings)
        for key in ("ratings_version", "impact_aggregation", "risk_matrix", "factor_values"):
            assert tables[key] == router[key], key
        assert tables["factor_points"]["window"]["difficult"] == 10
        assert "15.5" in tables["standard_reference"] and "15.6" in tables["standard_reference"]
        assert tables["feasibility_thresholds"][0] == {"up_to_points": 13, "feasibility": "High"}

    def test_the_matrix_gives_the_risk_for_an_impact_and_a_feasibility(self) -> None:
        matrix = rating_tables()["risk_matrix"]
        assert matrix["Major"]["Medium"]["risk"] == "High"
        assert matrix["Moderate"]["Low"]["risk"] == "Medium"


class TestRuleSentences:
    def test_every_rule_of_the_rule_base_has_a_plain_sentence(self) -> None:
        data = rule_sentences(Rules.load())
        assert sorted(data["sentences"]) == ["CR-1", "CR-2", "CR-3", "CR-4", "CR-5"]
        assert data["sentences"]["CR-1"] == "A High effective risk needs resistance to Moderate attackers."
        assert "at least Moderate" in data["sentences"]["CR-4"]
        assert "criticality is High" in data["sentences"]["CR-5"]
        assert data["rules_version"] == "v3" and "Moderate" in data["class_table"]

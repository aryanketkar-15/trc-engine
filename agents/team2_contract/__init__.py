"""Team 2's side of the session-database contract (Team 1's integration guide, section 7).

Three "pure" agent classes (``ThreatAgent``, ``RiskAgent``, ``ComplianceAgent``) that take plain
dictionaries and return a validated record, the schemas of what goes into ``content_json``, and the
database functions for the three artefact tables. The agents wrap the engines in ``agents/*_agent``;
they write nothing, approve nothing, version nothing and audit nothing.

The database functions are in ``agents.team2_contract.crud`` and are imported only when used, so the
stand-alone mode (JSON state file, no database) needs none of Team 1's packages.
"""

from agents.team2_contract.agents import ComplianceAgent, RiskAgent, ThreatAgent

__all__ = ["ComplianceAgent", "RiskAgent", "ThreatAgent"]

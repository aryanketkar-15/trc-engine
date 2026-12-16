"""Check a written rationale for claims that the record cannot support.

The mapping states a REQUIRED level; nothing has been tested. A rationale must therefore not say
that the product was evaluated, demonstrated or withstood anything, must not call the product
resistant as a fact, must not use the evaluation term "TOE" (the product is not a target of
evaluation here), must not name a level the record does not hold, and must not quote a points
figure that the record does not hold.
"""

from __future__ import annotations

import re

from agents.compliance_agent.engine import ComplianceRecord

_LEVEL = re.compile(r"\b(EAL\s?\d\+?|SESIP\s?\d|AVA_VAN\.\d)", re.IGNORECASE)
_POINTS = re.compile(r"\b(\d+)\s*points?\b", re.IGNORECASE)

#: (claim name, pattern) pairs; each pattern is a claim the record cannot support.
_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("names the TOE", re.compile(r"\bTOE\b")),
    ("says evaluated", re.compile(r"\bevaluat\w*", re.IGNORECASE)),
    ("says demonstrated", re.compile(r"\bdemonstrat\w*", re.IGNORECASE)),
    ("says withstood", re.compile(r"\bwithstan\w*|\bwithstood\b", re.IGNORECASE)),
    (
        "says is resistant",
        re.compile(r"\b(?:is|are|was|were)\s+(?:\w+\s+)?resistan\w*", re.IGNORECASE),
    ),
    (
        "says meets or achieves",
        re.compile(r"\b(?:meets?|achieves?|passes|satisf\w+)\b", re.IGNORECASE),
    ),
]


def unsupported_claims(
    text: str, record: ComplianceRecord, allowed_points: set[int] | None = None
) -> list[str]:
    """Names of the unsupported claims in the text (empty means none were found)."""
    found = [name for name, pattern in _PATTERNS if pattern.search(text)]
    held = {
        re.sub(r"\s+", " ", v.upper())
        for v in (record.sesip_level, record.cc_eal, record.assurance_component)
    }
    if any(re.sub(r"\s+", " ", m.upper()) not in held for m in _LEVEL.findall(text)):
        found.append("names a level the record does not hold")
    allowed = allowed_points or set()
    if any(int(m) not in allowed for m in _POINTS.findall(text)):
        found.append("quotes a points figure the record does not hold")
    return found

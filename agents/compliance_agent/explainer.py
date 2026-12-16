"""Written rationale for a resistance mapping: the rule's own sentence plus the standard's text.

The rule base decides every value. The rationale holds no model text. It is the deterministic
sentence the engine builds (rule id, inputs, class table row) and, found by keyword, the row of
the standard's table for the chosen class and the sentence that says what the table rates, both
verbatim and with their locator (document and passage). If the knowledge base cannot be reached,
the record keeps the rule sentence without the quotation and says so.
"""

from __future__ import annotations

import logging
import re
from typing import Any

from pydantic import BaseModel, Field

from agents.compliance_agent.engine import ComplianceRecord, Rules
from common.db import get_db_connection

logger = logging.getLogger(__name__)

PROMPT_VERSION = "deterministic-rationale-v1"  # no model is called
_LEVEL = re.compile(r"\b(EAL\s?\d\+?|SESIP\s?\d|AVA_VAN\.\d)", re.IGNORECASE)
_ROW_START = r"(?:\d+-\d+|=>\d+)"


class AiRationale(BaseModel):
    """What an earlier version's model added to a record; kept so that old records still load."""

    ai_rationale: str
    ai_evidence: list[dict[str, Any]] = Field(default_factory=list)
    ai_confidence: float | None = None
    ai_model: str | None = None
    ai_prompt_version: str | None = None


def fetch_chunk(doc: str, locator: str) -> dict[str, str] | None:
    """One passage of the standards text by document and locator; None if it cannot be read."""
    try:
        with get_db_connection() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT standard, doc, locator, text FROM standards_chunks "
                "WHERE doc = %s AND locator = %s ORDER BY id LIMIT 1;",
                (doc, locator),
            )
            row = cur.fetchone()
    except Exception as exc:  # a rationale must never break the mapping
        logger.warning("standards passage not available: %s", exc)
        return None
    if row is None:
        return None
    return {"standard": row[0], "doc": row[1], "locator": row[2], "text": row[3]}


def table_row(text: str, class_regex: str) -> str | None:
    """The row of the rating table for one attacker class, as printed (first match)."""
    pattern = (
        rf"({_ROW_START}\s+{class_regex}\b.*?)"
        rf"(?=\s{_ROW_START}\s+(?:Basic|Enhanced|Moderate|High|Beyond)|\s-\s+(?!AVA)[A-Z]|$)"
    )
    match = re.search(pattern, re.sub(r"\s+", " ", text))
    return match.group(1).strip() if match else None


def sentence_with(text: str, keyword: str) -> str | None:
    """The sentence that contains the keyword, as printed (first match)."""
    flat = re.sub(r"\s+", " ", text)
    for part in re.split(r"(?<=[a-z\)])\.\s+(?=[A-Z])|\s-\s(?=[A-Z][a-z])", flat):
        if keyword.lower() in part.lower():
            return part.strip().rstrip(".") + "."
    return None


def _normalise(level: str) -> str:
    return re.sub(r"\s+", " ", level.upper())


def levels_match(text: str, record: ComplianceRecord) -> bool:
    """True if every level named in the text is one the record actually holds."""
    allowed = {
        _normalise(v) for v in (record.sesip_level, record.cc_eal, record.assurance_component)
    }
    return all(_normalise(found) in allowed for found in _LEVEL.findall(text))


def explain(
    record: ComplianceRecord, threat_text: str = "", rules: Rules | None = None
) -> dict[str, str] | None:
    """The standard's own text for this record's class, or None when it cannot be found."""
    rules = rules or Rules.load()
    cfg = rules.standards_quote
    if not cfg:
        return None
    chunk = fetch_chunk(str(cfg["doc"]), str(cfg["locator"]))
    if chunk is None:
        return None
    class_regex = cfg["row_keyword_by_class"].get(record.attacker_class)
    row = table_row(chunk["text"], class_regex) if class_regex else None
    sentence = sentence_with(chunk["text"], str(cfg["sentence_keyword"]))
    if row is None and sentence is None:
        return None
    quote = {"standard": chunk["standard"], "doc": chunk["doc"], "locator": chunk["locator"]}
    if row:
        quote["table_row"] = row
    if sentence:
        quote["sentence"] = sentence
    return quote


def attach(
    record: ComplianceRecord, quote: dict[str, str] | AiRationale | None
) -> ComplianceRecord:
    """Copy the standard's text onto a record and add it to the justification."""
    if quote is None or isinstance(quote, AiRationale):
        return record
    parts = [f"Standard ({quote['doc']}, {quote['locator']}), verbatim:"]
    if quote.get("table_row"):
        parts.append(f"table row \"{quote['table_row']}\"")
    if quote.get("sentence"):
        parts.append(f"\"{quote['sentence']}\"")
    base = record.justification.split(" Standard (", 1)[0]
    return record.model_copy(
        update={"standards_quote": quote, "justification": f"{base} {' '.join(parts)}"}
    )

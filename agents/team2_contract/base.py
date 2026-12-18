# ruff: noqa: E501
"""What Team 1's orchestrator expects of an agent, without Team 1's code.

Their ``BaseAgent`` calls the model through their own client. Ours must call it only through
``common.llm_client``, so this base gives the same public surface (``name``, ``artefact_type``,
``prompt_template_version``, ``reset_calls()``, ``audit_meta()``) and fills ``audit_meta()`` from the
calls our client records (``common.llm_audit``). The orchestrator only needs these members, so a class
with this surface can be injected as ``_agent_for(step)``.

The prompt text is never kept: each call is reduced to a SHA-256 digest of the redacted prompt, the
sizes and the time. This matches what Team 1 logs for their own agents.
"""

from __future__ import annotations

import hashlib
import os
import re
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

from common import llm_audit
from common.pii_redaction import redact_pii_with_count
from config.settings import get_settings

# A decimal number such as a retrieval score (0.7886752572260876) is not personal data. Only the count below ignores
# it; the redaction pattern in ``common.pii_redaction`` is not changed.
_DECIMAL_NUMBER = re.compile(r"(?<![\d.])\d+\.\d+(?![\d.])")


def personal_data_found(text: str) -> int:
    """How many personal-data items the redactor still finds in ``text``, not counting decimal numbers."""
    return redact_pii_with_count(_DECIMAL_NUMBER.sub("0", text))[1]


@dataclass(frozen=True)
class CallRecord:
    purpose: str
    prompt_version: str
    model: str
    sha256: str
    prompt_chars: int
    response_chars: int
    seconds: float
    attempts: int  # tries the client made for this call, retries included
    redactions: int  # items the engine masked before sending (Team 1's meaning)
    personal_data_left: int  # personal data still found in the prompt the model saw
    failed: bool
    #: The redacted prompt text, kept only when the switch is on (see ``store_prompt_text``).
    system_text: str | None = None
    user_text: str | None = None


def provider_label(base_url: str | None) -> str:
    """Name the model server from its address (Ollama listens on port 11434)."""
    url = (base_url or "").lower()
    if "11434" in url or "ollama" in url:
        return "ollama"
    if "openrouter" in url:
        return "openrouter"
    if "groq" in url:
        return "groq"
    return "openai-compatible" if url else "openai"


#: Environment switch: store the redacted prompt text and the retrieved knowledge-base passages in the audit meta.
STORE_PROMPT_TEXT_ENV = "TRC_AUDIT_STORE_PROMPT_TEXT"


def prompt_text_switch_on() -> bool:
    return os.environ.get(STORE_PROMPT_TEXT_ENV, "").strip().lower() in {"1", "true", "yes", "on"}


class Team2Agent:
    """Common part of the three agents. Subclasses set the three class attributes."""

    name: str = ""
    artefact_type: str = ""
    prompt_template_version: str = ""
    #: ``None`` follows the environment switch ``TRC_AUDIT_STORE_PROMPT_TEXT`` (off when unset); ``True`` or ``False`` overrides it.
    #: Off: the audit meta holds only a digest of each prompt. On: it also holds the redacted prompt text and the
    #: retrieved knowledge-base passages (``prompt_texts`` and ``retrieved_kb``), never in the artefact payload.
    store_prompt_text: bool | None = None

    def __init__(self) -> None:
        self._calls: list[CallRecord] = []
        self._retrieved_kb: list[dict[str, Any]] | None = None
        self._lock = threading.Lock()

    # -- the call record -------------------------------------------------------------------------
    def _store_text(self) -> bool:
        return prompt_text_switch_on() if self.store_prompt_text is None else bool(self.store_prompt_text)

    def set_retrieved_kb(self, rows: list[dict[str, Any]]) -> None:
        """Keep the retrieved knowledge-base passages for the audit meta (only when the switch is on)."""
        if not self._store_text():
            return
        clean = []
        for row in rows:
            clean.append({k: (redact_pii_with_count(v)[0] if isinstance(v, str) and k in {"title", "description"} else v) for k, v in row.items()})
        with self._lock:
            self._retrieved_kb = clean

    def reset_calls(self) -> None:
        with self._lock:
            self._calls = []
            self._retrieved_kb = None

    def _on_call(self, details: dict[str, Any]) -> None:
        system_text = str(details.get("system_prompt") or "")
        user_text = str(details.get("user_prompt") or "")
        redacted_system, _ = redact_pii_with_count(system_text)
        redacted_user, _ = redact_pii_with_count(user_text)
        n_system, n_user = personal_data_found(system_text), personal_data_found(user_text)
        digest = hashlib.sha256((redacted_system + "\n" + redacted_user).encode("utf-8")).hexdigest()
        record = CallRecord(
            purpose=str(details.get("prompt_version") or "unversioned"),
            prompt_version=str(details.get("prompt_version") or "unversioned"),
            model=str(details.get("model") or ""),
            sha256=digest,
            prompt_chars=len(redacted_system) + len(redacted_user),
            response_chars=len(details.get("response") or ""),
            seconds=round(float(details.get("latency_ms") or 0) / 1000, 3),
            attempts=max(int(details.get("attempts") or 1), 1),
            redactions=max(int(details.get("redactions_removed") or 0), 0),
            personal_data_left=n_system + n_user,
            failed=bool(details.get("error")),
            system_text=redacted_system if self._store_text() else None,
            user_text=redacted_user if self._store_text() else None,
        )
        with self._lock:
            self._calls.append(record)

    @contextmanager
    def tracking(self) -> Iterator[None]:
        """Record every model call made inside the block (the agents wrap their run in this)."""
        llm_audit.add_call_listener(self._on_call)
        try:
            yield
        finally:
            llm_audit.remove_call_listener(self._on_call)

    def audit_meta(self) -> dict[str, Any]:
        """Provenance of the calls since ``reset_calls()``, in the keys Team 1's audit entries use."""
        with self._lock:
            calls = list(self._calls)
            retrieved = None if self._retrieved_kb is None else list(self._retrieved_kb)
        meta: dict[str, Any] = {
            "agent": self.name,
            "prompt_template_version": self.prompt_template_version,
            "llm_calls": len(calls),
        }
        if retrieved is not None:
            meta["retrieved_kb"] = retrieved
        if not calls:
            return meta
        meta.update(
            {
                "llm_provider": provider_label(getattr(get_settings(), "OPENAI_BASE_URL", None)),
                "llm_model": calls[0].model,
                # Every try the client made, retries included (Team 1 sums its attempts the same way).
                "llm_attempts": sum(c.attempts for c in calls),
                "llm_seconds": round(sum(c.seconds for c in calls), 2),
                # Items the engines masked before the prompt was sent: a total, no per-label counts.
                "redactions": sum(c.redactions for c in calls),
                # Personal data found again in the prompt the model saw. Non-zero means something got through.
                "personal_data_left_in_prompt": sum(c.personal_data_left for c in calls),
                "prompts": [
                    {
                        "purpose": c.purpose,
                        "prompt_version": c.prompt_version,
                        "sha256": c.sha256,
                        "prompt_chars": c.prompt_chars,
                        "response_chars": c.response_chars,
                    }
                    for c in calls
                ],
            }
        )
        if any(c.system_text is not None for c in calls):
            # Redacted like the prompt the model received; the digest above is the hash of exactly this text.
            meta["prompt_texts"] = [
                {"purpose": c.purpose, "sha256": c.sha256, "system": c.system_text, "user": c.user_text} for c in calls
            ]
        return meta

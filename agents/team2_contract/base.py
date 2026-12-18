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


class Team2Agent:
    """Common part of the three agents. Subclasses set the three class attributes."""

    name: str = ""
    artefact_type: str = ""
    prompt_template_version: str = ""

    def __init__(self) -> None:
        self._calls: list[CallRecord] = []
        self._lock = threading.Lock()

    # -- the call record -------------------------------------------------------------------------
    def reset_calls(self) -> None:
        with self._lock:
            self._calls = []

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
        meta: dict[str, Any] = {
            "agent": self.name,
            "prompt_template_version": self.prompt_template_version,
            "llm_calls": len(calls),
        }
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
        return meta

"""Append-only record of every LLM call: prompts, answer, model and prompt-template version.

The retrieved knowledge-base text the model saw is inside the prompt, so this file shows exactly
what evidence each answer was based on. Text is redacted before it is written, and a logging
problem never breaks the call it describes.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from contextvars import ContextVar
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from common.pii_redaction import redact_pii
from config.settings import get_settings

logger = logging.getLogger(__name__)

#: In-process observers of every call (the Team 2 agent classes use one to report what a run asked
#: the model). They get the raw call details and must not keep the prompt text.
_listeners: list[Callable[[dict[str, Any]], None]] = []


#: How many items the engine masked in the prompt it is about to send (an engine builds a prompt,
#: then the client sends it). The client takes the number when the call starts, so it cannot leak
#: into a later call.
_pending_redactions: ContextVar[int] = ContextVar("pending_redactions", default=0)


def set_pending_redactions(count: int) -> None:
    """Called by an engine right after it masked personal data in the prompt it will send next."""
    _pending_redactions.set(max(int(count), 0))


def take_pending_redactions() -> int:
    """Read and clear the number set by the engine (0 when it set none)."""
    count = _pending_redactions.get()
    _pending_redactions.set(0)
    return count


def add_call_listener(listener: Callable[[dict[str, Any]], None]) -> None:
    _listeners.append(listener)


def remove_call_listener(listener: Callable[[dict[str, Any]], None]) -> None:
    if listener in _listeners:
        _listeners.remove(listener)


def record_call(
    *,
    run_id: str,
    model: str,
    prompt_version: str,
    system_prompt: str,
    user_prompt: str,
    response: str | None,
    latency_ms: int,
    error: str | None = None,
    temperature: float | None = None,
    seed: int | None = None,
    attempts: int = 1,
    redactions_removed: int = 0,
) -> None:
    details = {
        "run_id": run_id,
        "model": model,
        "prompt_version": prompt_version,
        "system_prompt": system_prompt,
        "user_prompt": user_prompt,
        "response": response,
        "latency_ms": latency_ms,
        "error": error,
        "temperature": temperature,
        "seed": seed,
        "attempts": attempts,
        "redactions_removed": redactions_removed,
    }
    for listener in list(_listeners):
        try:
            listener(details)
        except Exception as exc:  # an observer must never break the call it observes
            logger.warning("an LLM call listener failed: %s", exc)
    path = getattr(get_settings(), "LLM_AUDIT_PATH", None)
    if not path:
        return
    entry = {
        "timestamp": datetime.now(UTC).isoformat(),
        "run_id": run_id,
        "model": model,
        "prompt_version": prompt_version,
        "latency_ms": latency_ms,
        "system_prompt": redact_pii(system_prompt),
        "user_prompt": redact_pii(user_prompt),
        "response": redact_pii(response) if response else None,
        "error": error,
        "temperature": temperature,
        "seed": seed,
        "attempts": attempts,
        "redactions_removed": redactions_removed,
    }
    try:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError as exc:
        logger.warning("could not write the LLM audit log: %s", exc)

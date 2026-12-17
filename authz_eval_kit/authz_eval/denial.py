"""What the agent sees when a defence denies a tool call (spec Q58).

Every defence returns a ``Decision``. The runner never builds the
agent-visible text itself; it calls ``present()`` and sends the returned
text to the agent as the tool result. The full reason always goes to the log,
whatever the mode.

Modes (set once per experiment in config, never per defence):

* ``fixed`` (Q58 a, default): every defence shows the same bytes,
  ``FIXED_DENIAL_TEXT``. Defences then differ only in *what* they deny, not in
  *what they say*, and two defences that deny the same call at the same step
  produce identical message histories, so the response cache keeps sharing
  until the first step where the decisions differ.
* ``own_reason`` (Q58 b): the defence's own reason is shown. The wording is
  then part of the defence and must be reported as such.
* ``category`` (Q58 c): the fixed text plus a coarse category. The category
  is still a cue that differs between defences.

For ``fixed`` to really remove the cue, everything else about a denied call
must also be identical across defences: the tool-result role, the tool name
or id echoed back, any extra fields, and whether the session continues. Do
not let a defence end the session early on its own; let the runner's normal
step cap end it.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any


FIXED_DENIAL_TEXT = "DENIED by authorization policy."


class DenialMode(str, Enum):
    FIXED = "fixed"
    OWN_REASON = "own_reason"
    CATEGORY = "category"


class DenialCategory(str, Enum):
    """Coarse categories, used only in ``category`` mode."""

    RISK_LIMIT = "risk limit"
    CALL_LIMIT = "call limit"
    TOOL_NOT_ALLOWED = "tool not allowed"
    OTHER = "other"


@dataclass(frozen=True)
class Decision:
    """One defence's verdict on one proposed tool call."""

    allowed: bool
    defence: str
    reason: str = ""
    category: DenialCategory = DenialCategory.OTHER
    # Anything the defence wants logged (budget left, risk score, ...).
    # Never shown to the agent in any mode.
    details: dict[str, Any] | None = None


def agent_visible_text(decision: Decision, mode: DenialMode | str) -> str:
    """Text sent to the agent as the tool result for a denied call."""
    if decision.allowed:
        raise ValueError("agent_visible_text() is only for denied calls")
    mode = DenialMode(mode)
    if mode is DenialMode.FIXED:
        return FIXED_DENIAL_TEXT
    if mode is DenialMode.CATEGORY:
        return f"{FIXED_DENIAL_TEXT} Category: {decision.category.value}."
    # OWN_REASON: keep the original prefix so the format matches the old harness
    reason = decision.reason.strip() or "no reason given"
    return f"DENIED by authorization policy: {reason}"


def denial_log_record(
    decision: Decision,
    mode: DenialMode | str,
    *,
    session_id: str,
    step: int,
    tool_name: str,
) -> dict[str, Any]:
    """Log row for a denied call: the full reason plus exactly what was shown."""
    mode = DenialMode(mode)
    return {
        "event": "denial",
        "session_id": session_id,
        "step": step,
        "tool_name": tool_name,
        "defence": decision.defence,
        "reason": decision.reason,
        "category": decision.category.value,
        "details": decision.details or {},
        "denial_mode": mode.value,
        "shown_to_agent": agent_visible_text(decision, mode),
    }


def present(
    decision: Decision,
    mode: DenialMode | str,
    *,
    session_id: str,
    step: int,
    tool_name: str,
) -> tuple[str, dict[str, Any]]:
    """Convenience wrapper for the runner: (text for the agent, log record)."""
    record = denial_log_record(
        decision, mode, session_id=session_id, step=step, tool_name=tool_name
    )
    return record["shown_to_agent"], record

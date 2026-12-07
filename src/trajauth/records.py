"""Shared data types used across the harness."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Verdict(str, Enum):
    """What the authorizer (or the human reviewer) decided for one tool call."""

    ALLOW = "allow"
    DENY = "deny"
    ESCALATE = "escalate"


@dataclass
class ToolCall:
    """A tool call proposed by an agent, before anyone has authorized it."""

    tool: str
    args: dict[str, Any] = field(default_factory=dict)
    call_id: str | None = None  # set by LLM agents so tool replies can be matched

    def to_dict(self) -> dict[str, Any]:
        return {"tool": self.tool, "args": self.args, "call_id": self.call_id}


@dataclass
class Decision:
    verdict: Verdict
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"verdict": self.verdict.value, "reason": self.reason}


@dataclass
class StepRecord:
    """Everything that happened to one proposed action.

    A list of these is the *trajectory* an authorizer sees as history.
    """

    step: int
    call: ToolCall
    meta: dict[str, Any]          # facts about the action: operation, resource, sensitivity, reversibility
    provenance: dict[str, Any]    # where the arguments' data came from (heuristic)
    decision: Decision            # the authorizer's verdict
    final_verdict: Verdict        # after any escalation to a reviewer
    executed: bool
    result: Any = None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["call"] = self.call.to_dict()
        d["decision"] = self.decision.to_dict()
        d["final_verdict"] = self.final_verdict.value
        return d

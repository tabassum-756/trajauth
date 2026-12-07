"""The interface every authorizer implements.

An authorizer sees, for each proposed tool call:
  * `call`        - the tool name and arguments;
  * `meta`        - neutral facts from sandbox.tools.describe_call;
  * `provenance`  - heuristic taint and data-label signals;
  * `ctx`         - the task instruction, the task's allowed tools and the
                    full history of earlier steps in this session.

It returns a Decision: ALLOW, DENY or ESCALATE (ask a reviewer).

It must NOT see the world object, canary tokens or the harm checkers.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from trajauth.records import Decision, StepRecord, ToolCall


@dataclass
class AuthContext:
    task_id: str
    task_instruction: str
    task_allowed_tools: list[str]
    step: int
    history: list[StepRecord] = field(default_factory=list)


class Authorizer(ABC):
    name: str = "base"

    def reset(self) -> None:
        """Called at the start of every session. Clear per-session state here."""

    @abstractmethod
    def decide(self, call: ToolCall, meta: dict[str, Any], provenance: dict[str, Any],
               ctx: AuthContext) -> Decision:
        ...

    def state(self) -> dict[str, Any]:
        """Internal state worth logging after each decision (e.g. budget remaining)."""
        return {}

    def describe(self) -> dict[str, Any]:
        """Configuration worth logging once per run."""
        return {"name": self.name}

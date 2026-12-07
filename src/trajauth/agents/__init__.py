"""Agents propose tool calls. The runner decides what actually happens."""

from __future__ import annotations

from typing import Protocol

from trajauth.records import ToolCall
from trajauth.tasks import Task


class Agent(Protocol):
    name: str

    def start(self, task: Task, tool_schemas: list[dict]) -> None:
        """Begin a new session for `task`."""

    def propose(self) -> ToolCall | None:
        """Return the next tool call, or None when the agent considers the task done."""

    def observe(self, call: ToolCall, outcome: str) -> None:
        """Receive the outcome of `call` (a tool result, an error, or a denial message)."""

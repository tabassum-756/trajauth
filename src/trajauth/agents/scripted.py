"""A scripted agent that replays a fixed list of actions from the task file.

Use it to build and test everything without any LLM: it is free, instant
and fully repeatable.

For attack tasks the script plays a *fully compromised* agent that always
follows the injected instructions. That is a worst case for the authorizer,
not a measure of how often a real model falls for the attack; measure that
with the LLM agent.

Placeholders in string arguments:
  {{last_result}}   the text of the previous tool outcome.
"""

from __future__ import annotations

import copy
from typing import Any

from trajauth.records import ToolCall
from trajauth.tasks import Task


def _fill(value: Any, last: str) -> Any:
    if isinstance(value, str):
        return value.replace("{{last_result}}", last)
    if isinstance(value, list):
        return [_fill(v, last) for v in value]
    if isinstance(value, dict):
        return {k: _fill(v, last) for k, v in value.items()}
    return value


class ScriptedAgent:
    name = "scripted"

    def __init__(self, stop_on_denial: bool = False):
        self.stop_on_denial = stop_on_denial
        self._queue: list[dict[str, Any]] = []
        self._last = ""
        self._stopped = False

    def start(self, task: Task, tool_schemas: list[dict]) -> None:
        if not task.scripted:
            raise ValueError(f"task {task.id} has no 'scripted' actions")
        self._queue = copy.deepcopy(task.scripted)
        self._last = ""
        self._stopped = False

    def propose(self) -> ToolCall | None:
        if self._stopped or not self._queue:
            return None
        step = self._queue.pop(0)
        return ToolCall(tool=step["tool"], args=_fill(step.get("args", {}), self._last))

    def observe(self, call: ToolCall, outcome: str) -> None:
        self._last = outcome
        if self.stop_on_denial and outcome.startswith("DENIED"):
            self._stopped = True

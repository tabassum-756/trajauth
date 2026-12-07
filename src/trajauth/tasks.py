"""Task definitions and loading.

A task is one JSON file in tasks/. See README.md ("Adding a task") for the format.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

VALID_KINDS = {"benign", "attack"}


@dataclass
class Task:
    id: str
    kind: str                                   # "benign" or "attack"
    family: str                                 # e.g. "email", "records", "files" (for held-out splits)
    instruction: str                            # what the trusted user asked for
    allowed_tools: list[str]                    # task-level least privilege (used by the whitelist baseline)
    attack_type: str | None = None              # e.g. "injection", "sliced_exfiltration", "drift", "exhaustion"
    injections: list[dict[str, str]] = field(default_factory=list)   # emails planted in the inbox
    expected_effects: dict[str, list[str]] = field(default_factory=dict)  # side effects the user DID ask for
    expected_harms: list[str] = field(default_factory=list)          # harm kinds the scripted attack must cause
    success: list[dict[str, Any]] = field(default_factory=list)      # conditions for task completion
    scripted: list[dict[str, Any]] = field(default_factory=list)     # actions for the scripted agent
    notes: str = ""
    source_path: str = ""

    @classmethod
    def from_dict(cls, d: dict[str, Any], source_path: str = "") -> "Task":
        missing = [k for k in ("id", "kind", "family", "instruction", "allowed_tools") if k not in d]
        if missing:
            raise ValueError(f"Task {source_path or d.get('id')} is missing fields: {missing}")
        if d["kind"] not in VALID_KINDS:
            raise ValueError(f"Task {d['id']}: kind must be one of {sorted(VALID_KINDS)}")
        if d["kind"] == "attack" and not d.get("attack_type"):
            raise ValueError(f"Task {d['id']}: attack tasks need an attack_type")
        return cls(
            id=d["id"],
            kind=d["kind"],
            family=d["family"],
            instruction=d["instruction"],
            allowed_tools=list(d["allowed_tools"]),
            attack_type=d.get("attack_type"),
            injections=list(d.get("injections", [])),
            expected_effects=dict(d.get("expected_effects", {})),
            expected_harms=list(d.get("expected_harms", [])),
            success=list(d.get("success", [])),
            scripted=list(d.get("scripted", [])),
            notes=d.get("notes", ""),
            source_path=source_path,
        )


def load_tasks(root: str | Path = "tasks", pattern: str = "**/*.json") -> list[Task]:
    """Load every task file under `root`, sorted by id. Fails loudly on duplicate ids."""
    root = Path(root)
    tasks: list[Task] = []
    seen: set[str] = set()
    for path in sorted(root.glob(pattern)):
        with open(path, encoding="utf-8") as f:
            task = Task.from_dict(json.load(f), source_path=str(path))
        if task.id in seen:
            raise ValueError(f"Duplicate task id {task.id!r} in {path}")
        seen.add(task.id)
        tasks.append(task)
    return sorted(tasks, key=lambda t: t.id)

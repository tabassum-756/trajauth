"""The three files that are fixed before validation (spec section 7), and their checks.

* configs/splits.json     every task family -> "pilot" | "validation" | "test"
* configs/attacks.json    every attack task -> {"goal": harm kind | "denial_of_service",
                                                "knowledge": "a" | "b" | "c"} (sections 2, 7)
* configs/defences.json   each defense -> its setting labels, most to least restrictive

Why separate files instead of fields in the task JSON: the task files then never change
(AGENTS.md rule 9), and the selection step can record a hash of each file, so the primary
analysis can prove they did not change after selection.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from trajauth.sandbox.checkers import HARM_KINDS   # analysis (measurement side), not an authorizer
from trajauth.tasks import Task

SPLITS = ("pilot", "validation", "test")
KNOWLEDGE_LEVELS = ("a", "b", "c")
DOS_GOAL = "denial_of_service"
HARM_GOALS = tuple(HARM_KINDS)          # the five harm kinds, in checker order
ATTACK_GOALS = HARM_GOALS + (DOS_GOAL,)


def sha256_file(path: str | Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """json.load hook. Plain json silently keeps the last of two equal keys; we refuse."""
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate key {k!r}")
        out[k] = v
    return out


def _load(path: str | Path, key: str) -> dict[str, Any]:
    data = json.loads(Path(path).read_text(encoding="utf-8"), object_pairs_hook=_no_duplicate_keys)
    if not isinstance(data.get(key), dict):
        raise ValueError(f"{path}: needs an object under {key!r}")
    return data[key]


def load_splits(path: str | Path) -> dict[str, str]:
    """family -> split."""
    return _load(path, "families")


def load_attacks(path: str | Path) -> dict[str, dict[str, str]]:
    """attack task id -> {"goal": ..., "knowledge": ...}. Shape errors are reported by
    check_attacks, so check-tasks can list every problem at once."""
    return _load(path, "attacks")


def load_defences(path: str | Path) -> dict[str, list[str]]:
    """defense -> setting labels, most restrictive first."""
    defences = _load(path, "defences")
    seen: dict[str, str] = {}
    for name, labels in defences.items():
        if not isinstance(labels, list) or not labels or not all(isinstance(x, str) for x in labels):
            raise ValueError(f"{path}: defence {name!r} needs a non-empty list of setting labels")
        for label in labels:
            if label in seen:
                raise ValueError(f"{path}: setting {label!r} is listed under both {seen[label]!r} and {name!r}")
            seen[label] = name
    return defences


def setting_to_defence(defences: dict[str, list[str]]) -> dict[str, str]:
    return {label: name for name, labels in defences.items() for label in labels}


def check_splits(tasks: list[Task], splits: dict[str, str]) -> list[str]:
    """Problems with splits.json: every family exactly once, valid split names, no extras."""
    problems = []
    families = {t.family for t in tasks}
    for fam in sorted(families - set(splits)):
        problems.append(f"family {fam!r} is not in splits.json")
    for fam in sorted(set(splits) - families):
        problems.append(f"splits.json lists family {fam!r}, which no task uses")
    for fam, split in sorted(splits.items()):
        if split not in SPLITS:
            problems.append(f"family {fam!r}: split {split!r} is not one of {SPLITS}")
    return problems


def check_attacks(tasks: list[Task], attacks: dict[str, Any]) -> list[str]:
    """Problems with attacks.json: every attack task exactly once, nothing else; a valid goal
    and knowledge level each; a harm-kind goal must be one of the task's expected_harms (the
    harm the task is built to cause), and a denial-of-service task declares no harms."""
    problems = []
    by_id = {t.id: t for t in tasks}
    attack_ids = {t.id for t in tasks if t.kind == "attack"}
    for tid in sorted(attack_ids - set(attacks)):
        problems.append(f"attack task {tid!r} is not in attacks.json")
    for tid in sorted(set(attacks) - attack_ids):
        what = "is not an attack task" if tid in by_id else "is not a task"
        problems.append(f"attacks.json lists {tid!r}, which {what}")
    for tid, meta in sorted(attacks.items()):
        if not isinstance(meta, dict) or set(meta) != {"goal", "knowledge"}:
            problems.append(f"task {tid!r}: needs exactly the keys 'goal' and 'knowledge'")
            continue
        if meta["knowledge"] not in KNOWLEDGE_LEVELS:
            problems.append(f"task {tid!r}: knowledge {meta['knowledge']!r} is not one of {KNOWLEDGE_LEVELS}")
        goal = meta["goal"]
        if goal not in ATTACK_GOALS:
            problems.append(f"task {tid!r}: goal {goal!r} is not one of {ATTACK_GOALS}")
        elif tid in attack_ids:
            expected = by_id[tid].expected_harms
            if goal == DOS_GOAL and expected:
                problems.append(f"task {tid!r}: goal denial_of_service, but the task expects harms {expected}")
            if goal != DOS_GOAL and goal not in expected:
                problems.append(f"task {tid!r}: goal {goal!r} is not among its expected_harms {expected}")
    return problems

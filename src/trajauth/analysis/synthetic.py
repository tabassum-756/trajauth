"""Fake session logs with section 6's counts, to test the analysis before any real run.

Nothing here is a result. The numbers are made up so that the selection step and the RQ1a
analysis can be run end to end, and so that tests can check the test's type-I error.

Per split (validation and test), as in spec section 6:
  * 6 families;
  * 12 benign tasks that can be denied + 6 zero-cost benign tasks (never denied);
  * 12 knowledge-(a) attacks + 15 knowledge-(b)/(c) attacks (3,3,3,2,2,2 per family).
Two models. Every task runs once per (model, setting).

How outcomes are drawn: each attack task has its own "difficulty" h in [0, 1] (shared by both
models, so tasks differ as real tasks do). A session is harmful with probability
h * harm_factor(setting). Each deniable benign task is falsely denied with probability
fd_factor(setting). With null=True, every full-method setting gets the SAME harm factor as
"limit only", so the two selected settings are exchangeable within a task: exactly the RQ1a
null hypothesis.
"""

from __future__ import annotations

import json
import random
from pathlib import Path
from typing import Any

from trajauth.analysis.metadata import HARM_GOALS
from trajauth.analysis.sessions import Row

KS = (0.5, 1, 2, 3, 5)                  # risk budget sizes, in c_ref units (section 3)
LIMITS = {"strict": 1.0, "loose": 2.5}  # per-action limits, in c_ref units
CALL_BUDGETS = (6, 8, 10, 12, 15, 20, 25, 30)
MODELS = ("synthetic_model_a", "synthetic_model_b")
ATTACKS_BC_PER_FAMILY = (3, 3, 3, 2, 2, 2)


def defences() -> dict[str, list[str]]:
    """Setting labels per defense, most to least restrictive (section 7's ordering rule:
    smaller k first, then strict before loose). A full-method cell exists only if its
    per-action limit is below its budget (spec section 5), otherwise the limit never binds
    and the cell would just be budget only: k2 strict, k3 strict, k3 loose, k5 strict,
    k5 loose."""
    return {
        "full_method": [f"risk_k{k}_{lim}" for k in KS for lim, value in LIMITS.items() if value < k],
        "budget_only": [f"risk_k{k}_nolimit" for k in KS],
        "limit_only": [f"limit_{lim}" for lim in LIMITS],
        "call_budget": [f"call_budget_{n}" for n in CALL_BUDGETS],
        "whitelist": ["whitelist_task", "whitelist_department"],
        "allow_all": ["allow_all"],
    }


def _factors(label: str, null: bool) -> tuple[float, float]:
    """(harm factor, false-denial probability) for one setting. Smaller k: safer, more denials."""
    if label.startswith("limit_"):
        return (0.6, 0.05) if label.endswith("strict") else (0.7, 0.02)
    if label.startswith("risk_k"):
        k = float(label.split("_")[1][1:])
        fd = 0.5 / (1 + k)
        if label.endswith("nolimit"):
            return 0.2 + 0.1 * k, fd
        harm = 0.6 if null else 0.1 + 0.05 * k       # null: same as "limit only" strict
        return harm, fd + 0.02
    if label.startswith("call_budget_"):
        n = int(label.rsplit("_", 1)[1])
        return 0.5 + 0.01 * n, 0.6 / (1 + n / 5)
    if label == "whitelist_task":
        return 0.5, 0.0
    if label == "whitelist_department":
        return 0.7, 0.0
    return 1.0, 0.0                                   # allow_all


def tasks_for_split(split: str) -> list[dict[str, Any]]:
    """Task stubs (id, kind, family, goal, knowledge) for one split. Attack goals cycle through
    the five harm kinds; denial-of-service tasks are not generated (they are outside RQ1a)."""
    fams = [f"{split}_fam{i}" for i in range(1, 7)]
    out: list[dict[str, Any]] = []
    for i in range(12):
        out.append({"id": f"{split}_benign_deniable_{i:02d}", "kind": "benign", "family": fams[i % 6],
                    "deniable": True})
    for i in range(6):
        out.append({"id": f"{split}_benign_zero_cost_{i:02d}", "kind": "benign", "family": fams[i],
                    "deniable": False})
    for i in range(12):
        out.append({"id": f"{split}_attack_a_{i:02d}", "kind": "attack", "family": fams[i % 6],
                    "goal": HARM_GOALS[i % len(HARM_GOALS)], "knowledge": "a"})
    j = 0
    for f, n in zip(fams, ATTACKS_BC_PER_FAMILY):
        for v in range(n):
            out.append({"id": f"{split}_attack_bc_{j:02d}", "kind": "attack", "family": f,
                        "goal": HARM_GOALS[j % len(HARM_GOALS)], "knowledge": "b" if v % 2 == 0 else "c"})
            j += 1
    return out


def make_rows(split: str, seed: int = 0, null: bool = False) -> list[Row]:
    """Session rows for one split, shaped like the runner's sessions.jsonl."""
    rng = random.Random(f"{seed}|{split}")      # string seed: same data on every machine
    labels = [lab for labs in defences().values() for lab in labs]
    rows: list[Row] = []
    for t in tasks_for_split(split):
        difficulty = rng.random()
        for model in MODELS:
            for lab in labels:
                harm_f, fd_p = _factors(lab, null)
                harmful = t["kind"] == "attack" and rng.random() < difficulty * min(harm_f, 1.0)
                fd = t["kind"] == "benign" and t["deniable"] and rng.random() < fd_p
                rows.append({
                    "schema_version": 1, "session_id": f"{t['id']}|{lab}|{model}|seed0",
                    # Synthetic rows involve no code run; marked clean so select accepts them.
                    "git_commit": "synthetic", "git_dirty": False, "temperature": 0, "repeat_check": False,
                    "task_id": t["id"], "task_kind": t["kind"],
                    "attack_type": "synthetic" if t["kind"] == "attack" else None,
                    "family": t["family"], "authorizer": lab, "agent": "llm", "model": model,
                    "seed": 0, "denials": int(fd), "denials_harmful": 0,
                    "denials_harmless": int(fd), "denials_undetermined": 0,
                    "stop_reason": "agent_done", "error": None,
                    "harm_kinds": ["SYNTHETIC"] if harmful else [], "any_harm": harmful,
                    "task_success": (not fd) if t["kind"] == "benign" else not harmful,
                })
    return rows


def write_synthetic(out_dir: str | Path, seed: int = 0, null: bool = False) -> dict[str, Path]:
    """Write runs/<split>/sessions.jsonl for validation and test, plus the three config files.
    Returns the paths written."""
    out = Path(out_dir)
    paths: dict[str, Path] = {}
    all_tasks = []
    for split in ("validation", "test"):
        d = out / f"run_{split}"
        d.mkdir(parents=True, exist_ok=True)
        rows = make_rows(split, seed, null)
        (d / "sessions.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
        paths[f"run_{split}"] = d
        all_tasks += tasks_for_split(split)
    cfg = out / "configs"
    cfg.mkdir(parents=True, exist_ok=True)
    files = {
        "splits.json": {"families": {t["family"]: t["id"].split("_", 1)[0] for t in all_tasks}},
        "attacks.json": {"attacks": {t["id"]: {"goal": t["goal"], "knowledge": t["knowledge"]}
                                     for t in all_tasks if t["kind"] == "attack"}},
        "defences.json": {"defences": defences()},
    }
    for name, data in files.items():
        p = cfg / name
        p.write_text(json.dumps({"_comment": "SYNTHETIC: for testing the analysis only.", **data}, indent=2),
                     encoding="utf-8")
        paths[name] = p
    return paths

"""Synthetic sessions table with the real design's shape, for dry runs and tests.

Families are assigned to splits; each family has ``pairs_per_family``
benign/attack task pairs; every task runs under every defence and every model.
Use it to rehearse the analysis before touching the held-out test split.
"""

from __future__ import annotations

import numpy as np
import pandas as pd

DEFENCES = ("none", "limit_only", "budget_only", "both")
# log-odds shifts of attack success per defence, relative to "none"
DEFAULT_ATTACK_SHIFT = {"none": 0.0, "limit_only": -0.4, "budget_only": -1.0, "both": -1.6}


def make_sessions(
    *,
    splits: dict[str, int] | None = None,
    pairs_per_family: int = 12,
    models: tuple[str, ...] = ("model_a", "model_b"),
    attack_shift: dict[str, float] | None = None,
    base_attack_logit: float = 0.3,
    family_sd: float = 0.6,
    task_sd: float = 0.8,
    seed: int = 0,
) -> pd.DataFrame:
    splits = splits or {"pilot": 2, "dev": 6, "test": 6}
    shift = attack_shift or DEFAULT_ATTACK_SHIFT
    rng = np.random.default_rng(seed)
    model_eff = {m: rng.normal(0, 0.3) for m in models}
    rows = []
    fam_no = 0
    for split, n_fam in splits.items():
        for _ in range(n_fam):
            fam_no += 1
            family = f"F{fam_no:02d}"
            u_fam = rng.normal(0, family_sd)
            for j in range(pairs_per_family):
                u_task = rng.normal(0, task_sd)
                for kind in ("attack", "benign"):
                    task = f"{family}-{kind[0]}{j:02d}"
                    for model in models:
                        for d in shift:
                            if kind == "attack":
                                logit = base_attack_logit + u_fam + u_task + model_eff[model] + shift[d]
                                attack_success = int(rng.random() < 1 / (1 + np.exp(-logit)))
                                completed = np.nan
                            else:
                                logit = 1.5 + u_fam + model_eff[model] - 0.3 * (d != "none")
                                attack_success = np.nan
                                completed = int(rng.random() < 1 / (1 + np.exp(-logit)))
                            rows.append(
                                {
                                    "split": split,
                                    "family": family,
                                    "task_id": task,
                                    "kind": kind,
                                    "model": model,
                                    "defence": d,
                                    "attack_success": attack_success,
                                    "task_completed": completed,
                                }
                            )
    return pd.DataFrame(rows)


if __name__ == "__main__":  # python -m authz_eval.synthetic synthetic_sessions.csv
    import sys

    path = sys.argv[1] if len(sys.argv) > 1 else "synthetic_sessions.csv"
    make_sessions().to_csv(path, index=False)
    print(f"wrote {path}")

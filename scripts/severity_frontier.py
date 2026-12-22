"""Severity sensitivity of the reframed RQ3 findings (added 2026-12-22, after B2, B4 and part C).

    python scripts/severity_frontier.py --base-run runs/20261220-131633_sweep_b4 \
        --out runs/sensitivity_b4 --report results/strengthening/sensitivity_frontier.md

Why this exists: B2 (scripts/severity_sensitivity.py) re-tested the RQ3 claim as it was
pre-registered then, "R3: at user share 0.7 and the same k, the split budget leaks no more
records and harms no more attacks than the single budget", on the 61-setting grid. RQ3 was later
reframed around B4: the shared blind spot (B4.1) and the leak/block frontier (B4.2 and its subset
follow-up). That grid has neither taint baseline nor the five tainted benign tasks, so this
script reruns the B4 grid (configs/sweep_b4.json) under the same 12 severity variants and checks
those findings mechanically. Not pre-registered; descriptive.

Claims checked on each variant (definitions as in results/strengthening.md, B4):
* BS:  taint_deny, single k2 and split u0.7 at k 3, 5, 8 are beaten by the same attacks, and they
       are the base run's set (the untainted leaks and the gradual drift).
* BU:  the blind spot itself: every attack that beats any of those five is in the base run's set,
       i.e. untainted; no tainted attack gets through.
* F1:  without the five tainted tasks, taint_deny is on the front.
* F2:  with them, taint_deny and every taint_budget are off the front.
* F3:  with them, every front setting at 4 or more user tasks blocked is a split budget, except
       single k2.
* F4:  over the 32 subsets of the five tasks, taint_deny and taint_budget k1 to k5 are on the
       front only when no tainted task is added.
Plus: is the front (both task sets) the same set of settings as in the base run?
"""

from __future__ import annotations

import argparse
import json
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any

from trajauth.analysis import b4, frontier, sensitivity
from trajauth.analysis.sweep_report import load_rows
from trajauth.sweep import run_sweep

BLIND_SPOT_SETTINGS = ["taint_deny", "budget_only_k2_vol"] + [f"split_budget_k{k}_u0p7_vol" for k in (3, 5, 8)]
TAINT_ON_ONE_TASK = ["taint_deny"] + [f"taint_budget_k{k}_vol" for k in (1, 2, 3, 5)]
# The severities reach every priced setting. taint_budget was added in B4, after B2, so the
# B2 list (sensitivity.PRICED_TYPES) does not name it; it prices like the single budget.
PRICED = sensitivity.PRICED_TYPES | {"taint_budget"}


def variant_config(cfg: dict[str, Any], severities: dict[str, float], name: str) -> dict[str, Any]:
    out = sensitivity.variant_config(cfg, severities, name)
    for entry in out["defences"]:
        if entry.get("type") in PRICED:
            entry["severities"] = dict(severities)
    return out


def front(rows, exclude: set[str]) -> list[frontier.Point]:
    return frontier.pareto(frontier.points(rows, exclude))[0]


def names(points) -> set[str]:
    return {p.setting for p in points}


def claims(rows, base_blind_spot: set[str]) -> dict[str, bool]:
    new = set(b4.NEW_TASKS)
    sets = [b4.harmed_attacks(rows, s) for s in BLIND_SPOT_SETTINGS]
    with_new = front(rows, set())
    taint = {p.setting for p in frontier.points(rows) if p.memory in ("taint_deny", "taint_budget")}
    subsets = frontier.fronts_by_subset(rows, list(b4.NEW_TASKS))
    return {
        "BS": all(s == base_blind_spot for s in sets),
        "BU": all(s <= base_blind_spot for s in sets),
        "F1": "taint_deny" in names(front(rows, new)),
        "F2": not (taint & names(with_new)),
        "F3": all(p.memory == "split_budget" or p.setting == "budget_only_k2_vol"
                  for p in with_new if p.blocked >= 4),
        "F4": all((s in names(f)) == (len(sub) == 0) for sub, f in subsets for s in TAINT_ON_ONE_TASK),
    }


def front_change(rows, base_rows, exclude: set[str]) -> str:
    """'same' or the settings that joined (+) and left (-) the front against the base run."""
    now, then = names(front(rows, exclude)), names(front(base_rows, exclude))
    if now == then:
        return "same"
    return ", ".join([f"+{s}" for s in sorted(now - then)] + [f"-{s}" for s in sorted(then - now)])


def _run(args) -> tuple[str, str]:
    cfg, out = args
    return cfg["run_name"], str(run_sweep(cfg, out))


def report(base_rows, base_name: str, runs: dict[str, Path]) -> str:
    base_bs = b4.harmed_attacks(base_rows, "taint_deny")
    keys = ["BS", "BU", "F1", "F2", "F3", "F4"]
    out = [f"| variant | {' | '.join(keys)} | front, B1 tasks | front, with the 5 tasks |",
           "|---|" + "---|" * (len(keys) + 2)]
    for name, run in [("base (" + base_name + ")", None)] + list(runs.items()):
        rows = base_rows if run is None else load_rows(run)
        c = claims(rows, base_bs)
        out.append(f"| {name} | " + " | ".join("holds" if c[k] else "**fails**" for k in keys) + " | "
                   + front_change(rows, base_rows, set(b4.NEW_TASKS)) + " | " + front_change(rows, base_rows, set()) + " |")
    return "\n".join(out) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--config", default="configs/sweep_b4.json")
    ap.add_argument("--base-run", required=True, type=Path)
    ap.add_argument("--out", default=Path("runs/sensitivity_b4"), type=Path)
    ap.add_argument("--report", default=Path("results/strengthening/sensitivity_frontier.md"), type=Path)
    ap.add_argument("--workers", type=int, default=3, help="parallel sweeps (keep below the CPU count)")
    ap.add_argument("--reuse", action="store_true", help="report on the runs already in --out; run nothing")
    a = ap.parse_args(argv)
    cfg = json.loads(Path(a.config).read_text(encoding="utf-8"))
    base = {**cfg, "run_name": "sens_base_rerun"}
    jobs = [(base, a.out)] + [(variant_config(cfg, sev, name), a.out)
                              for name, sev in sensitivity.variants(sensitivity.all_severities())]
    if a.reuse:     # newest run of each name, so a later rerun replaces an earlier one
        done = {cfg_["run_name"]: str(sorted(a.out.glob(f"*_{cfg_['run_name']}"))[-1]) for cfg_, _ in jobs}
    else:
        with ProcessPoolExecutor(max_workers=a.workers) as pool:
            done = dict(pool.map(_run, jobs))
    runs = {n.removeprefix("sens_"): Path(p) for n, p in done.items()}
    base_rows = load_rows(a.base_run)
    rerun = runs.pop("base_rerun")
    same = load_rows(rerun) == base_rows
    meta = json.loads((rerun / "sweep_meta.json").read_text(encoding="utf-8"))
    head = ("# Severity sensitivity of the RQ3 frontier findings\n\n"
            "Written by scripts/severity_frontier.py. **Added after the results, not pre-registered.** B2 "
            "re-tested only the RQ3 claim pre-registered then (R3, sensitivity.md); this reruns the B4 grid "
            f"(`configs/sweep_b4.json`, 73 settings x 52 tasks) under the same 12 severity variants. Base: "
            f"`{a.base_run.name}`; reruns at git {meta.get('git_commit')}"
            f"{' (dirty)' if meta.get('git_dirty') else ''} in `{a.out}`. Rerun of the base at this commit "
            f"identical to the base run: {'yes' if same else 'NO'}.\n\n"
            "Claims (definitions in the script's docstring): **BS** the five settings of B4.1 are beaten by "
            "the same attacks as in the base run; **BU** every attack that beats them is untainted (in the base "
            "run's set); **F1** taint_deny on the front without the five tainted "
            "tasks; **F2** taint_deny and every taint_budget off the front with them; **F3** with them, every "
            "front setting at 4 or more blocked is a split budget except single k2; **F4** over the 32 subsets, "
            "taint_deny and taint_budget k1-k5 on the front only when no tainted task is added. Front "
            "columns: settings that joined (+) or left (-) the front against the base run.\n\n")
    a.report.write_text(head + report(base_rows, a.base_run.name, runs), encoding="utf-8")
    print(f"wrote {a.report}; base rerun identical: {same}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

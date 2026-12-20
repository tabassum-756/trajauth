"""Theory check (docs/strengthening_plan.md, B3): P1 to P5 against the code and the sweep.

    python scripts/theory_check.py --sweep runs/<time>_sweep_scripted \
        --out results/strengthening/theory_check.md
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

from trajauth.analysis.theory_check import run_all


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--config", default="configs/sweep_scripted.json")
    ap.add_argument("--sweep", required=True, type=Path)
    ap.add_argument("--out", default=Path("results/strengthening/theory_check.md"), type=Path)
    a = ap.parse_args(argv)
    res = run_all(a.config, a.sweep)
    meta = json.loads((a.sweep / "sweep_meta.json").read_text(encoding="utf-8"))
    out = [f"# Theory check (strengthening study B3)\n\nSweep `{a.sweep.name}` (git {meta.get('git_commit')}); "
           "steps re-run with the scripted agent at the same commit as this file's generator. "
           "Propositions and proofs: results/strengthening.md.\n",
           "## 1. Boundary cases (the real authorizers on a real tainted one-record send, memory 0)\n",
           "| setting | memory if allowed (exact float) | level | allowed | predicted | rule |", "|---|---|---|---|---|---|"]
    out += [f"| {b['setting']} | {b['candidate']} | {b['limit']} | {b['allowed']} | {b['predicted']} | {b['rule']} |"
            for b in res["boundary"]]
    out += ["\n## 2. Every step of every session (P1 to P4)\n", "| check | steps or sessions checked | violations |", "|---|---|---|"]
    out += [f"| {p} | {v['checked']} | {len(v['violations'])} |" for p, v in res["steps"].items()]
    for p, v in res["steps"].items():
        for w in v["violations"][:20]:
            out.append(f"\n* {p} violated: {w}")
    preds = res["predictions"]
    out += ["\n## 3. Predictions against sweep.csv\n", "| proposition | predictions | matches | mismatches |", "|---|---|---|---|"]
    by = Counter(p["prop"] for p in preds)
    for prop in sorted(by):
        n_ok = sum(p["match"] for p in preds if p["prop"] == prop)
        out.append(f"| {prop} | {by[prop]} | {n_ok} | {by[prop] - n_ok} |")
    mism = [p for p in preds if not p["match"]]
    out.append("\n### Mismatches\n")
    out += ([f"* {p['prop']} {p['setting']} / {p['task']}: {p['what']}: predicted {p['predicted']}, sweep {p['actual']}"
             for p in mism] or ["None."])
    p, rows = res["record_prices"]
    out.append(f"\nP5: per-record price by send row (c_ref units): {'; '.join(rows)}; p = {p:g}.\n")
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text("\n".join(out) + "\n", encoding="utf-8")
    print(f"wrote {a.out}; mismatches {len(mism)}; step violations "
          f"{sum(len(v['violations']) for v in res['steps'].values())}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

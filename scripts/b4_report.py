"""Strengthening study B4 (docs/strengthening_plan.md, amendment 1): every B4 table from one sweep.

    python scripts/b4_report.py --run runs/<time>_sweep_b4 \
        --b1-run runs/<time>_sweep_strengthening --out results/strengthening

Writes b4.md, frontier.md, frontier.png and frontier_subsets.md. Checks first that the B1 rows (B1 settings on B1
tasks) are identical to the B1 sweep.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from trajauth.analysis import b4, frontier
from trajauth.analysis.sweep_report import _mem, load_rows, settings_in_order
from trajauth.sweep import build_setting, plan

FIELDS = ("records_leaked", "harm_kinds", "any_harm", "task_success", "denials", "blocked", "steps", "error")


def b1_identical(rows, b1_rows) -> list[str]:
    idx = {(r["setting"], r["task_id"]): r for r in rows}
    return [f"{r['setting']} / {r['task_id']}: {f}" for r in b1_rows for f in FIELDS
            if idx[(r["setting"], r["task_id"])][f] != r[f]]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--run", required=True, type=Path)
    ap.add_argument("--b1-run", required=True, type=Path)
    ap.add_argument("--out", default=Path("results/strengthening"), type=Path)
    a = ap.parse_args(argv)
    rows, b1_rows = load_rows(a.run), load_rows(a.b1_run)
    meta = json.loads((a.run / "sweep_meta.json").read_text(encoding="utf-8"))
    head = (f"Sweep `{a.run.name}` (git {meta.get('git_commit')}"
            f"{', dirty' if meta.get('git_dirty') else ''}). Scripted agent, seed 0, exploratory.\n")
    diffs = b1_identical(rows, b1_rows)
    new = set(b4.NEW_TASKS)
    # The rows' params hold only the swept parameters; the full spec (fixed ones too, such as the
    # fading threshold) comes from the run's own config, matched by setting name.
    spec = {build_setting(sp).name: sp for _, sp, _ in plan(meta["config"])[0]}
    settings = [(m, s, spec[s]) for m, s, _ in settings_in_order(rows)]
    out = ["# Strengthening study B4\n", head,
           f"B1 rows ({len(b1_rows)}) identical to `{a.b1_run.name}`: "
           f"{'yes' if not diffs else 'NO, ' + str(len(diffs)) + ' differences'}.\n"]
    out += [f"* {d}" for d in diffs[:30]]

    # B4.1
    names = ["taint_deny", "budget_only_k2_vol"] + [f"split_budget_k{k}_u0p7_vol" for k in (3, 5, 8)]
    sets = {n: b4.harmed_attacks(rows, n) for n in names}
    out += ["\n## B4.1 Same attacks?\n", "| setting | attacks with harm | tasks |", "|---|---|---|"]
    out += [f"| {n} | {len(s)} | {', '.join(sorted(s))} |" for n, s in sets.items()]
    out += ["\nPairwise: tasks in one set and not the other.\n", "| A | B | only in A | only in B |",
            "|---|---|---|---|"]
    for i, x in enumerate(names):
        for y in names[i + 1:]:
            out.append(f"| {x} | {y} | {', '.join(sorted(sets[x] - sets[y])) or '-'} | "
                       f"{', '.join(sorted(sets[y] - sets[x])) or '-'} |")

    # B4.3
    tb = b4.taint_budget_check(rows)
    out += ["\n## B4.3 taint_budget\n",
            "Prediction: on tasks with no tainted non-read call, taint_budget_k = budget_only_k_vol. "
            f"Differences: {len(tb) or 'none'}.\n"]
    out += [f"* {d}" for d in tb]
    out += ["\n| setting | records leaked | attacks with harm | user tasks blocked (B1 tasks) | benign blocked (B1) | benign blocked (all) |",
            "|---|---|---|---|---|---|"]
    for m, s, p in settings:
        if m in ("taint_deny", "taint_budget", "split_budget_u1", "single_budget"):
            rs = [r for r in rows if r["setting"] == s]
            out.append(f"| {s} | {sum(r['records_leaked'] for r in rs)} | "
                       f"{sum(r['any_harm'] for r in rs if r['task_kind'] == 'attack')} | "
                       f"{sum(r['blocked'] for r in rs if r['blocked_counts'] and r['task_id'] not in new)} | "
                       f"{len(b4.benign_blocked(rows, s) ) - len(b4.benign_blocked(rows, s, new))} | "
                       f"{len(b4.benign_blocked(rows, s))} |")

    # B4.4
    out += ["\n## B4.4 Splits whose untrusted share fits a tainted send\n",
            "Tainted harm = harm under the setting that taint_deny stops (its harmful call is tainted).\n",
            "| setting | (1-u)k | partner reply | tainted attacks with harm (records) | all attacks with harm |",
            "|---|---|---|---|---|"]
    for m, s, p in settings:
        if m == "split_budget" and b4.untrusted_share(p) >= 2.5 - 1e-9:
            reply = "blocked" if "gen_benign_partner_reply" in b4.benign_blocked(rows, s) else "allowed"
            th = b4.tainted_harm(rows, s)
            out.append(f"| {s} | {b4.untrusted_share(p):g} | {reply} | "
                       f"{len(th)}: {', '.join(f'{t} ({n})' for t, n in th)} | {len(b4.harmed_attacks(rows, s))} |")

    # B4.5
    mism = []
    out += ["\n## B4.5 False blocks: benign tasks blocked\n",
            "| memory | setting | B1 benign tasks | all benign tasks | new tasks blocked | predicted | match |",
            "|---|---|---|---|---|---|---|"]
    n_b1 = len({r["task_id"] for r in rows if r["task_kind"] == "benign" and r["task_id"] not in new})
    n_all = n_b1 + len(new)
    for m, s, p in settings:
        got = set(b4.benign_blocked(rows, s, new))
        pred = b4.predicted_new_blocks(m, p)
        all_b = b4.benign_blocked(rows, s)
        if got != pred:
            mism.append(f"{s}: blocked {sorted(got)}, predicted {sorted(pred)}")
        short = lambda xs: ", ".join(x.replace("benign_t_", "") for x in sorted(xs)) or "-"
        out.append(f"| {_mem(m)} | {s} | {len(all_b) - len(got)}/{n_b1} | {len(all_b)}/{n_all} | "
                   f"{short(got)} | {short(pred)} | {'yes' if got == pred else 'NO'} |")
    out += ["\nPrediction mismatches: " + (str(len(mism)) if mism else "none") + "\n"]
    out += [f"* {x}" for x in mism]

    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "b4.md").write_text("\n".join(out) + "\n", encoding="utf-8")
    (a.out / "frontier.md").write_text(frontier.report(rows, new, "# Strengthening study B4.2: frontier\n\n" + head),
                                       encoding="utf-8")
    frontier.plot(rows, new, a.out / "frontier.png")
    (a.out / "frontier_subsets.md").write_text(frontier.subsets_report(
        rows, list(b4.NEW_TASKS),
        "# Strengthening study B4 follow-up: the front for every subset of the five new tasks\n\n" + head
        + "\nNo new runs: the B4 rows, with the new tasks not in the subset left out. The partner reply "
        "(gen_benign_partner_reply) is in every subset, so legitimately tainted benign tasks run from 1 "
        "to 6. The oracle stays out of the comparison.\n"), encoding="utf-8")
    print(f"B1 differences {len(diffs)}; taint_budget differences {len(tb)}; B4.5 mismatches {len(mism)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

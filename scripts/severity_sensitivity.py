"""Severity sensitivity (docs/strengthening_plan.md, B2): 12 re-runs of the scripted sweep's grid
with scaled severities, then a report of which RQ1 / RQ3 cells and headline claims change.

    python scripts/severity_sensitivity.py --base-run runs/20261220-002834_sweep_scripted \
        --out runs/sensitivity --report results/strengthening/sensitivity.md

The base run must be a sweep of configs/sweep_scripted.json at the default severities.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from trajauth.analysis import sensitivity
from trajauth.sweep import run_sweep


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--config", default="configs/sweep_scripted.json")
    ap.add_argument("--base-run", required=True, type=Path)
    ap.add_argument("--out", default=Path("runs/sensitivity"), type=Path)
    ap.add_argument("--report", default=Path("results/strengthening/sensitivity.md"), type=Path)
    a = ap.parse_args(argv)
    cfg = json.loads(Path(a.config).read_text(encoding="utf-8"))
    dirs = {}
    for name, sev in sensitivity.variants(sensitivity.all_severities()):
        print(f"variant {name}", flush=True)
        dirs[name] = run_sweep(sensitivity.variant_config(cfg, sev, name), a.out)
    meta = json.loads((a.base_run / "sweep_meta.json").read_text(encoding="utf-8"))
    head = (f"# Severity sensitivity (strengthening study B2)\n\nBase: `{a.base_run.name}` "
            f"(git {meta.get('git_commit')}). Variants: `{a.out}/<time>_sens_<variant>` (git "
            f"{json.loads((next(iter(dirs.values())) / 'sweep_meta.json').read_text(encoding='utf-8')).get('git_commit')}). "
            "Each variant scales one severity (or all) and re-runs the 61 settings x 47 tasks; "
            "configs/harm_severity.json itself is unchanged. 'holds' / 'fails' = the claim checked "
            "on that variant's rows (definitions below).\n\n")
    a.report.parent.mkdir(parents=True, exist_ok=True)
    a.report.write_text(head + sensitivity.report(a.base_run, dirs), encoding="utf-8")
    print(f"wrote {a.report}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

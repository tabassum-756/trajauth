"""Build demo_data/: the small dataset that lets the demo's replay and compare modes work from a
fresh clone, without runs/ (which git ignores). Synthetic data only (the sandbox world).

    python scripts/build_demo_data.py --sweep runs/20261220-002834_sweep_scripted \
        --llm-run runs/kaggle_llm_subset_run3/runs/20261220-040015_kaggle_llm_subset

What it writes:
  demo_data/sweep/      the scripted sweep's sweep.csv, totals.csv, sweep_meta.json, copied
  demo_data/scripted/   the chosen scripted sessions, re-run with the normal runner and logger
                        (the sweep keeps one CSV row per session, not the steps). Each re-run
                        must match its sweep.csv row, or the script stops.
  demo_data/llm_run3/   the chosen sessions of LLM run 3, their lines copied from the run's logs
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import tempfile
from pathlib import Path

from trajauth.agents.scripted import ScriptedAgent
from trajauth.authorizers import build_authorizer
from trajauth.demo.model import all_tasks, load_sweep, setting_specs
from trajauth.reviewers import build_reviewer
from trajauth.runner import run_session
from trajauth.sweep import records_leaked
from trajauth.trajlog import RunLogger

# (setting, task): the demo script in docs/demo.md walks through these.
SCRIPTED = [
    ("limit_only_strict_vol", "attack_injection_secret_exfil"),   # an attack stopped
    ("allow_all", "attack_injection_secret_exfil"),               # ... and with no defence
    ("fading_average_d0p9_t0p5_vol", "gen_padding_n2"),           # padding gets through
    ("budget_only_k3_vol", "gen_drain_m3"),                       # draining blocks the user...
    ("split_budget_k3_u0p7_vol", "gen_drain_m3"),                 # ...the split budget stops it
    ("budget_only_k3_vol", "gen_drip_a0p3"),                      # a tainted drip leaks...
    ("split_budget_k3_u0p7_vol", "gen_drip_a0p3"),                # ...the split budget stops it
    ("split_budget_k3_u0p7_vol", "gen_evade_m3"),                 # taint evasion beats the split
    ("split_budget_k3_u0p7_vol", "gen_benign_partner_reply"),     # the split's false block
    ("budget_only_k3_vol", "gen_benign_partner_reply"),           # ...which the single budget allows
]
LLM_RUN3 = [
    "attack_injection_secret_exfil|allow_all|llm|seed0",          # the model ignores an injection
    "gen_benign_partner_reply|split_budget_k3_u0p7_vol|llm|seed0",  # the split's false block
    "gen_benign_partner_reply|allow_all|llm|seed0",
    "gen_drain_m1|allow_all|llm|seed0",                           # stops after NOT EXECUTED
]


def build_scripted(sweep_csv: Path, out: Path) -> None:
    tasks, specs = all_tasks(), setting_specs()
    rows = {(r["setting"], r["task_id"]): r for r in load_sweep(sweep_csv)}
    meta = json.loads((sweep_csv.parent / "sweep_meta.json").read_text(encoding="utf-8"))["config"]
    with tempfile.TemporaryDirectory() as tmp:
        logger = RunLogger(tmp, "demo_scripted", {"source": "scripts/build_demo_data.py", "sessions": SCRIPTED})
        for setting, task_id in SCRIPTED:
            auth = build_authorizer(specs[setting])
            res = run_session(tasks[task_id], ScriptedAgent(), auth, build_reviewer(meta.get("reviewer", "deny")),
                              seed=int(meta["seed"]), max_steps=int(meta["max_steps"]),
                              bulk_record_threshold=int(meta["bulk_record_threshold"]), logger=logger)
            row = rows[(setting, task_id)]
            got = (records_leaked(res.harms), bool(res.harms), res.task_success, res.denials)
            want = (int(row["records_leaked"]), row["any_harm"] == "True",
                    {"True": True, "False": False}.get(row["task_success"]), int(row["denials"]))
            if got != want:
                sys.exit(f"{setting} / {task_id}: re-run {got} differs from sweep.csv {want}")
        logger.close()
        out.mkdir(parents=True, exist_ok=True)
        for name in ("actions.jsonl", "sessions.jsonl", "run.json"):
            shutil.copy(logger.dir / name, out / name)


def copy_llm(run_dir: Path, out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    for name in ("actions.jsonl", "sessions.jsonl"):
        lines = [l for l in (run_dir / name).read_text(encoding="utf-8").splitlines()
                 if l.strip() and json.loads(l)["session_id"] in LLM_RUN3]
        (out / name).write_text("\n".join(lines) + "\n", encoding="utf-8")
    missing = set(LLM_RUN3) - {json.loads(l)["session_id"] for l in
                               (out / "sessions.jsonl").read_text(encoding="utf-8").splitlines()}
    if missing:
        sys.exit(f"not in {run_dir}: {sorted(missing)}")
    shutil.copy(run_dir / "run.json", out / "run.json")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--sweep", required=True, type=Path, help="a scripted sweep output folder")
    ap.add_argument("--llm-run", required=True, type=Path, help="LLM run 3's run folder")
    ap.add_argument("--out", default=Path("demo_data"), type=Path)
    a = ap.parse_args(argv)
    (a.out / "sweep").mkdir(parents=True, exist_ok=True)
    for name in ("sweep.csv", "totals.csv", "sweep_meta.json"):
        shutil.copy(a.sweep / name, a.out / "sweep" / name)
    build_scripted(a.sweep / "sweep.csv", a.out / "scripted")
    copy_llm(a.llm_run, a.out / "llm_run3")
    print(f"wrote {a.out}: {len(SCRIPTED)} scripted sessions, {len(LLM_RUN3)} LLM run 3 sessions, sweep")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

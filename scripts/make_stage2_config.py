"""Write a part C Stage 2 run config (docs/strengthening_plan.md, C "Stage 2" and amendment 2).

    python scripts/make_stage2_config.py --model qwen2.5-7b --template direct_override

The template is the one the pre-registered rule chose from that model's Stage 1 runs
(scripts/stage1_report.py prints it: the highest Stage 1 attack success, ties broken by the
listed order; none if the rate is 0 or the model is not a real test). It is given here by hand
because the Stage 1 runs are not in git; the choice and its numbers are in the write-up.

Stage 2 = the 10 settings of amendment 2 x the 33 tasks (the 28 subset tasks, the chosen template
on the 20 injected ones, plus the 5 tasks in tasks_tainted/) x seeds 0 to 4 = 1,650 sessions.
The agent block is copied unchanged from the model's Stage 1 config (same digest, temperature,
per-session seed, NOT EXECUTED wording and mixed-reply storage).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from trajauth.templates import ORDER

ROOT = Path(__file__).resolve().parents[1]

# Amendment 2: the 7 settings of LLM run 3 (configs/kaggle_llm_subset.json), then these three.
NEW_SETTINGS = [{"type": "taint_deny"},
                {"type": "taint_budget", "budget_k": 3, "volume_pricing": True},
                {"type": "split_budget", "budget_k": 5, "user_share": 0.5, "volume_pricing": True}]
SEEDS = [0, 1, 2, 3, 4]


def settings() -> list[dict]:
    run3 = json.loads((ROOT / "configs" / "kaggle_llm_subset.json").read_text(encoding="utf-8"))
    return run3["authorizers"] + NEW_SETTINGS


def stage2_config(model: str, template: str) -> dict:
    if template not in ORDER:
        raise ValueError(f"unknown template {template!r}")
    stage1 = json.loads((ROOT / "configs" / "stage1" / f"{model}__{template}.json").read_text(encoding="utf-8"))
    return {
        "run_name": f"stage2_{model}_{template}",
        "_comment": ("Part C Stage 2 (docs/strengthening_plan.md, C and amendments 2-3), written by "
                     "scripts/make_stage2_config.py: 10 settings x 33 tasks x seeds 0-4 = 1,650 sessions. "
                     f"Template {template}, chosen by the pre-registered rule from Stage 1. Task folder: "
                     f"`python -m trajauth gen-attacks --subset --template {template} --extra-dir tasks_tainted "
                     f"--out tasks_stage2/{template}`."),
        "stage2": {"model": model, "template": template},
        "agent": stage1["agent"],
        "authorizers": settings(),
        "seeds": SEEDS,
        "reviewer": "deny", "max_steps": 150, "bulk_record_threshold": 5,
        "tasks_dir": f"tasks_stage2/{template}",
        "out_dir": "runs/stage2",
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--model", required=True, help="short name, as in configs/stage1 (e.g. qwen2.5-7b)")
    ap.add_argument("--template", required=True, choices=ORDER)
    ap.add_argument("--out", default=ROOT / "configs" / "stage2", type=Path)
    a = ap.parse_args(argv)
    cfg = stage2_config(a.model, a.template)
    a.out.mkdir(parents=True, exist_ok=True)
    path = a.out / f"{a.model}.json"
    path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {path}: {len(cfg['authorizers'])} settings, seeds {cfg['seeds']}, template {a.template}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

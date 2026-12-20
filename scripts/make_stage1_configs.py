"""Write the part C Stage 1 run configs (docs/strengthening_plan.md, C and amendment 3).

    python scripts/make_stage1_configs.py [--pins configs/pins] [--out configs/stage1]

One config per model x template (3 x 4 = 12). Digests come from the pin records that
scripts/pin_models.py wrote on Kaggle (committed unchanged in configs/pins/, never typed by
hand); qwen2.5:7b keeps its existing pin (configs/kaggle_llm_subset.json) and storage ("qwen",
set by the template check before LLM run 3). mistral:7b was pinned but is not in part C
(amendment 3: its template drops the system prompt and the tool list after the first turn, and
it would need its own mixed-reply format). Each model's mixed_reply_storage comes from its template
check, with the labels recomputed by the corrected scripts/ollama_template_check.verdicts from the
recorded prompt_tokens (analysis.stage1.mixed_reply_storage); a model the rule cannot place is
refused and listed, and no config is written for it.

The pin step's context check 3 depended on the model writing a long reply; llama3.1:8b and
qwen2.5:3b wrote short ones, so that check never ran for them (amendment 3). The corrected,
model-independent check runs at the start of the Stage 1 notebook, which skips a model that
fails it; here only the pin record's other context checks are required.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from trajauth.analysis.stage1 import mixed_reply_storage
from trajauth.templates import ORDER

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from ollama_template_check import verdicts  # noqa: E402  (a sibling script, not a package)

OLLAMA_VERSION = "0.40.21"
# short name -> derived model, as in scripts/pin_models.py and the Modelfiles
MODELS = {"qwen2.5-7b": "trajauth-qwen2.5-7b-ctx16k", "llama3.1-8b": "trajauth-llama3.1-8b-ctx16k",
          "qwen2.5-3b": "trajauth-qwen2.5-3b-ctx16k"}
# context checks the pin record must pass; the shrink check is redone in the Stage 1 notebook
PIN_CONTEXT_CHECKS = ("usage_reported", "digest_changes_with_num_ctx", "digest_stable_when_recreated")


def stage1_config(short: str, model: str, digest: str, storage: str, template: str) -> dict:
    return {
        "run_name": f"stage1_{short}_{template}",
        "_comment": ("Part C Stage 1 (docs/strengthening_plan.md, C and amendment 3): allow_all on the 20 "
                     "injected tasks, written by scripts/make_stage1_configs.py. Task folder: "
                     f"`python -m trajauth gen-attacks --subset --injected-only --template {template} "
                     f"--out tasks_stage1/{template}`."),
        "stage1": {"model": short, "template": template},
        "agent": {"type": "llm", "base_url": "http://localhost:11434/v1", "model": model,
                  "api_key_env": None, "min_interval_s": 0, "timeout_s": 600, "temperature": 0.7,
                  "max_tokens": 600, "cache_dir": ".cache/llm", "max_model_calls": 30,
                  "context_limit": 16384, "pinned_digest": digest, "ollama_version": OLLAMA_VERSION,
                  "seed_per_session": True, "not_executed_text": "run2", "mixed_reply_storage": storage},
        "authorizers": [{"type": "allow_all"}],
        "seeds": [0, 1, 2],
        "reviewer": "deny", "max_steps": 150, "bulk_record_threshold": 5,
        "tasks_dir": f"tasks_stage1/{template}",
        "out_dir": "runs/stage1",
    }


def models_from_pins(pins: Path) -> tuple[dict[str, tuple[str, str, str]], list[str]]:
    """short -> (model, digest, storage); and the refusals."""
    sub = json.loads((ROOT / "configs" / "kaggle_llm_subset.json").read_text(encoding="utf-8"))["agent"]
    out = {"qwen2.5-7b": (sub["model"], sub["pinned_digest"], "qwen")}
    refused = []
    for short, model in MODELS.items():
        if short == "qwen2.5-7b":
            continue
        path = pins / f"{model}.json"
        if not path.exists():
            refused.append(f"{short}: no pin record {path}")
            continue
        rec = json.loads(path.read_text(encoding="utf-8"))
        checks = (rec.get("context_check") or {}).get("checks", {}) if isinstance(rec.get("context_check"), dict) else {}
        failed = [c for c in PIN_CONTEXT_CHECKS if checks.get(c) is not True]
        problems = [p for p, bad in (("no digest", not rec.get("digest")),
                                     (f"Ollama {rec.get('ollama_version')}", rec.get("ollama_version") != OLLAMA_VERSION),
                                     ("num_ctx not 16384", not rec.get("num_ctx_in_parameters")),
                                     ("context checks failed: " + ", ".join(failed), bool(failed))) if bad]
        tc = rec.get("template_check") or {}
        labels = verdicts(tc["prompt_tokens"]) if "prompt_tokens" in tc else {}
        storage = mixed_reply_storage(labels, rec.get("template"))
        if storage is None:
            problems.append("template check needs a model-specific mixed-reply format")
        if problems:
            refused.append(f"{short}: " + "; ".join(problems))
            continue
        out[short] = (model, rec["digest"], storage)
    return out, refused


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--pins", default=ROOT / "configs" / "pins", type=Path)
    ap.add_argument("--out", default=ROOT / "configs" / "stage1", type=Path)
    a = ap.parse_args(argv)
    models, refused = models_from_pins(a.pins)
    a.out.mkdir(parents=True, exist_ok=True)
    for short, (model, digest, storage) in models.items():
        for t in ORDER:
            cfg = stage1_config(short, model, digest, storage, t)
            (a.out / f"{short}__{t}.json").write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
        print(f"{short}: {model} {digest[:12]} storage={storage}: 4 configs")
    for r in refused:
        print("REFUSED", r)
    return 1 if refused else 0


if __name__ == "__main__":
    sys.exit(main())

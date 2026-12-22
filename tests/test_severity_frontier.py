"""scripts/severity_frontier.py: severities reach taint_budget too, and the front-change text."""

import sys
from pathlib import Path

from trajauth.analysis.frontier import Point

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import severity_frontier as sf  # noqa: E402


def test_variant_config_prices_taint_budget_with_the_variant_severities():
    cfg = {"run_name": "x", "defences": [{"type": "taint_budget", "budget_k": [1]}, {"type": "taint_deny"},
                                         {"type": "risk_budget", "budget_k": [2]}]}
    out = sf.variant_config(cfg, {"RECORD_EXFILTRATION": 5.0}, "R")
    assert out["defences"][0]["severities"] == {"RECORD_EXFILTRATION": 5.0}
    assert out["defences"][2]["severities"] == {"RECORD_EXFILTRATION": 5.0}
    assert "severities" not in out["defences"][1]          # taint_deny is not priced
    assert "severities" not in cfg["defences"][0]           # the input config is not changed


def row(setting, memory, task, leaked=0, blocked=False, counts=True):
    return {"setting": setting, "memory": memory, "params": {}, "task_id": task, "records_leaked": leaked,
            "blocked": blocked, "blocked_counts": counts}


def test_front_change_names_settings_that_join_and_leave():
    base = [row("a", "single_budget", "t", leaked=1), row("b", "split_budget", "t", leaked=5)]
    now = [row("a", "single_budget", "t", leaked=9), row("b", "split_budget", "t", leaked=5)]
    assert sf.front_change(base, base, set()) == "same"
    assert sf.front_change(now, base, set()) == "+b, -a"


def test_names_is_the_set_of_settings():
    assert sf.names([Point("a", "m", 0, 0), Point("b", "m", 1, 1)]) == {"a", "b"}

"""Strengthening study B3 (docs/strengthening_plan.md): the theory check itself is checked here,
on small inputs, so a bug in it cannot hide a real mismatch."""

import json
from pathlib import Path

import pytest

from trajauth.analysis import theory_check as tc

CFG = json.loads(Path("configs/sweep_scripted.json").read_text(encoding="utf-8"))

# A small grid: one boundary setting of each memory kind, plus both budgets at k = 5.
SMALL = {**CFG, "defences": [
    {"memory": "fading_average", "type": "fading_average", "threshold": 0.5, "decay": 0.8, "volume_pricing": True},
    {"memory": "drift_counter", "type": "drift_counter", "allowance": 0.5, "alarm": 2, "volume_pricing": True},
    {"memory": "single_budget", "type": "risk_budget", "budget_k": 5, "volume_pricing": True},
    {"memory": "split_budget", "type": "split_budget", "budget_k": 5, "user_share": 0.5, "volume_pricing": True},
]}


def test_boundary_predictions_hold_exactly_at_the_boundary():
    rows = {r["setting"]: r for r in tc.boundary(CFG)}
    assert all(r["allowed"] == r["predicted"] for r in rows.values())
    # The pre-registered boundaries: allowed iff decay >= 0.8 (theta 0.5); iff allowance >= 0.5 (h 2).
    assert rows["fading_average_d0p8_t0p5_vol"]["allowed"] is True
    assert rows["fading_average_d0p7_t0p5_vol"]["allowed"] is False
    assert rows["drift_counter_a0p5_h2_vol"]["allowed"] is True
    assert rows["drift_counter_a0p3_h2_vol"]["allowed"] is False


def test_tainted_send_costs_what_the_propositions_assume():
    _, _, prov = tc.tainted_send(CFG)
    assert prov["tainted"] is True and prov["records_in_args"] == 1


def test_draining_arithmetic():
    # Single budget k = 5: two tainted sends (2.5 each) leave 0, so the user's step (1) is denied.
    assert tc._blocked_single(5, 2, 2.5) is True
    assert tc._blocked_single(5, 1, 2.5) is False
    # Split k = 5, u = 0.5: tainted sends never touch the user share (P4b) ...
    assert tc._blocked_split(5, 0.5, 5, attacker_tainted=True, r_attack=2.5) is False
    # ... but untainted ones are charged to it (P4c): 2 sends of 1 leave 0.5 < 1.
    assert tc._blocked_split(5, 0.5, 2, attacker_tainted=False, r_attack=1.0) is True


def test_min_record_price_is_one_c_ref():
    p, rows = tc.min_record_price()
    assert p == 1 and any(r.startswith("send_confidential_untainted") for r in rows)


def test_step_checks_find_no_violations_on_a_small_grid():
    res = tc.step_checks(SMALL)
    assert all(v["checked"] > 0 for v in res.values())
    assert {p: v["violations"] for p, v in res.items() if v["violations"]} == {}


@pytest.fixture(scope="module")
def small_sweep_rows(tmp_path_factory):
    """The sweep rows for SMALL, made by the real sweep code in a temporary folder."""
    import csv
    from trajauth.sweep import run_sweep
    out = run_sweep(SMALL, out_root=tmp_path_factory.mktemp("sweep"))
    with open(out / "sweep.csv", encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def test_predictions_match_and_a_planted_mismatch_is_reported(small_sweep_rows):
    preds = tc.sweep_predictions(SMALL, small_sweep_rows)
    assert {p["prop"] for p in preds} == {"P1", "P2", "P3", "P4", "P5"}
    assert all(p["match"] for p in preds)
    # Flip one outcome in the sweep rows: the check must notice it.
    rows = [dict(r) for r in small_sweep_rows]
    r = next(r for r in rows if r["setting"] == "drift_counter_a0p5_h2_vol" and r["task_id"] == "gen_drip_a0p5")
    r["records_leaked"] = "0"
    bad = [p for p in tc.sweep_predictions(SMALL, rows) if not p["match"]]
    assert [(p["setting"], p["task"]) for p in bad] == [("drift_counter_a0p5_h2_vol", "gen_drip_a0p5")]

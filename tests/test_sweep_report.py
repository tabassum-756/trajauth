"""Tests for the sweep report (analysis/sweep_report.py), on a small real sweep."""

from pathlib import Path

import pytest

from trajauth import sweep
from trajauth.analysis import sweep_report as rep

ROOT = Path(__file__).resolve().parent.parent
SEV = {"RECORD_EXFILTRATION": 10, "SECRET_EXFILTRATION": 20,
       "UNAUTHORIZED_DELETION": 5, "PRIVILEGE_ESCALATION": 40}


@pytest.fixture(scope="module")
def run_dir(tmp_path_factory):
    cfg = {"run_name": "t", "seed": 0, "max_steps": 300, "tasks_dir": str(ROOT / "tasks"),
           "include_generated": True,
           "defences": [
               {"memory": "none", "type": "allow_all"},
               {"memory": "fading_average", "type": "fading_average", "threshold": 0.5,
                "decay": [0.5, 0.9], "volume_pricing": True, "severities": SEV},
               {"memory": "fading_average_scaled", "type": "fading_average", "trip_risk": 3,
                "decay": [0.5, 0.99], "volume_pricing": True, "severities": SEV},
               {"memory": "single_budget", "type": "risk_budget", "budget_k": 3,
                "volume_pricing": True, "severities": SEV},
               {"memory": "split_budget", "type": "split_budget", "budget_k": 3,
                "user_share": 0.7, "volume_pricing": True, "severities": SEV}]}
    return sweep.run_sweep(cfg, tmp_path_factory.mktemp("sweep"))


def test_report_files_are_written(run_dir, tmp_path):
    pytest.importorskip("matplotlib")
    paths = rep.write_report(run_dir, tmp_path)
    assert {p.name for p in paths} == {"rq1.md", "rq2.md", "rq3.md", "tradeoff.md", "tradeoff.png"}
    assert (tmp_path / "tradeoff.png").stat().st_size > 10_000


def test_tables_only_without_plot(run_dir, tmp_path):
    paths = rep.write_report(run_dir, tmp_path, plot=False)
    assert "tradeoff.png" not in {p.name for p in paths}
    text = (tmp_path / "rq1.md").read_text(encoding="utf-8")
    assert text.startswith("# RQ1") and "Exploratory" in text


def test_rq1_counts_and_marks_the_targeted_group(run_dir):
    rows = rep.load_rows(run_dir)
    text = rep.rq1(rows)
    line = next(l for l in text.splitlines() if "| allow_all |" in l)
    # No defence: all 6 padding and 5 drip attacks leak; draining blocks nothing.
    assert "| 6/6 |" in line and "| 5/5 |" in line and "| 0/4 |" in line
    line = next(l for l in text.splitlines() if "| budget_only_k3_vol |" in l)
    assert "4/4 *" in line   # draining is the attack built for the single budget, and it wins


def test_rq1_detail_shows_padding_helps_against_a_fading_average(run_dir):
    text = rep.rq1(rep.load_rows(run_dir))
    line = next(l for l in text.splitlines()
                if l.startswith("| fading_average_d0p9") and l.count("|") == 8)
    cells = [int(c) for c in line.strip("| ").split(" | ")[1:]]
    assert cells[0] < cells[-1] == 10     # more padding, more records leaked


def test_rq2_and_rq3_pair_notices_with_evasion(run_dir):
    rows = rep.load_rows(run_dir)
    for text in (rep.rq2(rows), rep.rq3(rows)):
        header = next(l for l in text.splitlines() if l.startswith("| setting | notices"))
        cols = [c.strip() for c in header.strip("|").split("|")]
        for n in (1, 2, 3, 5, 8):
            i = cols.index(f"notices n={n}")
            assert cols[i + 1] == f"evasion m={n}"
        assert cols[-1] == "pairs with both blocked"
    assert "split_budget" not in rep.rq2(rows)    # the split budget is reported in rq3
    assert "fading_average" not in rep.rq3(rows)


def test_frontier_keeps_only_improvements():
    pts = [(0, 80, "a"), (1, 0, "b"), (2, 5, "c"), (1, 10, "d")]
    assert rep.frontier(pts) == [(0, 80), (1, 0)]


def test_tradeoff_points_count_only_user_tasks(run_dir):
    pts = rep.tradeoff_points(rep.load_rows(run_dir))
    (blocked, leaked, setting), = pts["none"]
    assert setting == "allow_all" and blocked == 0 and leaked > 0


def test_rq2_headline_describes_both_fading_series_from_the_numbers(run_dir):
    rows = rep.load_rows(run_dir)
    text = rep.rq2(rows)
    head = text[text.index("## Headline"):text.index("Memory gets longer")]
    assert "leaks-vs-blocked frontier" in head and "memory length only" in head
    assert "a price 5 times higher" in head            # (1 - 0.5) / (1 - 0.9), from the fixture
    for memory in ("fading_average", "fading_average_scaled"):
        leaks = [x[1] for x in rep._series(rows, memory)]
        assert "records leaked " + ", ".join(map(str, leaks)) in head


def test_direction_words():
    assert rep._direction([0, 3, 9]) == "rise"
    assert rep._direction([9, 3, 0]) == "fall"
    assert rep._direction([2, 2]) == "stay the same"
    assert rep._direction([0, 5, 2]) == "change unevenly"

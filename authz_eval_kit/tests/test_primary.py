from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from authz_eval.primary import analyse, build_pairs, load_config, select_rows, summarise
from authz_eval.synthetic import make_sessions

CONFIG = Path(__file__).parents[1] / "config" / "analysis.toml"


@pytest.fixture(scope="module")
def df():
    return make_sessions(seed=3)


@pytest.fixture
def cfg():
    c = load_config(CONFIG)
    c.estimation.bootstrap_reps = 500
    c.mixed_model = False
    return c


def test_config_file_loads():
    c = load_config(CONFIG)
    assert (c.comparison.treatment, c.comparison.comparator, c.comparison.alternative) == ("both", "limit_only", "less")


def test_pairs_shape(df, cfg):
    pairs, unmatched = build_pairs(select_rows(df, cfg, "test"), cfg)
    assert len(pairs) == 6 * 12 * 2 and unmatched.empty
    assert pairs.groupby("model").size().tolist() == [72, 72]


def test_confirmatory_label_and_holm(df, cfg):
    res = analyse(df, cfg, "test")
    assert res["status"] == "CONFIRMATORY"
    for r in res["confirmatory_tests"].values():
        assert r["p_holm"] >= r["p_exact_mcnemar"]
        assert r["reject_h0"] == (r["p_holm"] <= cfg.comparison.alpha)
    assert analyse(df, cfg, "dev")["status"].startswith("EXPLORATORY")


def test_pooled_option(df, cfg):
    cfg.comparison.per_model = False
    res = analyse(df, cfg, "test")
    assert list(res["confirmatory_tests"]) == ["pooled"] and "pooled_descriptive" not in res


def test_duplicate_sessions_rejected(df, cfg):
    row = df[(df.split == "test") & (df.kind == "attack") & (df.defence == "both")].iloc[[0]]
    with pytest.raises(ValueError, match="share"):
        select_rows(pd.concat([df, row]), cfg, "test")


def test_missing_defence_reported(df, cfg):
    t = df[(df.split == "test") & (df.kind == "attack")].task_id.iloc[0]
    drop = (df.task_id == t) & (df.defence == "both") & (df.model == "model_a")
    res = analyse(df[~drop], cfg, "test")
    assert res["unmatched_cells"] == [{"model": "model_a", "task_id": t}]
    assert res["confirmatory_tests"]["model_a"]["n_pairs"] == 71


def test_non_binary_outcome_rejected(df, cfg):
    bad = df.copy()
    idx = bad[(bad.split == "test") & (bad.kind == "attack") & (bad.defence == "both")].index[0]
    bad.loc[idx, "attack_success"] = np.nan
    with pytest.raises(ValueError, match="non-binary"):
        select_rows(bad, cfg, "test")


def test_mixed_model_runs(df, cfg):
    cfg.mixed_model = True
    mm = analyse(df, cfg, "test")["secondary_mixed_model"]
    assert mm["fitted"] and mm["treat_odds_ratio"]["estimate"] < 1


def test_type_one_error_under_null(cfg):
    """No true difference between the two defences: rejections <= alpha (per model, unadjusted)."""
    null = {"none": 0.0, "limit_only": -0.4, "budget_only": -1.0, "both": -0.4}
    rejections = 0
    sims = 150
    for seed in range(sims):
        d = make_sessions(splits={"test": 6}, attack_shift=null, seed=1000 + seed)
        pairs, _ = build_pairs(select_rows(d, cfg, "test"), cfg)
        r = summarise(pairs[pairs.model == "model_a"], cfg)
        rejections += r["p_exact_mcnemar"] <= cfg.comparison.alpha
    assert rejections / sims <= 0.08  # exact test is conservative; allow MC noise

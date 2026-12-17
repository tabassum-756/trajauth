import math

import numpy as np
import pytest
from scipy import stats as sps
from statsmodels.stats.contingency_tables import mcnemar
from statsmodels.stats.multitest import multipletests
from statsmodels.stats.proportion import proportion_confint

from authz_eval import stats as st


@pytest.mark.parametrize("k,n", [(0, 10), (3, 10), (10, 10), (17, 72), (36, 72)])
def test_wilson_matches_statsmodels(k, n):
    lo, hi = st.wilson_ci(k, n)
    ref = proportion_confint(k, n, method="wilson")
    assert lo == pytest.approx(ref[0], abs=1e-10) and hi == pytest.approx(ref[1], abs=1e-10)


@pytest.mark.parametrize("n10,n01", [(20, 5), (21, 10), (3, 3), (0, 4), (12, 0)])
def test_two_sided_mcnemar_matches_statsmodels(n10, n01):
    ref = mcnemar([[10, n10], [n01, 10]], exact=True).pvalue
    assert st.mcnemar_exact(n10, n01, "two-sided") == pytest.approx(ref)


def test_one_sided_mcnemar_by_hand():
    # 8 of 9 discordant pairs favour "treatment lower": P(X >= 8 | 9, 1/2) = 10/512
    assert st.mcnemar_exact(8, 1, "less") == pytest.approx(10 / 512)
    assert st.mcnemar_exact(1, 8, "greater") == pytest.approx(10 / 512)
    assert st.mcnemar_exact(0, 0, "less") == 1.0


def test_holm_matches_statsmodels():
    p = {"a": 0.01, "b": 0.04, "c": 0.03, "d": 0.2}
    adj = st.holm(p)
    ref = multipletests(list(p.values()), method="holm")[1]
    assert [adj[k] for k in p] == pytest.approx(list(ref))


def test_one_sided_bound_is_dual_to_one_sided_test():
    alpha = 0.05
    for n10 in range(0, 30):
        for n01 in range(0, 30):
            if n10 + n01 == 0:
                continue
            p = st.mcnemar_exact(n10, n01, "less")
            if abs(p - alpha) < 1e-9:
                continue
            assert (st.conditional_odds_ratio_bound(n10, n01, alpha, "less") < 1) == (p < alpha)


def test_conditional_or_interval_contains_estimate():
    est, lo, hi = st.conditional_odds_ratio(20, 5)
    assert est == pytest.approx(0.25) and lo < est < hi


def test_power_matches_simulation():
    n, p10, p01, alpha = 72, 0.25, 0.07, 0.025
    exact = st.mcnemar_power(n, p10, p01, alpha, "less")
    rng = np.random.default_rng(1)
    draws = rng.multinomial(n, [p10, p01, 1 - p10 - p01], size=20_000)
    m = draws[:, 0] + draws[:, 1]
    pvals = np.where(m > 0, sps.binom.sf(draws[:, 0] - 1, np.maximum(m, 1), 0.5), 1.0)
    assert exact == pytest.approx((pvals <= alpha).mean(), abs=0.015)


def test_power_under_null_does_not_exceed_alpha():
    assert st.mcnemar_power(72, 0.1, 0.1, 0.05, "less") <= 0.05
    assert st.mcnemar_power(72, 0.1, 0.1, 0.05, "two-sided") <= 0.05


def test_bad_alternative_rejected():
    with pytest.raises(ValueError):
        st.mcnemar_exact(1, 2, "lower")
    assert math.isnan(st.conditional_odds_ratio_bound(3, 1, 0.05, "two-sided"))

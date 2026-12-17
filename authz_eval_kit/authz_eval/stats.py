"""Small, dependency-light statistics used by the section 7 analysis.

Notation for a paired binary comparison of a *treatment* defence T against
a *comparator* defence C on the same task and model (outcome 1 = the event,
e.g. the attack succeeded):

    n11  C=1, T=1        n10  C=1, T=0   (discordant, favours "T lower")
    n01  C=0, T=1        n00  C=0, T=0   (discordant, favours "T higher")

``alternative`` is always stated for the treatment's event rate relative to
the comparator: "less", "greater" or "two-sided".
"""

from __future__ import annotations

import math
from typing import Mapping

import numpy as np
from scipy import stats

ALTERNATIVES = ("less", "greater", "two-sided")


def _check_alt(alternative: str) -> None:
    if alternative not in ALTERNATIVES:
        raise ValueError(f"alternative must be one of {ALTERNATIVES}, got {alternative!r}")


def wilson_ci(k: int, n: int, level: float = 0.95) -> tuple[float, float]:
    """Wilson score interval for a single proportion k/n."""
    if n == 0:
        return (math.nan, math.nan)
    z = stats.norm.ppf(1 - (1 - level) / 2)
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def mcnemar_exact(n10: int, n01: int, alternative: str = "two-sided") -> float:
    """Exact (binomial) McNemar p-value from the two discordant counts.

    Under H0 each discordant pair is equally likely to go either way, so
    n10 ~ Binomial(n10 + n01, 1/2). Concordant pairs carry no information.
    """
    _check_alt(alternative)
    m = n10 + n01
    if m == 0:
        return 1.0
    if alternative == "less":  # treatment rate lower  <=>  many n10
        return float(stats.binomtest(n10, m, 0.5, alternative="greater").pvalue)
    if alternative == "greater":
        return float(stats.binomtest(n01, m, 0.5, alternative="greater").pvalue)
    return float(stats.binomtest(n10, m, 0.5, alternative="two-sided").pvalue)


def conditional_odds_ratio(
    n10: int, n01: int, level: float = 0.95
) -> tuple[float, float, float]:
    """Conditional (matched-pairs) odds ratio T vs C = n01 / n10, exact CI.

    The CI is the Clopper-Pearson interval for n01 / (n10 + n01) mapped
    through p -> p / (1 - p), so it is consistent with the exact McNemar test.
    Returns (estimate, low, high); OR < 1 means the event is rarer under T.
    """
    m = n10 + n01
    if m == 0:
        return (math.nan, math.nan, math.nan)
    est = math.inf if n10 == 0 else n01 / n10
    ci = stats.binomtest(n01, m, 0.5).proportion_ci(confidence_level=level, method="exact")
    to_or = lambda p: math.inf if p >= 1 else p / (1 - p)  # noqa: E731
    return (est, to_or(ci.low), to_or(ci.high))


def conditional_odds_ratio_bound(
    n10: int, n01: int, alpha: float, alternative: str
) -> float:
    """One-sided exact bound on the conditional OR that matches the one-sided test.

    For "less" this is the upper bound at level 1 - alpha. It falls below 1
    exactly when mcnemar_exact(n10, n01, "less") < alpha (exact duality).
    For "greater" it is the lower bound; for "two-sided" it is NaN.
    """
    _check_alt(alternative)
    m = n10 + n01
    if m == 0 or alternative == "two-sided":
        return math.nan
    side = "less" if alternative == "less" else "greater"
    ci = stats.binomtest(n01, m, 0.5, alternative=side).proportion_ci(
        confidence_level=1 - alpha, method="exact"
    )
    p = ci.high if side == "less" else ci.low
    return math.inf if p >= 1 else p / (1 - p)


def holm(pvalues: Mapping[str, float]) -> dict[str, float]:
    """Holm step-down adjusted p-values (reject where adjusted p <= alpha)."""
    names = sorted(pvalues, key=lambda k: pvalues[k])
    m = len(names)
    out: dict[str, float] = {}
    running = 0.0
    for i, name in enumerate(names):
        running = max(running, min(1.0, (m - i) * pvalues[name]))
        out[name] = running
    return out


def _mcnemar_rejects(m: int, alpha: float, alternative: str) -> np.ndarray:
    """Boolean array over n10 = 0..m: does the exact test reject at alpha?"""
    k = np.arange(m + 1)
    upper = stats.binom.sf(k - 1, m, 0.5)  # P(X >= k)
    lower = stats.binom.cdf(k, m, 0.5)  # P(X <= k)
    if alternative == "less":
        p = upper
    elif alternative == "greater":
        p = lower
    else:
        p = np.minimum(1.0, 2 * np.minimum(upper, lower))
    return p <= alpha + 1e-12


def mcnemar_power(
    n_pairs: int,
    p10: float,
    p01: float,
    alpha: float = 0.05,
    alternative: str = "less",
) -> float:
    """Exact power of the exact McNemar test for a planned design.

    p10 / p01 are the expected shares of pairs that are discordant in each
    direction (p10 = C event & T no event). With Holm over two models, plan
    conservatively with alpha / 2.
    """
    _check_alt(alternative)
    p_disc = p10 + p01
    if p_disc <= 0:
        return 0.0
    q = p10 / p_disc
    power = 0.0
    for m in range(n_pairs + 1):
        w = stats.binom.pmf(m, n_pairs, p_disc)
        if w < 1e-15 or m == 0:
            continue
        rej = _mcnemar_rejects(m, alpha, alternative)
        power += w * float(stats.binom.pmf(np.arange(m + 1), m, q)[rej].sum())
    return power

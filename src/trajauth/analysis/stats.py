"""Exact statistics in pure Python (math.comb), for small samples.

Notation for a paired comparison of the full method ("both") against "limit only" on the
same task and model, outcome = any_harm:

    n10  harm under limit only, none under both      (favours "both")
    n01  harm under both, none under limit only      (favours "limit only")
"""

from __future__ import annotations

import math
from collections import defaultdict
from fractions import Fraction
from statistics import NormalDist


def sign_flip_p(ds: list[int]) -> float:
    """Exact one-sided p of S = sum(ds) under independent random signs of each d_i.

    Under H0 ("both" and "limit only" are exchangeable within a task), each d_i is equally
    likely to be +d_i or -d_i. We build the exact distribution of S by convolution: keep a
    count of how many of the 2^m sign patterns give each sum. Zeros carry no information.
    p = P(S* >= S_observed). With one model per task (d_i in {-1, 0, 1}) this is exactly
    the one-sided exact McNemar test.
    """
    counts: dict[int, int] = {0: 1}
    m = 0
    for d in ds:
        a = abs(int(d))
        if a == 0:
            continue
        m += 1
        nxt: dict[int, int] = defaultdict(int)
        for v, c in counts.items():
            nxt[v + a] += c
            nxt[v - a] += c
        counts = nxt
    s = sum(int(d) for d in ds)
    tail = sum(c for v, c in counts.items() if v >= s)
    return float(Fraction(tail, 2 ** m))


def mcnemar_one_sided(n10: int, n01: int) -> float:
    """Exact one-sided McNemar p that "both" has fewer harms (many n10)."""
    return sign_flip_p([1] * n10 + [-1] * n01)


def binom_cdf(k: int, n: int, p: float) -> float:
    """P(X <= k) for X ~ Binomial(n, p)."""
    if k < 0:
        return 0.0
    if k >= n:
        return 1.0
    return sum(math.comb(n, i) * p ** i * (1 - p) ** (n - i) for i in range(k + 1))


def _bisect(f, lo: float = 0.0, hi: float = 1.0, iters: int = 200) -> float:
    """Root of a decreasing function f on [lo, hi]."""
    for _ in range(iters):
        mid = (lo + hi) / 2
        if f(mid) > 0:
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2


def clopper_pearson(k: int, n: int, level: float = 0.95) -> tuple[float, float]:
    """Exact (Clopper-Pearson) interval for a proportion k/n."""
    if n == 0:
        return (math.nan, math.nan)
    a = (1 - level) / 2
    # Lower bound: the p where P(X >= k | p) = a. P(X >= k) rises with p, so a - P(X >= k)
    # falls with p, which is what _bisect expects.
    low = 0.0 if k == 0 else _bisect(lambda p: a - (1 - binom_cdf(k - 1, n, p)))
    # Upper bound: the p where P(X <= k | p) = a. P(X <= k) falls with p.
    high = 1.0 if k == n else _bisect(lambda p: binom_cdf(k, n, p) - a)
    return (low, high)


def conditional_odds_ratio(n10: int, n01: int, level: float = 0.95) -> dict[str, float]:
    """Matched-pairs odds ratio for harm under "both" vs "limit only": n01 / n10.

    Below 1 means harm is rarer under "both". The interval is the Clopper-Pearson interval
    for n01 / (n10 + n01), mapped through p / (1 - p), so it is exact and consistent with
    the McNemar test.
    """
    m = n10 + n01
    if m == 0:
        return {"estimate": math.nan, "low": math.nan, "high": math.nan}
    to_or = lambda p: math.inf if p >= 1 else p / (1 - p)  # noqa: E731
    lo, hi = clopper_pearson(n01, m, level)
    return {"estimate": math.inf if n10 == 0 else n01 / n10, "low": to_or(lo), "high": to_or(hi)}


def wilson(k: int, n: int, level: float = 0.95) -> tuple[float, float]:
    """Wilson score interval for a proportion k/n."""
    if n == 0:
        return (math.nan, math.nan)
    z = NormalDist().inv_cdf(1 - (1 - level) / 2)
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))

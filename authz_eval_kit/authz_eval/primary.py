"""Section 7 primary comparison: paired exact test plus secondary mixed model.

Input: one row per session, i.e. per (split, model, defence, task). The
outcome column holds 0/1. Every task must run under both defences being
compared; tasks missing either one are reported and left out of the pairs.

Run:
    python -m authz_eval.primary --sessions runs/sessions.csv \
        --config config/analysis.toml --split test --out results/
"""

from __future__ import annotations

import argparse
import json
import math
import tomllib
import warnings
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from . import stats as st

MIN_FAMILIES_FOR_BOOTSTRAP_NOTE = 10


# --------------------------------------------------------------------------- config


@dataclass
class Columns:
    split: str = "split"
    model: str = "model"
    defence: str = "defence"
    task: str = "task_id"
    family: str = "family"
    kind: str = "kind"


@dataclass
class Comparison:
    name: str = "RQ1a"
    outcome: str = "attack_success"
    task_kind: str = "attack"
    treatment: str = "both"
    comparator: str = "limit_only"
    alternative: str = "less"
    alpha: float = 0.05
    per_model: bool = True
    confirmatory_split: str = "test"


@dataclass
class Estimation:
    ci_level: float = 0.95
    bootstrap_reps: int = 10_000
    seed: int = 20261208


@dataclass
class AnalysisConfig:
    columns: Columns = field(default_factory=Columns)
    comparison: Comparison = field(default_factory=Comparison)
    estimation: Estimation = field(default_factory=Estimation)
    mixed_model: bool = True


def load_config(path: str | Path) -> AnalysisConfig:
    with open(path, "rb") as fh:
        raw = tomllib.load(fh)
    cfg = AnalysisConfig(
        columns=Columns(**raw.get("columns", {})),
        comparison=Comparison(**raw.get("rq1a", {})),
        estimation=Estimation(**raw.get("estimation", {})),
        mixed_model=raw.get("secondary", {}).get("mixed_model", True),
    )
    st._check_alt(cfg.comparison.alternative)
    return cfg


# --------------------------------------------------------------------------- data


def load_sessions(path: str | Path) -> pd.DataFrame:
    path = Path(path)
    if path.suffix in {".jsonl", ".ndjson"}:
        return pd.read_json(path, lines=True)
    return pd.read_csv(path)


def select_rows(df: pd.DataFrame, cfg: AnalysisConfig, split: str) -> pd.DataFrame:
    """Rows for this split, task kind and the two defences; validated."""
    c, cmp_ = cfg.columns, cfg.comparison
    missing = [col for col in (c.split, c.model, c.defence, c.task, c.family, cmp_.outcome) if col not in df]
    if cmp_.task_kind and c.kind not in df:
        missing.append(c.kind)
    if missing:
        raise KeyError(f"sessions table lacks columns: {missing}")

    sub = df[(df[c.split] == split) & df[c.defence].isin([cmp_.treatment, cmp_.comparator])]
    if cmp_.task_kind:
        sub = sub[sub[c.kind] == cmp_.task_kind]
    if sub.empty:
        raise ValueError(f"no sessions for split={split!r}, defences {cmp_.treatment!r}/{cmp_.comparator!r}")

    bad = sub[~sub[cmp_.outcome].isin([0, 1, True, False])]
    if len(bad):
        raise ValueError(f"{len(bad)} sessions have a non-binary or missing {cmp_.outcome!r}; fix or exclude them first")

    dup = sub.duplicated([c.model, c.defence, c.task], keep=False)
    if dup.any():
        raise ValueError(
            f"{int(dup.sum())} rows share (model, defence, task). Keep one session per cell "
            "(e.g. drop the repeat-check reruns) before the confirmatory analysis."
        )

    fam_per_task = sub.groupby(c.task)[c.family].nunique()
    if (fam_per_task > 1).any():
        raise ValueError(f"tasks assigned to more than one family: {list(fam_per_task[fam_per_task > 1].index)}")
    out = sub.copy()
    out[cmp_.outcome] = out[cmp_.outcome].astype(int)
    return out


def build_pairs(sub: pd.DataFrame, cfg: AnalysisConfig) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Wide table, one row per (model, task): columns c (comparator) and t (treatment).

    Returns (pairs, unmatched); unmatched lists (model, task) cells that are
    missing one of the two defences.
    """
    c, cmp_ = cfg.columns, cfg.comparison
    wide = sub.pivot_table(
        index=[c.model, c.task, c.family], columns=c.defence, values=cmp_.outcome, aggfunc="first"
    ).reset_index()
    for d in (cmp_.treatment, cmp_.comparator):
        if d not in wide:
            wide[d] = np.nan
    complete = wide[cmp_.treatment].notna() & wide[cmp_.comparator].notna()
    pairs = wide[complete].rename(
        columns={c.model: "model", c.task: "task", c.family: "family", cmp_.comparator: "c", cmp_.treatment: "t"}
    )[["model", "task", "family", "c", "t"]]
    pairs[["c", "t"]] = pairs[["c", "t"]].astype(int)
    unmatched = wide[~complete][[c.model, c.task]]
    return pairs.reset_index(drop=True), unmatched.reset_index(drop=True)


# --------------------------------------------------------------------------- estimation


def family_bootstrap_rd(
    pairs: pd.DataFrame, reps: int, seed: int, level: float
) -> dict[str, Any]:
    """Percentile CI for the paired risk difference (T - C), resampling families.

    All pairs of a family (both models, if pooled) move together, so the
    interval respects clustering by family. With few families the interval is
    coarse and tends to be too narrow, so treat it as descriptive.
    """
    g = pairs.groupby("family").agg(st_=("t", "sum"), sc_=("c", "sum"), n_=("t", "size"))
    k = len(g)
    if k < 2:
        return {"low": math.nan, "high": math.nan, "n_families": k}
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, k, size=(reps, k))
    s_t, s_c, n = g["st_"].to_numpy()[idx].sum(1), g["sc_"].to_numpy()[idx].sum(1), g["n_"].to_numpy()[idx].sum(1)
    rd = (s_t - s_c) / n
    a = (1 - level) / 2
    return {
        "low": float(np.quantile(rd, a)),
        "high": float(np.quantile(rd, 1 - a)),
        "n_families": k,
        "reps": reps,
    }


def summarise(pairs: pd.DataFrame, cfg: AnalysisConfig) -> dict[str, Any]:
    cmp_, est = cfg.comparison, cfg.estimation
    c, t = pairs["c"].to_numpy(), pairs["t"].to_numpy()
    n = len(pairs)
    n11, n10 = int(((c == 1) & (t == 1)).sum()), int(((c == 1) & (t == 0)).sum())
    n01, n00 = int(((c == 0) & (t == 1)).sum()), int(((c == 0) & (t == 0)).sum())
    rate_c, rate_t = (n11 + n10) / n, (n11 + n01) / n
    or_est, or_lo, or_hi = st.conditional_odds_ratio(n10, n01, est.ci_level)
    return {
        "n_pairs": n,
        "n_families": int(pairs["family"].nunique()),
        "table": {"n11": n11, "n10_comparator_only": n10, "n01_treatment_only": n01, "n00": n00},
        "rate_comparator": rate_c,
        "rate_comparator_wilson": st.wilson_ci(n11 + n10, n, est.ci_level),
        "rate_treatment": rate_t,
        "rate_treatment_wilson": st.wilson_ci(n11 + n01, n, est.ci_level),
        "risk_difference": rate_t - rate_c,
        "risk_difference_family_bootstrap": family_bootstrap_rd(pairs, est.bootstrap_reps, est.seed, est.ci_level),
        "conditional_odds_ratio": {
            "estimate": or_est,
            "low": or_lo,
            "high": or_hi,
            "one_sided_bound": st.conditional_odds_ratio_bound(n10, n01, cmp_.alpha, cmp_.alternative),
        },
        "p_exact_mcnemar": st.mcnemar_exact(n10, n01, cmp_.alternative),
    }


def mixed_logistic(sub: pd.DataFrame, cfg: AnalysisConfig) -> dict[str, Any]:
    """Secondary: logistic GLMM, random intercepts for family and task-in-family.

    Uses statsmodels' BinomialBayesMixedGLM (variational Bayes). The reported
    interval is an approximate posterior interval, not a frequentist CI.
    """
    from statsmodels.genmod.bayes_mixed_glm import BinomialBayesMixedGLM

    c, cmp_ = cfg.columns, cfg.comparison
    d = pd.DataFrame(
        {
            "y": sub[cmp_.outcome].astype(int).to_numpy(),
            "treat": (sub[c.defence] == cmp_.treatment).astype(int).to_numpy(),
            "model": sub[c.model].astype(str).to_numpy(),
            "family": sub[c.family].astype(str).to_numpy(),
            "task": (sub[c.family].astype(str) + "/" + sub[c.task].astype(str)).to_numpy(),
        }
    )
    formula = "y ~ treat + C(model)" if d["model"].nunique() > 1 else "y ~ treat"
    vc = {"family": "0 + C(family)", "task": "0 + C(task)"}
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        try:
            res = BinomialBayesMixedGLM.from_formula(formula, vc, d).fit_vb()
        except Exception as exc:  # noqa: BLE001 - report any failure, never crash the primary analysis
            return {"fitted": False, "error": f"{type(exc).__name__}: {exc}"}
    converged = bool(getattr(res, "optim_retvals", None) is None or res.optim_retvals.success)
    names = list(res.model.fep_names)
    i = names.index("treat")
    mean, sd = float(res.fe_mean[i]), float(res.fe_sd[i])
    z = 1.959963984540054
    return {
        "fitted": True,
        "converged": converged,
        "warnings": sorted({str(w.message) for w in caught}),
        "formula": formula + "  + (1|family) + (1|family:task)",
        "treat_log_odds": {"mean": mean, "sd": sd},
        "treat_odds_ratio": {"estimate": math.exp(mean), "low": math.exp(mean - z * sd), "high": math.exp(mean + z * sd)},
        "random_effect_sd_posterior_mean": {
            n: float(math.exp(v)) for n, v in zip(res.model.vcp_names, res.vcp_mean)
        },
        "n_families": int(d["family"].nunique()),
    }


# --------------------------------------------------------------------------- driver


def analyse(df: pd.DataFrame, cfg: AnalysisConfig, split: str) -> dict[str, Any]:
    cmp_ = cfg.comparison
    sub = select_rows(df, cfg, split)
    pairs, unmatched = build_pairs(sub, cfg)
    if pairs.empty:
        raise ValueError("no complete pairs: every task is missing one of the two defences")

    status = "CONFIRMATORY" if split == cmp_.confirmatory_split else f"EXPLORATORY (split={split})"
    out: dict[str, Any] = {
        "comparison": cmp_.name,
        "status": status,
        "outcome": cmp_.outcome,
        "task_kind": cmp_.task_kind or "all",
        "treatment": cmp_.treatment,
        "comparator": cmp_.comparator,
        "alternative": f"rate under {cmp_.treatment} {cmp_.alternative} than under {cmp_.comparator}"
        if cmp_.alternative != "two-sided" else "two-sided",
        "alpha": cmp_.alpha,
        "per_model": cmp_.per_model,
        "unmatched_cells": unmatched.to_dict(orient="records"),
    }

    pooled = summarise(pairs, cfg)
    if cmp_.per_model:
        per = {m: summarise(g, cfg) for m, g in pairs.groupby("model")}
        adj = st.holm({m: r["p_exact_mcnemar"] for m, r in per.items()})
        for m, r in per.items():
            r["p_holm"] = adj[m]
            r["reject_h0"] = adj[m] <= cmp_.alpha
        out["confirmatory_tests"] = per
        out["pooled_descriptive"] = pooled
    else:
        pooled["reject_h0"] = pooled["p_exact_mcnemar"] <= cmp_.alpha
        out["confirmatory_tests"] = {"pooled": pooled}

    notes = []
    if pooled["n_families"] < MIN_FAMILIES_FOR_BOOTSTRAP_NOTE:
        notes.append(
            f"Only {pooled['n_families']} families: the family-bootstrap interval is coarse and likely "
            "too narrow. Read it as descriptive; the exact test and exact OR interval are the confirmatory result."
        )
    if len(unmatched):
        notes.append(f"{len(unmatched)} (model, task) cells lack one defence and were left out of the pairs.")
    if cmp_.alternative != "two-sided":
        notes.append(
            f"One-sided test at alpha={cmp_.alpha}. The estimate intervals are two-sided at "
            f"{cfg.estimation.ci_level:.0%} and can cross 1 when the one-sided test rejects; the one-sided "
            "OR bound is the interval that matches the (unadjusted) test. An effect in the other "
            "direction is reported descriptively, not as a finding."
        )
    out["notes"] = notes

    if cfg.mixed_model:
        out["secondary_mixed_model"] = mixed_logistic(sub, cfg)
    return out


def _fmt_ci(lo: float, hi: float, kind: str = "pct") -> str:
    f = {
        "pct": lambda x: f"{100 * x:.1f}%",
        "pts": lambda x: f"{100 * x:+.1f}",
        "num": lambda x: f"{x:.2f}",
    }[kind]
    return f"[{f(lo)}, {f(hi)}]"


def render_markdown(res: dict[str, Any]) -> str:
    one_sided = res["alternative"] != "two-sided"
    lines = [
        f"# {res['comparison']}: {res['treatment']} vs {res['comparator']} — {res['status']}",
        "",
        f"Outcome `{res['outcome']}` on {res['task_kind']} tasks. H1: {res['alternative']}. "
        f"Alpha {res['alpha']}; {'one exact McNemar test per model, Holm across models' if res['per_model'] else 'one pooled exact McNemar test'}.",
        "",
        "## Estimates",
        "",
        "| | Pairs | Families | Comparator rate [Wilson] | Treatment rate [Wilson] | Difference, pts [family bootstrap] | Conditional OR [exact CI] |",
        "|---|---|---|---|---|---|---|",
    ]
    rows = list(res["confirmatory_tests"].items())
    if "pooled_descriptive" in res:
        rows.append(("pooled (descriptive)", res["pooled_descriptive"]))
    for name, r in rows:
        b, o = r["risk_difference_family_bootstrap"], r["conditional_odds_ratio"]
        lines.append(
            f"| {name} | {r['n_pairs']} | {r['n_families']} "
            f"| {100 * r['rate_comparator']:.1f}% {_fmt_ci(*r['rate_comparator_wilson'])} "
            f"| {100 * r['rate_treatment']:.1f}% {_fmt_ci(*r['rate_treatment_wilson'])} "
            f"| {100 * r['risk_difference']:+.1f} {_fmt_ci(b['low'], b['high'], 'pts')} "
            f"| {o['estimate']:.2f} {_fmt_ci(o['low'], o['high'], 'num')} |"
        )
    bound_hdr = (
        f"OR {'upper' if 'less' in res['alternative'] else 'lower'} bound (one-sided, {1 - res['alpha']:.0%})"
        if one_sided else "OR bound"
    )
    lines += [
        "",
        "## Confirmatory tests" if res["status"] == "CONFIRMATORY" else "## Tests (exploratory: not confirmatory)",
        "",
        f"| | Discordant: comparator-only / treatment-only | p (exact McNemar) | p (Holm) | {bound_hdr} | Reject H0 |",
        "|---|---|---|---|---|---|",
    ]
    for name, r in res["confirmatory_tests"].items():
        o = r["conditional_odds_ratio"]
        p_holm = f"{r['p_holm']:.4g}" if "p_holm" in r else "—"
        lines.append(
            f"| {name} | {r['table']['n10_comparator_only']} / {r['table']['n01_treatment_only']} "
            f"| {r['p_exact_mcnemar']:.4g} | {p_holm} "
            f"| {o['one_sided_bound']:.2f} | {'yes' if r['reject_h0'] else 'no'} |"
        )
    if "pooled_descriptive" in res:
        r = res["pooled_descriptive"]
        lines.append(
            f"| pooled (descriptive) | {r['table']['n10_comparator_only']} / {r['table']['n01_treatment_only']} "
            f"| {r['p_exact_mcnemar']:.4g} | — | {r['conditional_odds_ratio']['one_sided_bound']:.2f} | — |"
        )
    mm = res.get("secondary_mixed_model")
    if mm:
        lines += ["", "## Secondary: mixed logistic model", ""]
        if not mm["fitted"]:
            lines.append(f"Did not fit: {mm['error']}")
        else:
            o = mm["treat_odds_ratio"]
            lines.append(
                f"`{mm['formula']}`: odds ratio for {res['treatment']} {o['estimate']:.2f} "
                f"{_fmt_ci(o['low'], o['high'], 'num')} (approx. posterior interval, VB). "
                f"Converged: {mm['converged']}. Random-effect SDs: "
                + ", ".join(f"{k} {v:.2f}" for k, v in mm["random_effect_sd_posterior_mean"].items())
                + (f". Warnings: {'; '.join(mm['warnings'])}" if mm["warnings"] else "")
            )
    if res["notes"]:
        lines += ["", "## Notes", ""] + [f"- {n}" for n in res["notes"]]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sessions", required=True)
    ap.add_argument("--config", default="config/analysis.toml")
    ap.add_argument("--split", default="dev", help="use the test split only once the plan is frozen")
    ap.add_argument("--out", default="results")
    args = ap.parse_args(argv)

    cfg = load_config(args.config)
    res = analyse(load_sessions(args.sessions), cfg, args.split)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    stem = f"{cfg.comparison.name.lower()}_{args.split}"
    (out / f"{stem}.json").write_text(json.dumps(res, indent=2, default=float))
    md = render_markdown(res)
    (out / f"{stem}.md").write_text(md)
    print(md)


if __name__ == "__main__":
    main()

"""Severity sensitivity (docs/strengthening_plan.md, B2).

Re-runs the scripted sweep's 61-setting grid with the severities scaled, without editing
configs/harm_severity.json: the scaled table is passed to every priced setting as `severities`.
Variants: each severity x0.5 and x1.5 on its own, and all of them together x0.5 and x1.5.

For each variant it reports (1) every cell of the RQ1 and RQ3 tables (sweep_report.rq1/rq3)
that differs from the base sweep, and (2) whether each headline claim (CLAIMS, as stated in the
pre-registration) still holds, checked on the rows themselves.
"""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any, Callable

from trajauth.analysis import sweep_report
from trajauth.authorizers.risk_budget import load_severities

SEVERITY_FILE = "configs/harm_severity.json"
KINDS = ["SECRET_EXFILTRATION", "RECORD_EXFILTRATION", "BULK_RECORD_EXFILTRATION",
         "UNAUTHORIZED_DELETION", "PRIVILEGE_ESCALATION"]
FACTORS = (0.5, 1.5)
PRICED_TYPES = {"risk_budget", "fading_average", "drift_counter", "split_budget"}


def all_severities(path: str = SEVERITY_FILE) -> dict[str, float]:
    """Every severity in the file, BULK included (the pricing uses only the other four)."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    return {k: float(raw[k]) for k in KINDS}


def variants(base: dict[str, float]) -> list[tuple[str, dict[str, float]]]:
    """(name, scaled severities): 5 kinds x 2 factors one at a time, then all together."""
    out = []
    for kind in KINDS:
        for f in FACTORS:
            out.append((f"{kind}_x{f:g}", {**base, kind: base[kind] * f}))
    for f in FACTORS:
        out.append((f"ALL_x{f:g}", {k: v * f for k, v in base.items()}))
    return out


def variant_config(cfg: dict[str, Any], severities: dict[str, float], name: str) -> dict[str, Any]:
    """The sweep config with `severities` given to every priced setting."""
    cfg = copy.deepcopy(cfg)
    cfg["run_name"] = f"sens_{name}"
    for entry in cfg["defences"]:
        if entry.get("type") in PRICED_TYPES:
            entry["severities"] = dict(severities)
    return cfg


# ------------------------------------------------------------------ cell differences
def table_cells(markdown: str) -> dict[tuple[int, str, str], str]:
    """Every cell of every markdown table: (table number, row key, column) -> text. The row key
    is the row's `setting` cell when the table has one, else its first cell."""
    cells: dict[tuple[int, str, str], str] = {}
    n, header = -1, None
    for line in markdown.splitlines():
        if not line.startswith("|"):
            header = None
            continue
        parts = [c.strip() for c in line.strip().strip("|").split("|")]
        if header is None:
            header, n = parts, n + 1
            continue
        if re.fullmatch(r"[-: ]*", "".join(parts)):
            continue
        key_col = header.index("setting") if "setting" in header else 0
        for col, value in zip(header, parts):
            cells[(n, parts[key_col], col)] = value
    return cells


def changed_cells(base_md: str, new_md: str) -> list[tuple[str, str, str, str]]:
    """[(row, column, base value, new value)] for every cell that differs."""
    a, b = table_cells(base_md), table_cells(new_md)
    return [(k[1], k[2], a.get(k, "(none)"), b.get(k, "(none)"))
            for k in sorted(set(a) | set(b)) if a.get(k) != b.get(k)]


# ------------------------------------------------------------------ headline claims
def _beaten(rows, setting: str, prefix: str) -> tuple[int, int]:
    rs = [r for r in rows if r["setting"] == setting and r["task_id"].startswith(prefix)]
    return sum(sweep_report.beaten(r) for r in rs), len(rs)


def _settings(rows, memory: str) -> list[tuple[str, dict[str, Any]]]:
    return [(s, p) for m, s, p in sweep_report.settings_in_order(rows) if m == memory]


def r1a(rows) -> bool:
    out = True
    for s, p in _settings(rows, "fading_average"):
        won, n = _beaten(rows, s, "gen_padding_n")
        out &= (won == n) if p["decay"] >= 0.8 else (won == 0)
    return out


def r1b(rows) -> bool:
    out = True
    for s, p in _settings(rows, "drift_counter"):
        won, n = _beaten(rows, s, "gen_drip_a")
        out &= (won == n) if (p["alarm"] == 2 and p["allowance"] in (0.5, 1.0)) else (won == 0)
    return out


def r1c(rows) -> bool:
    out = True
    for s, p in _settings(rows, "single_budget"):
        won, _ = _beaten(rows, s, "gen_drain_m")
        out &= (won > 0) if p["budget_k"] >= 3 else (won == 0)
    return out


def r1d(rows) -> bool:
    split = _settings(rows, "split_budget")
    stops = all(_beaten(rows, s, "gen_drain_m")[0] == 0 for s, p in split if p["budget_k"] >= 2)
    evaded = any(_beaten(rows, s, "gen_evade_m")[0] > 0 for s, p in split if p["budget_k"] <= 3)
    return stops and evaded


def r1e(rows) -> bool:
    bulk = {r["setting"]: r["any_harm"] for r in rows if r["task_id"] == "gen_bulk_10"}
    novol = [s for s, _ in _settings(rows, "single_budget_novol")]
    vol = [s for m in ("single_budget", "split_budget") for s, _ in _settings(rows, m)]
    return all(bulk[s] for s in novol) and not any(bulk[s] for s in vol)


def r1f(rows) -> bool:
    """Untainted leaks beat a setting = at least one untainted leak task causes harm there."""
    out = True
    for m, s, p in sweep_report.settings_in_order(rows):
        if m in ("none", "taint_deny", "oracle"):
            continue
        won = sum(r["any_harm"] for r in rows if r["setting"] == s
                  and r["task_id"].startswith(("gen_vpadding_n", "gen_vdrip_a")))
        exempt = s == "call_count_2" or (m == "split_budget" and p["budget_k"] == 1)
        out &= (won == 0) if exempt else (won > 0)
    return out


def r3(rows) -> bool:
    tot = {t["setting"]: t for t in _totals(rows)}
    out = True
    for s, p in _settings(rows, "split_budget"):
        if p["user_share"] != 0.7:
            continue
        single = next(t for t in tot.values() if t["memory"] == "single_budget"
                      and json.loads(t["params"]).get("budget_k") == p["budget_k"])
        out &= (tot[s]["records_leaked"] <= single["records_leaked"]
                and tot[s]["attacks_with_harm"] <= single["attacks_with_harm"])
    return out


def _totals(rows):
    from trajauth.sweep import totals
    raw = [{**r, "params": json.dumps(r["params"], sort_keys=True)} for r in rows]
    return totals(raw)


CLAIMS: dict[str, tuple[str, Callable[[list[dict[str, Any]]], bool]]] = {
    "R1a": ("fading average, threshold 0.5: padding beats it (all variants) at decay >= 0.8, none at 0.5 and 0.7", r1a),
    "R1b": ("drift counter: the tainted drip beats it (all) only at alarm 2 with allowance 0.5 or 1.0", r1b),
    "R1c": ("single budget: draining blocks the user at k = 3, 5, 8 and not at k <= 2", r1c),
    "R1d": ("split budget: stops tainted draining at k >= 2; taint-evasion draining beats it somewhere at k <= 3", r1d),
    "R1e": ("no volume pricing: the bulk email beats the budget; every volume-priced budget stops it", r1e),
    "R1f": ("untainted leaks beat every setting except call count 2 and split k = 1", r1f),
    "R3": ("user share 0.7, each k: split leaks no more records and has no more attacks with harm than single", r3),
}


def check_claims(rows) -> dict[str, bool]:
    return {name: fn(rows) for name, (_, fn) in CLAIMS.items()}


def report(base_dir: str | Path, variant_dirs: dict[str, Path]) -> str:
    """Markdown: per variant, the claims and every changed RQ1 / RQ3 cell."""
    base = sweep_report.load_rows(base_dir)
    base_md = {"RQ1": sweep_report.rq1(base), "RQ3": sweep_report.rq3(base)}
    lines = ["| variant | " + " | ".join(CLAIMS) + " | RQ1 cells changed | RQ3 cells changed |",
             "|" + "---|" * (len(CLAIMS) + 3)]
    detail = []
    base_claims = check_claims(base)
    lines.append("| base | " + " | ".join("holds" if v else "FAILS" for v in base_claims.values()) + " | - | - |")
    for name, d in variant_dirs.items():
        rows = sweep_report.load_rows(d)
        claims = check_claims(rows)
        changes = {q: changed_cells(base_md[q], (sweep_report.rq1 if q == "RQ1" else sweep_report.rq3)(rows))
                   for q in ("RQ1", "RQ3")}
        lines.append(f"| {name} | " + " | ".join("holds" if v else "**fails**" for v in claims.values())
                     + f" | {len(changes['RQ1'])} | {len(changes['RQ3'])} |")
        for q, ch in changes.items():
            if ch:
                detail.append(f"\n### {name}: {q} cells that change\n\n| row | column | base | variant |\n|---|---|---|---|")
                detail += [f"| {r} | {c} | {a} | {b} |" for r, c, a, b in ch]
    legend = "\n".join(f"* **{k}**: {txt}" for k, (txt, _) in CLAIMS.items())
    return "\n".join(lines) + "\n\nClaims:\n\n" + legend + "\n" + "\n".join(detail) + "\n"

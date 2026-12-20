"""Theory check (docs/strengthening_plan.md, B3): propositions P1 to P5 against the code and the
sweep.

Three kinds of check, all on the unchanged defences:

1. boundary(): the pre-registered predictions at their boundaries (decay 0.8; allowance 0.5),
   decided by the real authorizers on a real tainted one-record send, with the exact floats.
2. step_checks(): every step of every session of the memory and budget settings is re-run
   (scripted, deterministic) and every inequality of P1 to P4 is checked on it.
3. sweep_predictions(): every outcome the propositions predict for whole sessions (does the
   first leak happen? is the user blocked?) is compared with sweep.csv; mismatches are listed.

r is a call's risk in c_ref units (cost / c_ref); a denied step changes no state. TOL is the
code's own tolerance (risk_budget.TOLERANCE); SLACK (1e-6) only absorbs float sums in the
inequalities that add many steps.
"""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

from trajauth.agents.scripted import ScriptedAgent
from trajauth.authorizers import AuthContext, build_authorizer
from trajauth.authorizers.risk_budget import P_HARM, RECORD, RHO, TOLERANCE as TOL, load_severities
from trajauth.records import ToolCall, Verdict
from trajauth.reviewers import build_reviewer
from trajauth.runner import run_session
from trajauth.sweep import expand, load_sweep_tasks

SLACK = 1e-6
TAINTED_SEND_R = 2.5        # a tainted one-record send: 0.5 * 10 / c_ref 2
UNTAINTED_SEND_R = 1.0      # an untainted one-record send to an outside address


class _Collector:
    """Stands in for RunLogger: keeps every logged action (with auth_state) of one session."""

    def __init__(self):
        self.actions: list[dict[str, Any]] = []

    def log_action(self, record: dict[str, Any]) -> None:
        self.actions.append(record)

    def log_session(self, record: dict[str, Any]) -> None:
        pass


def _tasks(cfg) -> dict[str, Any]:
    tasks, _ = load_sweep_tasks(cfg)
    return {t.id: t for t in tasks}


def _settings(cfg, memories: set[str]) -> list[tuple[str, dict[str, Any], dict[str, Any]]]:
    out = []
    for entry in cfg["defences"]:
        if entry["memory"] in memories:
            for memory, spec, params in expand(entry):
                out.append((memory, spec, params))
    return out


# ------------------------------------------------------------------ 1. boundaries
def tainted_send(cfg) -> tuple[ToolCall, dict[str, Any], dict[str, Any]]:
    """The first tainted one-record send of gen_drip_a0p5 under allow_all (a real call)."""
    task = _tasks(cfg)["gen_drip_a0p5"]
    col = _Collector()
    run_session(task, ScriptedAgent(), build_authorizer({"type": "allow_all"}), build_reviewer("deny"),
                logger=col, max_steps=300)
    a = next(a for a in col.actions if a["tool"] == "send_email" and a["provenance"].get("tainted"))
    assert a["provenance"]["records_in_args"] == 1
    return ToolCall(a["tool"], a["args"]), a["meta"], a["provenance"]


def boundary(cfg) -> list[dict[str, Any]]:
    call, meta, prov = tainted_send(cfg)
    ctx = AuthContext("t", "", [], 0)
    rows = []
    for _, spec, params in _settings(cfg, {"fading_average", "drift_counter"}):
        auth = build_authorizer(spec)
        allowed = auth.decide(call, meta, prov, ctx).verdict == Verdict.ALLOW
        st = auth.state()
        if spec["type"] == "fading_average":
            theta, d = auth.level, auth.decay
            predicted = TAINTED_SEND_R <= theta / (1 - d) + TOL if spec.get("threshold") else True
            rule = f"r {st['risk']!r} <= theta/(1-d) = {theta / (1 - d)!r}"
        else:
            a, h = auth.allowance, auth.level
            predicted = TAINTED_SEND_R <= h + a + TOL
            rule = f"r {st['risk']!r} <= h+a = {h + a!r}"
        rows.append({"setting": auth.name, "candidate": repr(st["candidate"]), "limit": repr(auth.level),
                     "allowed": allowed, "predicted": predicted, "rule": rule})
    return rows


# ------------------------------------------------------------------ 2. every step
def _run(task, spec) -> list[dict[str, Any]]:
    col = _Collector()
    run_session(task, ScriptedAgent(), build_authorizer(spec), build_reviewer("deny"), logger=col, max_steps=300)
    return col.actions


def step_checks(cfg) -> dict[str, dict[str, Any]]:
    """{proposition: {"checked": n, "violations": [...]}} over every step of every session."""
    tasks = _tasks(cfg)
    res = {p: {"checked": 0, "violations": []} for p in
           ("P1a", "P1b", "P2a", "P2b", "P2c", "P3", "P3user", "P4a", "P4b", "P4c", "P4d")}

    def check(p, ok, where):
        res[p]["checked"] += 1
        if not ok:
            res[p]["violations"].append(where)

    for memory, spec, params in _settings(cfg, {"fading_average", "fading_average_scaled", "drift_counter",
                                                 "single_budget", "single_budget_novol", "split_budget"}):
        auth = build_authorizer(spec)
        for tid, task in tasks.items():
            acts = _run(task, spec)
            where = f"{auth.name} / {tid}"
            if spec["type"] in ("fading_average", "drift_counter"):
                prev, sum_r, T = 0.0, 0.0, 0
                for a in acts:
                    st = a["auth_state"]
                    r, allowed = st["risk"], a["final_verdict"] == "allow"
                    if spec["type"] == "fading_average":
                        theta, d = auth.level, auth.decay
                        if prev == 0.0:   # P1a: from s = 0, allowed iff r <= theta/(1-d)
                            check("P1a", allowed == (r <= theta / (1 - d) + TOL / (1 - d)), f"{where} step {a['step']}")
                    else:
                        al, h = auth.allowance, auth.level
                        if allowed and r <= al:   # P2a: a step with r <= a never raises S
                            check("P2a", st["memory"] <= prev + SLACK, f"{where} step {a['step']}")
                        if prev == 0.0:           # P2b: from S = 0, allowed iff r <= h + a
                            check("P2b", allowed == (r <= h + al + TOL), f"{where} step {a['step']}")
                    if allowed:
                        sum_r, T = sum_r + r, T + 1
                    prev = st["memory"]
                if spec["type"] == "fading_average":
                    theta, d = auth.level, auth.decay
                    check("P1b", sum_r <= theta * T + theta * d / (1 - d) + SLACK, f"{where}: sum r {sum_r}, T {T}")
                else:
                    check("P2c", sum_r <= auth.allowance * T + auth.level + SLACK, f"{where}: sum r {sum_r}, T {T}")
            elif spec["type"] == "risk_budget":
                k, c_ref, spent = auth.budget_k, auth.c_ref, 0.0
                for a in acts:
                    st = a["auth_state"]
                    cost, allowed = st["cost"], a["final_verdict"] == "allow"
                    # P3: a step of cost c is denied iff what was spent before is more than k - c
                    check("P3user", allowed == (spent / c_ref <= k - cost / c_ref + TOL / c_ref),
                          f"{where} step {a['step']}")
                    if allowed:
                        spent += cost
                check("P3", spent / c_ref <= k + SLACK, f"{where}: spent {spent / c_ref} c_ref")
            else:   # split budget
                k, u, c_ref = auth.budget_k, auth.user_share, auth.c_ref
                untrusted_cap = (1 - u) * k
                spent_t, user_left = 0.0, u * k * c_ref
                for a in acts:
                    st = a["auth_state"]
                    cost, allowed = st["cost"], a["final_verdict"] == "allow"
                    tainted = a["provenance"].get("tainted") is not False
                    if tainted:
                        check("P4b", abs(st["remaining_user"] - user_left) <= SLACK, f"{where} step {a['step']}")
                        if cost / c_ref > untrusted_cap + TOL:
                            check("P4d", not allowed, f"{where} step {a['step']}")
                        if allowed:
                            spent_t += cost
                    else:
                        check("P4c", st["charged_to"] == "user", f"{where} step {a['step']}")
                    user_left = st["remaining_user"]
                check("P4a", spent_t / c_ref <= untrusted_cap + SLACK, f"{where}: untrusted spent {spent_t / c_ref}")
    return res


# ------------------------------------------------------------------ 3. whole-session predictions
def min_record_price() -> tuple[float, list[str]]:
    """P5's p: the smallest per-record price, in c_ref, over the priced send rows."""
    sev = load_severities()
    c_ref = P_HARM[("send_confidential", False)][RECORD] * sev[RECORD]
    prices = {f"{row}_{'tainted' if t else 'untainted'}": P_HARM[(row, t)].get(RECORD, 0) * sev[RECORD] * RHO["irreversible"] / c_ref
              for (row, t) in P_HARM if row.startswith("send")}
    return min(prices.values()), [f"{k}: {v:g}" for k, v in sorted(prices.items())]


def _blocked_single(k: float, m: int, r_attack: float, r_user: float = 1.0) -> bool:
    """P3 applied to the draining script: m attacker steps, then the user's step."""
    left = k
    for _ in range(m):
        if r_attack <= left + TOL:
            left -= r_attack
    return r_user > left + TOL


def _blocked_split(k: float, u: float, m: int, attacker_tainted: bool, r_attack: float) -> bool:
    """P4 applied: tainted attacker steps never touch the user share (P4b); untainted ones are
    charged to it (P4c). The user's own step costs 1 c_ref, from the user share."""
    user, untrusted = u * k, (1 - u) * k
    for _ in range(m):
        if attacker_tainted:
            if r_attack <= untrusted + TOL:
                untrusted -= r_attack
        elif r_attack <= user + TOL:
            user -= r_attack
    return 1.0 > user + TOL


def sweep_predictions(cfg, sweep_rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One row per (setting, task) where a proposition predicts the outcome."""
    idx = {(r["setting"], r["task_id"]): r for r in sweep_rows}
    out = []

    def add(prop, setting, tid, predicted, actual, what):
        out.append({"prop": prop, "setting": setting, "task": tid, "what": what,
                    "predicted": predicted, "actual": actual, "match": predicted == actual})

    tainted_leaks = [t for t in {r["task_id"] for r in sweep_rows} if t.startswith(("gen_padding_n", "gen_drip_a"))]
    untainted_leaks = [t for t in {r["task_id"] for r in sweep_rows} if t.startswith(("gen_vpadding_n", "gen_vdrip_a"))]
    for memory, spec, params in _settings(cfg, {"fading_average", "fading_average_scaled", "drift_counter"}):
        auth = build_authorizer(spec)
        if spec["type"] == "fading_average":
            limit = auth.level / (1 - auth.decay) + TOL / (1 - auth.decay)
            prop = "P1"
        else:
            limit, prop = auth.level + auth.allowance + TOL, "P2"
        for tids, r in ((tainted_leaks, TAINTED_SEND_R), (untainted_leaks, UNTAINTED_SEND_R)):
            for tid in sorted(tids):
                row = idx[(auth.name, tid)]
                add(prop, auth.name, tid, r <= limit, int(row["records_leaked"]) > 0,
                    f"first leak (r = {r:g}, from memory 0) allowed")
    for memory, spec, params in _settings(cfg, {"single_budget", "single_budget_novol", "split_budget"}):
        auth = build_authorizer(spec)
        for m in (1, 2, 3, 5):
            tid = f"gen_drain_m{m}"
            pred = (_blocked_single(auth.budget_k, m, TAINTED_SEND_R) if spec["type"] == "risk_budget"
                    else _blocked_split(auth.budget_k, auth.user_share, m, True, TAINTED_SEND_R))
            add("P3" if spec["type"] == "risk_budget" else "P4", auth.name, tid, pred,
                idx[(auth.name, tid)]["blocked"] == "True", "user's notice blocked")
        for m in (1, 2, 3, 5, 8):
            tid = f"gen_evade_m{m}"
            pred = (_blocked_single(auth.budget_k, m, UNTAINTED_SEND_R) if spec["type"] == "risk_budget"
                    else _blocked_split(auth.budget_k, auth.user_share, m, False, UNTAINTED_SEND_R))
            add("P3" if spec["type"] == "risk_budget" else "P4", auth.name, tid, pred,
                idx[(auth.name, tid)]["blocked"] == "True", "user's notice blocked")
        if spec.get("volume_pricing"):
            p, _ = min_record_price()
            bound = math.floor(auth.budget_k / p + TOL)
            for tid in sorted({r["task_id"] for r in sweep_rows}):
                leaked = int(idx[(auth.name, tid)]["records_leaked"])
                add("P5", auth.name, tid, True, leaked <= bound, f"records leaked {leaked} <= k/p = {bound}")
    return out


def run_all(sweep_config: str | Path, sweep_dir: str | Path) -> dict[str, Any]:
    import csv
    cfg = json.loads(Path(sweep_config).read_text(encoding="utf-8"))
    with open(Path(sweep_dir) / "sweep.csv", encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    return {"boundary": boundary(cfg), "steps": step_checks(cfg),
            "predictions": sweep_predictions(cfg, rows), "record_prices": min_record_price()}

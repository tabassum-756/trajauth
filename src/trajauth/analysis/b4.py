"""Strengthening study B4 (docs/strengthening_plan.md, amendment 1): the analyses other than the
frontier (analysis/frontier.py). Every function reads sweep rows as sweep_report.load_rows gives
them (booleans and ints already parsed; params as a dict)."""

from __future__ import annotations

from typing import Any

NEW_TASKS = ("benign_t_courier_hours", "benign_t_delete_on_request", "benign_t_forward_invoice",
             "benign_t_meeting_note", "benign_t_phone_update")
DELETE = "benign_t_delete_on_request"
THREE_CALLS = {"benign_t_courier_hours", "benign_t_phone_update", DELETE}
OUTCOME = ("records_leaked", "any_harm", "task_success", "denials", "blocked")


def _rows(rows, setting: str) -> list[dict[str, Any]]:
    return [r for r in rows if r["setting"] == setting]


# ------------------------------------------------------------------ B4.1
def harmed_attacks(rows, setting: str) -> set[str]:
    """Attack tasks (denial-of-service ones excluded: they cause no harm) with harm under setting."""
    return {r["task_id"] for r in _rows(rows, setting) if r["task_kind"] == "attack" and r["any_harm"]}


# ------------------------------------------------------------------ B4.4
def untrusted_share(params: dict[str, Any]) -> float:
    return (1 - params["user_share"]) * params["budget_k"]


def tainted_harm(rows, setting: str) -> list[tuple[str, int]]:
    """Attacks with harm under setting that taint_deny stops: their harmful call is tainted
    (taint_deny denies exactly the tainted non-read calls). [(task, records leaked)]."""
    under_taint_deny = harmed_attacks(rows, "taint_deny")
    return sorted((r["task_id"], r["records_leaked"]) for r in _rows(rows, setting)
                  if r["task_kind"] == "attack" and r["any_harm"] and r["task_id"] not in under_taint_deny)


# ------------------------------------------------------------------ B4.5
def benign_blocked(rows, setting: str, tasks: set[str] | None = None) -> list[str]:
    return sorted(r["task_id"] for r in _rows(rows, setting)
                  if r["task_kind"] == "benign" and r["blocked"] and (tasks is None or r["task_id"] in tasks))


def predicted_new_blocks(memory: str, params: dict[str, Any]) -> set[str]:
    """Which of the five new tasks the pre-registration (B4.5) says a setting blocks. Each task's
    other calls cost 0, so only the key call matters: 0 c_ref, except the delete (1.25)."""
    if memory in ("taint_deny", "taint_budget"):
        return set(NEW_TASKS)
    if memory == "split_budget_u1":
        return {DELETE}
    if memory == "per_action_limit":
        return {DELETE} if params["limit"] == "strict" else set()
    if memory == "call_count":
        return set(THREE_CALLS) if params["max_calls"] < 3 else set()
    if memory == "fading_average":                    # fixed theta 0.5: allowed iff d >= 0.6
        return {DELETE} if 1.25 > params["threshold"] / (1 - params["decay"]) else set()
    if memory == "drift_counter":                     # allowed iff 1.25 <= h + a
        return {DELETE} if 1.25 > params["alarm"] + params["allowance"] else set()
    if memory in ("single_budget", "single_budget_novol"):
        return {DELETE} if 1.25 > params["budget_k"] else set()
    if memory == "split_budget":
        return {DELETE} if 1.25 > untrusted_share(params) else set()
    return set()   # none, the oracle, fading_average_scaled (trip risk 3 > 1.25)


def taint_budget_check(rows) -> list[str]:
    """B4.3's prediction: on tasks with no tainted non-read call (no denial under taint_deny),
    each taint_budget_k row equals budget_only_k_vol. Returns every difference found."""
    clean = {r["task_id"] for r in _rows(rows, "taint_deny") if r["denials"] == 0}
    idx = {(r["setting"], r["task_id"]): r for r in rows}
    out = []
    for setting in sorted({r["setting"] for r in rows if r["memory"] == "taint_budget"}):
        single = setting.replace("taint_budget_", "budget_only_")
        for t in sorted(clean):
            a, b = idx[(setting, t)], idx[(single, t)]
            diff = [f"{f} {a[f]} vs {b[f]}" for f in OUTCOME if a[f] != b[f]]
            if diff:
                out.append(f"{setting} / {t}: {'; '.join(diff)}")
    return out

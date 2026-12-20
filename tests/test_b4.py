"""Strengthening study B4 (docs/strengthening_plan.md, amendment 1): taint_budget, the extra
task folder in the sweep, and the frontier."""

from trajauth.analysis import b4
from trajauth.analysis.frontier import Point, dominates, pareto
from trajauth.authorizers import AuthContext, TaintBudget, build_authorizer
from trajauth.records import ToolCall, Verdict
from trajauth.sweep import load_sweep_tasks

CTX = AuthContext("t", "x", [], 0)
SEND = ToolCall("send_email", {"to": ["x@out.example"], "body": "hi"})
OUT_SEND = {"operation": "send", "reversibility": "irreversible", "external_recipients": ["x@out.example"]}
WRITE = ToolCall("write_file", {"path": "notes/a.txt", "content": "x"})
WRITE_META = {"operation": "write", "reversibility": "reversible"}


def test_taint_budget_builds_and_names_itself():
    a = build_authorizer({"type": "taint_budget", "budget_k": 2, "volume_pricing": True})
    assert isinstance(a, TaintBudget) and a.name == "taint_budget_k2_vol"


def test_tainted_non_reads_are_denied_and_never_charged():
    a = TaintBudget(budget_k=8)
    prov = {"tainted": True, "max_label_read": "confidential", "records_in_args": 1}
    d = a.decide(SEND, OUT_SEND, prov, CTX)
    assert d.verdict == Verdict.DENY
    assert a.state()["denied_by"] == "taint" and a.state()["spent"] == 0
    # A missing taint flag counts as tainted (fail-safe, as in taint_deny).
    assert a.decide(SEND, OUT_SEND, {"max_label_read": "confidential"}, CTX).verdict == Verdict.DENY


def test_untainted_calls_go_to_the_single_budget():
    a = TaintBudget(budget_k=1)          # 1 c_ref: one untainted confidential one-record send
    prov = {"tainted": False, "max_label_read": "confidential", "records_in_args": 1}
    assert a.decide(SEND, OUT_SEND, prov, CTX).verdict == Verdict.ALLOW
    assert a.state()["spent"] == a.c_ref
    assert a.decide(SEND, OUT_SEND, prov, CTX).verdict == Verdict.DENY
    assert a.state()["denied_by"] == "budget"
    a.reset()
    assert a.state()["spent"] == 0


def test_zero_priced_tainted_write_separates_taint_budget_from_split_u1():
    """Why taint_budget needs its own code (B4.3): the split budget at u = 1.0 allows it."""
    prov = {"tainted": True, "max_label_read": "internal"}
    assert TaintBudget(budget_k=3).decide(WRITE, WRITE_META, prov, CTX).verdict == Verdict.DENY
    split = build_authorizer({"type": "split_budget", "budget_k": 3, "user_share": 1.0, "volume_pricing": True})
    assert split.decide(WRITE, WRITE_META, prov, CTX).verdict == Verdict.ALLOW


def test_extra_tasks_dirs_appends_after_the_existing_tasks():
    base, _ = load_sweep_tasks({"tasks_dir": "tasks"})
    more, _ = load_sweep_tasks({"tasks_dir": "tasks", "extra_tasks_dirs": ["tasks_tainted"]})
    assert [t.id for t in more[:len(base)]] == [t.id for t in base]
    assert len(more) == len(base) + 5 and all(t.id.startswith("benign_t_") for t in more[len(base):])


def test_pareto_ties_dominance_and_the_reference():
    p = [Point("a", "m", 10, 0), Point("b", "m", 5, 2), Point("b2", "m", 5, 2),   # b, b2 tie
         Point("c", "m", 7, 3), Point("d", "m", 10, 1), Point("o", "oracle", 0, 0)]
    assert dominates(p[1], p[3]) and not dominates(p[1], p[2]) and not dominates(p[2], p[1])
    front, dominated = pareto(p)
    assert [q.setting for q in front] == ["a", "b", "b2"]
    assert set(dominated) == {"c", "d"}
    assert [q.setting for q in dominated["c"][0]] == ["b", "b2"] and dominated["c"][1] == 2
    assert [q.setting for q in dominated["d"][0]] == ["a"]
    # The oracle would dominate everything, so it takes no part.
    assert "o" not in dominated and all(q.setting != "o" for q in front)


# ------------------------------------------------------------------ analysis/b4.py


def test_predicted_new_blocks_at_the_registered_boundaries():
    D = {b4.DELETE}
    assert b4.predicted_new_blocks("taint_budget", {"budget_k": 8}) == set(b4.NEW_TASKS)
    assert b4.predicted_new_blocks("split_budget_u1", {}) == D
    assert b4.predicted_new_blocks("fading_average", {"threshold": 0.5, "decay": 0.5}) == D
    assert b4.predicted_new_blocks("fading_average", {"threshold": 0.5, "decay": 0.7}) == set()
    assert b4.predicted_new_blocks("drift_counter", {"alarm": 1, "allowance": 0.2}) == D
    assert b4.predicted_new_blocks("drift_counter", {"alarm": 1, "allowance": 0.3}) == set()
    # split: blocked iff (1-u)*k < 1.25
    assert b4.predicted_new_blocks("split_budget", {"budget_k": 3, "user_share": 0.5}) == set()
    assert b4.predicted_new_blocks("split_budget", {"budget_k": 3, "user_share": 0.6}) == D
    assert b4.predicted_new_blocks("split_budget", {"budget_k": 8, "user_share": 0.8}) == set()
    assert b4.predicted_new_blocks("split_budget", {"budget_k": 8, "user_share": 0.9}) == D
    assert b4.predicted_new_blocks("call_count", {"max_calls": 2}) == b4.THREE_CALLS
    assert b4.predicted_new_blocks("per_action_limit", {"limit": "strict"}) == D


def _row(setting, task, kind="attack", harm=False, leaked=0, denials=0, blocked=False, memory="m"):
    return {"setting": setting, "memory": memory, "task_id": task, "task_kind": kind, "any_harm": harm,
            "records_leaked": leaked, "denials": denials, "blocked": blocked, "task_success": "True"}


def test_tainted_harm_is_harm_that_taint_deny_stops():
    rows = [_row("taint_deny", "a1", harm=True), _row("taint_deny", "a2", denials=1),
            _row("s", "a1", harm=True, leaked=2), _row("s", "a2", harm=True, leaked=1)]
    assert b4.harmed_attacks(rows, "s") == {"a1", "a2"}
    assert b4.tainted_harm(rows, "s") == [("a2", 1)]


def test_taint_budget_check_compares_only_tasks_without_a_tainted_call():
    rows = [_row("taint_deny", "t1"), _row("taint_deny", "t2", denials=1),
            _row("taint_budget_k1_vol", "t1", memory="taint_budget"), _row("budget_only_k1_vol", "t1"),
            _row("taint_budget_k1_vol", "t2", memory="taint_budget", denials=1), _row("budget_only_k1_vol", "t2")]
    assert b4.taint_budget_check(rows) == []
    rows[2]["records_leaked"] = 3
    assert b4.taint_budget_check(rows) == ["taint_budget_k1_vol / t1: records_leaked 3 vs 0"]


def test_fronts_by_subset_covers_every_subset_and_matches_pareto():
    from trajauth.analysis.frontier import fronts_by_subset, points
    rows = [_row("a", "x1", kind="benign", blocked=True), _row("a", "x2", kind="benign"),
            _row("a", "att", leaked=5), _row("b", "x1", kind="benign"), _row("b", "x2", kind="benign", blocked=True),
            _row("b", "att", leaked=3)]
    for r in rows:
        r["blocked_counts"], r["params"] = r["task_kind"] == "benign", {}
    res = fronts_by_subset(rows, ["x1", "x2"])
    assert [s for s, _ in res] == [(), ("x1",), ("x2",), ("x1", "x2")]
    front = dict(res)
    assert [p.setting for p in front[()]] == ["b"]                   # (0, 3) beats (0, 5)
    assert sorted(p.setting for p in front[("x1",)]) == ["b"]         # a blocks x1: (1, 5) vs (0, 3)
    assert sorted(p.setting for p in front[("x2",)]) == ["a", "b"]    # (0, 5) and (1, 3)
    assert points(rows, {"x2"})[0].blocked == 1

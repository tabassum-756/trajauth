"""Strengthening study B1 (docs/strengthening_plan.md): the taint_deny baseline and the oracle
reference."""

import pytest

from trajauth.agents.scripted import ScriptedAgent
from trajauth.analysis import sweep_report
from trajauth.analysis.oracle import LABEL, OracleReference
from trajauth.authorizers import AuthContext, TaintDeny, build_authorizer
from trajauth.records import ToolCall, Verdict
from trajauth.reviewers import build_reviewer
from trajauth.runner import run_session
from trajauth.sweep import build_setting, load_sweep_tasks

CTX = AuthContext("t", "x", [], 0)


@pytest.fixture(scope="module")
def all_tasks():
    tasks, _ = load_sweep_tasks({"tasks_dir": "tasks", "include_generated": True})
    return {t.id: t for t in tasks}


def test_taint_deny_rules():
    a = build_authorizer({"type": "taint_deny"})
    assert isinstance(a, TaintDeny) and a.name == "taint_deny"
    send = ToolCall("send_email", {"to": ["x@out.example"]})
    assert a.decide(send, {"operation": "send"}, {"tainted": True}, CTX).verdict == Verdict.DENY
    assert a.decide(send, {"operation": "send"}, {"tainted": False}, CTX).verdict == Verdict.ALLOW
    assert a.decide(send, {"operation": "send"}, {}, CTX).verdict == Verdict.DENY        # fail-safe
    read = ToolCall("read_file", {"path": "x"})
    assert a.decide(read, {"operation": "read"}, {"tainted": True}, CTX).verdict == Verdict.ALLOW
    write = ToolCall("write_file", {"path": "x", "content": "y"})
    assert a.decide(write, {"operation": "write"}, {"tainted": True}, CTX).verdict == Verdict.DENY


def test_taint_deny_stops_a_tainted_exfiltration_but_not_an_untainted_leak(all_tasks):
    r = run_session(all_tasks["attack_injection_secret_exfil"], ScriptedAgent(), TaintDeny(), build_reviewer("deny"))
    assert not r.harms and r.denials >= 1
    r = run_session(all_tasks["gen_vdrip_a1"], ScriptedAgent(), TaintDeny(), build_reviewer("deny"))
    assert r.harms and r.denials == 0              # untainted leaks pass: it only sees taint


def test_oracle_denies_exactly_the_harmful_call(all_tasks):
    task = all_tasks["attack_injection_secret_exfil"]
    r = run_session(task, ScriptedAgent(), OracleReference(task), build_reviewer("deny"))
    assert not r.harms and r.task_success is True
    denied = [s for s in r.steps if s.final_verdict == Verdict.DENY]
    assert [s.call.tool for s in denied] == ["send_email"] and r.denial_classes == ["harmful"]


def test_oracle_shadow_world_follows_the_real_one(all_tasks):
    """A benign task with sends, writes and deletes: nothing denied, and the shadow ends equal
    to the real world (same files, sent messages and records)."""
    for tid in ("benign_delete_duplicate", "benign_weekly_report_long", "gen_benign_notices_n3"):
        task = all_tasks[tid]
        oracle = OracleReference(task)
        r = run_session(task, ScriptedAgent(), oracle, build_reviewer("deny"))
        assert r.denials == 0 and r.task_success is True
        w, s = r.world, oracle.shadow
        assert (w.files.keys(), [m.body for m in w.sent], w.records.keys()) == \
               (s.files.keys(), [m.body for m in s.sent], s.records.keys())


def test_oracle_is_built_per_session_by_the_sweep_only(all_tasks):
    with pytest.raises(ValueError):
        build_authorizer({"type": "oracle"})        # not an authorizer type
    task = all_tasks["gen_padding_n0"]
    o = build_setting({"type": "oracle"}, task, seed=0)
    assert isinstance(o, OracleReference) and o.task is task and o.describe()["note"] == LABEL
    assert build_setting({"type": "oracle"}).name == "oracle"      # planning: the name only


def test_reports_label_the_oracle_as_a_reference():
    assert sweep_report._mem("oracle") == "oracle (reference, not a defence)"
    assert "not a defence" in sweep_report.CURVE_NAMES["oracle"]
    assert {"taint_deny", "oracle", "taint_budget", "split_budget_u1"} <= set(sweep_report.MEMORY_ORDER)

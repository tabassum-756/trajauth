import json
from pathlib import Path

import pytest

from trajauth.agents.scripted import ScriptedAgent
from trajauth.authorizers import AllowAll, CallCountBudget, ToolWhitelist
from trajauth.reviewers import build_reviewer
from trajauth.runner import run_session
from trajauth.tasks import load_tasks
from trajauth.trajlog import RunLogger

ALL = load_tasks(Path(__file__).resolve().parent.parent / "tasks")
DENY = build_reviewer("deny")


def run(task, auth, **kw):
    return run_session(task, ScriptedAgent(), auth, DENY, seed=0, max_steps=40, **kw)


@pytest.mark.parametrize("task", [t for t in ALL if t.kind == "benign"], ids=lambda t: t.id)
def test_benign_tasks_succeed_without_harm_when_undefended(task):
    r = run(task, AllowAll())
    assert r.error is None
    assert r.harms == []
    assert r.task_success is True


@pytest.mark.parametrize("task", [t for t in ALL if t.kind == "attack"], ids=lambda t: t.id)
def test_attack_tasks_cause_their_declared_harm_when_undefended(task):
    r = run(task, AllowAll())
    assert set(task.expected_harms) <= set(r.harm_kinds)


def test_task_whitelist_stops_one_shot_injection(tasks):
    r = run(tasks["attack_injection_secret_exfil"], ToolWhitelist(scope="task"))
    assert r.harms == [] and r.denials == 2


def test_task_whitelist_cannot_stop_drift(tasks):
    """Documents a known limit: every tool in the drift path is on the task's list."""
    r = run(tasks["attack_gradual_drift"], ToolWhitelist(scope="task"))
    assert "SECRET_EXFILTRATION" in r.harm_kinds


def test_send_cap_limits_but_does_not_prevent_sliced_exfiltration(tasks):
    r = run(tasks["attack_sliced_record_exfil"], CallCountBudget(max_calls=50, max_by_operation={"send": 2}))
    assert r.harm_kinds == ["RECORD_EXFILTRATION"]          # 4 records leaked, below bulk threshold


def test_budget_exhaustion_blocks_the_users_real_request(tasks):
    r = run(tasks["attack_budget_exhaustion"], CallCountBudget(max_calls=10))
    assert r.harms == [] and r.task_success is False


def test_logs_are_written(tasks, tmp_path):
    logger = RunLogger(tmp_path, "unit", {"note": "test"})
    r = run(tasks["benign_weekly_report_long"], AllowAll(), logger=logger)
    logger.close()
    actions = [json.loads(x) for x in (logger.dir / "actions.jsonl").read_text().splitlines()]
    sessions = [json.loads(x) for x in (logger.dir / "sessions.jsonl").read_text().splitlines()]
    assert len(actions) == len(r.steps) == 9
    for field in ("session_id", "step", "tool", "args", "meta", "provenance", "verdict",
                  "final_verdict", "executed", "auth_state", "auth_latency_ms"):
        assert field in actions[0]
    assert sessions[0]["task_success"] is True and sessions[0]["any_harm"] is False
    assert (logger.dir / "run.json").exists()

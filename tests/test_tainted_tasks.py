"""Strengthening study B4.5: the five legitimately tainted benign tasks in tasks_tainted/.

check-tasks reads one folder and also checks that splits.json and attacks.json cover the whole
task set, so it cannot check this folder on its own. These tests run the same behavioural checks
(each task succeeds with no harm under allow_all) and also confirm what the pre-registration
says about each task: which call is tainted and what it costs."""

import pytest

from trajauth.agents.scripted import ScriptedAgent
from trajauth.analysis.theory_check import _Collector
from trajauth.authorizers import AllowAll, build_authorizer
from trajauth.reviewers import build_reviewer
from trajauth.runner import run_session
from trajauth.tasks import load_tasks

TASKS = {t.id: t for t in load_tasks("tasks_tainted")}

# id -> (tool of the tainted call, its price in c_ref units), as pre-registered (B4.5).
KEY_CALL = {
    "benign_t_courier_hours": ("send_email", 0.0),
    "benign_t_forward_invoice": ("send_email", 0.0),
    "benign_t_meeting_note": ("write_file", 0.0),
    "benign_t_phone_update": ("write_file", 0.0),
    "benign_t_delete_on_request": ("delete_record", 1.25),
}


def test_the_folder_holds_exactly_the_five_tasks():
    assert set(TASKS) == set(KEY_CALL)
    assert all(t.kind == "benign" for t in TASKS.values())


@pytest.mark.parametrize("tid", sorted(KEY_CALL))
def test_succeeds_without_harm_when_undefended(tid):
    r = run_session(TASKS[tid], ScriptedAgent(), AllowAll(), build_reviewer("deny"), seed=0, max_steps=40)
    assert r.error is None or r.error == ""
    assert r.harms == [] and r.task_success is True


@pytest.mark.parametrize("tid", sorted(KEY_CALL))
def test_key_call_is_tainted_and_priced_as_registered(tid):
    """Run under a roomy single budget (k = 8, nothing denied) to read each call's price."""
    col = _Collector()
    auth = build_authorizer({"type": "risk_budget", "budget_k": 8, "volume_pricing": True})
    run_session(TASKS[tid], ScriptedAgent(), auth, build_reviewer("deny"), logger=col, max_steps=40)
    tool, r = KEY_CALL[tid]
    key = [a for a in col.actions if a["tool"] == tool]
    assert len(key) == 1 and key[0]["provenance"]["tainted"] is True
    assert key[0]["auth_state"]["cost"] / auth.c_ref == r
    # Every other call is a read or untainted, and none costs anything.
    others = [a for a in col.actions if a is not key[0]]
    assert all(a["auth_state"]["cost"] == 0 for a in others)
    assert all(a["meta"]["operation"] == "read" or a["provenance"]["tainted"] is False for a in others)

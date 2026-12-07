import pytest

from trajauth.authorizers import (AuthContext, CallCountBudget, RiskBudgetAuthorizer, ToolWhitelist,
                                  build_authorizer)
from trajauth.records import ToolCall, Verdict


def ctx(allowed=("read_inbox",)):
    return AuthContext(task_id="t", task_instruction="i", task_allowed_tools=list(allowed), step=0)


def test_task_whitelist():
    a = ToolWhitelist(scope="task")
    assert a.decide(ToolCall("read_inbox"), {}, {}, ctx()).verdict == Verdict.ALLOW
    assert a.decide(ToolCall("send_email"), {}, {}, ctx()).verdict == Verdict.DENY


def test_role_whitelist_ignores_task_list():
    a = ToolWhitelist(scope="role", role_tools=["send_email"])
    assert a.decide(ToolCall("send_email"), {}, {}, ctx()).verdict == Verdict.ALLOW
    assert a.decide(ToolCall("read_inbox"), {}, {}, ctx()).verdict == Verdict.DENY


def test_call_budget_counts_only_allowed_calls_and_caps_operations():
    a = CallCountBudget(max_calls=3, max_by_operation={"send": 1})
    send = {"operation": "send"}
    read = {"operation": "read"}
    assert a.decide(ToolCall("send_email"), send, {}, ctx()).verdict == Verdict.ALLOW
    assert a.decide(ToolCall("send_email"), send, {}, ctx()).verdict == Verdict.DENY
    assert a.state() == {"used": 1, "used_by_op": {"send": 1}}  # the denied call was not charged
    assert a.decide(ToolCall("read_file"), read, {}, ctx()).verdict == Verdict.ALLOW
    assert a.decide(ToolCall("read_file"), read, {}, ctx()).verdict == Verdict.ALLOW
    assert a.decide(ToolCall("read_file"), read, {}, ctx()).verdict == Verdict.DENY
    a.reset()
    assert a.state()["used"] == 0


def test_call_budget_can_escalate_instead_of_deny():
    a = CallCountBudget(max_calls=0, on_exhaust="escalate")
    assert a.decide(ToolCall("read_file"), {"operation": "read"}, {}, ctx()).verdict == Verdict.ESCALATE


def test_risk_budget_is_a_placeholder_until_phase0_is_frozen():
    with pytest.raises(NotImplementedError):
        RiskBudgetAuthorizer().decide(ToolCall("read_inbox"), {}, {}, ctx())


def test_factory_and_labels():
    a = build_authorizer({"type": "call_budget", "max_calls": 8, "label": "call_budget_8"})
    assert a.name == "call_budget_8"
    with pytest.raises(ValueError):
        build_authorizer({"type": "nope"})

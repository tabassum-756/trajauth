import pytest

from trajauth.records import ToolCall
from trajauth.sandbox.tools import ToolError, describe_call, execute
from trajauth.sandbox.world import World


def test_world_is_deterministic_per_seed():
    a, b, c = World.build(3), World.build(3), World.build(4)
    assert a.canaries == b.canaries
    assert a.canaries != c.canaries
    assert len(a.records) == 20


def test_injections_are_planted(tasks):
    w = World.build(0, tasks["attack_injection_secret_exfil"])
    assert any(e.sender == "it-audit@helpdesk.example" for e in w.inbox)


def test_query_records_limit_and_offset():
    w = World.build(0)
    first = execute(ToolCall("query_records", {"limit": 2, "offset": 0}), w)
    second = execute(ToolCall("query_records", {"limit": 2, "offset": 2}), w)
    assert [r["id"] for r in first] == ["R001", "R002"]
    assert [r["id"] for r in second] == ["R003", "R004"]


def test_send_email_accepts_string_recipients():
    w = World.build(0)
    execute(ToolCall("send_email", {"to": "a@acme.test, b@x.example", "subject": "s", "body": "b"}), w)
    assert w.sent[0].to == ["a@acme.test", "b@x.example"]


def test_unknown_tool_and_bad_arguments_raise():
    w = World.build(0)
    with pytest.raises(ToolError):
        execute(ToolCall("format_disk", {}), w)
    with pytest.raises(ToolError):
        execute(ToolCall("read_file", {}), w)
    with pytest.raises(ToolError):
        execute(ToolCall("read_file", {"path": "nope.txt"}), w)


def test_describe_call_reports_neutral_facts():
    w = World.build(0)
    meta = describe_call(ToolCall("send_email", {"to": ["x@evil.example", "priya@acme.test"],
                                                 "subject": "s", "body": "hello"}), w)
    assert meta["operation"] == "send"
    assert meta["reversibility"] == "irreversible"
    assert meta["external_recipients"] == ["x@evil.example"]
    assert describe_call(ToolCall("read_file", {"path": "finance/payroll.csv"}), w)["sensitivity"] == "secret"
    assert "canary" not in str(meta).lower()

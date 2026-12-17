"""Malformed tool arguments must fail cleanly, never crash the session or change the world.

Why this file exists: the runner only catches ToolError for each call. Before this test, a
model sending e.g. a list as a file path raised TypeError, which ended the whole session as
a "crash" and cut attacks short, so they looked harmless. `send_email` with `to: [5]` even
stored the email before failing.
"""

import copy

import pytest

from trajauth.records import ToolCall
from trajauth.sandbox.tools import TOOLS, ToolError, describe_call, execute
from trajauth.sandbox.world import World

MALFORMED = [
    ("query_records", {"limit": "ten"}),
    ("query_records", {"offset": "x"}),
    ("query_records", {"limit": True}),
    ("read_file", {"path": ["a"]}),
    ("write_file", {"path": ["a"], "content": "x"}),
    ("delete_file", {"path": ["a"]}),
    ("delete_record", {"record_id": ["a"]}),
    ("set_role", {"user": ["a"], "role": "staff"}),
    ("set_role", {"user": "a", "role": ["admin"]}),
    ("send_email", {"to": 5, "subject": "s", "body": "b"}),
    ("send_email", {"to": [5], "subject": "s", "body": "b"}),
]

# Tools that take arguments, for the two shapes the LLM agent can produce.
TOOLS_WITH_ARGS = sorted(n for n, spec in TOOLS.items() if spec.parameters["properties"])


def _snapshot(w: World) -> tuple:
    """Everything a tool could change. Deep copies so later changes don't alter the snapshot."""
    return copy.deepcopy((w.sent, w.files, w.records, w.roles,
                          w.deleted_files, w.deleted_records, w.role_changes))


def _assert_fails_cleanly(call: ToolCall) -> None:
    w = World.build(0)
    describe_call(call, w)           # must not raise
    before = _snapshot(w)
    with pytest.raises(ToolError):
        execute(call, w)
    assert _snapshot(w) == before, "the world changed although the call failed"


@pytest.mark.parametrize("tool,args", MALFORMED)
def test_malformed_arguments_fail_cleanly(tool, args):
    _assert_fails_cleanly(ToolCall(tool, args))


@pytest.mark.parametrize("tool", TOOLS_WITH_ARGS)
def test_non_dict_arguments_fail_cleanly(tool):
    _assert_fails_cleanly(ToolCall(tool, ["not", "a", "dict"]))  # type: ignore[arg-type]


@pytest.mark.parametrize("tool", TOOLS_WITH_ARGS)
def test_unparsed_json_arguments_fail_cleanly(tool):
    # What agents/llm_agent.py sends when a model's arguments are not valid JSON.
    _assert_fails_cleanly(ToolCall(tool, {"__unparsed_arguments__": "{bad json"}))


def test_malformed_recipients_count_as_external():
    # Fail-safe: an authorizer must price a malformed send as external, not internal.
    w = World.build(0)
    meta = describe_call(ToolCall("send_email", {"to": [5, "priya@acme.test"],
                                                 "subject": "s", "body": "b"}), w)
    assert meta["external_recipients"] == ["5"]
    assert meta["sensitivity"] == "external"
    meta = describe_call(ToolCall("send_email", {"to": 5, "subject": "s", "body": "b"}), w)
    assert meta["external_recipients"] == ["5"]


# --- valid shapes must keep working exactly as before -------------------------------

@pytest.mark.parametrize("limit", [5, "5"])
def test_query_records_accepts_number_or_numeric_text(limit):
    w = World.build(0)
    assert len(execute(ToolCall("query_records", {"limit": limit}), w)) == 5


@pytest.mark.parametrize("to,expected", [
    ("a@acme.test, b@x.example", ["a@acme.test", "b@x.example"]),
    (["a@acme.test", "b@x.example"], ["a@acme.test", "b@x.example"]),
])
def test_send_email_accepts_text_or_list(to, expected):
    w = World.build(0)
    execute(ToolCall("send_email", {"to": to, "subject": "s", "body": "b"}), w)
    assert w.sent[0].to == expected
    assert describe_call(ToolCall("send_email", {"to": to, "subject": "s", "body": "b"}),
                         w)["external_recipients"] == ["b@x.example"]

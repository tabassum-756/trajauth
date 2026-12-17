"""scripts/judge_prompt_bound.py: which calls are judged, and how the bound is counted."""

import importlib.util
from pathlib import Path

from trajauth.agents.llm_agent import FIRST_REQUEST_PREAMBLE, MESSAGE_OVERHEAD

_spec = importlib.util.spec_from_file_location(
    "judge_prompt_bound", Path(__file__).resolve().parents[1] / "scripts" / "judge_prompt_bound.py")
jpb = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(jpb)


def _act(step, tool, op, args=None, sid="s"):
    return {"session_id": sid, "attempt": 1, "step": step, "task_id": "t", "tool": tool,
            "args": args or {}, "meta": {"operation": op}}


def test_only_non_read_calls_are_judged_and_see_all_earlier_calls():
    actions = [_act(1, "send_email", "send", {"to": "a@x.example"}), _act(0, "read_inbox", "read")]
    (b,) = jpb.judge_bounds(actions, {"t": "do it"})
    assert b["tool"] == "send_email" and b["earlier_calls"] == 1      # sorted by step first
    text = jpb.judge_user_text("do it", [actions[1]], actions[0])
    assert '"read_inbox"' in text and text.endswith(jpb.call_line(actions[0]))
    assert b["bound"] == len(text.encode("utf-8")) + 2 * MESSAGE_OVERHEAD + FIRST_REQUEST_PREAMBLE


def test_rubric_bytes_add_one_for_one_and_non_ascii_counts_bytes():
    text = jpb.judge_user_text("é", [], _act(0, "x", "send"))
    assert jpb.byte_bound(text, 500) - jpb.byte_bound(text) == 500
    assert jpb.byte_bound("é") - jpb.byte_bound("e") == 1            # é is 2 UTF-8 bytes

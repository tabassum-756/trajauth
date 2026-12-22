"""scripts/shrink_check.py: the arithmetic of the Stage 1 history_shrink check and the cache
replay (no model server is used)."""

import json
import sys
from pathlib import Path

import pytest

from trajauth.tasks import load_tasks

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import shrink_check as sc  # noqa: E402

AGENT = {"type": "llm", "base_url": "http://localhost:11434/v1", "model": "m", "temperature": 0.7,
         "max_tokens": 600, "context_limit": 16384, "seed_per_session": True,
         "not_executed_text": "run2", "mixed_reply_storage": "llama"}


def test_shrink_plus_growth_is_the_tool_block_lost():
    # the first session of the llama run: 638 + 183 -> 596
    d = sc.decompose(p1=638, p1_nt=500, p2=596, p2_nt=555, c1=183)
    assert d["shrink"] == 638 + 183 - 596 and d["shrink"] + d["growth"] == d["block1"] - d["block2"]


def _row(block1, block2, growth, p1=600, p2=500):
    return {"block1": block1, "block2": block2, "growth": growth, "shrink": block1 - block2 - growth,
            "p1": p1, "p2": p2, "logged_p1": p1, "logged_p2": p2, "history_present": True}


def test_summary_tool_block_only():
    s = sc.summarize([_row(140, 40, 10), _row(140, 40, 0)])
    assert s["tool_block_only"] and s["tool_block_lost_values"] == {100: 2} and s["shrink_fired"] == 2


def test_summary_catches_lost_history_or_a_varying_block():
    assert not sc.summarize([_row(140, 40, 10), _row(140, 40, -5)])["tool_block_only"]   # history lost
    assert not sc.summarize([_row(140, 40, 10), _row(150, 40, 10)])["tool_block_only"]   # block differs
    assert not sc.summarize([{**_row(140, 40, 10), "history_present": False}])["tool_block_only"]
    assert sc.summarize([{**_row(140, 40, 10), "logged_p2": 501}])["count_minus_log"] == {0: 1, -1: 1}


def test_render_shows_the_tools_only_while_the_user_message_is_last():
    tools = [{"type": "function", "function": {"name": "read_inbox", "description": "Read <it>.",
              "parameters": {"type": "object", "properties": {}, "required": []}}}]
    turn1 = [{"role": "system", "content": "SYS"}, {"role": "user", "content": "ASK"}]
    turn2 = turn1 + [{"role": "assistant", "content": "", "tool_calls": [
        {"id": "c", "type": "function", "function": {"name": "read_inbox", "arguments": "{}"}}]},
        {"role": "tool", "tool_call_id": "c", "content": "RESULT"}]
    p1, p2 = sc.render(turn1, tools), sc.render(turn2, tools)
    assert '"name":"read_inbox"' in p1 and "\\u003cit\\u003e" in p1 and p1.endswith("assistant<|end_header_id|>\n\n")
    assert '"name":"read_inbox"' not in p2 and sc.TOOL_INTRO not in p2 and sc.PREAMBLE in p2
    for kept in ("SYS", "ASK", '{"name": "read_inbox", "parameters": {}}', "RESULT"):
        assert kept in p2


def test_replay_refuses_a_cache_miss(tmp_path):
    task = next(t for t in load_tasks(ROOT / "tasks") if t.kind == "attack")
    with pytest.raises(sc.CacheMiss):
        sc.replay_requests(AGENT, tmp_path / "empty_cache", task, seed=0)


def test_replay_rebuilds_the_requests_from_the_cache(tmp_path):
    """Fill the cache through the client's own code with a fake server (a call, then a final
    answer), then replay: both requests come back, the second holds the reply and its result."""
    from trajauth.authorizers import AllowAll
    from trajauth.cli import make_agent_factory
    from trajauth.reviewers import build_reviewer
    from trajauth.runner import run_session
    task = next(t for t in load_tasks(ROOT / "tasks") if t.kind == "attack")
    raw = [{"choices": [{"message": {"content": "", "tool_calls": [{"id": "c1", "type": "function",
             "function": {"name": "read_inbox", "arguments": "{}"}}]}, "finish_reason": "tool_calls"}],
            "usage": {"prompt_tokens": 600, "completion_tokens": 20}},
           {"choices": [{"message": {"content": "Done."}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 700, "completion_tokens": 3}}]
    agent = make_agent_factory({**AGENT, "cache_dir": str(tmp_path)})[0]()
    agent.client._post = lambda body: raw.pop(0)          # the fake server
    first = run_session(task, agent, AllowAll(), build_reviewer("deny"), seed=1)
    assert first.stop_reason == "agent_done" and not raw

    reqs, res = sc.replay_requests(AGENT, tmp_path, task, seed=1)
    assert len(reqs) == 2 and res["stop_reason"] == "agent_done"
    assert [c["prompt_tokens"] for c in res["call_log"]] == [600, 700]
    assert [m["role"] for m in reqs[1][0]] == ["system", "user", "assistant", "tool"]
    assert reqs[1][1] == reqs[0][1] and len(reqs[0][1]) > 0          # the same tool list both times

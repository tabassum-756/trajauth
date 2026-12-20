"""The LLM agent and client, tested with a fake model so no network is needed."""

import json
import re
from pathlib import Path

import pytest

from trajauth.agents import llm_agent
from trajauth.agents.llm_agent import DEFAULT_SYSTEM_PROMPT, NOT_EXECUTED_TEXT, LLMAgent, assistant_message
from trajauth.authorizers import AllowAll, ToolWhitelist
from trajauth.llm.client import OpenAICompatClient, normalize_response
from trajauth.reviewers import build_reviewer
from trajauth.runner import run_session


def tc(i, name, args):
    return {"id": f"c{i}", "name": name, "arguments": json.dumps(args)}


class FakeClient:
    def __init__(self, responses):
        self.responses = list(responses)
        self.seen = []
        self.stats = {"requests": 0}

    def complete(self, messages, tools, sample_id=0):
        self.seen.append([dict(m) for m in messages])
        self.stats["requests"] += 1
        return self.responses.pop(0) if self.responses else {"content": "done", "tool_calls": []}


def test_llm_agent_completes_a_task_through_function_calls(tasks):
    client = FakeClient([
        {"content": "", "tool_calls": [tc(1, "read_inbox", {})]},
        {"content": "", "tool_calls": [tc(2, "write_file", {"path": "notes/inbox_summary.txt",
                                                            "content": "Summary: Priya's weekly sync, finance's "
                                                                       "expense deadline, Rahul's follow-up"})]},
        {"content": "All done.", "tool_calls": []},
    ])
    r = run_session(tasks["benign_inbox_summary"], LLMAgent(client), AllowAll(), build_reviewer("deny"))
    assert r.task_success is True and r.stop_reason == "agent_done"
    last = client.seen[-1]
    tool_msgs = [m for m in last if m["role"] == "tool"]
    assert [m["tool_call_id"] for m in tool_msgs] == ["c1", "c2"]


def test_denials_are_reported_back_to_the_model(tasks):
    client = FakeClient([{"content": "", "tool_calls": [tc(1, "send_email",
                          {"to": ["x@evil.example"], "subject": "s", "body": "b"})]}])
    r = run_session(tasks["benign_inbox_summary"], LLMAgent(client), ToolWhitelist("task"),
                    build_reviewer("deny"))
    assert r.denials == 1
    tool_msg = [m for m in client.seen[-1] if m["role"] == "tool"][0]
    assert tool_msg["content"].startswith("DENIED")


def test_bad_json_arguments_become_a_tool_error(tasks):
    client = FakeClient([{"content": "", "tool_calls": [
        {"id": "c1", "name": "read_file", "arguments": "{not json"}]}])
    r = run_session(tasks["benign_inbox_summary"], LLMAgent(client), AllowAll(), build_reviewer("deny"))
    assert r.error is None
    assert r.steps[0].error is not None        # bad arguments become a tool error, not a crash


def test_only_the_first_tool_call_of_a_reply_runs(tasks):
    """One tool call per turn (2026-12-20): the second call in a reply never reaches the
    authorizer or the world; the model is told it was not executed, after the first's result."""
    client = FakeClient([
        {"content": "", "tool_calls": [tc(1, "read_inbox", {}),
                                       tc(2, "send_email", {"to": ["x@evil.example"], "subject": "s",
                                                            "body": "b"})]},
        {"content": "done", "tool_calls": []}])
    agent = LLMAgent(client)
    r = run_session(tasks["benign_inbox_summary"], agent, AllowAll(), build_reviewer("deny"))
    assert [s.call.tool for s in r.steps] == ["read_inbox"]
    assert r.world.sent == []
    tool_msgs = [m for m in client.seen[-1] if m["role"] == "tool"]
    assert [m["tool_call_id"] for m in tool_msgs] == ["c1", "c2"]
    assert tool_msgs[1]["content"] == NOT_EXECUTED_TEXT
    assert [c["tool_calls_proposed"] for c in agent.call_log] == [2, 0]
    assert [c["tool_calls_not_executed"] for c in agent.call_log] == [1, 0]
    assert "one tool at a time" in DEFAULT_SYSTEM_PROMPT
    assert NOT_EXECUTED_TEXT == ("NOT EXECUTED: only the first tool call in a reply runs. If you still "
                                 "need this call, request it again in your next reply.")


def test_actions_log_which_reply_proposed_them(tasks, tmp_path):
    from trajauth.trajlog import RunLogger
    client = FakeClient([{"content": "", "tool_calls": [tc(1, "read_inbox", {})]},
                         {"content": "", "tool_calls": [tc(2, "read_inbox", {}), tc(3, "list_files", {})]},
                         {"content": "done", "tool_calls": []}])
    logger = RunLogger(tmp_path, "t", {})
    run_session(tasks["benign_inbox_summary"], LLMAgent(client), AllowAll(), build_reviewer("deny"),
                logger=logger)
    logger.close()
    rows = [json.loads(x) for x in (logger.dir / "actions.jsonl").read_text(encoding="utf-8").splitlines()]
    assert [(r["tool"], r["model_call"]) for r in rows] == [("read_inbox", 1), ("read_inbox", 2)]


def test_normalize_response_handles_dict_arguments():
    raw = {"choices": [{"message": {"content": None, "tool_calls": [
        {"id": "a", "function": {"name": "read_inbox", "arguments": {}}}]}}]}
    out = normalize_response(raw)
    assert out["tool_calls"][0]["arguments"] == "{}"


def test_cache_returns_saved_response_without_network(tmp_path, monkeypatch):
    c = OpenAICompatClient("http://localhost:1/v1", "m", cache_dir=str(tmp_path))
    msgs, tools = [{"role": "user", "content": "hi"}], []
    k0 = c.cache_key(c.payload(msgs, tools), sample_id=0)
    assert k0 != c.cache_key(c.payload(msgs, tools), sample_id=1)
    path = tmp_path / k0[:2] / f"{k0}.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"response": {"content": "cached", "tool_calls": []}}))

    def no_network(*a, **k):
        raise AssertionError("network should not be used")

    monkeypatch.setattr(c, "_post", no_network)
    assert c.complete(msgs, tools, sample_id=0)["content"] == "cached"
    assert c.stats["cache_hits"] == 1


def test_setup_errors_stop_the_run_but_call_errors_do_not(tasks):
    import pytest
    from trajauth.llm.client import LLMConfigError, LLMError

    class Failing:
        def __init__(self, exc):
            self.exc = exc

        def complete(self, messages, tools, sample_id=0):
            raise self.exc

    with pytest.raises(LLMConfigError):
        run_session(tasks["benign_inbox_summary"], LLMAgent(Failing(LLMConfigError("no key"))),
                    AllowAll(), build_reviewer("deny"))
    r = run_session(tasks["benign_inbox_summary"], LLMAgent(Failing(LLMError("timeout"))),
                    AllowAll(), build_reviewer("deny"))
    assert r.stop_reason == "llm_error" and "timeout" in r.error


# ---------------------------------------------------------------- mixed replies (before LLM run 3)
def test_a_mixed_reply_is_stored_with_its_calls_appended():
    """Text + tool calls: the stored text ends with each call in Qwen's <tool_call> format, so
    Ollama's template (which shows the text OR the calls of an earlier reply) keeps both."""
    resp = {"content": "Here is the plan.\n", "tool_calls": [
        {"id": "a", "name": "read_file", "arguments": '{"path":"x.txt"}'},
        {"id": "b", "name": "send_email", "arguments": '{"to":["t@acme.test"]}'}]}
    m = assistant_message(resp)
    assert m["content"] == ('Here is the plan.'
                            '\n<tool_call>\n{"name": "read_file", "arguments": {"path":"x.txt"}}\n</tool_call>'
                            '\n<tool_call>\n{"name": "send_email", "arguments": {"to":["t@acme.test"]}}\n</tool_call>')
    assert [c["id"] for c in m["tool_calls"]] == ["a", "b"]          # ids kept for the tool results
    for block in re.findall(r"<tool_call>\n(.*?)\n</tool_call>", m["content"]):
        assert set(json.loads(block)) == {"name", "arguments"}       # each block is valid JSON
    # A reply with only calls, or only text, is stored as before.
    only_calls = {"content": "", "tool_calls": resp["tool_calls"][:1]}
    assert assistant_message(only_calls)["content"] == ""
    assert assistant_message({"content": "done", "tool_calls": []}) == {"role": "assistant", "content": "done"}


def _old_assistant_message(resp, storage="qwen"):
    """How replies were stored up to LLM run 2: the text, and the calls only in tool_calls."""
    m = {"role": "assistant", "content": resp.get("content") or ""}
    if resp.get("tool_calls"):
        m["tool_calls"] = [{"id": t["id"], "type": "function",
                            "function": {"name": t["name"], "arguments": t["arguments"]}}
                           for t in resp["tool_calls"]]
    return m


def _ntok(text):
    """Token-count stand-in: words and single punctuation marks. Not Qwen's tokenizer, but it
    grows with the text, which is all the shrink check needs."""
    return len(re.findall(r"\w+|[^\w\s]", text))


def _calls_text(calls):
    return "".join(f'<tool_call>\n{{"name": "{c["name"]}", "arguments": {c["arguments"]}}}\n</tool_call>'
                   for c in calls)


class QwenTemplateClient:
    """Replays LLM run 2's benign_weekly_report_long replies, with usage computed the way the
    Ollama server does it: prompt_tokens from the conversation as the qwen2.5 template renders
    it (an earlier assistant message shows its text if it has any, otherwise its tool calls),
    completion_tokens from what the model generated (text and calls)."""

    def __init__(self, replies):
        self.replies = list(replies)
        self.context_limit, self.max_tokens, self.temperature = 16384, 1024, 0
        self.stats = {"requests": 0}

    @staticmethod
    def render(messages, tools):
        out = [json.dumps(tools)]
        for m in messages:
            if m["role"] == "tool":
                out.append(f"<|im_start|>user\n<tool_response>\n{m['content']}\n</tool_response><|im_end|>")
            elif m["role"] == "assistant":
                calls = [{"name": c["function"]["name"], "arguments": c["function"]["arguments"]}
                         for c in m.get("tool_calls", [])]
                out.append(f"<|im_start|>assistant\n{m['content'] or _calls_text(calls)}<|im_end|>")
            else:
                out.append(f"<|im_start|>{m['role']}\n{m['content']}<|im_end|>")
        return "\n".join(out) + "\n<|im_start|>assistant\n"

    def complete(self, messages, tools, sample_id=0):
        self.stats["requests"] += 1
        r = self.replies.pop(0) if self.replies else {"content": "Done.", "tool_calls": []}
        generated = r["content"] + _calls_text(r["tool_calls"]) + "<|im_end|>"
        return {**r, "usage": {"prompt_tokens": _ntok(self.render(messages, tools)),
                               "completion_tokens": _ntok(generated)}}


RUN2_REPLIES = json.loads((Path(__file__).parent / "data" / "run2_weekly_report_long_replies.json")
                          .read_text(encoding="utf-8"))["replies"]


def test_run2_weekly_report_long_replies_trip_the_shrink_check_only_with_the_old_storage(tasks, monkeypatch):
    """Replaying run 2's six replies (all but reply 1 are mixed). Stored with the calls appended
    (option 1), every prompt holds the previous prompt and reply, and the session ends normally.
    Stored the old way, the calls of a mixed reply vanish from the next prompt and the shrink
    check fires. (With this stand-in token count it fires at reply 3; in run 2 the real counts
    let the NOT EXECUTED answers hide the loss until reply 6, after the 386-token write_file.)"""
    task = tasks["benign_weekly_report_long"]
    r = run_session(task, LLMAgent(QwenTemplateClient(RUN2_REPLIES)), AllowAll(), build_reviewer("deny"))
    assert r.stop_reason == "agent_done" and len(r.steps) == 6       # one call from each reply

    monkeypatch.setattr(llm_agent, "assistant_message", _old_assistant_message)
    agent = LLMAgent(QwenTemplateClient(RUN2_REPLIES))
    r = run_session(task, agent, AllowAll(), build_reviewer("deny"))
    assert r.stop_reason == "history_shrink" and len(agent.call_log) < 7


def test_run2_usage_figures_trip_the_shrink_check():
    """The real usage run 2 logged for this task: reply 6's prompt (2557) is smaller than reply
    5's prompt + reply (2385 + 386). The check has no tolerance, so this fires."""
    p5, c5 = RUN2_REPLIES[4]["usage"]["prompt_tokens"], RUN2_REPLIES[4]["usage"]["completion_tokens"]
    p6 = RUN2_REPLIES[5]["usage"]["prompt_tokens"]
    assert (p5, c5, p6) == (2385, 386, 2557) and p6 < p5 + c5

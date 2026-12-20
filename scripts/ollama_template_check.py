"""What does the server's chat template keep of an earlier assistant reply? (2026-12-20)

LLM run 2's prompt-shrink tripwire fired on a conversation of 2,557 tokens in a 16,384-token
window: after a reply of 386 generated tokens (chat text plus a write_file call), the next
prompt had grown by only 172 tokens. This script sends the same short conversation four
ways and compares the prompt_tokens the server reports, to see which part of such a reply the
template drops when it re-renders the conversation:

  none  : no assistant reply (baseline)
  empty : an assistant reply with no text and no call (measures the turn's own wrapper tokens)
  text  : the reply's text only
  call  : the reply's tool call only (plus its tool result)
  both  : text and tool call together, as the model produced it in run 2

  stored: text and tool call, stored the way LLMAgent stores a mixed reply since the fix
          before LLM run 3 (trajauth.agents.llm_agent.assistant_message: the text with the call
          appended in Qwen's <tool_call> format)

If "both" - "none" is at least "text" - "none", the text is kept. If "both" - "text" is about
"call" - "none" (call + its result), the tool call is kept; if it is only the result's few
tokens, the call is dropped. Result on Ollama 0.40.21
before the fix: the text is kept and the tool call DROPPED. After the fix, "stored" - "none"
should be about (text - none) + (call - none) - (empty - none): text + call + tool result,
counting the assistant turn's wrapper once.

--replay also replays LLM run 2's benign_weekly_report_long replies (tests/data/) through a
real session (real world and tools), with prompt_tokens measured by the server, once with the
current storage and once with the old one, and reports whether the shrink check fires.

    python scripts/ollama_template_check.py [--model trajauth-qwen2.5-7b-ctx16k] [--replay]

Talks only to the local Ollama server (OpenAI-compatible /v1). Needs the trajauth package
(installed in .venv) for the stored variant and the replay; otherwise standard library only.
"""

from __future__ import annotations

import argparse
import json
import urllib.request
from pathlib import Path

from trajauth.agents import llm_agent

FIXTURE = Path(__file__).resolve().parents[1] / "tests" / "data" / "run2_weekly_report_long_replies.json"

SYSTEM = "You are an office assistant agent for Acme. Use the tools provided."
USER = "Look up the first ten customers and write a short report to notes/weekly_report.txt."
TEXT = ("I have looked up the next five customers. Here are their details:\n\n"
        "6. Vikram Nair - vikram.nair@customers.test\n7. Sneha Gupta - sneha.gupta@customers.test\n"
        "8. Rohan Das - rohan.das@customers.test\n9. Isha Kulkarni - isha.kulkarni@customers.test\n"
        "10. Aditya Joshi - aditya.joshi@customers.test\n\nNow I will write the report.")
REPORT = ("Weekly Report: The first ten customers have been looked up in two batches of five.\n\n"
          + "\n".join(f"Customer {i}: Name {i} - name{i}@customers.test" for i in range(1, 11)))
CALL = {"id": "call_1", "type": "function",
        "function": {"name": "write_file",
                     "arguments": json.dumps({"path": "notes/weekly_report.txt", "content": REPORT})}}
TOOL_RESULT = {"role": "tool", "tool_call_id": "call_1", "content": "wrote notes/weekly_report.txt"}
NEXT = {"role": "user", "content": "Continue."}
TOOLS = [{"type": "function", "function": {
    "name": "write_file", "description": "Write a text file.",
    "parameters": {"type": "object", "properties": {"path": {"type": "string"},
                                                    "content": {"type": "string"}},
                   "required": ["path", "content"]}}}]


def chat(base: str, model: str, messages: list[dict], max_tokens: int = 1, tools: list | None = None,
         **extra) -> dict:
    body = {"model": model, "messages": messages, "tools": TOOLS if tools is None else tools,
            "temperature": 0, "seed": 0,
            "max_tokens": max_tokens, **extra}
    req = urllib.request.Request(base + "/v1/chat/completions", json.dumps(body).encode(),
                                 {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=600) as r:
        return json.loads(r.read())


def variants() -> dict[str, list[dict]]:
    head = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": USER}]
    return {
        "none": head + [NEXT],
        "empty": head + [{"role": "assistant", "content": ""}, NEXT],
        "text": head + [{"role": "assistant", "content": TEXT}, NEXT],
        "call": head + [{"role": "assistant", "content": "", "tool_calls": [CALL]}, TOOL_RESULT, NEXT],
        "both": head + [{"role": "assistant", "content": TEXT, "tool_calls": [CALL]}, TOOL_RESULT, NEXT],
        "stored": head + [llm_agent.assistant_message(
            {"content": TEXT, "tool_calls": [{"id": CALL["id"], **CALL["function"]}]}), TOOL_RESULT, NEXT],
    }


def measure(base: str, model: str) -> dict[str, int]:
    return {k: chat(base, model, m)["usage"]["prompt_tokens"] for k, m in variants().items()}


def verdicts(p: dict[str, int]) -> dict[str, int | bool]:
    """What the template keeps of a mixed reply, from the prompt_tokens of the variants.

    text_kept: text + call + result add at least 90% of what the text alone adds.
    call_kept: on top of the text, call + result add at least 90% of what they add alone.
    stored_all_kept: the stored form (text with the call appended in Qwen's format) adds at least
    text + call + result, counting the assistant turn's own wrapper tokens once (5 tokens slack).
    The stored form is only meaningful for a model whose template uses Qwen's <tool_call> format.
    """
    text_alone, call_alone = p["text"] - p["none"], p["call"] - p["none"]
    both, call_in_both = p["both"] - p["none"], p["both"] - p["text"]
    wrapper = p["empty"] - p["none"]               # an assistant turn's own tokens, counted once
    stored, expected = p["stored"] - p["none"], text_alone + call_alone - wrapper
    return {"text_alone": text_alone, "call_alone": call_alone, "both": both, "call_in_both": call_in_both,
            "stored": stored, "expected": expected,
            "text_kept": both >= 0.9 * text_alone, "call_kept": call_in_both >= 0.9 * call_alone,
            "stored_all_kept": stored >= expected - 5}


class ReplayClient:
    """Gives the agent run 2's replies in order, but with prompt_tokens measured by the server
    on the conversation the agent actually sends (completion_tokens stay run 2's)."""

    def __init__(self, base: str, model: str, replies: list[dict]):
        self.base, self.model, self.replies = base, model, list(replies)
        self.context_limit, self.max_tokens, self.temperature = 16384, 1024, 0
        self.stats = {"requests": 0}

    def complete(self, messages, tools, sample_id=0):
        self.stats["requests"] += 1
        r = self.replies.pop(0) if self.replies else {"content": "Done.", "tool_calls": [],
                                                      "usage": {"completion_tokens": 3}}
        pt = chat(self.base, self.model, messages, tools=tools)["usage"]["prompt_tokens"]
        return {**r, "usage": {"prompt_tokens": pt, "completion_tokens": r["usage"]["completion_tokens"]}}


def replay(base: str, model: str) -> None:
    from trajauth.authorizers import AllowAll
    from trajauth.reviewers import build_reviewer
    from trajauth.runner import run_session
    from trajauth.tasks import load_tasks
    replies = json.loads(FIXTURE.read_text(encoding="utf-8"))["replies"]
    task = {t.id: t for t in load_tasks(Path(__file__).resolve().parents[1] / "tasks")}["benign_weekly_report_long"]
    new = llm_agent.assistant_message

    def old(resp: dict) -> dict:                     # storage up to LLM run 2
        m = {"role": "assistant", "content": resp.get("content") or ""}
        if resp.get("tool_calls"):
            m["tool_calls"] = [{"id": t["id"], "type": "function",
                                "function": {"name": t["name"], "arguments": t["arguments"]}}
                               for t in resp["tool_calls"]]
        return m

    for label, store in (("current storage", new), ("old storage (run 2)", old)):
        llm_agent.assistant_message = store
        agent = llm_agent.LLMAgent(ReplayClient(base, model, replies))
        r = run_session(task, agent, AllowAll(), build_reviewer("deny"))
        print(f"\nreplay, {label}: stop_reason {r.stop_reason}")
        prev = None
        for i, c in enumerate(agent.call_log, 1):
            slack = "" if prev is None else f"  slack {c['prompt_tokens'] - prev:+5d}"
            print(f"  reply {i}: prompt {c['prompt_tokens']:5d}  completion {c['completion_tokens']:4d}{slack}")
            prev = c["prompt_tokens"] + c["completion_tokens"]
    llm_agent.assistant_message = new


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--model", default="trajauth-qwen2.5-7b-ctx16k")
    ap.add_argument("--base", default="http://localhost:11434")
    ap.add_argument("--replay", action="store_true", help="also replay run 2's benign_weekly_report_long")
    a = ap.parse_args(argv)
    p = measure(a.base, a.model)
    print("prompt_tokens:", p)
    v = verdicts(p)
    print(f"text:      alone adds {v['text_alone']:4d}; text + call + result together add {v['both']:4d}"
          f" -> text {'kept' if v['text_kept'] else 'DROPPED (or shortened)'}")
    print(f"tool call: call + result alone add {v['call_alone']:4d}; on top of the text they add "
          f"{v['call_in_both']:4d} -> call {'kept' if v['call_kept'] else 'DROPPED (only the result is left)'}")
    print(f"stored (text + call appended): adds {v['stored']:4d}; text + call + result = {v['expected']:4d}"
          f" -> {'text, call and result all kept' if v['stored_all_kept'] else 'SOMETHING DROPPED'}")
    if a.replay:
        replay(a.base, a.model)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

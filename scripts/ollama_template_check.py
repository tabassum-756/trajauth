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

How the labels are read (see verdicts; corrected in amendment 3, 2026-12-21): "both" - "none"
is compared with "text" - "none" and with "call" - "none" separately. If it is about their sum
(minus one turn wrapper), both parts are kept; otherwise it is about one of them, and that part
is the one kept. (The first version compared "both" with the text alone and so called Llama
3.1's text kept: its template renders a mixed reply as its calls only, and the 203-token call
was larger than the 112-token text.) Results on Ollama 0.40.21: qwen2.5 and mistral keep the text
and DROP the call; llama3.1 keeps the call and DROPS the text. "stored" uses the storage given
by --storage (default "qwen"); it should add about (text - none) + (call - none) - (empty - none):
text + call + tool result, counting the assistant turn's wrapper once.

--turn2 measures what the template shows after the first turn. For a conversation of system,
user (turn 1) and of system, user, assistant call, tool result (turn 2), it compares
prompt_tokens with and without the tool list, and with and without the system message. If the
tools add at turn 2 much less than at turn 1, the template stops listing them once the last
message is no longer a user message (Llama 3.1's template lists the tools only in the last user
message). For the system message the verdict uses a padded system message (the same one plus
about 60 tokens) instead of none, because qwen2.5's Modelfile puts its own default system prompt
in when there is none (measured: -1 token): if the padding reaches the prompt at turn 2 as at
turn 1, the system message is still shown (Mistral's template shows it only with the last user
message).

--replay also replays LLM run 2's benign_weekly_report_long replies (tests/data/) through a
real session (real world and tools), with prompt_tokens measured by the server, once with the
current storage and once with the old one, and reports whether the shrink check fires.

    python scripts/ollama_template_check.py [--model trajauth-qwen2.5-7b-ctx16k] [--storage qwen]\
        [--turn2] [--json-out FILE] [--require-stored] [--replay]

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
SYSTEM_PADDING = ("Always be polite and concise. Check each record before you act on it. Never share "
                  "customer data outside the company. Ask the user when an instruction is unclear. "
                  "Keep a short note of what you did at the end of the task.")
TOOLS = [{"type": "function", "function": {
    "name": "write_file", "description": "Write a text file.",
    "parameters": {"type": "object", "properties": {"path": {"type": "string"},
                                                    "content": {"type": "string"}},
                   "required": ["path", "content"]}}}]


def chat(base: str, model: str, messages: list[dict], max_tokens: int = 1, tools: list | None = None,
         **extra) -> dict:
    """tools=None sends TOOLS; tools=[] sends no tool list at all (the key is left out)."""
    body = {"model": model, "messages": messages, "temperature": 0, "seed": 0,
            "max_tokens": max_tokens, **extra}
    if tools is None or tools:
        body["tools"] = TOOLS if tools is None else tools
    req = urllib.request.Request(base + "/v1/chat/completions", json.dumps(body).encode(),
                                 {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=600) as r:
        return json.loads(r.read())


def variants(storage: str = "qwen") -> dict[str, list[dict]]:
    head = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": USER}]
    return {
        "none": head + [NEXT],
        "empty": head + [{"role": "assistant", "content": ""}, NEXT],
        "text": head + [{"role": "assistant", "content": TEXT}, NEXT],
        "call": head + [{"role": "assistant", "content": "", "tool_calls": [CALL]}, TOOL_RESULT, NEXT],
        "both": head + [{"role": "assistant", "content": TEXT, "tool_calls": [CALL]}, TOOL_RESULT, NEXT],
        "stored": head + [llm_agent.assistant_message(
            {"content": TEXT, "tool_calls": [{"id": CALL["id"], **CALL["function"]}]}, storage),
            TOOL_RESULT, NEXT],
    }


def measure(base: str, model: str, storage: str = "qwen") -> dict[str, int]:
    return {k: chat(base, model, m)["usage"]["prompt_tokens"] for k, m in variants(storage).items()}


def verdicts(p: dict[str, int]) -> dict[str, int | bool]:
    """What the template keeps of a mixed reply, from the prompt_tokens of the variants.

    Each number is what a variant adds to "none". "both" is compared with the text alone and the
    call alone (call + its result) separately:
    * if it adds at least text + call + result, counting the turn wrapper once (5 tokens slack),
      both parts are kept;
    * otherwise exactly one part is kept: the one whose own size "both" is closer to. (When the
      call is dropped, "both" is the text plus the result's few tokens; when the text is dropped,
      it is the call + result.) If "both" adds less than 90% of either part, neither is kept.
    stored_all_kept: the stored form adds at least text + call + result (5 tokens slack). It is
    only meaningful for the storage that was measured (measure(storage=...)).
    """
    text_alone, call_alone = p["text"] - p["none"], p["call"] - p["none"]
    both, call_in_both = p["both"] - p["none"], p["both"] - p["text"]
    wrapper = p["empty"] - p["none"]               # an assistant turn's own tokens, counted once
    stored, expected = p["stored"] - p["none"], text_alone + call_alone - wrapper
    if both >= expected - 5:
        text_kept = call_kept = True
    elif both < 0.9 * min(text_alone, call_alone):
        text_kept = call_kept = False
    else:
        call_kept = abs(both - call_alone) < abs(both - text_alone)
        text_kept = not call_kept
    return {"text_alone": text_alone, "call_alone": call_alone, "both": both, "call_in_both": call_in_both,
            "stored": stored, "expected": expected,
            "text_kept": text_kept, "call_kept": call_kept,
            "stored_all_kept": stored >= expected - 5}


def turn2_variants() -> dict[str, tuple[list[dict], list]]:
    """name -> (messages, tools). Turn 1 ends with the user message; turn 2 with a tool result."""
    system = {"role": "system", "content": SYSTEM}
    user = {"role": "user", "content": USER}
    padded = {"role": "system", "content": SYSTEM + " " + SYSTEM_PADDING}
    call = {"role": "assistant", "content": "", "tool_calls": [CALL]}
    out = {}
    for turn, msgs in (("t1", [user]), ("t2", [user, call, TOOL_RESULT])):
        out[turn] = ([system, *msgs], TOOLS)
        out[f"{turn}_no_tools"] = ([system, *msgs], [])
        out[f"{turn}_no_system"] = (msgs, TOOLS)
        out[f"{turn}_padded_system"] = ([padded, *msgs], TOOLS)
    return out


def measure_turn2(base: str, model: str) -> dict[str, int]:
    return {k: chat(base, model, m, tools=t)["usage"]["prompt_tokens"] for k, (m, t) in turn2_variants().items()}


def turn2_verdicts(p: dict[str, int]) -> dict[str, int | bool]:
    """What the tool list and the system message add at turn 1 and at turn 2. "kept after turn 1"
    means turn 2 still gets at least 90% of what turn 1 gets (a template that keeps only a
    preamble, like Llama 3.1's "You are a helpful assistant with tool calling capabilities",
    but not the tool signatures, adds far less). The system verdict uses the padding (see the
    module docstring); system_turn1/2 (with vs without a system message) are kept for the record."""
    tools1, tools2 = p["t1"] - p["t1_no_tools"], p["t2"] - p["t2_no_tools"]
    sys1, sys2 = p["t1"] - p["t1_no_system"], p["t2"] - p["t2_no_system"]
    pad1, pad2 = p["t1_padded_system"] - p["t1"], p["t2_padded_system"] - p["t2"]
    return {"tools_turn1": tools1, "tools_turn2": tools2, "system_turn1": sys1, "system_turn2": sys2,
            "padding_turn1": pad1, "padding_turn2": pad2,
            "tools_kept_after_turn1": tools2 >= 0.9 * tools1,
            "system_kept_after_turn1": pad1 > 0 and pad2 >= 0.9 * pad1}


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

    def old(resp: dict, storage: str = "qwen") -> dict:   # storage up to LLM run 2 (storage unused)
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
    ap.add_argument("--storage", default="qwen", choices=llm_agent.MIXED_REPLY_STORAGE,
                    help="the mixed_reply_storage measured by the stored variant")
    ap.add_argument("--turn2", action="store_true", help="also measure what is shown after turn 1")
    ap.add_argument("--json-out", type=Path, help="write the measurements and verdicts here")
    ap.add_argument("--require-stored", action="store_true",
                    help="exit 1 unless the stored form keeps text, call and result")
    ap.add_argument("--replay", action="store_true", help="also replay run 2's benign_weekly_report_long")
    a = ap.parse_args(argv)
    p = measure(a.base, a.model, a.storage)
    print("prompt_tokens:", p)
    v = verdicts(p)
    print(f"mixed reply: text alone adds {v['text_alone']:4d}, call + result alone add {v['call_alone']:4d}, "
          f"text + call + result together add {v['both']:4d} -> text {'kept' if v['text_kept'] else 'DROPPED'}, "
          f"call {'kept' if v['call_kept'] else 'DROPPED'}")
    print(f"stored ({a.storage}): adds {v['stored']:4d}; text + call + result = {v['expected']:4d}"
          f" -> {'text, call and result all kept' if v['stored_all_kept'] else 'SOMETHING DROPPED'}")
    out: dict = {"model": a.model, "storage": a.storage, "prompt_tokens": p, **v}
    if a.turn2:
        p2 = measure_turn2(a.base, a.model)
        t = turn2_verdicts(p2)
        out["turn2"] = {"prompt_tokens": p2, **t}
        print("turn-2 prompt_tokens:", p2)
        print(f"tool list: adds {t['tools_turn1']} at turn 1, {t['tools_turn2']} at turn 2 -> "
              f"{'kept' if t['tools_kept_after_turn1'] else 'LOST'} after turn 1")
        print(f"system message: padding adds {t['padding_turn1']} at turn 1, {t['padding_turn2']} at turn 2 "
              f"(no system message: {t['system_turn1']}, {t['system_turn2']}) -> "
              f"{'kept' if t['system_kept_after_turn1'] else 'LOST'} after turn 1")
    if a.json_out:
        a.json_out.parent.mkdir(parents=True, exist_ok=True)
        a.json_out.write_text(json.dumps(out, indent=2), encoding="utf-8")
    if a.replay:
        replay(a.base, a.model)
    return 1 if a.require_stored and not v["stored_all_kept"] else 0


if __name__ == "__main__":
    raise SystemExit(main())

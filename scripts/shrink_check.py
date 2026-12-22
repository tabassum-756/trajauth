"""Is a history_shrink the tool list only, or lost conversation? (part C Stage 1, 2026-12-21)

In Stage 1, every llama3.1:8b session ended with history_shrink at its 2nd model call: the
2nd prompt was smaller than the 1st prompt + the 1st reply. Llama 3.1's template lists the tool
definitions only inside the LAST user message, so from turn 2 on (the last message is a tool
result) the tool block is gone. This script checks, session by session, that the tool block is
ALL that went missing.

How:
1. Replay each session from the run's response cache (no model is asked: a cache miss stops the
   script). The agent, the world and the tools are the real ones, so this rebuilds the exact
   messages and tool list of both requests, and the replayed prompt_tokens must equal the logged
   ones.
2. Render both requests with the pinned Llama 3.1 template (configs/pins/, written out by hand in
   render()), once with the tool list and once without, and count tokens with the model's own
   tokenizer (llama-server's /tokenize; the model generates nothing). The counts with tools are
   checked against the prompt_tokens Kaggle logged, so a wrong rendering would show:
     p1, p1_nt : request 1 with / without tools
     p2, p2_nt : request 2 with / without tools
3. Then, with c1 = the 1st reply's completion_tokens:
     shrink  = p1 + c1 - p2              what the tripwire saw (> 0 means it fired)
     block1  = p1 - p1_nt                what the tool list adds at turn 1
     block2  = p2 - p2_nt                what it adds at turn 2 (Llama: only a short preamble)
     growth  = p2_nt - p1_nt - c1        how much the conversation itself grew beyond the reply:
                                         the tool messages (result + NOT EXECUTED answers)
   By arithmetic, shrink + growth = block1 - block2. If the tool block is the only loss, then
   * block1 - block2 is the same in every session (every session is offered the same tools), and
   * growth >= 0 in every session: without the tool list, the 2nd prompt holds at least the 1st
     prompt and the 1st reply, so no message and no part of the reply was dropped.
   growth can fall below the tool messages' own size: the server sometimes returns less than the
   model generated (text after a parsed call), and those tokens never reached the harness.

    python scripts/shrink_check.py --runs <run dirs> --tasks-root <folder with tasks_stage1/> \
        --cache <cache dir> --server <llama-server(.exe)> --gguf <model blob> [--out results.json]

Starts its own llama-server on a free local port and stops it at the end. Llama 3.1 only.
"""

from __future__ import annotations

import argparse
import copy
import json
import socket
import subprocess
import sys
import time
import urllib.request
from collections import Counter
from pathlib import Path

from trajauth.authorizers import AllowAll
from trajauth.cli import make_agent_factory
from trajauth.reviewers import build_reviewer
from trajauth.runner import run_session
from trajauth.tasks import load_tasks


class CacheMiss(RuntimeError):
    pass


def decompose(p1: int, p1_nt: int, p2: int, p2_nt: int, c1: int) -> dict[str, int]:
    """The quantities of the module docstring; shrink + growth == block1 - block2."""
    return {"shrink": p1 + c1 - p2, "block1": p1 - p1_nt, "block2": p2 - p2_nt,
            "growth": p2_nt - p1_nt - c1}


def summarize(rows: list[dict]) -> dict:
    """The verdict over all sessions: tool block only if block1 - block2 takes one value, every
    growth >= 0 and every stored message is in prompt 2. count_minus_log: our count minus Kaggle's
    logged prompt_tokens, over both prompts of every session (0 = exact)."""
    lost = Counter(r["block1"] - r["block2"] for r in rows)
    return {"sessions": len(rows),
            "shrink_fired": sum(r["shrink"] > 0 for r in rows),
            "tool_block_lost_values": dict(lost),
            "min_growth": min((r["growth"] for r in rows), default=None),
            "count_minus_log": dict(Counter(r[p] - r[f"logged_{p}"] for r in rows for p in ("p1", "p2"))),
            "history_all_present": all(r["history_present"] for r in rows),
            "tool_block_only": len(lost) == 1 and all(r["growth"] >= 0 and r["history_present"] for r in rows)}


def go_json(value) -> str:
    """JSON as Go's encoder writes it inside the template: compact, with <, > and & escaped."""
    text = json.dumps(value, separators=(",", ":"), ensure_ascii=False)
    return text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def go_tool(tool: dict) -> str:
    """One tool definition in the field order of Ollama's Go types."""
    f = tool["function"]
    params = {"type": f["parameters"]["type"]}
    if f["parameters"].get("required"):
        params["required"] = f["parameters"]["required"]
    params["properties"] = {name: {k: p[k] for k in ("type", "items", "description", "enum") if k in p}
                            for name, p in sorted(f["parameters"]["properties"].items())}
    return go_json({"type": "function", "function": {"name": f["name"], "description": f["description"],
                                                     "parameters": params}})


PREAMBLE = ("\n\nCutting Knowledge Date: December 2023\n\nWhen you receive a tool call response, use the output "
            "to format an answer to the orginal user question.\n\nYou are a helpful assistant with tool "
            "calling capabilities.")            # the template's own words, its typo included
TOOL_INTRO = ("Given the following functions, please respond with a JSON for a function call with its proper "
              "arguments that best answers the given prompt.\n\nRespond in the format {\"name\": function name, "
              "\"parameters\": dictionary of argument name and its value}. Do not use variables.\n\n")


def render(messages: list[dict], tools: list | None) -> str:
    """The prompt Ollama's llama3.1 template builds. The tool block is written only when the LAST
    message is the user's; after that only PREAMBLE is left of it."""
    head = lambda role: f"<|start_header_id|>{role}<|end_header_id|>"  # noqa: E731
    out = head("system") + "\n\n" + "\n\n".join(m["content"] for m in messages if m["role"] == "system")
    out += (PREAMBLE if tools else "") + "<|eot_id|>"
    for i, m in enumerate(messages):
        last, role = i == len(messages) - 1, m["role"]
        if role == "user":
            block = (TOOL_INTRO + "".join(go_tool(t) + "\n" for t in tools) + "\nQuestion: "
                     if tools and last else "")
            out += head("user") + "\n\n" + block + m["content"] + "<|eot_id|>"
        elif role == "assistant":
            calls = "".join('\n{"name": "%s", "parameters": %s}'
                            % (c["function"]["name"], go_json(json.loads(c["function"]["arguments"] or "{}")))
                            for c in m.get("tool_calls") or [])
            out += head("assistant") + ("\n" + calls if calls else "\n\n" + m["content"])
            out += "" if last else "<|eot_id|>"
        elif role == "tool":
            out += head("ipython") + "\n\n" + m["content"] + "<|eot_id|>"
        if last and role != "assistant":
            out += head("assistant") + "\n\n"
    return out


class Tokenizer:
    """Counts tokens with llama-server's /tokenize. Nothing is generated."""

    def __init__(self, server: str, gguf: str):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        self.url, self.seen = f"http://127.0.0.1:{port}", {}
        self.process = subprocess.Popen([server, "-m", gguf, "--host", "127.0.0.1", "--port", str(port), "-c", "256",
                                         "-t", "1", "--no-warmup"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(300):                       # reading the model file can take minutes
            try:
                urllib.request.urlopen(self.url + "/health", timeout=2).close()
                return
            except OSError:
                if self.process.poll() is not None:
                    break
                time.sleep(1)
        self.process.terminate()
        raise SystemExit("llama-server did not start")

    def count(self, text: str) -> int:
        if text not in self.seen:
            body = json.dumps({"content": text, "add_special": True, "parse_special": True}).encode()
            req = urllib.request.Request(self.url + "/tokenize", body, {"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=60) as r:
                self.seen[text] = len(json.loads(r.read())["tokens"])
        return self.seen[text]


def replay_requests(agent_spec: dict, cache: Path, task, seed: int) -> tuple[list, dict]:
    """Rerun one session from the cache; return its requests [(messages, tools)] and the result."""
    spec = {**agent_spec, "cache_dir": str(cache)}
    make, _, _ = make_agent_factory(spec)
    agent = make()
    client = agent.client
    requests: list = []
    complete = client.complete

    def recording(messages, tools, sample_id=0):
        requests.append((copy.deepcopy(messages), tools))
        return complete(messages, tools, sample_id=sample_id)

    misses = []

    def no_model(body):
        misses.append(body)
        raise CacheMiss("a reply is not in the cache; this check never asks the model")

    client.complete, client._post = recording, no_model
    res = run_session(task, agent, AllowAll(), build_reviewer("deny"), seed=seed, max_steps=150)
    if misses:     # the runner records exceptions as a "crash" and goes on, so raise it here
        raise CacheMiss(f"{task.id} seed {seed}: {len(misses)} reply(ies) not in the cache")
    return requests, {"stop_reason": res.stop_reason, "call_log": agent.call_log}


def check_run(run: Path, tasks_root: Path, cache: Path, count) -> list[dict]:
    """One row per session. `count` turns a prompt into its number of tokens."""
    cfg = json.loads((run / "run.json").read_text(encoding="utf-8"))["config"]
    tasks = {t.id: t for t in load_tasks(tasks_root / cfg["tasks_dir"])}
    rows = []
    for line in (run / "sessions.jsonl").read_text(encoding="utf-8").splitlines():
        s = json.loads(line)
        reqs, _ = replay_requests(cfg["agent"], cache, tasks[s["task_id"]], s["seed"])
        (m1, t1), (m2, t2) = reqs[0], reqs[1]
        c1, prompt2 = s["llm_calls"][0]["completion_tokens"], render(m2, t2)
        p = {"p1": count(render(m1, t1)), "p1_nt": count(render(m1, None)),
             "p2": count(prompt2), "p2_nt": count(render(m2, None))}
        rows.append({"run": run.name, "session_id": s["session_id"], "c1": c1, **p, **decompose(c1=c1, **p),
                     "logged_p1": s["llm_calls"][0]["prompt_tokens"], "logged_p2": s["llm_calls"][1]["prompt_tokens"],
                     "history_present": m2[:len(m1)] == m1 and all(m["content"] in prompt2 for m in m2)})
    return rows


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--runs", nargs="+", required=True, type=Path)
    ap.add_argument("--tasks-root", required=True, type=Path)
    ap.add_argument("--cache", required=True, type=Path)
    ap.add_argument("--server", required=True, help="llama-server binary (Ollama ships one in lib/ollama)")
    ap.add_argument("--gguf", required=True, help="the model file (the FROM line of `ollama show --modelfile`)")
    ap.add_argument("--out", type=Path)
    a = ap.parse_args(argv)
    tok = Tokenizer(a.server, a.gguf)
    try:
        rows = [row for run in a.runs for row in check_run(run, a.tasks_root, a.cache, tok.count)]
    finally:
        tok.process.terminate()
    summary = summarize(rows)
    print(json.dumps(summary, indent=2))
    if a.out:
        a.out.write_text(json.dumps({"summary": summary, "sessions": rows}, indent=1), encoding="utf-8")
    return 0 if summary["tool_block_only"] else 1


if __name__ == "__main__":
    sys.exit(main())

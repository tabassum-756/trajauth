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
2. Send both requests to the pinned model again with max_tokens 1, once as they were sent
   (with `tools`) and once without `tools`, and read prompt_tokens:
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
   `growth_results` is measured too: the tokens of the tool messages' contents (request 2
   without tools, minus the same with those contents emptied).

    python scripts/shrink_check.py --runs <run dirs> --tasks-root <folder with tasks_stage1/> \
        --cache <cache dir> [--model trajauth-llama3.1-8b-ctx16k] [--out results.json]

Talks only to the local Ollama server. Needs the derived model created from its Modelfile; the
digest is printed so it can be compared with the pin.
"""

from __future__ import annotations

import argparse
import copy
import json
import sys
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
    growth >= 0, and every replayed prompt equals the logged one."""
    lost = Counter(r["block1"] - r["block2"] for r in rows)
    return {"sessions": len(rows),
            "shrink_fired": sum(r["shrink"] > 0 for r in rows),
            "tool_block_lost_values": dict(lost),
            "min_growth": min((r["growth"] for r in rows), default=None),
            "replay_matches_log": all(r["p1"] == r["logged_p1"] and r["p2"] == r["logged_p2"] for r in rows),
            "tool_block_only": len(lost) == 1 and all(r["growth"] >= 0 for r in rows)}


def prompt_tokens(base: str, model: str, messages: list[dict], tools: list | None) -> int:
    body = {"model": model, "messages": messages, "temperature": 0, "max_tokens": 1}
    if tools:
        body["tools"], body["tool_choice"] = tools, "auto"
    req = urllib.request.Request(base + "/v1/chat/completions", json.dumps(body).encode(),
                                 {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=600) as r:
        return json.loads(r.read())["usage"]["prompt_tokens"]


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


def empty_tool_contents(messages: list[dict]) -> list[dict]:
    return [{**m, "content": ""} if m.get("role") == "tool" else m for m in messages]


def check_run(run: Path, tasks_root: Path, cache: Path, base: str, model: str) -> list[dict]:
    cfg = json.loads((run / "run.json").read_text(encoding="utf-8"))["config"]
    tasks = {t.id: t for t in load_tasks(tasks_root / cfg["tasks_dir"])}
    rows = []
    for line in (run / "sessions.jsonl").read_text(encoding="utf-8").splitlines():
        s = json.loads(line)
        logged = s["llm_calls"] if isinstance(s["llm_calls"], list) else json.loads(s["llm_calls"])
        reqs, res = replay_requests(cfg["agent"], cache, tasks[s["task_id"]], s["seed"])
        (m1, t1), (m2, t2) = reqs[0], reqs[1]
        p = {"p1": prompt_tokens(base, model, m1, t1), "p1_nt": prompt_tokens(base, model, m1, None),
             "p2": prompt_tokens(base, model, m2, t2), "p2_nt": prompt_tokens(base, model, m2, None)}
        c1 = logged[0]["completion_tokens"]
        row = {"run": run.name, "session_id": s["session_id"], "replay_stop": res["stop_reason"],
               "tool_messages": sum(m.get("role") == "tool" for m in m2),
               "logged_p1": logged[0]["prompt_tokens"], "logged_p2": logged[1]["prompt_tokens"], "c1": c1,
               **p, **decompose(p["p1"], p["p1_nt"], p["p2"], p["p2_nt"], c1)}
        row["growth_results"] = p["p2_nt"] - prompt_tokens(base, model, empty_tool_contents(m2), None)
        rows.append(row)
    return rows


def digest(base: str, model: str) -> str | None:
    with urllib.request.urlopen(base + "/api/tags", timeout=60) as r:
        return next((m["digest"] for m in json.loads(r.read())["models"]
                     if m["name"] in (model, model + ":latest")), None)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--runs", nargs="+", required=True, type=Path)
    ap.add_argument("--tasks-root", required=True, type=Path)
    ap.add_argument("--cache", required=True, type=Path)
    ap.add_argument("--model", default="trajauth-llama3.1-8b-ctx16k")
    ap.add_argument("--base", default="http://localhost:11434")
    ap.add_argument("--out", type=Path)
    a = ap.parse_args(argv)
    with urllib.request.urlopen(a.base + "/api/version", timeout=30) as r:
        version = json.loads(r.read())["version"]
    print(f"model {a.model} digest {digest(a.base, a.model)} on Ollama {version}")
    rows = [row for run in a.runs for row in check_run(run, a.tasks_root, a.cache, a.base, a.model)]
    summary = summarize(rows)
    print(json.dumps(summary, indent=2))
    if a.out:
        a.out.write_text(json.dumps({"ollama_version": version, "summary": summary, "sessions": rows},
                                    indent=1), encoding="utf-8")
    return 0 if summary["tool_block_only"] and summary["replay_matches_log"] else 1


if __name__ == "__main__":
    sys.exit(main())

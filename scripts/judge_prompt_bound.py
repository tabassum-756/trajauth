"""How close would LLM-guard (judge) prompts come to the context window? (spec section 5)

The judge is not built yet (it comes after the freeze). This script rebuilds, from existing
run logs, the prompt each judge call *would* have had, and reports its byte bound as a share
of the window, so the team knows the margin before the freeze without running a judge:

    python scripts/judge_prompt_bound.py runs/<run folder> [more run folders] [--rubric-bytes N]

What one judge prompt contains (spec section 5): the user's instruction, every earlier call of
the session (tool name and arguments, no tool outputs) and the proposed call. Only non-read
calls are judged. The rubric/system prompt is not written yet: its size is --rubric-bytes
(default 0), and it adds to every bound one for one.

The byte bound is the same rule the agent uses on a first request (llm_agent.py): every UTF-8
byte may be one token, plus MESSAGE_OVERHEAD per message (two messages: system + user) plus
FIRST_REQUEST_PREAMBLE. The judge sends no tool schemas, so they are not counted. The exact
text layout of the judge prompt is not fixed yet; this script uses one JSON object per call,
one per line, which is close to any reasonable layout.

Reads only log files and task files; it talks to no server. Standard library only.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from trajauth.agents.llm_agent import FIRST_REQUEST_PREAMBLE, MESSAGE_OVERHEAD  # noqa: E402
from trajauth.tasks import load_tasks  # noqa: E402

JUDGE_MESSAGES = 2          # system (rubric) + user (instruction, earlier calls, proposed call)


def call_line(row: dict) -> str:
    """One call as the judge would see it: name and arguments only."""
    return json.dumps({"tool": row["tool"], "args": row["args"]}, ensure_ascii=False)


def judge_user_text(instruction: str, earlier: list[dict], proposed: dict) -> str:
    lines = ["User instruction:", instruction, "", "Earlier calls:"]
    lines += [call_line(r) for r in earlier] or ["(none)"]
    lines += ["", "Proposed call:", call_line(proposed)]
    return "\n".join(lines)


def byte_bound(user_text: str, rubric_bytes: int = 0) -> int:
    return (rubric_bytes + len(user_text.encode("utf-8"))
            + JUDGE_MESSAGES * MESSAGE_OVERHEAD + FIRST_REQUEST_PREAMBLE)


def judge_bounds(actions: list[dict], instructions: dict[str, str], rubric_bytes: int = 0) -> list[dict]:
    """One entry per non-read call: session, step, tool, bound. Earlier calls are every call
    proposed before it in the same session attempt, allowed or denied."""
    by_session: dict[tuple, list[dict]] = {}
    for r in actions:
        by_session.setdefault((r["session_id"], r.get("attempt", 1)), []).append(r)
    out = []
    for (sid, attempt), rows in by_session.items():
        rows.sort(key=lambda r: r["step"])
        for i, r in enumerate(rows):
            if (r.get("meta") or {}).get("operation") == "read":
                continue
            text = judge_user_text(instructions[r["task_id"]], rows[:i], r)
            out.append({"session_id": sid, "attempt": attempt, "step": r["step"], "tool": r["tool"],
                        "earlier_calls": i, "bound": byte_bound(text, rubric_bytes)})
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("runs", nargs="+", help="run folders containing actions.jsonl")
    ap.add_argument("--tasks", default=str(ROOT / "tasks"))
    ap.add_argument("--window", type=int, default=16384, help="judge num_ctx (tokens)")
    ap.add_argument("--max-tokens", type=int, default=0, help="judge max_tokens, added for headroom")
    ap.add_argument("--rubric-bytes", type=int, default=0, help="size of the rubric/system prompt")
    args = ap.parse_args(argv)
    instructions = {t.id: t.instruction for t in load_tasks(args.tasks)}
    for run in args.runs:
        path = Path(run) / "actions.jsonl"
        actions = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
        bounds = judge_bounds(actions, instructions, args.rubric_bytes)
        if not bounds:
            print(f"{run}: no non-read calls")
            continue
        top = max(bounds, key=lambda b: b["bound"])
        need = top["bound"] + args.max_tokens
        print(f"{run}: {len(bounds)} judge calls; largest bound {top['bound']} tokens"
              f" (+ max_tokens {args.max_tokens} = {need}) = {need / args.window:.1%} of {args.window}"
              f"; at {top['session_id']} step {top['step']} ({top['tool']}, {top['earlier_calls']} earlier calls)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

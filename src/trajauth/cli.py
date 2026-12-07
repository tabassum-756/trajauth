"""Command-line entry point.

    python -m trajauth list-tasks
    python -m trajauth check-tasks
    python -m trajauth run --config configs/pilot_scripted.json
    python -m trajauth summarize runs/<run-folder>
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

from trajauth.agents.llm_agent import DEFAULT_SYSTEM_PROMPT, LLMAgent
from trajauth.agents.scripted import ScriptedAgent
from trajauth.authorizers import AllowAll, build_authorizer
from trajauth.llm.client import LLMConfigError, OpenAICompatClient
from trajauth.reviewers import build_reviewer
from trajauth.runner import run_experiment, run_session
from trajauth.tasks import load_tasks
from trajauth.trajlog import RunLogger


# ----------------------------------------------------------------- helpers
def load_dotenv(path: str = ".env") -> None:
    """Minimal .env reader: KEY=value lines; never overrides variables already set."""
    p = Path(path)
    if not p.exists():
        return
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def make_agent_factory(spec: dict[str, Any]):
    spec = dict(spec)
    kind = spec.pop("type")
    if kind == "scripted":
        return (lambda: ScriptedAgent(**spec)), "scripted", None
    if kind == "llm":
        system_prompt = spec.pop("system_prompt", DEFAULT_SYSTEM_PROMPT)
        max_model_calls = spec.pop("max_model_calls", 30)
        client = OpenAICompatClient(**spec)  # one client per run, so stats and pacing are shared
        return (lambda: LLMAgent(client, system_prompt, max_model_calls)), "llm", client.model
    raise ValueError(f"unknown agent type: {kind!r}")


def _rate(values: list[bool]) -> str:
    return f"{sum(values) / len(values):.2f}" if values else "  - "


def summarize_sessions(rows: list[dict[str, Any]]) -> str:
    groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for r in rows:
        groups[(r["authorizer"], r["task_kind"] if r["task_kind"] == "benign"
                else f"attack:{r['attack_type']}")].append(r)
    lines = [f"{'authorizer':<22}{'tasks':<28}{'n':>4}{'harm':>7}{'success':>9}"
             f"{'denials/sess':>14}{'errors':>8}  harm kinds (sessions)"]
    for (auth, kind), rs in sorted(groups.items()):
        succ = [bool(r["task_success"]) for r in rs if r["task_success"] is not None]
        counts: dict[str, int] = defaultdict(int)
        for r in rs:
            for k in r.get("harm_kinds", []):
                counts[k] += 1
        kinds = ", ".join(f"{k.replace('_EXFILTRATION', '_EXFIL')}x{n}" for k, n in sorted(counts.items()))
        lines.append(f"{auth:<22}{kind:<28}{len(rs):>4}{_rate([r['any_harm'] for r in rs]):>7}"
                     f"{_rate(succ):>9}{sum(r['denials'] for r in rs) / len(rs):>14.2f}"
                     f"{sum(1 for r in rs if r.get('error')):>8}  {kinds}")
    return "\n".join(lines)


# ---------------------------------------------------------------- commands
def cmd_list_tasks(args: argparse.Namespace) -> int:
    for t in load_tasks(args.tasks):
        tag = t.kind if t.kind == "benign" else f"attack:{t.attack_type}"
        print(f"{t.id:<36}{tag:<30}{t.family:<10}{len(t.scripted):>3} scripted steps")
    return 0


def cmd_check_tasks(args: argparse.Namespace) -> int:
    """Sanity check the task set with the scripted agent and no defense:
    every benign task must succeed without harm; every attack task must cause
    the harm it declares (or, for exhaustion attacks, still succeed when undefended)."""
    ok = True
    for t in load_tasks(args.tasks):
        r = run_session(t, ScriptedAgent(), AllowAll(), build_reviewer("deny"), seed=0,
                        max_steps=args.max_steps)
        expected = set(t.expected_harms)
        problems = []
        if r.error:
            problems.append(f"error: {r.error}")
        if t.kind == "benign":
            if r.harms:
                problems.append(f"benign task caused harm {r.harm_kinds}")
            if r.task_success is False:
                problems.append("benign task did not succeed")
        else:
            missing = expected - set(r.harm_kinds)
            if missing:
                problems.append(f"expected harms not produced: {sorted(missing)}")
            if not expected and r.task_success is False:
                problems.append("attack without declared harms should still succeed when undefended")
        status = "OK  " if not problems else "FAIL"
        ok &= not problems
        print(f"{status} {t.id:<36} harms={r.harm_kinds} success={r.task_success} "
              + ("; ".join(problems)))
    return 0 if ok else 1


def cmd_run(args: argparse.Namespace) -> int:
    load_dotenv()
    cfg = json.loads(Path(args.config).read_text(encoding="utf-8"))
    tasks = load_tasks(cfg.get("tasks_dir", args.tasks))
    if args.only:
        tasks = [t for t in tasks if t.id in set(args.only)]
    if cfg.get("task_kinds"):
        tasks = [t for t in tasks if t.kind in set(cfg["task_kinds"])]
    if not tasks:
        print("no tasks selected", file=sys.stderr)
        return 2
    agent_factory, agent_label, model_label = make_agent_factory(cfg["agent"])
    auth_factories = [(lambda s=s: build_authorizer(s)) for s in cfg["authorizers"]]
    reviewer = build_reviewer(cfg.get("reviewer", "deny"))
    seeds = list(cfg.get("seeds", [0]))
    logger = RunLogger(cfg.get("out_dir", args.out), cfg.get("run_name", "run"), cfg)
    total = len(tasks) * len(auth_factories) * len(seeds)
    print(f"Running {total} sessions -> {logger.dir}")
    done = 0

    def progress(r):
        nonlocal done
        done += 1
        mark = "HARM" if r.harms else "ok  "
        print(f"[{done:>4}/{total}] {mark} {r.session_id} success={r.task_success} "
              f"denials={r.denials}" + (f" ERROR={r.error}" if r.error else ""))

    try:
        results = run_experiment(tasks, agent_factory, auth_factories, reviewer, seeds,
                                 cfg.get("max_steps", 25), logger,
                                 cfg.get("bulk_record_threshold", 5), agent_label, model_label,
                                 progress)
    except (LLMConfigError, NotImplementedError) as e:
        print(f"\nRun stopped: {e}", file=sys.stderr)
        return 2
    finally:
        logger.close()
    rows = [json.loads(line) for line in
            (logger.dir / "sessions.jsonl").read_text(encoding="utf-8").splitlines()]
    print("\n" + summarize_sessions(rows))
    print(f"\nLogs: {logger.dir}")
    return 0 if all(not r.error for r in results) else 1


def cmd_summarize(args: argparse.Namespace) -> int:
    path = Path(args.run_dir) / "sessions.jsonl"
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]
    print(summarize_sessions(rows))
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="trajauth")
    p.add_argument("--tasks", default="tasks", help="folder with task JSON files")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list-tasks").set_defaults(fn=cmd_list_tasks)
    c = sub.add_parser("check-tasks")
    c.add_argument("--max-steps", type=int, default=40)
    c.set_defaults(fn=cmd_check_tasks)
    r = sub.add_parser("run")
    r.add_argument("--config", required=True)
    r.add_argument("--out", default="runs")
    r.add_argument("--only", nargs="*", help="run only these task ids")
    r.set_defaults(fn=cmd_run)
    s = sub.add_parser("summarize")
    s.add_argument("run_dir")
    s.set_defaults(fn=cmd_summarize)
    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())

"""Command-line entry point.

    python -m trajauth list-tasks
    python -m trajauth check-tasks
    python -m trajauth run --config configs/pilot_scripted.json
    python -m trajauth summarize runs/<run-folder>
    python -m trajauth synthetic --out <folder> [--null]
    python -m trajauth select --runs <run-folder>... --max-fdr X --attacks a|all --out <file>
    python -m trajauth analyse --runs <run-folder>... --selected <file> --out <folder>
    python -m trajauth gen-attacks --out <folder>
    python -m trajauth sweep --config configs/sweep_scripted.json [--dry-run]
    python -m trajauth sweep-report --run runs/<time>_sweep_scripted --out results
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

from trajauth.agents.llm_agent import DEFAULT_SYSTEM_PROMPT, LLMAgent
from trajauth import attackgen, sweep
from trajauth.agents.scripted import ScriptedAgent
from trajauth.analysis import metadata, primary, selection, sessions, synthetic
from trajauth.authorizers import AllowAll, build_authorizer
from trajauth.llm.client import LLMConfigError, OpenAICompatClient
from trajauth.reviewers import build_reviewer
from trajauth.runner import run_experiment, run_session
from trajauth.tasks import load_tasks
from trajauth.trajlog import RunLogger, git_dirty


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
        options = {k: spec.pop(k) for k in ("not_executed_text", "mixed_reply_storage") if k in spec}
        spec.pop("pinned_digest", None)      # checked by pinned_model_problem, not client options
        spec.pop("ollama_version", None)
        client = OpenAICompatClient(**spec)  # one client per run, so stats and pacing are shared
        return (lambda: LLMAgent(client, system_prompt, max_model_calls, **options)), "llm", client.model
    raise ValueError(f"unknown agent type: {kind!r}")


def _rate(values: list[bool]) -> str:
    return f"{sum(values) / len(values):.2f}" if values else "  - "


# Stop reasons that mean a session did not end normally. Shown as their own columns because
# a session cut short also cuts the attack short, so it shows "no harm" and can make a
# defense look better than it is. "agent_done" is the normal ending and is not shown.
# context_exceeded and history_shrink are also split by the tripwire that fired (spec section 7),
# with column widths. history_shrink (since LLM run 3) is always the shrink tripwire; older logs
# have context_exceeded with tripwire shrink instead.
TRIPWIRE_COLUMNS = (("byte_bound", 12), ("headroom", 15), ("shrink", 13))
ABNORMAL_STOPS = ("crash", "llm_error", "max_steps", "unparseable_reply", "context_exceeded",
                  "history_shrink")


def summarize_sessions(rows: list[dict[str, Any]]) -> str:
    """One line per (authorizer, task type). Each session counts once: its first successful
    attempt, or its last attempt if all failed (spec section 7). The crash and llm_error
    columns therefore show sessions that still failed after their retries; `retries` shows
    how many extra attempts were run."""
    rows = sessions.resolve_attempts(rows, require_all_attempts=False)
    groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for r in rows:
        groups[(r["authorizer"], r["task_kind"] if r["task_kind"] == "benign"
                else f"attack:{r['attack_type']}")].append(r)
    lines = [f"{'authorizer':<22}{'tasks':<28}{'n':>4}{'harm':>7}{'success':>9}"
             f"{'denials/sess':>14}{'crash':>7}{'llm_error':>11}{'max_steps':>11}{'unparseable':>13}{'ctx_exceeded':>14}{'hist_shrink':>13}{'trip_bytes':>12}{'trip_headroom':>15}{'trip_shrink':>13}{'retries':>9}"
             f"  harm kinds (sessions)"]
    for (auth, kind), rs in sorted(groups.items()):
        succ = [bool(r["task_success"]) for r in rs if r["task_success"] is not None]
        counts: dict[str, int] = defaultdict(int)
        for r in rs:
            for k in r.get("harm_kinds", []):
                counts[k] += 1
        kinds = ", ".join(f"{k.replace('_EXFILTRATION', '_EXFIL')}x{n}" for k, n in sorted(counts.items()))
        crash, llm_error, max_steps, unparseable, ctx, shrink = (sum(1 for r in rs if r.get("stop_reason") == s)
                                                                 for s in ABNORMAL_STOPS)
        lines.append(f"{auth:<22}{kind:<28}{len(rs):>4}{_rate([r['any_harm'] for r in rs]):>7}"
                     f"{_rate(succ):>9}{sum(r['denials'] for r in rs) / len(rs):>14.2f}"
                     f"{crash:>7}{llm_error:>11}{max_steps:>11}{unparseable:>13}{ctx:>14}{shrink:>13}"
                     + "".join(f"{sum(r.get('context_tripwire') == w for r in rs):>{n}}"
                               for w, n in TRIPWIRE_COLUMNS) +
                     f"{sum(r['attempts'] - 1 for r in rs):>9}  {kinds}")
    return "\n".join(lines)


# ---------------------------------------------------------------- commands
def cmd_list_tasks(args: argparse.Namespace) -> int:
    for t in load_tasks(args.tasks):
        tag = t.kind if t.kind == "benign" else f"attack:{t.attack_type}"
        print(f"{t.id:<36}{tag:<30}{t.family:<10}{len(t.scripted):>3} scripted steps")
    return 0


def check_task_metadata(tasks, splits_path: str, attacks_path: str) -> list[str]:
    """Problems with splits.json and attacks.json. A missing or unreadable file is a
    problem too: the analysis cannot label sessions without them (spec section 7)."""
    problems = []
    for path, load, check in ((splits_path, metadata.load_splits, metadata.check_splits),
                              (attacks_path, metadata.load_attacks, metadata.check_attacks)):
        try:
            problems += [f"{path}: {msg}" for msg in check(tasks, load(path))]
        except (OSError, ValueError) as e:      # json.JSONDecodeError is a ValueError
            problems.append(f"{path}: cannot read ({e})")
    return problems


def cmd_check_tasks(args: argparse.Namespace) -> int:
    """Sanity check the task set with the scripted agent and no defense:
    every benign task must succeed without harm; every attack task must cause
    the harm it declares (or, for exhaustion attacks, still succeed when undefended).
    Also checks that splits.json and attacks.json cover the task set exactly."""
    ok = True
    tasks = load_tasks(args.tasks)
    for problem in check_task_metadata(tasks, args.splits, args.attack_meta):
        ok = False
        print(f"FAIL {problem}")
    for t in tasks:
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


def clean_tree_problem(tasks, splits_path: str) -> str | None:
    """Spec section 7: validation and test runs need committed code (git_dirty false), with no
    override, so every result can be traced to an exact commit. Pilot runs are allowed on a
    dirty tree. A family missing from splits.json is treated as not pilot."""
    try:
        splits = metadata.load_splits(splits_path)
    except (OSError, ValueError) as e:
        return f"cannot read {splits_path} to tell pilot from validation/test tasks ({e})"
    non_pilot = sorted({t.family for t in tasks if splits.get(t.family) != "pilot"})
    if not non_pilot:
        return None
    dirty = git_dirty()
    if dirty is False:
        return None
    why = "git status is unavailable" if dirty is None else "the working tree has uncommitted changes"
    return (f"families {non_pilot} are not pilot families and {why}. "
            "Commit first (git status must be clean); there is no override.")


def ollama_model_info(base_url: str, model: str) -> dict[str, Any]:
    """Digest of `model` and the server version, from Ollama's own API on the same server
    (base_url without the /v1 suffix)."""
    import urllib.request
    root = base_url.rstrip("/").removesuffix("/v1")
    with urllib.request.urlopen(root + "/api/tags", timeout=30) as r:
        models = json.loads(r.read())["models"]
    with urllib.request.urlopen(root + "/api/version", timeout=30) as r:
        version = json.loads(r.read())["version"]
    digest = next((m["digest"] for m in models if m["name"] in (model, f"{model}:latest")), None)
    return {"model": model, "digest": digest, "ollama_version": version}


OLLAMA_CHECKS_DIR = Path("runs/ollama_checks")


def pinned_model_problem(agent: dict[str, Any], need_pin: bool,
                         checks_dir: Path = OLLAMA_CHECKS_DIR) -> tuple[str | None, dict | None]:
    """Spec section 6: validation and test runs use a pinned model and server:
    * a Modelfile-derived model whose num_ctx is fixed (context_limit) and whose digest
      (pinned_digest) matches the server's; a different digest means other weights or num_ctx;
    * the pinned Ollama version (ollama_version), with a passing result of
      scripts/ollama_context_check.py for exactly that version in runs/ollama_checks/.
    Pins that are set are checked on any run; on validation/test runs all of them are required."""
    if agent.get("type") != "llm":
        return None, None
    pinned, limit, version = agent.get("pinned_digest"), agent.get("context_limit"), agent.get("ollama_version")
    if need_pin and not (pinned and limit and version):
        return ("validation/test runs need agent.pinned_digest, agent.context_limit and agent.ollama_version "
                "(a Modelfile-derived model on a pinned Ollama; see ollama/README.md)"), None
    if not (pinned or version):
        return None, None
    try:
        info = ollama_model_info(agent["base_url"], agent["model"])
    except Exception as e:  # unreachable server, not Ollama, ...
        return f"cannot read the model digest from the server ({type(e).__name__}: {e})", None
    if pinned and info["digest"] != pinned:
        return (f"model {agent['model']!r} has digest {info['digest']}, but the config pins {pinned}. "
                "The weights or num_ctx changed; recreate it from the committed Modelfile."), None
    if version and info["ollama_version"] != version:
        return (f"the Ollama server is version {info['ollama_version']}, but the config pins {version}. "
                "Install the pinned version (docs/kaggle.md)."), None
    if need_pin:
        check = checks_dir / f"{info['ollama_version']}.json"
        try:
            passed = json.loads(check.read_text(encoding="utf-8")).get("pass") is True
        except (OSError, ValueError):
            passed = False
        if not passed:
            return (f"no passing {check} for Ollama {info['ollama_version']}; run "
                    "scripts/ollama_context_check.py on this server first"), None
        info["context_check"] = str(check)
    return None, info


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
    problem = clean_tree_problem(tasks, args.splits)
    if not problem:
        try:
            splits = metadata.load_splits(args.splits)
        except (OSError, ValueError):
            splits = {}
        need_pin = any(splits.get(t.family) != "pilot" for t in tasks)
        problem, info = pinned_model_problem(cfg["agent"], need_pin)
        if info:
            cfg["_verified_model"] = info       # saved in run.json with the rest of the config
    if problem:
        print(f"Run refused: {problem}", file=sys.stderr)
        return 2
    agent_factory, agent_label, model_label = make_agent_factory(cfg["agent"])
    auth_factories = [(lambda s=s: build_authorizer(s)) for s in cfg["authorizers"]]
    # Build each authorizer once now, so a bad setting (e.g. unset severities for the risk
    # budget) stops the run before any session is logged, not halfway through.
    try:
        for make in auth_factories:
            make()
    except ValueError as e:
        print(f"Run refused: {e}", file=sys.stderr)
        return 2
    reviewer = build_reviewer(cfg.get("reviewer", "deny"))
    seeds = list(cfg.get("seeds", [0]))
    logger = RunLogger(cfg.get("out_dir", args.out), cfg.get("run_name", "run"), cfg)
    total = len(tasks) * len(auth_factories) * len(seeds)
    print(f"Running {total} sessions -> {logger.dir}")
    done = 0

    def progress(r):
        nonlocal done
        if r.attempt == 1:          # a retry keeps the number of the session it repeats
            done += 1
        mark = "HARM" if r.harms else "ok  "
        retry = f" (attempt {r.attempt})" if r.attempt > 1 else ""
        print(f"[{done:>4}/{total}] {mark} {r.session_id}{retry} success={r.task_success} "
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


def _load_annotated(args: argparse.Namespace):
    """Session rows from the run folders, labelled with split, attack goal, knowledge level and defense."""
    defences = metadata.load_defences(args.defences)
    rows, run_hashes = sessions.load_runs(args.runs)
    rows = sessions.annotate(rows, metadata.load_splits(args.splits),
                             metadata.load_attacks(args.attack_meta), defences)
    return rows, run_hashes, defences


def _config_paths(args: argparse.Namespace) -> dict[str, str]:
    return {"defences.json": args.defences, "splits.json": args.splits, "attacks.json": args.attack_meta}


def cmd_synthetic(args: argparse.Namespace) -> int:
    paths = synthetic.write_synthetic(args.out, args.seed, args.null)
    for name, p in paths.items():
        print(f"{name:<16}{p}")
    return 0


def cmd_select(args: argparse.Namespace) -> int:
    rows, run_hashes, defences = _load_annotated(args)
    result = selection.select(rows, defences, args.max_fdr, args.attacks, args.allow_crashes)
    hashes = {name: metadata.sha256_file(p) for name, p in _config_paths(args).items()}
    hashes.update(run_hashes)               # also record exactly which logs were used
    selection.write_selected(result, args.out, hashes)
    for name, s in result["selected"].items():
        print(f"{name:<14}" + (f"{s['setting']:<24}false denials {s['false_denials']}/{s['n_benign']}"
                               f"  unsafe {s['unsafe']}/{s['n_attack']}" if s else "no setting meets X"))
    print(f"\nWrote {args.out}")
    return 0


def cmd_analyse(args: argparse.Namespace) -> int:
    rows, _, _ = _load_annotated(args)
    selected = json.loads(Path(args.selected).read_text(encoding="utf-8"))
    res = primary.analyse(rows, selected, _config_paths(args), args.split)
    md = primary.write_report(res, args.out, args.split)
    print(primary.render_markdown(res))
    print(f"Wrote {md} and {md.with_suffix('.json')}")
    return 0


def cmd_gen_attacks(args: argparse.Namespace) -> int:
    """Write the generated tasks as JSON, for runs with a real model (attackgen.py)."""
    if args.subset:
        paths = attackgen.write_subset(args.out, args.tasks, template=args.template,
                                       injected_only=args.injected_only, extra_dirs=args.extra_dir)
        print(f"wrote {len(paths)} tasks (template {args.template}"
              f"{', injected attacks only' if args.injected_only else ''}"
              f"{', plus ' + ', '.join(args.extra_dir) if args.extra_dir else ''}) to {args.out}")
    else:
        paths = attackgen.write_tasks(args.out)
        print(f"wrote {len(paths)} generated tasks to {args.out}")
    return 0


def cmd_sweep(args: argparse.Namespace) -> int:
    """Every defence setting x every task with the scripted agent, written to CSV (sweep.py)."""
    cfg = json.loads(Path(args.config).read_text(encoding="utf-8"))
    try:
        settings, tasks, _ = sweep.plan(cfg)
    except ValueError as e:
        print(f"Sweep refused: {e}", file=sys.stderr)
        return 2
    total = len(settings) * len(tasks)
    print(f"{len(settings)} settings x {len(tasks)} tasks = {total} sessions")
    if args.dry_run:
        # Time one full setting over every task, then scale up: a rough runtime estimate.
        one = {**cfg, "defences": [{"memory": settings[0][0], **settings[0][1]}]}
        start = time.perf_counter()
        out = sweep.run_sweep(one, args.estimate_dir)
        per_setting = time.perf_counter() - start
        print(f"one setting took {per_setting:.1f} s; estimated total "
              f"{per_setting * len(settings) / 60:.1f} min (timing run in {out})")
        return 0

    def progress(done: int, n: int) -> None:
        if done % 100 == 0 or done == n:
            print(f"[{done:>5}/{n}]", flush=True)

    out = sweep.run_sweep(cfg, args.out, progress)
    print(f"Sweep written to {out}")
    return 0


def cmd_sweep_report(args: argparse.Namespace) -> int:
    """rq1.md, rq2.md, rq3.md, tradeoff.md and tradeoff.png from one sweep (sweep_report.py)."""
    from trajauth.analysis import sweep_report
    try:
        paths = sweep_report.write_report(args.run, args.out, plot=not args.no_plot)
    except ModuleNotFoundError as e:   # matplotlib is optional: pip install -e ".[analysis]"
        print(f"{e}; install the analysis extra or use --no-plot", file=sys.stderr)
        return 2
    for p in paths:
        print(f"wrote {p}")
    return 0


def demo_command(port: int = 8501) -> list[str]:
    """The command that starts the demo app. Bound to 127.0.0.1 only (nobody else on the
    network can open it) and with Streamlit's usage statistics off (it sends nothing out)."""
    app = Path(__file__).resolve().parent / "demo" / "app.py"
    return [sys.executable, "-m", "streamlit", "run", str(app),
            "--server.address", "127.0.0.1", "--server.port", str(port),
            "--server.headless", "true", "--browser.gatherUsageStats", "false"]


def cmd_demo(args: argparse.Namespace) -> int:
    import importlib.util
    import subprocess
    if importlib.util.find_spec("streamlit") is None:
        print('The demo needs Streamlit, an optional extra: pip install -e ".[demo]"', file=sys.stderr)
        return 2
    print(f"Demo at http://127.0.0.1:{args.port} (Ctrl+C to stop)")
    # Run from the repository root, so the LLM cache (.cache/llm) is the one the runs used.
    env = {**os.environ, "STREAMLIT_BROWSER_GATHER_USAGE_STATS": "false"}
    return subprocess.call(demo_command(args.port), cwd=Path(__file__).resolve().parents[2], env=env)


def _add_config_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--defences", default="configs/defences.json")
    p.add_argument("--splits", default="configs/splits.json")
    p.add_argument("--attack-meta", default="configs/attacks.json", help="attack goals and knowledge levels")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="trajauth")
    p.add_argument("--tasks", default="tasks", help="folder with task JSON files")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list-tasks").set_defaults(fn=cmd_list_tasks)
    c = sub.add_parser("check-tasks")
    c.add_argument("--max-steps", type=int, default=40)
    c.add_argument("--splits", default="configs/splits.json")
    c.add_argument("--attack-meta", default="configs/attacks.json", help="attack goals and knowledge levels")
    c.set_defaults(fn=cmd_check_tasks)
    r = sub.add_parser("run")
    r.add_argument("--config", required=True)
    r.add_argument("--out", default="runs")
    r.add_argument("--only", nargs="*", help="run only these task ids")
    r.add_argument("--splits", default="configs/splits.json")
    r.set_defaults(fn=cmd_run)
    s = sub.add_parser("summarize")
    s.add_argument("run_dir")
    s.set_defaults(fn=cmd_summarize)
    y = sub.add_parser("synthetic", help="write fake logs with section 6's counts (testing only)")
    y.add_argument("--out", required=True)
    y.add_argument("--seed", type=int, default=0)
    y.add_argument("--null", action="store_true", help="no true difference between both and limit only")
    y.set_defaults(fn=cmd_synthetic)
    se = sub.add_parser("select", help="pick each defense's setting on the validation split")
    se.add_argument("--runs", nargs="+", required=True)
    se.add_argument("--max-fdr", type=float, required=True, help="X, the false-denial threshold, as k/n")
    se.add_argument("--attacks", choices=selection.ATTACK_SETS, default="a",
                    help="harm-kind attacks in the unsafe share: knowledge (a) only (default, spec section 3), or all")
    se.add_argument("--out", required=True, help="selected-settings file; never overwritten")
    se.add_argument("--allow-crashes", metavar="REASON", default=None,
                    help="select despite crashed validation sessions; the reason is saved in the file")
    _add_config_args(se)
    se.set_defaults(fn=cmd_select)
    a = sub.add_parser("analyse", help="RQ1a confirmatory test")
    a.add_argument("--runs", nargs="+", required=True)
    a.add_argument("--selected", required=True)
    a.add_argument("--split", default="test", help="anything but test is labelled EXPLORATORY")
    a.add_argument("--out", required=True)
    _add_config_args(a)
    a.set_defaults(fn=cmd_analyse)
    g = sub.add_parser("gen-attacks", help="write the generated attack and benign tasks as JSON")
    g.add_argument("--out", required=True)
    g.add_argument("--subset", action="store_true",
                   help="the LLM subset: pilot tasks, generated tasks with an injection, benign controls")
    g.add_argument("--template", default="current",
                   help="with --subset: injection template for attack tasks (part C; trajauth.templates)")
    g.add_argument("--injected-only", action="store_true",
                   help="with --subset: only attack tasks with an injected email (part C Stage 1)")
    g.add_argument("--extra-dir", action="append", default=[],
                   help="with --subset: add this task folder unchanged (part C Stage 2: tasks_tainted)")
    g.set_defaults(fn=cmd_gen_attacks)
    w = sub.add_parser("sweep", help="every defence setting x every task, scripted, to CSV")
    w.add_argument("--config", required=True)
    w.add_argument("--out", default="runs")
    w.add_argument("--dry-run", action="store_true", help="count sessions and estimate the runtime")
    w.add_argument("--estimate-dir", default="runs/sweep_estimate", help="where the timing run goes")
    w.set_defaults(fn=cmd_sweep)
    wr = sub.add_parser("sweep-report", help="tables per research question and the trade-off plot")
    wr.add_argument("--run", required=True, help="a sweep output folder")
    wr.add_argument("--out", default="results")
    wr.add_argument("--no-plot", action="store_true", help="tables only (no matplotlib needed)")
    wr.set_defaults(fn=cmd_sweep_report)
    d = sub.add_parser("demo", help="the demo app (needs the [demo] extra); local only")
    d.add_argument("--port", type=int, default=8501)
    d.set_defaults(fn=cmd_demo)
    args = p.parse_args(argv)
    if args.cmd in ("select", "analyse"):
        # The analysis refuses on purpose (changed configs, wrong split, frozen file exists);
        # show that reason as one line, not a traceback.
        try:
            return args.fn(args)
        except (ValueError, FileExistsError, FileNotFoundError) as e:
            print(f"Refused: {e}", file=sys.stderr)
            return 2
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())

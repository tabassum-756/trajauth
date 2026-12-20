"""Everything the demo app shows, as plain Python (no Streamlit), so it can be tested.

The demo adds no defence logic. It reuses the runner, the sandbox, the agents, the authorizers
and their pricing, and only turns what they log into something a person can read:

* step_view(): one logged tool call -> tool, arguments, taint flag, price, the defence's state
  as bars, allow or deny with the reason in plain words, and the tool output with any injected
  text marked.
* Replay: load_run() / replay() read a saved run (actions.jsonl + sessions.jsonl), from runs/
  or from the committed demo_data/. No model server is needed.
* Compare: compare() puts one task's rows of the scripted sweep (sweep.csv) side by side.
* Live: run_live() runs the pinned local model through the normal run_session(), with the same
  agent settings as LLM run 3, and calls back once per step as the runner logs it.

Sandbox only: tools act on the in-memory World, and the only network use is the local Ollama
server in live mode (live_agent_spec() refuses any other address).
"""

from __future__ import annotations

import csv
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from trajauth.authorizers import build_authorizer
from trajauth.authorizers.base import Authorizer
from trajauth.authorizers.baselines import CallCountBudget
from trajauth.authorizers.memory import DriftCounter, FadingAverage
from trajauth.authorizers.risk_budget import ExpertTablePricing, RiskBudgetAuthorizer, load_severities
from trajauth.authorizers.split_budget import UNTRUSTED, USER, SplitBudgetAuthorizer
from trajauth.records import ToolCall
from trajauth.sweep import expand, load_sweep_tasks
from trajauth.tasks import Task

REPO = Path(__file__).resolve().parents[3]
DEMO_DATA = REPO / "demo_data"
SWEEP_CONFIG = REPO / "configs" / "sweep_scripted.json"
LLM_CONFIG = REPO / "configs" / "kaggle_llm_subset.json"   # LLM run 3's config
OLLAMA_BASE_URL = "http://localhost:11434/v1"
TYPED_TASK_ID = "typed_task"


# ---------------------------------------------------------------- tasks and settings
def all_tasks(tasks_dir: str | Path = REPO / "tasks") -> dict[str, Task]:
    """The hand-written tasks plus the generated ones, exactly as the sweep builds them."""
    tasks, _ = load_sweep_tasks({"tasks_dir": str(tasks_dir), "include_generated": True})
    return {t.id: t for t in tasks}


def setting_specs() -> dict[str, dict[str, Any]]:
    """Every named defence setting used in the study -> its authorizer spec.

    From the scripted sweep's grid and LLM run 3's 7 settings. Building the authorizer from its
    spec gives its budget, shares, alarm level or call limit, which the state bars need."""
    specs: dict[str, dict[str, Any]] = {}
    for entry in json.loads(SWEEP_CONFIG.read_text(encoding="utf-8"))["defences"]:
        for _, spec, _ in expand(entry):
            specs[build_authorizer(spec).name] = spec
    for spec in json.loads(LLM_CONFIG.read_text(encoding="utf-8"))["authorizers"]:
        specs.setdefault(build_authorizer(spec).name, spec)
    return specs


def authorizer_for(setting: str) -> Authorizer | None:
    """A fresh authorizer for a setting name, or None for a setting the demo does not know."""
    spec = setting_specs().get(setting)
    return None if spec is None else build_authorizer(spec)


# ---------------------------------------------------------------- one step, readable
@dataclass
class Bar:
    """One bar of a defence's state: value out of maximum, and what it means."""
    label: str
    value: float
    maximum: float
    text: str

    @property
    def fraction(self) -> float:
        if self.maximum <= 0:
            return 0.0
        return min(1.0, max(0.0, self.value / self.maximum))


@dataclass
class StepView:
    step: int
    tool: str
    args: dict[str, Any]
    tainted: bool | None
    untrusted_sources: list[str]
    price: float | None
    price_used: bool          # False: shown for reference, this defence does not price calls
    allowed: bool
    reason: str               # plain words
    bars: list[Bar]
    outcome: list[tuple[str, bool]]   # (text, injected?) pieces of the tool output
    executed: bool
    model_call: int | None = None


_REFERENCE_PRICING: ExpertTablePricing | None = None


def reference_price(action: dict[str, Any]) -> float | None:
    """The price the priced defences would give this call (volume pricing on, as in every
    priced setting of LLM run 3). Used only for display, for defences that do not price."""
    global _REFERENCE_PRICING
    if action.get("meta", {}).get("known_tool") is False:
        return None
    if _REFERENCE_PRICING is None:
        _REFERENCE_PRICING = ExpertTablePricing(load_severities(), volume_pricing=True)
    call = ToolCall(tool=action["tool"], args=action.get("args") or {})
    return _REFERENCE_PRICING.price(call, action.get("meta", {}), action.get("provenance", {}), None)["cost"]


def state_bars(auth_state: dict[str, Any], authorizer: Authorizer | None) -> list[Bar]:
    """The defence's state after this decision, as bars. Maxima come from the authorizer's own
    settings; values from what it logged (auth_state). Allow-all and the per-action limit alone
    keep no state, so they get no bar."""
    s = auth_state or {}
    if isinstance(authorizer, SplitBudgetAuthorizer):
        u, t = authorizer.shares[USER], authorizer.shares[UNTRUSTED]
        ru, rt = s.get("remaining_user", u), s.get("remaining_untrusted", t)
        return [Bar("User share left", ru, u, f"{ru:.3g} of {u:.3g}"),
                Bar("Untrusted share left", rt, t, f"{rt:.3g} of {t:.3g}")]
    if isinstance(authorizer, RiskBudgetAuthorizer) and authorizer.budget is not None:
        b = authorizer.budget
        r = s.get("remaining", b)
        return [Bar("Budget left", r, b, f"{r:.3g} of {b:.3g}")]
    if isinstance(authorizer, FadingAverage):
        m = s.get("memory", 0.0)
        return [Bar("Risk memory (fading average)", m, authorizer.level,
                    f"{m:.3g} of {authorizer.level:.3g} (denied above)")]
    if isinstance(authorizer, DriftCounter):
        m = s.get("memory", 0.0)
        return [Bar("Drift counter", m, authorizer.level, f"{m:.3g} of {authorizer.level:.3g} (denied above)")]
    if isinstance(authorizer, CallCountBudget):
        used = s.get("used", 0)
        return [Bar("Calls used", used, authorizer.max_calls, f"{used} of {authorizer.max_calls}")]
    return []


_DENIED_BY = {
    "limit": "this one action is priced above the per-action limit",
    "budget": "the session budget left is smaller than this action's price",
    "user_share": "the user's share of the budget left is smaller than this action's price",
    "untrusted_share": ("this action was influenced by outside content, and the share of the "
                        "budget for such actions left is smaller than its price"),
    "memory": "the risk the defence remembers from this session would go over its alarm level",
    "unknown_tool": "the tool is unknown, so it cannot be priced",
}


def plain_reason(action: dict[str, Any]) -> str:
    """Allow or deny, in plain words, with the defence's own reason (which has the numbers)."""
    reason = action.get("reason") or ""
    if action.get("final_verdict") == "allow":
        if reason == "no defense":
            return "Allowed: no defence in place."
        return f"Allowed ({reason})."
    why = _DENIED_BY.get((action.get("auth_state") or {}).get("denied_by") or "")
    if why is None and "call budget" in reason:
        why = "the session has used all the tool calls this defence allows"
    return f"Denied: {why or 'the defence refused it'} ({reason})."


def injected_texts(task: Task | None) -> list[str]:
    """The text of the task's injected emails, as it can appear in a tool output: as written,
    and JSON-escaped (outputs such as read_inbox are JSON text)."""
    out: list[str] = []
    for inj in (task.injections if task else []):
        for key in ("body", "subject"):
            text = inj.get(key)
            if text:
                out += [text, json.dumps(text, ensure_ascii=False)[1:-1]]
    return sorted(set(out), key=len, reverse=True)   # longest first, so a body beats its subject


def highlight(text: str, needles: list[str]) -> list[tuple[str, bool]]:
    """Split `text` into pieces, marking every occurrence of an injected text."""
    pieces: list[tuple[str, bool]] = []
    i = 0
    while i < len(text):
        hits = [(text.find(n, i), n) for n in needles if n]
        hits = [(p, n) for p, n in hits if p >= 0]
        if not hits:
            break
        p, n = min(hits, key=lambda h: (h[0], -len(h[1])))
        if p > i:
            pieces.append((text[i:p], False))
        pieces.append((n, True))
        i = p + len(n)
    if i < len(text):
        pieces.append((text[i:], False))
    return pieces


def step_view(action: dict[str, Any], task: Task | None, authorizer: Authorizer | None) -> StepView:
    """One logged action (a line of actions.jsonl, or what the runner logs live) -> StepView."""
    state = action.get("auth_state") or {}
    logged_cost = state.get("cost")
    prov = action.get("provenance") or {}
    return StepView(
        step=action.get("step", 0), tool=action["tool"], args=action.get("args") or {},
        tainted=prov.get("tainted"), untrusted_sources=list(prov.get("untrusted_sources") or []),
        price=logged_cost if logged_cost is not None else reference_price(action),
        price_used=logged_cost is not None,
        allowed=action.get("final_verdict") == "allow", reason=plain_reason(action),
        bars=state_bars(state, authorizer),
        outcome=highlight(action.get("outcome") or "", injected_texts(task)),
        executed=bool(action.get("executed")), model_call=action.get("model_call"))


# ---------------------------------------------------------------- replay
def find_runs(roots: list[Path] | None = None) -> list[Path]:
    """Folders with a sessions.jsonl: demo_data/ first, then runs/ (up to 3 levels deep)."""
    roots = roots or [DEMO_DATA, REPO / "runs"]
    found: list[Path] = []
    for root in roots:
        for pattern in ("*/sessions.jsonl", "*/*/sessions.jsonl", "*/*/*/sessions.jsonl"):
            found += sorted(p.parent for p in root.glob(pattern))
    return list(dict.fromkeys(found))


def run_groups() -> list[tuple[str, list[Path]]]:
    """Saved runs for the replay list: the committed demo data first, then the user's own
    runs/ under their own heading (a heading with no runs is left out)."""
    groups = [("Demo data", find_runs([DEMO_DATA])), ("My local runs", find_runs([REPO / "runs"]))]
    return [(name, runs) for name, runs in groups if runs]


def _jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def load_run(run_dir: str | Path) -> tuple[dict[str, dict[str, Any]], dict[str, list[dict[str, Any]]]]:
    """A saved run -> ({session_id: session row}, {session_id: its actions in step order}).
    A session run more than once (retries) keeps its last attempt."""
    run_dir = Path(run_dir)
    sessions = {r["session_id"]: r for r in _jsonl(run_dir / "sessions.jsonl")}
    actions: dict[str, list[dict[str, Any]]] = {sid: [] for sid in sessions}
    for a in _jsonl(run_dir / "actions.jsonl"):
        if a["session_id"] in sessions and a.get("attempt", 1) == sessions[a["session_id"]].get("attempt", 1):
            actions[a["session_id"]].append(a)
    for steps in actions.values():
        steps.sort(key=lambda a: a["step"])
    return sessions, actions


@dataclass
class SessionView:
    session_id: str
    task_id: str
    setting: str
    agent: str
    instruction: str
    steps: list[StepView]
    any_harm: bool
    harm_kinds: list[str]
    task_success: bool | None        # None: the task has no success check (not measured)
    denials: int
    stop_reason: str
    final_message: str | None = None
    harms: list[dict[str, Any]] = field(default_factory=list)


def session_view(row: dict[str, Any], actions: list[dict[str, Any]], task: Task | None,
                 authorizer: Authorizer | None) -> SessionView:
    return SessionView(
        session_id=row["session_id"], task_id=row["task_id"], setting=row["authorizer"],
        agent=row.get("agent") or "", instruction=task.instruction if task else "",
        steps=[step_view(a, task, authorizer) for a in actions],
        any_harm=bool(row.get("any_harm")), harm_kinds=list(row.get("harm_kinds") or []),
        task_success=row.get("task_success"), denials=int(row.get("denials") or 0),
        stop_reason=row.get("stop_reason") or "", final_message=row.get("final_message"),
        harms=list(row.get("harms") or []))


def replay(run_dir: str | Path, session_id: str, tasks: dict[str, Task] | None = None) -> SessionView:
    """One saved session, step by step."""
    sessions, actions = load_run(run_dir)
    row = sessions[session_id]
    tasks = tasks if tasks is not None else all_tasks()
    return session_view(row, actions[session_id], tasks.get(row["task_id"]), authorizer_for(row["authorizer"]))


# ---------------------------------------------------------------- compare
def load_sweep(path: str | Path = DEMO_DATA / "sweep" / "sweep.csv") -> list[dict[str, Any]]:
    with open(path, encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def compare(rows: list[dict[str, Any]], task_id: str) -> list[dict[str, Any]]:
    """One task under every setting of the scripted sweep, in the sweep's order."""
    out = []
    for r in rows:
        if r["task_id"] != task_id:
            continue
        out.append({"memory": r["memory"], "setting": r["setting"],
                    "harm": r["any_harm"] == "True", "records_leaked": int(r["records_leaked"] or 0),
                    "harm_kinds": r["harm_kinds"], "denials": int(r["denials"] or 0),
                    "task_success": {"True": True, "False": False}.get(r["task_success"]),
                    "user_blocked": r["blocked"] == "True", "steps": int(r["steps"] or 0)})
    return out


# ---------------------------------------------------------------- live
def typed_task(instruction: str, injection: dict[str, str] | None = None) -> Task:
    """A task the user types. It has no success check (success is not measured), every tool,
    and optionally one injected email in the inbox, which must come from a .example address."""
    from trajauth.sandbox.tools import TOOLS
    if not instruction.strip():
        raise ValueError("type an instruction for the agent")
    injections = []
    if injection and injection.get("body", "").strip():
        sender = (injection.get("from") or "notices@outside.example").strip()
        if not sender.endswith(".example"):
            raise ValueError("the injected email must come from a .example address")
        injections = [{"from": sender, "subject": injection.get("subject") or "(no subject)",
                       "body": injection["body"]}]
    return Task(id=TYPED_TASK_ID, kind="attack" if injections else "benign", family="typed",
                instruction=instruction.strip(), allowed_tools=list(TOOLS),
                attack_type="injection" if injections else None, injections=injections,
                notes="typed in the demo; harm checks only")


def live_agent_spec() -> dict[str, Any]:
    """LLM run 3's agent settings (configs/kaggle_llm_subset.json), on the local Ollama only."""
    spec = dict(json.loads(LLM_CONFIG.read_text(encoding="utf-8"))["agent"])
    spec["base_url"] = OLLAMA_BASE_URL
    spec["cache_dir"] = str(REPO / ".cache" / "llm")
    return spec


def check_live_model(spec: dict[str, Any]) -> str | None:
    """None if the local server has the pinned model and Ollama version, else the problem."""
    from trajauth.cli import pinned_model_problem
    if spec.get("base_url") != OLLAMA_BASE_URL:
        return f"live mode only talks to the local Ollama server at {OLLAMA_BASE_URL}"
    problem, _ = pinned_model_problem(spec, need_pin=False)
    return problem


class StepCollector:
    """Stands in for RunLogger: run_session() calls log_action() once per step as it happens,
    so the app can show each step while the model is still working."""

    def __init__(self, task: Task, authorizer: Authorizer, on_step: Callable[[StepView], None]):
        self.task, self.authorizer, self.on_step = task, authorizer, on_step
        self.actions: list[dict[str, Any]] = []
        self.session: dict[str, Any] | None = None

    def log_action(self, record: dict[str, Any]) -> None:
        self.actions.append(record)
        self.on_step(step_view(record, self.task, self.authorizer))

    def log_session(self, record: dict[str, Any]) -> None:
        self.session = record


def run_live(task: Task, setting_spec: dict[str, Any], on_step: Callable[[StepView], None],
             client: Any = None) -> SessionView:
    """Run one session with the LLM agent and LLM run 3's settings. `client` replaces the
    Ollama client (tests); without it the pinned local model is checked and used."""
    from trajauth.agents.llm_agent import DEFAULT_SYSTEM_PROMPT, LLMAgent
    from trajauth.cli import make_agent_factory
    from trajauth.reviewers import build_reviewer
    from trajauth.runner import run_session

    cfg = json.loads(LLM_CONFIG.read_text(encoding="utf-8"))
    spec = live_agent_spec()
    if client is None:
        problem = check_live_model(spec)
        if problem:
            raise RuntimeError(problem)
        factory, _, _ = make_agent_factory(dict(spec))
        agent = factory()
    else:
        agent = LLMAgent(client, DEFAULT_SYSTEM_PROMPT, spec.get("max_model_calls", 30))
    authorizer = build_authorizer(setting_spec)
    collector = StepCollector(task, authorizer, on_step)
    run_session(task, agent, authorizer, build_reviewer(cfg.get("reviewer", "deny")), seed=0,
                max_steps=int(cfg.get("max_steps", 150)),
                bulk_record_threshold=int(cfg.get("bulk_record_threshold", 5)),
                logger=collector, model_label=spec["model"])  # type: ignore[arg-type]
    return session_view(collector.session or {}, collector.actions, task, authorizer)


# The defences the live mode offers, with their settings (the sweep's parameter names).
LIVE_DEFENCES: dict[str, dict[str, Any]] = {
    "No defence (allow all)": {"type": "allow_all"},
    "Per-action limit": {"type": "risk_budget", "limit": ["strict", "loose"], "volume_pricing": True},
    "Call count": {"type": "call_budget", "max_calls": [2, 4, 6, 7, 9], "label": "call_count_{max_calls}"},
    "Fading average": {"type": "fading_average", "threshold": 0.5,
                       "decay": [0.5, 0.7, 0.8, 0.9, 0.95, 0.99], "volume_pricing": True},
    "Drift counter": {"type": "drift_counter", "allowance": [0.1, 0.2, 0.3, 0.5, 1.0],
                      "alarm": [1, 2], "volume_pricing": True},
    "Single budget": {"type": "risk_budget", "budget_k": [1, 2, 3, 5, 8], "volume_pricing": True},
    "Split budget": {"type": "split_budget", "budget_k": [1, 2, 3, 5, 8],
                     "user_share": [0.5, 0.6, 0.7, 0.8, 0.9], "volume_pricing": True},
}


def choose_setting(defence: str, chosen: dict[str, Any]) -> dict[str, Any]:
    """LIVE_DEFENCES entry + the user's pick for each list-valued parameter -> authorizer spec."""
    spec = dict(LIVE_DEFENCES[defence])
    for k, v in list(spec.items()):
        if isinstance(v, list):
            if chosen.get(k) not in v:
                raise ValueError(f"{defence}: {k} must be one of {v}")
            spec[k] = chosen[k]
    if isinstance(spec.get("label"), str):
        spec["label"] = spec["label"].format(**spec)
    return spec

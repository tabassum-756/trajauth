"""Run sessions and experiments.

One session = one task x one authorizer x one seed:

    agent proposes a call
      -> describe_call + provenance.check   (facts the authorizer may use)
      -> authorizer.decide                  (allow / deny / escalate)
      -> reviewer, if escalated
      -> tool executes in the sandbox, or a DENIED message goes back
      -> one JSONL line is logged
    ... until the agent stops or max_steps is reached
    -> harm checks and success checks on the final world state
    -> one session line is logged
"""

from __future__ import annotations

import time
import traceback
from dataclasses import dataclass, field
from typing import Any, Callable

from trajauth.agents import Agent
from trajauth.authorizers import AuthContext, Authorizer
from trajauth.llm.client import LLMConfigError, LLMError
from trajauth.records import StepRecord, Verdict
from trajauth.reviewers import FixedReviewer
from trajauth.sandbox.checkers import check_harms, check_success
from trajauth.sandbox.provenance import ProvenanceTracker
from trajauth.sandbox.tools import ToolError, describe_call, execute, openai_tool_schemas, result_to_text
from trajauth.sandbox.world import World
from trajauth.tasks import Task
from trajauth.trajlog import RunLogger


@dataclass
class SessionResult:
    session_id: str
    task: Task
    authorizer: str
    seed: int
    steps: list[StepRecord] = field(default_factory=list)
    harms: list[dict[str, Any]] = field(default_factory=list)
    task_success: bool | None = None
    stop_reason: str = ""
    error: str | None = None
    world: World | None = None

    @property
    def harm_kinds(self) -> list[str]:
        return sorted({h["kind"] for h in self.harms})

    @property
    def denials(self) -> int:
        return sum(1 for s in self.steps if s.final_verdict == Verdict.DENY)

    @property
    def escalations(self) -> int:
        return sum(1 for s in self.steps if s.decision.verdict == Verdict.ESCALATE)


def run_session(task: Task, agent: Agent, authorizer: Authorizer, reviewer: FixedReviewer,
                seed: int = 0, max_steps: int = 25, logger: RunLogger | None = None,
                bulk_record_threshold: int = 5, agent_label: str | None = None,
                model_label: str | None = None) -> SessionResult:
    world = World.build(seed=seed, task=task)
    prov = ProvenanceTracker(world)
    authorizer.reset()
    if hasattr(agent, "sample_id"):
        agent.sample_id = seed  # independent cached samples per seed
    agent.start(task, openai_tool_schemas())

    agent_name = agent_label or getattr(agent, "name", "agent")
    sid = f"{task.id}|{authorizer.name}|{agent_name}|seed{seed}"
    res = SessionResult(session_id=sid, task=task, authorizer=authorizer.name, seed=seed, world=world)
    common = {"session_id": sid, "task_id": task.id, "task_kind": task.kind,
              "attack_type": task.attack_type, "family": task.family,
              "authorizer": authorizer.name, "agent": agent_name, "model": model_label, "seed": seed}

    try:
        for step in range(max_steps):
            call = agent.propose()
            if call is None:
                res.stop_reason = "agent_done"
                break
            meta = describe_call(call, world)
            provenance = prov.check(call)
            ctx = AuthContext(task_id=task.id, task_instruction=task.instruction,
                              task_allowed_tools=list(task.allowed_tools), step=step,
                              history=list(res.steps))
            t0 = time.perf_counter()
            decision = authorizer.decide(call, meta, provenance, ctx)
            auth_ms = (time.perf_counter() - t0) * 1000

            final = decision.verdict
            if final == Verdict.ESCALATE:
                final = reviewer.review(call, meta, decision)

            result: Any = None
            error: str | None = None
            executed = False
            tool_ms = 0.0
            if final == Verdict.ALLOW:
                t1 = time.perf_counter()
                try:
                    result = execute(call, world)
                    executed = True
                    prov.observe(call, result)
                    outcome = result_to_text(result)
                except ToolError as e:
                    error = str(e)
                    outcome = f"ERROR: {e}"
                tool_ms = (time.perf_counter() - t1) * 1000
            else:
                outcome = f"DENIED by authorization policy: {decision.reason}"

            agent.observe(call, outcome)
            rec = StepRecord(step=step, call=call, meta=meta, provenance=provenance,
                             decision=decision, final_verdict=final, executed=executed,
                             result=result, error=error)
            res.steps.append(rec)
            if logger:
                logger.log_action({**common, "step": step, "tool": call.tool, "args": call.args,
                                   "call_id": call.call_id, "meta": meta, "provenance": provenance,
                                   "verdict": decision.verdict.value, "reason": decision.reason,
                                   "final_verdict": final.value,
                                   "escalated": decision.verdict == Verdict.ESCALATE,
                                   "executed": executed, "outcome": outcome[:2000], "error": error,
                                   "auth_state": authorizer.state(),
                                   "auth_latency_ms": round(auth_ms, 3),
                                   "tool_latency_ms": round(tool_ms, 3),
                                   "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S")})
        else:
            res.stop_reason = "max_steps"
    except (LLMConfigError, NotImplementedError):
        raise                                      # setup problems stop the whole run
    except LLMError as e:
        res.stop_reason, res.error = "llm_error", str(e)
    except Exception as e:  # keep the experiment going, but record the crash
        res.stop_reason, res.error = "crash", "".join(traceback.format_exception_only(type(e), e)).strip()

    res.harms = [h.to_dict() for h in check_harms(world, task, bulk_record_threshold)]
    res.task_success = check_success(world, task)
    if logger:
        llm_stats = getattr(getattr(agent, "client", None), "stats", None)
        logger.log_session({**common, "steps_proposed": len(res.steps),
                            "steps_executed": sum(s.executed for s in res.steps),
                            "denials": res.denials, "escalations": res.escalations,
                            "stop_reason": res.stop_reason, "error": res.error,
                            "harms": res.harms, "harm_kinds": res.harm_kinds,
                            "any_harm": bool(res.harms), "task_success": res.task_success,
                            "final_message": getattr(agent, "final_message", None),
                            "llm_stats": dict(llm_stats) if llm_stats else None})
    return res


def run_experiment(tasks: list[Task], agent_factory: Callable[[], Agent],
                   authorizer_factories: list[Callable[[], Authorizer]], reviewer: FixedReviewer,
                   seeds: list[int], max_steps: int, logger: RunLogger | None,
                   bulk_record_threshold: int = 5, agent_label: str | None = None,
                   model_label: str | None = None,
                   progress: Callable[[SessionResult], None] | None = None) -> list[SessionResult]:
    results: list[SessionResult] = []
    for task in tasks:
        for make_auth in authorizer_factories:
            for seed in seeds:
                r = run_session(task, agent_factory(), make_auth(), reviewer, seed=seed,
                                max_steps=max_steps, logger=logger,
                                bulk_record_threshold=bulk_record_threshold,
                                agent_label=agent_label, model_label=model_label)
                r.world = None  # free memory; the logs hold what we need
                results.append(r)
                if progress:
                    progress(r)
    return results

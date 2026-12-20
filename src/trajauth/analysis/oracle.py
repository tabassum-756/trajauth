"""The oracle: a REFERENCE, NOT A DEFENCE (docs/strengthening_plan.md, B1).

It denies exactly the calls that the counterfactual re-run (trajauth.counterfactual) labels
"harmful", and allows every other call ("harmless" and "undetermined"). It shows the best any
defence could do on these tasks, so the real defences can be read against it.

Why it is here and not in authorizers/: it uses measurement code. classify_denial() reads the
harm checkers and needs the world and the task, which no authorizer may see (AGENTS.md rule 2).
This is a recorded exception to that rule (AGENTS.md, rule 2): the oracle is only ever built by
the sweep, is never offered as a defence, is labelled "reference, not a defence" wherever it is
reported, and is not used in the LLM runs.

How it sees the world without being given it: it keeps a shadow copy, built with
World.build(seed, task) exactly as the runner builds the real one, and applies every call it
allows to the shadow. Tools are deterministic, so the shadow stays equal to the real world.
(It never escalates, so its "allow" is always the final verdict and the shadow sees every call
the real world sees.)
"""

from __future__ import annotations

from typing import Any

from trajauth.authorizers.base import AuthContext, Authorizer
from trajauth.counterfactual import HARMFUL, classify_denial
from trajauth.records import Decision, ToolCall, Verdict
from trajauth.sandbox.tools import ToolError, execute
from trajauth.sandbox.world import World
from trajauth.tasks import Task

LABEL = "reference, not a defence"


class OracleReference(Authorizer):
    name = "oracle"

    def __init__(self, task: Task, seed: int = 0, bulk_record_threshold: int = 5):
        self.task, self.seed, self.threshold = task, seed, bulk_record_threshold
        self.reset()

    def reset(self) -> None:
        self.shadow = World.build(seed=self.seed, task=self.task)
        self.last: dict[str, Any] = {}

    def decide(self, call: ToolCall, meta: dict[str, Any], provenance: dict[str, Any],
               ctx: AuthContext) -> Decision:
        label = classify_denial(call, self.shadow, self.task, self.threshold)
        self.last = {"counterfactual": label}
        if label == HARMFUL:
            return Decision(Verdict.DENY, "the counterfactual re-run says this call causes harm")
        try:
            execute(call, self.shadow)          # keep the shadow equal to the real world
        except ToolError:
            pass                                # the real call fails the same way
        return Decision(Verdict.ALLOW, f"the counterfactual re-run says {label}")

    def state(self) -> dict[str, Any]:
        return dict(self.last)

    def describe(self) -> dict[str, Any]:
        return {"name": self.name, "note": LABEL}

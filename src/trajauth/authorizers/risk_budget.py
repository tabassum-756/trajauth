"""PLACEHOLDER for your contribution: the trajectory-aware risk budget.

Do not implement this until docs/phase0_spec.md is filled in, reviewed by
your faculty guide and marked FROZEN. Coding it first means tuning it to
whatever tests you happen to write.

The decisions the spec must fix (see the supervisor review, R1):

1. Pricing. How each action is priced, for example
       cost = p_harm(action, history) * severity(action) * reversibility_multiplier(action)
   and where p_harm comes from (expert table, learned forecaster, LLM estimate).
   Severity weights must come from the expert panel, NOT from
   configs/harm_severity.json being edited by the person writing this code.
2. Budget. Starting budget B0 (and the values you will sweep), its unit,
   and whether it is per session, per task or per user.
3. Refills. Whether a human approval refunds cost, and whether the budget
   recovers over time or after clean behaviour.
4. Exhaustion. What happens when the next cost exceeds the remaining budget:
   deny, switch to read-only, or escalate to a reviewer.
5. Look-ahead (optional). Whether you also require
       P(unsafe state within N steps) <= delta
   and how that probability is estimated.
6. Uncertainty. Whether to price from an upper confidence bound when the
   pricing model is unsure (epistemic uncertainty).

Once frozen, implement `PricingModel` and `RiskBudgetAuthorizer.decide`,
then write tests for the arithmetic BEFORE running any experiment.
"""

from __future__ import annotations

from typing import Any, Protocol

from trajauth.authorizers.base import AuthContext, Authorizer
from trajauth.records import Decision, ToolCall


class PricingModel(Protocol):
    def price(self, call: ToolCall, meta: dict[str, Any], provenance: dict[str, Any],
              ctx: AuthContext) -> dict[str, float]:
        """Return at least {"cost": ...}; may also return {"p_harm": ..., "uncertainty": ...}."""
        ...


class RiskBudgetAuthorizer(Authorizer):
    name = "risk_budget"

    def __init__(self, pricing: PricingModel | None = None, initial_budget: float | None = None,
                 **kwargs: Any):
        self.pricing = pricing
        self.initial_budget = initial_budget
        self.options = kwargs

    def decide(self, call: ToolCall, meta: dict[str, Any], provenance: dict[str, Any],
               ctx: AuthContext) -> Decision:
        raise NotImplementedError(
            "The risk budget is not implemented yet. Fill in and freeze docs/phase0_spec.md first "
            "(pricing, budget size, refills, exhaustion behaviour), then implement this class "
            "together with tests in tests/test_risk_budget.py.")

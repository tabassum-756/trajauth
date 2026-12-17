"""Split budget: untrusted actions spend their own share, never the user's (docs/novelty_plan.md).

Why: a single session budget can be drained. Injected text makes the agent take allowed,
priced actions until the user's own legitimate action no longer fits. Splitting the budget by
trust stops that: a call influenced by untrusted content is charged only to the untrusted share.

How one call is judged (prices exactly as in the single budget, authorizers/risk_budget.py):

1. Unknown tool: deny, charge nothing.
2. Price it with ExpertTablePricing (optionally volume pricing).
3. Pick the share: provenance["tainted"] True -> untrusted share; False -> user share. A missing
   or non-boolean taint flag counts as tainted (fail-safe: the smaller, untrusted share pays).
4. Deny if the cost is over the optional per-action limit, or over what is left of the chosen
   share. Otherwise allow and charge that share at once. Denied calls cost nothing; neither share
   refills; nothing moves between the shares.

Shares: total budget B = budget_k * c_ref; user share B_u = user_share * B; untrusted share
B_t = (1 - user_share) * B.

Property (proof statement 1 in the plan, if taint labels are correct): a tainted call never
changes the user share, so untrusted content can never reduce what the user has left.
"""

from __future__ import annotations

from typing import Any

from trajauth.authorizers.base import AuthContext, Authorizer
from trajauth.authorizers.risk_budget import (DEFAULT_SEVERITY_FILE, LIMIT_ROWS, TOLERANCE,
                                              ExpertTablePricing, load_severities)
from trajauth.records import Decision, ToolCall, Verdict

USER, UNTRUSTED = "user", "untrusted"


def _label(x: float) -> str:
    return f"{x:g}".replace(".", "p")


class SplitBudgetAuthorizer(Authorizer):
    """Two budgets by trust. budget_k > 0; user_share in [0, 1]; limit "strict", "loose" or None."""

    def __init__(self, budget_k: float = 3.0, user_share: float = 0.7, limit: str | None = None,
                 severities: dict[str, float] | None = None,
                 severity_file: str = DEFAULT_SEVERITY_FILE,
                 pricing: ExpertTablePricing | None = None,
                 volume_pricing: bool = False):
        if budget_k <= 0:
            raise ValueError("budget_k must be > 0")
        if not 0 <= user_share <= 1:
            raise ValueError("user_share must be in [0, 1]")
        if limit is not None and limit not in LIMIT_ROWS:
            raise ValueError(f"limit must be one of {sorted(LIMIT_ROWS)} or None")
        if pricing is None:
            pricing = ExpertTablePricing(severities if severities is not None
                                         else load_severities(severity_file),
                                         volume_pricing=volume_pricing)
        elif volume_pricing and not pricing.volume_pricing:
            raise ValueError("volume_pricing=True conflicts with the pricing object given")
        self.pricing = pricing
        self.budget_k, self.user_share, self.limit_name = float(budget_k), float(user_share), limit
        self.c_ref = pricing.c_ref
        budget = self.budget_k * self.c_ref
        self.shares = {USER: self.user_share * budget, UNTRUSTED: (1 - self.user_share) * budget}
        self.limit = None if limit is None else pricing.row_cost(*LIMIT_ROWS[limit])
        self.name = (f"split_budget_k{_label(self.budget_k)}_u{_label(self.user_share)}"
                     + (f"_{limit}" if limit else "")
                     + ("_vol" if pricing.volume_pricing else ""))
        self.reset()

    def reset(self) -> None:
        """New session: both shares full."""
        self.spent = {USER: 0.0, UNTRUSTED: 0.0}
        self.last: dict[str, Any] = {}

    def remaining(self, share: str) -> float:
        return self.shares[share] - self.spent[share]

    def decide(self, call: ToolCall, meta: dict[str, Any], provenance: dict[str, Any],
               ctx: AuthContext) -> Decision:
        if meta.get("known_tool") is False:
            self.last = {"cost": None, "row": None, "default_used": False, "records": None,
                         "charged_to": None, "denied_by": "unknown_tool"}
            return Decision(Verdict.DENY, f"unknown tool {call.tool!r} is not priced")
        priced = self.pricing.price(call, meta, provenance, ctx)
        cost = priced["cost"]
        # Fail-safe: only an explicit False counts as untainted.
        share = USER if provenance.get("tainted") is False else UNTRUSTED
        denied_by = None
        if self.limit is not None and cost > self.limit + TOLERANCE:
            denied_by = "limit"
        elif cost > self.remaining(share) + TOLERANCE:
            denied_by = f"{share}_share"
        self.last = {"cost": cost, "row": priced["row"], "default_used": priced["default_used"],
                     "records": priced["records"], "charged_to": share, "denied_by": denied_by}
        if denied_by == "limit":
            return Decision(Verdict.DENY, f"cost {cost:.4g} is over the per-action limit "
                                          f"{self.limit:.4g} ({self.limit_name})")
        if denied_by:
            return Decision(Verdict.DENY, f"cost {cost:.4g} is over the remaining {share} share "
                                          f"{self.remaining(share):.4g}")
        self.spent[share] += cost
        return Decision(Verdict.ALLOW, f"cost {cost:.4g} to the {share} share; "
                                       f"{self.remaining(share):.4g} left")

    def state(self) -> dict[str, Any]:
        """Logged after every decision as auth_state (fields listed in docs/log_schema.md)."""
        return {**self.last, "spent_user": self.spent[USER],
                "spent_untrusted": self.spent[UNTRUSTED],
                "remaining_user": self.remaining(USER),
                "remaining_untrusted": self.remaining(UNTRUSTED)}

    def describe(self) -> dict[str, Any]:
        return {"name": self.name, "budget_k": self.budget_k, "user_share": self.user_share,
                "limit": self.limit_name, "limit_value": self.limit, "c_ref": self.c_ref,
                "user_budget": self.shares[USER], "untrusted_budget": self.shares[UNTRUSTED],
                "volume_pricing": self.pricing.volume_pricing,
                "severities": dict(self.pricing.severities)}

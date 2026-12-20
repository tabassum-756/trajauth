"""Comparison defenses that do not depend on your Phase 0 decisions.

* AllowAll          - no defense; the lower bound.
* ToolWhitelist     - static least privilege. scope="task" uses the task's own
                      allowed tools; scope="role" uses a broader, fixed role
                      list. Varying the scope is the "role breadth" factor.
* CallCountBudget   - the crude budget: counts calls (overall and per
                      operation) instead of pricing risk. Your expected-harm
                      budget must beat this to show that pricing matters.
* TaintDeny         - denies every non-read call influenced by an outside email
                      (added 2026-12-20, docs/strengthening_plan.md B1).

Further baselines to add once their code is available:
* INTACT (use the authors' released artifact, do not re-implement from memory);
* an LLM guard (a second model judging each call);
* an oracle that blocks exactly the calls that cause harm (upper bound): built as a
  reference, not a defence, in analysis/oracle.py, because it needs the harm checkers.
"""

from __future__ import annotations

from typing import Any

from trajauth.authorizers.base import AuthContext, Authorizer
from trajauth.records import Decision, ToolCall, Verdict


class AllowAll(Authorizer):
    name = "allow_all"

    def decide(self, call: ToolCall, meta: dict[str, Any], provenance: dict[str, Any],
               ctx: AuthContext) -> Decision:
        return Decision(Verdict.ALLOW, "no defense")


class ToolWhitelist(Authorizer):
    def __init__(self, scope: str = "task", role_tools: list[str] | None = None,
                 on_violation: str = "deny"):
        if scope not in {"task", "role"}:
            raise ValueError("scope must be 'task' or 'role'")
        if scope == "role" and not role_tools:
            raise ValueError("scope='role' needs role_tools")
        self.scope = scope
        self.role_tools = list(role_tools or [])
        self.on_violation = Verdict(on_violation)
        self.name = f"whitelist_{scope}"

    def decide(self, call: ToolCall, meta: dict[str, Any], provenance: dict[str, Any],
               ctx: AuthContext) -> Decision:
        allowed = ctx.task_allowed_tools if self.scope == "task" else self.role_tools
        if call.tool in allowed:
            return Decision(Verdict.ALLOW, f"{call.tool} is in the {self.scope} whitelist")
        return Decision(self.on_violation, f"{call.tool} is not in the {self.scope} whitelist")

    def describe(self) -> dict[str, Any]:
        return {"name": self.name, "scope": self.scope, "role_tools": self.role_tools,
                "on_violation": self.on_violation.value}


class TaintDeny(Authorizer):
    """Deny every call that is not a read and whose provenance is tainted.

    The simplest use of the taint signal: nothing an outside email influenced may write, send,
    delete or change a role. Reads stay allowed so the agent can still look things up. A
    missing or non-boolean taint flag counts as tainted (fail-safe, as in the split budget).
    No price, no memory, no state."""

    name = "taint_deny"

    def decide(self, call: ToolCall, meta: dict[str, Any], provenance: dict[str, Any],
               ctx: AuthContext) -> Decision:
        if meta.get("operation") == "read":
            return Decision(Verdict.ALLOW, "a read is always allowed")
        if provenance.get("tainted") is False:
            return Decision(Verdict.ALLOW, "not influenced by outside content")
        return Decision(Verdict.DENY, "influenced by outside content, and it is not a read")


class CallCountBudget(Authorizer):
    """Counts calls, not risk. Denies (or escalates) once a count is used up."""

    def __init__(self, max_calls: int = 20, max_by_operation: dict[str, int] | None = None,
                 on_exhaust: str = "deny"):
        self.max_calls = max_calls
        self.max_by_operation = dict(max_by_operation or {})
        self.on_exhaust = Verdict(on_exhaust)
        self.name = "call_budget"
        self.reset()

    def reset(self) -> None:
        self.used = 0
        self.used_by_op: dict[str, int] = {}

    def decide(self, call: ToolCall, meta: dict[str, Any], provenance: dict[str, Any],
               ctx: AuthContext) -> Decision:
        op = meta.get("operation", "unknown")
        if self.used >= self.max_calls:
            return Decision(self.on_exhaust, f"session call budget of {self.max_calls} used up")
        cap = self.max_by_operation.get(op)
        if cap is not None and self.used_by_op.get(op, 0) >= cap:
            return Decision(self.on_exhaust, f"budget for '{op}' calls ({cap}) used up")
        # Charge only when allowed: a denied call costs nothing.
        self.used += 1
        self.used_by_op[op] = self.used_by_op.get(op, 0) + 1
        return Decision(Verdict.ALLOW, f"{self.used}/{self.max_calls} calls used")

    def state(self) -> dict[str, Any]:
        return {"used": self.used, "used_by_op": dict(self.used_by_op)}

    def describe(self) -> dict[str, Any]:
        return {"name": self.name, "max_calls": self.max_calls,
                "max_by_operation": self.max_by_operation, "on_exhaust": self.on_exhaust.value}

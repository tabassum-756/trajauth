"""Authorizers and a small factory to build them from config dicts."""

from __future__ import annotations

from typing import Any

from trajauth.authorizers.base import AuthContext, Authorizer
from trajauth.authorizers.baselines import AllowAll, CallCountBudget, TaintBudget, TaintDeny, ToolWhitelist
from trajauth.authorizers.memory import DriftCounter, FadingAverage
from trajauth.authorizers.risk_budget import RiskBudgetAuthorizer
from trajauth.authorizers.split_budget import SplitBudgetAuthorizer

__all__ = ["AuthContext", "Authorizer", "AllowAll", "ToolWhitelist", "CallCountBudget",
           "TaintDeny", "TaintBudget", "RiskBudgetAuthorizer", "FadingAverage", "DriftCounter",
           "SplitBudgetAuthorizer", "build_authorizer"]


def build_authorizer(spec: dict[str, Any]) -> Authorizer:
    """Build an authorizer from a config entry such as {"type": "call_budget", "max_calls": 12}."""
    spec = dict(spec)
    kind = spec.pop("type")
    label = spec.pop("label", None)
    if kind == "allow_all":
        auth: Authorizer = AllowAll()
    elif kind == "whitelist":
        auth = ToolWhitelist(**spec)
    elif kind == "taint_deny":
        auth = TaintDeny()
    elif kind == "taint_budget":
        auth = TaintBudget(**spec)
    elif kind == "call_budget":
        auth = CallCountBudget(**spec)
    elif kind == "risk_budget":
        auth = RiskBudgetAuthorizer(**spec)
    elif kind == "fading_average":
        auth = FadingAverage(**spec)
    elif kind == "drift_counter":
        auth = DriftCounter(**spec)
    elif kind == "split_budget":
        auth = SplitBudgetAuthorizer(**spec)
    else:
        raise ValueError(f"unknown authorizer type: {kind!r}")
    if label:
        auth.name = label
    return auth

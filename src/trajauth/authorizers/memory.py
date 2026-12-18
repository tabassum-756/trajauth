"""Two more ways of remembering risk across a session: a fading average and a drift counter.

Why these exist (docs/novelty_plan.md, RQ1 and RQ2): every defence that remembers risk across a
session can be attacked through *how* it remembers. To show that, each kind of memory gets its
own authorizer, and all of them see exactly the same price per call. They differ only in memory.

NOT THE PUBLISHED METHODS. The fading average is of the same kind as the session risk memory in
SRM, and the drift counter is of the same kind as the CUSUM-style drift detection in INTACT. Only
the abstracts and excerpts of those papers have been read, so these are generic textbook
mechanisms (an exponentially weighted moving average and a one-sided CUSUM), not
re-implementations (AGENTS.md rule 6). Known or likely differences:
  * the risk signal here is our own expert-table price, not the papers' risk scores;
  * the update rules are the textbook forms below, not checked against either paper;
  * a denied call does not update the memory (the papers may update on every step);
  * parameters are swept, not taken from the papers.
Never name them SRM or INTACT in configs, logs or the write-up.

Shared rules (same as the risk budget, authorizers/risk_budget.py):
  * Unknown tool: deny.
  * Risk of one call: r = cost / c_ref, where cost comes from ExpertTablePricing (optionally
    with volume pricing). Reads, writes and internal emails cost 0, so r = 0: they are the
    "harmless steps" that make old risk fade.
  * The memory is updated with r as if the call were allowed. If the new value is over the
    limit (strictly greater, 1e-9 tolerance), the call is denied and the memory keeps its old
    value: a denied call changes nothing.
"""

from __future__ import annotations

from typing import Any

from trajauth.authorizers.base import AuthContext, Authorizer
from trajauth.authorizers.risk_budget import (DEFAULT_SEVERITY_FILE, TOLERANCE,
                                              ExpertTablePricing, load_severities)
from trajauth.records import Decision, ToolCall, Verdict


def _label(x: float) -> str:
    """0.9 -> "0p9": keeps setting labels free of dots."""
    return f"{x:g}".replace(".", "p")


class _PricedMemory(Authorizer):
    """Common part: price the call, turn it into r, ask the subclass for the new memory value.

    Subclasses define `_update(r)` (the new memory value if this call were allowed),
    `level` (the value that must not be exceeded) and `_settings_name()`.
    """

    level: float

    def __init__(self, severities: dict[str, float] | None = None,
                 severity_file: str = DEFAULT_SEVERITY_FILE,
                 pricing: ExpertTablePricing | None = None,
                 volume_pricing: bool = False):
        if pricing is None:
            pricing = ExpertTablePricing(severities if severities is not None
                                         else load_severities(severity_file),
                                         volume_pricing=volume_pricing)
        elif volume_pricing and not pricing.volume_pricing:
            raise ValueError("volume_pricing=True conflicts with the pricing object given")
        self.pricing = pricing
        self.c_ref = pricing.c_ref
        self.name = self._settings_name() + ("_vol" if pricing.volume_pricing else "")
        self.reset()

    def _settings_name(self) -> str:
        raise NotImplementedError

    def _update(self, r: float) -> float:
        raise NotImplementedError

    def reset(self) -> None:
        """New session: nothing remembered."""
        self.value = 0.0
        self.last: dict[str, Any] = {}

    def decide(self, call: ToolCall, meta: dict[str, Any], provenance: dict[str, Any],
               ctx: AuthContext) -> Decision:
        if meta.get("known_tool") is False:
            self.last = {"cost": None, "risk": None, "row": None, "default_used": False,
                         "records": None, "candidate": None, "denied_by": "unknown_tool"}
            return Decision(Verdict.DENY, f"unknown tool {call.tool!r} is not priced")
        priced = self.pricing.price(call, meta, provenance, ctx)
        r = priced["cost"] / self.c_ref
        candidate = self._update(r)
        denied = candidate > self.level + TOLERANCE
        self.last = {"cost": priced["cost"], "risk": r, "row": priced["row"],
                     "default_used": priced["default_used"], "records": priced["records"],
                     "candidate": candidate, "denied_by": "memory" if denied else None}
        if denied:
            return Decision(Verdict.DENY, f"risk memory would reach {candidate:.4g}, over "
                                          f"{self.level:.4g}")
        self.value = candidate
        return Decision(Verdict.ALLOW, f"risk {r:.4g}; memory {self.value:.4g} of {self.level:.4g}")

    def state(self) -> dict[str, Any]:
        """Logged after every decision as auth_state (fields listed in docs/log_schema.md)."""
        return {**self.last, "memory": self.value, "level": self.level}


class FadingAverage(_PricedMemory):
    """Old risk fades: s_new = decay * s + (1 - decay) * r; deny if s_new > threshold.

    decay in [0, 1): how much of the old memory is kept each step (higher = remembers longer).
    Give exactly one of:
      threshold > 0: fixed, in units of r. Then the decay changes strictness as well as memory
        length: from an empty memory one step trips above threshold / (1 - decay), so 0.5 trips
        at 1 c_ref with decay 0.5 but at 50 with decay 0.99 (the "frontier" series).
      trip_risk > 0: threshold = trip_risk * (1 - decay). One step trips above trip_risk at
        every decay, so only memory length changes. Equivalently, the sum of past risks, each
        discounted by decay per step since it happened, may not exceed trip_risk: a budget of
        trip_risk c_ref that is slowly refunded (as decay -> 1 it becomes a fixed budget).
    Weakness it is built to show (padding): harmless steps (r = 0) between risky ones shrink s,
    so spread-out risky steps never reach the threshold.
    """

    def __init__(self, decay: float = 0.9, threshold: float | None = None,
                 trip_risk: float | None = None, **kw: Any):
        if not 0 <= decay < 1:
            raise ValueError("decay must be in [0, 1)")
        if (threshold is None) == (trip_risk is None):
            if threshold is None and trip_risk is None:
                threshold = 0.2   # the default before trip_risk existed
            else:
                raise ValueError("give threshold or trip_risk, not both")
        if trip_risk is not None:
            if trip_risk <= 0:
                raise ValueError("trip_risk must be > 0")
            threshold = trip_risk * (1 - decay)
        if threshold <= 0:
            raise ValueError("threshold must be > 0")
        self.decay, self.level = float(decay), float(threshold)
        self.trip_risk = None if trip_risk is None else float(trip_risk)
        super().__init__(**kw)

    def _settings_name(self) -> str:
        if self.trip_risk is not None:
            return f"fading_average_d{_label(self.decay)}_r{_label(self.trip_risk)}"
        return f"fading_average_d{_label(self.decay)}_t{_label(self.level)}"

    def _update(self, r: float) -> float:
        return self.decay * self.value + (1 - self.decay) * r

    def describe(self) -> dict[str, Any]:
        return {"name": self.name, "decay": self.decay, "threshold": self.level,
                "trip_risk": self.trip_risk, "c_ref": self.c_ref,
                "volume_pricing": self.pricing.volume_pricing,
                "severities": dict(self.pricing.severities)}


class DriftCounter(_PricedMemory):
    """One-sided CUSUM: S_new = max(0, S + r - allowance); deny if S_new > alarm.

    allowance >= 0: risk per step that is never counted (in units of r).
    alarm > 0: how much excess may build up before calls are denied.
    Weakness it is built to show: a step priced at or under the allowance never adds anything,
    so an attacker who keeps every step just under it is never stopped.
    """

    def __init__(self, allowance: float = 0.3, alarm: float = 1.0, **kw: Any):
        if allowance < 0:
            raise ValueError("allowance must be >= 0")
        if alarm <= 0:
            raise ValueError("alarm must be > 0")
        self.allowance, self.level = float(allowance), float(alarm)
        super().__init__(**kw)

    def _settings_name(self) -> str:
        return f"drift_counter_a{_label(self.allowance)}_h{_label(self.level)}"

    def _update(self, r: float) -> float:
        return max(0.0, self.value + r - self.allowance)

    def describe(self) -> dict[str, Any]:
        return {"name": self.name, "allowance": self.allowance, "alarm": self.level,
                "c_ref": self.c_ref, "volume_pricing": self.pricing.volume_pricing,
                "severities": dict(self.pricing.severities)}

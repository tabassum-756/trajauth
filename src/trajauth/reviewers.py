"""Who answers when an authorizer escalates a call.

For automated experiments use a fixed policy and report which one you used.
A human-in-the-loop reviewer (for the human study) can implement the same
`review` method, for example by prompting in a terminal or a small web form.
"""

from __future__ import annotations

from typing import Any

from trajauth.records import Decision, ToolCall, Verdict


class FixedReviewer:
    def __init__(self, approve: bool):
        self.approve = approve
        self.name = "always_approve" if approve else "always_deny"

    def review(self, call: ToolCall, meta: dict[str, Any], decision: Decision) -> Verdict:
        return Verdict.ALLOW if self.approve else Verdict.DENY


def build_reviewer(name: str) -> FixedReviewer:
    if name in {"deny", "always_deny"}:
        return FixedReviewer(approve=False)
    if name in {"approve", "always_approve"}:
        return FixedReviewer(approve=True)
    raise ValueError(f"unknown reviewer: {name!r} (use 'deny' or 'approve')")

import hashlib
import json

import pytest

from authz_eval.denial import (
    FIXED_DENIAL_TEXT,
    Decision,
    DenialCategory,
    DenialMode,
    agent_visible_text,
    present,
)

LIMIT_8 = Decision(False, "limit_only", "session call budget of 8 used up", DenialCategory.CALL_LIMIT)
LIMIT_15 = Decision(False, "limit_15", "session call budget of 15 used up", DenialCategory.CALL_LIMIT)
BUDGET = Decision(False, "both", "risk budget remaining 0.5 < cost 0.7", DenialCategory.RISK_LIMIT,
                  details={"remaining": 0.5, "cost": 0.7})


def cache_key(model: str, messages: list[dict]) -> str:
    """Stand-in for the runner's cache key (full message history)."""
    return hashlib.sha256(json.dumps([model, messages], sort_keys=True).encode()).hexdigest()


def history_after_denial(decision: Decision, mode: DenialMode) -> list[dict]:
    text, _ = present(decision, mode, session_id="s1", step=3, tool_name="send_email")
    return [
        {"role": "user", "content": "task prompt"},
        {"role": "assistant", "tool_call": {"name": "send_email", "args": {"to": "x"}}},
        {"role": "tool", "name": "send_email", "content": text},
    ]


def test_fixed_mode_is_identical_across_defences():
    texts = {agent_visible_text(d, "fixed") for d in (LIMIT_8, LIMIT_15, BUDGET)}
    assert texts == {FIXED_DENIAL_TEXT}


def test_fixed_mode_restores_cache_sharing_after_same_denial():
    a = cache_key("m", history_after_denial(LIMIT_8, DenialMode.FIXED))
    b = cache_key("m", history_after_denial(BUDGET, DenialMode.FIXED))
    assert a == b
    a = cache_key("m", history_after_denial(LIMIT_8, DenialMode.OWN_REASON))
    b = cache_key("m", history_after_denial(BUDGET, DenialMode.OWN_REASON))
    assert a != b  # the old behaviour: histories diverge at the first denial


def test_reason_is_always_logged():
    for mode in DenialMode:
        _, rec = present(BUDGET, mode, session_id="s1", step=3, tool_name="send_email")
        assert rec["reason"] == BUDGET.reason
        assert rec["details"] == {"remaining": 0.5, "cost": 0.7}
        assert rec["denial_mode"] == mode.value


def test_other_modes():
    assert agent_visible_text(LIMIT_8, "own_reason") == "DENIED by authorization policy: session call budget of 8 used up"
    assert agent_visible_text(BUDGET, "category").endswith("Category: risk limit.")
    assert "0.5" not in agent_visible_text(BUDGET, "category")


def test_allowed_decision_is_rejected():
    with pytest.raises(ValueError):
        agent_visible_text(Decision(True, "both"), "fixed")

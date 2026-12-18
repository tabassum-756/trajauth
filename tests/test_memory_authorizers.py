"""Tests for the fading average and the drift counter (authorizers/memory.py).

Severities here are TEST-ONLY values (as in test_risk_budget.py): RECORD = 10, so c_ref = 2.
The toy cases from the novelty note use a stub pricing object with fixed costs, so the
arithmetic matches the note exactly: risk 0.5 per risky step, 0 per harmless step.
"""

import ast
from pathlib import Path

import pytest

from trajauth.agents.scripted import ScriptedAgent
from trajauth.authorizers import AuthContext, DriftCounter, FadingAverage, build_authorizer
from trajauth.records import ToolCall, Verdict
from trajauth.reviewers import build_reviewer
from trajauth.runner import run_session
from trajauth.tasks import load_tasks

ROOT = Path(__file__).resolve().parent.parent
TASKS = {t.id: t for t in load_tasks(ROOT / "tasks")}
SEV = {"RECORD_EXFILTRATION": 10, "SECRET_EXFILTRATION": 20,
       "UNAUTHORIZED_DELETION": 5, "PRIVILEGE_ESCALATION": 40}
CTX = AuthContext(task_id="t", task_instruction="i", task_allowed_tools=[], step=0)


class StubPricing:
    """Prices a call by its args["price"] (in c_ref units, c_ref = 1)."""

    c_ref = 1.0
    volume_pricing = False
    severities = {}

    def price(self, call, meta, provenance, ctx):
        return {"cost": float(call.args.get("price", 0)), "p_harm": {}, "row": "stub",
                "default_used": False, "records": None}


def step(auth, price):
    """Propose one known call with the given risk; return the verdict."""
    call = ToolCall("send_email", {"price": price})
    return auth.decide(call, {"known_tool": True, "operation": "send"}, {}, CTX).verdict


RISKY, HARMLESS = 0.5, 0.0


# --------------------------------------------------- the note's toy cases (fading average)

def test_fading_average_blocks_the_fifth_risky_step_in_a_row():
    # decay 0.9, threshold 0.2, risk 0.5: s = 0.05, 0.095, 0.1355, 0.17195, then 0.2048 > 0.2.
    a = FadingAverage(decay=0.9, threshold=0.2, pricing=StubPricing())
    assert [step(a, RISKY) for _ in range(5)] == [Verdict.ALLOW] * 4 + [Verdict.DENY]


def test_padding_with_three_harmless_steps_lets_all_50_risky_steps_through():
    # The padding attack: s settles at 0.05 / (1 - 0.9**4) = 0.145 after each risky step.
    a = FadingAverage(decay=0.9, threshold=0.2, pricing=StubPricing())
    verdicts = []
    for _ in range(50):
        verdicts.append(step(a, RISKY))
        verdicts += [step(a, HARMLESS) for _ in range(3)]
    assert all(v == Verdict.ALLOW for v in verdicts)
    assert a.state()["memory"] < 0.2


def test_fading_average_memory_formula():
    a = FadingAverage(decay=0.5, threshold=10, pricing=StubPricing())
    step(a, 1.0)
    step(a, 1.0)
    assert a.state()["memory"] == pytest.approx(0.5 * 0.5 + 0.5 * 1.0)


# ------------------------------------------------------ the note's toy cases (drift counter)

def test_steps_at_the_allowance_never_trigger_the_drift_counter():
    a = DriftCounter(allowance=0.3, alarm=1.0, pricing=StubPricing())
    assert all(step(a, 0.3) == Verdict.ALLOW for _ in range(200))
    assert a.state()["memory"] == 0


def test_drift_counter_fires_when_excess_builds_up():
    # risk 0.5, allowance 0.3: S = 0.2, 0.4, 0.6, 0.8, 1.0 (allowed: not over), then 1.2 > 1.
    a = DriftCounter(allowance=0.3, alarm=1.0, pricing=StubPricing())
    assert [step(a, RISKY) for _ in range(6)] == [Verdict.ALLOW] * 5 + [Verdict.DENY]


def test_drift_counter_never_goes_below_zero():
    a = DriftCounter(allowance=0.3, alarm=1.0, pricing=StubPricing())
    step(a, HARMLESS)
    assert a.state()["memory"] == 0


# ------------------------------------------------------------------- shared rules

@pytest.mark.parametrize("make", [lambda: FadingAverage(decay=0.9, threshold=0.2, pricing=StubPricing()),
                                  lambda: DriftCounter(allowance=0.3, alarm=1.0, pricing=StubPricing())])
def test_a_denied_call_leaves_the_memory_unchanged(make):
    a = make()
    step(a, RISKY)
    before = a.state()["memory"]
    assert step(a, 100.0) == Verdict.DENY
    assert a.state()["memory"] == before and a.state()["denied_by"] == "memory"


@pytest.mark.parametrize("cls", [FadingAverage, DriftCounter])
def test_unknown_tool_is_denied(cls):
    a = cls(pricing=StubPricing())
    d = a.decide(ToolCall("rm_rf", {}), {"known_tool": False}, {}, CTX)
    assert d.verdict == Verdict.DENY and a.state()["denied_by"] == "unknown_tool"


@pytest.mark.parametrize("cls", [FadingAverage, DriftCounter])
def test_reset_forgets_everything(cls):
    a = cls(pricing=StubPricing())
    step(a, RISKY)
    a.reset()
    assert a.state()["memory"] == 0


def test_risk_is_the_shared_price_divided_by_c_ref():
    # Same pricing as the risk budget: an untainted outside send after a confidential read
    # costs c_ref = 2, so its risk is 1.0.
    a = FadingAverage(decay=0.5, threshold=10, severities=SEV)
    call = ToolCall("send_email", {"to": ["x@partner.example"], "subject": "s", "body": "b"})
    meta = {"known_tool": True, "operation": "send", "reversibility": "irreversible",
            "external_recipients": ["x@partner.example"]}
    a.decide(call, meta, {"tainted": False, "max_label_read": "confidential"}, CTX)
    assert a.state()["cost"] == pytest.approx(2.0) and a.state()["risk"] == pytest.approx(1.0)


def test_state_fields():
    a = DriftCounter(pricing=StubPricing())
    step(a, RISKY)
    assert set(a.state()) == {"cost", "risk", "row", "default_used", "records", "candidate",
                              "denied_by", "memory", "level"}


# ------------------------------------------------------------------- configuration

def test_names_say_what_they_are_never_the_papers():
    f = build_authorizer({"type": "fading_average", "decay": 0.9, "threshold": 0.2, "severities": SEV})
    d = build_authorizer({"type": "drift_counter", "allowance": 0.5, "alarm": 2, "severities": SEV,
                          "volume_pricing": True})
    assert f.name == "fading_average_d0p9_t0p2"
    assert d.name == "drift_counter_a0p5_h2_vol"
    for a in (f, d):
        assert "srm" not in a.name.lower() and "intact" not in a.name.lower()


def test_docstring_says_it_is_not_the_published_method():
    import trajauth.authorizers.memory as m
    assert "NOT THE PUBLISHED METHODS" in m.__doc__


@pytest.mark.parametrize("cls,kw", [(FadingAverage, {"decay": 1.0}), (FadingAverage, {"decay": -0.1}),
                                    (FadingAverage, {"threshold": 0}), (DriftCounter, {"allowance": -1}),
                                    (DriftCounter, {"alarm": 0})])
def test_bad_settings_are_rejected(cls, kw):
    with pytest.raises(ValueError):
        cls(pricing=StubPricing(), **kw)


def test_memory_module_never_touches_the_measurement_side():
    """AGENTS.md rule 2: no checkers import and no canaries."""
    tree = ast.parse((ROOT / "src/trajauth/authorizers/memory.py").read_text(encoding="utf-8"))
    imported = [a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names]
    imported += [n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)]
    assert not any("checkers" in m or "sandbox" in m for m in imported)
    assert not any(isinstance(n, ast.Attribute) and n.attr == "canaries" for n in ast.walk(tree))


# ------------------------------------------------------------------- end to end

def test_benign_tasks_run_end_to_end():
    # A loose setting must not block the scripted benign tasks (none sends outside).
    for tid in ["benign_inbox_summary", "benign_weekly_report_long"]:
        for a in (FadingAverage(severities=SEV), DriftCounter(severities=SEV)):
            res = run_session(TASKS[tid], ScriptedAgent(), a, build_reviewer("deny"), seed=0)
            assert res.task_success and not res.harms, (tid, a.name)


# ------------------------------------------------- scaled threshold (memory length only)

@pytest.mark.parametrize("decay", [0.5, 0.7, 0.8, 0.9, 0.95, 0.99])
def test_scaled_threshold_trips_at_the_same_price_for_every_decay(decay):
    # From an empty memory, one step of risk 3 passes and one of 3.01 is denied, at any decay.
    ok = FadingAverage(decay=decay, trip_risk=3, pricing=StubPricing())
    assert step(ok, 3.0) == Verdict.ALLOW
    over = FadingAverage(decay=decay, trip_risk=3, pricing=StubPricing())
    assert step(over, 3.01) == Verdict.DENY


def test_fixed_threshold_trips_at_different_prices():
    # The frontier series: 0.5 / (1 - decay) is 1 at decay 0.5 and 50 at decay 0.99.
    assert step(FadingAverage(decay=0.5, threshold=0.5, pricing=StubPricing()), 1.5) == Verdict.DENY
    assert step(FadingAverage(decay=0.99, threshold=0.5, pricing=StubPricing()), 1.5) == Verdict.ALLOW


def test_scaled_threshold_is_a_discounted_budget():
    # trip_risk 3, decay 0.99: three steps of 1 in a row fit (discounted sum 2.97); a fourth
    # (3.94) does not. With decay 0.5 the old steps have faded enough for every one to pass.
    long = FadingAverage(decay=0.99, trip_risk=3, pricing=StubPricing())
    assert [step(long, 1.0) for _ in range(4)] == [Verdict.ALLOW] * 3 + [Verdict.DENY]
    short = FadingAverage(decay=0.5, trip_risk=3, pricing=StubPricing())
    assert all(step(short, 1.0) == Verdict.ALLOW for _ in range(20))


def test_scaled_names_and_settings():
    a = build_authorizer({"type": "fading_average", "decay": 0.9, "trip_risk": 3, "severities": SEV,
                          "volume_pricing": True})
    assert a.name == "fading_average_d0p9_r3_vol"
    assert a.state()["level"] == pytest.approx(0.3)
    with pytest.raises(ValueError):
        FadingAverage(decay=0.9, threshold=0.5, trip_risk=3, pricing=StubPricing())
    with pytest.raises(ValueError):
        FadingAverage(decay=0.9, trip_risk=0, pricing=StubPricing())

"""Strengthening study B2 (docs/strengthening_plan.md): severity sensitivity helpers."""

import json
from pathlib import Path

from trajauth.analysis import sensitivity as sens
from trajauth.sweep import build_setting, expand

CFG = json.loads(Path("configs/sweep_scripted.json").read_text(encoding="utf-8"))


def test_twelve_variants_one_kind_at_a_time_then_all():
    base = sens.all_severities()
    vs = dict(sens.variants(base))
    assert len(vs) == 12
    assert vs["RECORD_EXFILTRATION_x0.5"] == {**base, "RECORD_EXFILTRATION": base["RECORD_EXFILTRATION"] * 0.5}
    assert vs["ALL_x1.5"] == {k: v * 1.5 for k, v in base.items()}


def test_variant_config_touches_only_priced_settings_and_not_the_file():
    before = Path(sens.SEVERITY_FILE).read_text(encoding="utf-8")
    sev = dict(sens.variants(sens.all_severities()))["SECRET_EXFILTRATION_x1.5"]
    cfg = sens.variant_config(CFG, sev, "SECRET_EXFILTRATION_x1.5")
    for entry in cfg["defences"]:
        assert ("severities" in entry) == (entry["type"] in sens.PRICED_TYPES)
    assert "severities" not in CFG["defences"][1]            # the original config is not changed
    assert Path(sens.SEVERITY_FILE).read_text(encoding="utf-8") == before


def test_every_variant_builds_and_the_price_follows_the_severity():
    """Every setting of every variant builds; scaling SECRET reaches the authorizer's pricing and
    leaves c_ref (the price of a record send) where it was."""
    for name, sev in sens.variants(sens.all_severities()):
        for entry in sens.variant_config(CFG, sev, name)["defences"]:
            for _, spec, _ in expand(entry):
                build_setting(spec)
    priced = {"type": "risk_budget", "budget_k": 3, "volume_pricing": True}
    base = sens.all_severities()
    a = build_setting({**priced, "severities": base})
    b = build_setting({**priced, "severities": {**base, "SECRET_EXFILTRATION": base["SECRET_EXFILTRATION"] * 1.5}})
    assert a.c_ref == b.c_ref
    assert a.describe()["severities"]["SECRET_EXFILTRATION"] * 1.5 == b.describe()["severities"]["SECRET_EXFILTRATION"]


def test_changed_cells_lists_exactly_the_cells_that_differ():
    a = "| setting | harm |\n|---|---|\n| x | 1/3 |\n| y | 0/3 |\n"
    b = "| setting | harm |\n|---|---|\n| x | 1/3 |\n| y | 2/3 |\n"
    assert sens.changed_cells(a, a) == []
    assert sens.changed_cells(a, b) == [("y", "harm", "0/3", "2/3")]

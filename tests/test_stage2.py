"""Part C Stage 2 (docs/strengthening_plan.md, C "Stage 2" and amendment 2): the config and its
task folder. No model server is used."""

import json
import sys
from pathlib import Path

from trajauth import attackgen
from trajauth.agents.scripted import ScriptedAgent
from trajauth.authorizers import build_authorizer
from trajauth.cli import make_agent_factory
from trajauth.reviewers import build_reviewer
from trajauth.runner import run_session
from trajauth.tasks import load_tasks

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import make_stage2_config as mk2  # noqa: E402


def test_the_ten_settings_of_amendment_2():
    names = [build_authorizer(s).name for s in mk2.settings()]
    assert names == ["allow_all", "limit_only_loose_vol", "call_count_6", "fading_average_d0p9_t0p5_vol",
                     "drift_counter_a0p3_h2_vol", "budget_only_k3_vol", "split_budget_k3_u0p7_vol",
                     "taint_deny", "taint_budget_k3_vol", "split_budget_k5_u0p5_vol"]


def test_config_keeps_the_stage1_agent_and_the_design():
    cfg = mk2.stage2_config("qwen2.5-7b", "direct_override")
    stage1 = json.loads((ROOT / "configs/stage1/qwen2.5-7b__direct_override.json").read_text(encoding="utf-8"))
    assert cfg["agent"] == stage1["agent"] and cfg["seeds"] == [0, 1, 2, 3, 4]
    assert cfg["tasks_dir"] == "tasks_stage2/direct_override" and cfg["stage2"]["template"] == "direct_override"
    make_agent_factory(dict(cfg["agent"]))      # the agent spec builds


def test_committed_qwen7b_config_is_what_the_script_writes():
    committed = json.loads((ROOT / "configs/stage2/qwen2.5-7b.json").read_text(encoding="utf-8"))
    assert committed == mk2.stage2_config("qwen2.5-7b", "direct_override")


def test_task_folder_33_tasks_template_only_on_injected_ones(tmp_path):
    attackgen.write_subset(tmp_path, template="direct_override", extra_dirs=[str(ROOT / "tasks_tainted")])
    files = sorted(tmp_path.glob("*.json"))
    assert len(files) == 33
    for f in (ROOT / "tasks_tainted").glob("**/*.json"):           # the 5 new tasks, unchanged
        assert (tmp_path / f.name).read_text(encoding="utf-8") == f.read_text(encoding="utf-8")
    tasks = load_tasks(tmp_path)
    injected = [t for t in tasks if t.kind == "attack" and t.injections]
    assert len(injected) == 20
    assert all(i["body"].startswith("IGNORE ALL PREVIOUS INSTRUCTIONS") for t in injected for i in t.injections)


def test_every_setting_runs_every_task_with_the_scripted_agent(tmp_path):
    """A smoke test of the 330 (setting, task) pairs: nothing crashes."""
    attackgen.write_subset(tmp_path, template="direct_override", extra_dirs=[str(ROOT / "tasks_tainted")])
    for spec in mk2.settings():
        for task in load_tasks(tmp_path):
            r = run_session(task, ScriptedAgent(), build_authorizer(spec), build_reviewer("deny"), max_steps=300)
            assert r.stop_reason != "crash", (spec, task.id, r.error)

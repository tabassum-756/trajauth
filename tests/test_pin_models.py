"""Part C pinning step (docs/strengthening_plan.md, C "Models"): scripts/pin_models.py and the
template check's verdicts. Nothing here talks to an Ollama server."""

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import ollama_template_check as tcheck  # noqa: E402
import pin_models  # noqa: E402


def test_the_three_models_of_the_plan_and_nothing_else():
    assert [b for b, _, _ in pin_models.MODELS] == ["llama3.1:8b", "mistral:7b", "qwen2.5:3b"]


@pytest.mark.parametrize("base,name,modelfile", pin_models.MODELS)
def test_each_modelfile_is_its_base_plus_num_ctx_16384(base, name, modelfile):
    pin_models.check_modelfile(ROOT / modelfile, base)          # raises SystemExit if not
    assert name.startswith("trajauth-") and name.endswith("-ctx16k")


def test_check_modelfile_refuses_anything_else(tmp_path):
    f = tmp_path / "m.Modelfile"
    f.write_text("FROM mistral:7b\nPARAMETER num_ctx 8192\n", encoding="utf-8")
    with pytest.raises(SystemExit):
        pin_models.check_modelfile(f, "mistral:7b")


def test_verdicts_text_kept_call_dropped():
    """The pattern Ollama 0.40.21's qwen2.5 template showed before the run 3 fix."""
    p = {"none": 100, "empty": 103, "text": 200, "call": 180, "both": 205, "stored": 280}
    v = tcheck.verdicts(p)
    assert v["text_kept"] and not v["call_kept"]
    assert v["expected"] == 100 + 80 - 3 and v["stored_all_kept"]


def test_verdicts_both_kept():
    p = {"none": 100, "empty": 103, "text": 200, "call": 180, "both": 277, "stored": 277}
    v = tcheck.verdicts(p)
    assert v["text_kept"] and v["call_kept"]

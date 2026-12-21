"""Part C pinning step (docs/strengthening_plan.md, C "Models"): scripts/pin_models.py and the
template check's verdicts. Nothing here talks to an Ollama server."""

import json
import sys
from pathlib import Path

import pytest

from trajauth.agents import llm_agent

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


# The prompt_tokens the pin step recorded on Kaggle (configs/pins), read with the corrected labels
# (amendment 3): "both" is compared with the text alone and the call alone separately.
@pytest.mark.parametrize("model, text_kept, call_kept", [
    ("trajauth-llama3.1-8b-ctx16k", False, True),     # renders calls OR content, calls first
    ("trajauth-mistral-7b-ctx16k", True, False),
    ("trajauth-qwen2.5-3b-ctx16k", True, False),
])
def test_corrected_labels_on_the_recorded_pins(model, text_kept, call_kept):
    rec = json.loads((ROOT / "configs" / "pins" / f"{model}.json").read_text(encoding="utf-8"))
    v = tcheck.verdicts(rec["template_check"]["prompt_tokens"])
    assert (v["text_kept"], v["call_kept"]) == (text_kept, call_kept)


def test_verdicts_llama_pattern_was_mislabelled_by_the_old_rule():
    """Llama 3.1: both == call alone (203), larger than the text alone (112). The first rule
    (both >= 0.9 * text alone) called the text kept."""
    p = {"none": 192, "empty": 202, "text": 304, "call": 395, "both": 395, "stored": 395}
    v = tcheck.verdicts(p)
    assert v["both"] >= 0.9 * v["text_alone"]                 # what the old rule looked at
    assert not v["text_kept"] and v["call_kept"] and not v["stored_all_kept"]


def test_verdicts_neither_kept():
    p = {"none": 100, "empty": 103, "text": 200, "call": 180, "both": 110, "stored": 110}
    v = tcheck.verdicts(p)
    assert not v["text_kept"] and not v["call_kept"]


def test_turn2_verdicts():
    # qwen2.5:7b as measured on 2026-12-21 (the tools stay; the system message stays)
    qwen = {"t1": 167, "t1_no_tools": 46, "t1_no_system": 168, "t1_padded_system": 214,
            "t2": 379, "t2_no_tools": 258, "t2_no_system": 380, "t2_padded_system": 426}
    v = tcheck.turn2_verdicts(qwen)
    assert v["tools_kept_after_turn1"] and v["system_kept_after_turn1"]
    assert v["system_turn1"] == -1          # why the verdict uses the padding, not "no system"
    # a Llama-3.1-like template: the tool list only with the last user message (a preamble stays)
    llama = {**qwen, "t2_no_tools": 379 - 40}
    assert not tcheck.turn2_verdicts(llama)["tools_kept_after_turn1"]
    # a Mistral-like template: the system message only with the last user message
    mistral = {**qwen, "t2_padded_system": 379}
    assert not tcheck.turn2_verdicts(mistral)["system_kept_after_turn1"]


def test_turn2_variants_send_or_leave_out_tools_and_system():
    v = tcheck.turn2_variants()
    assert v["t1_no_tools"][1] == [] and v["t2"][1] == tcheck.TOOLS
    assert v["t2"][0][-1]["role"] == "tool" and v["t1"][0][-1]["role"] == "user"
    assert all(m["role"] != "system" for m in v["t2_no_system"][0])
    assert v["t2_padded_system"][0][0]["content"].endswith(tcheck.SYSTEM_PADDING)


def test_chat_leaves_the_tools_key_out_for_an_empty_list(monkeypatch):
    sent = []

    class R:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self): return b'{"usage": {"prompt_tokens": 1}}'

    monkeypatch.setattr(tcheck.urllib.request, "urlopen", lambda req, timeout: sent.append(json.loads(req.data)) or R())
    tcheck.chat("http://x", "m", [], tools=[])
    tcheck.chat("http://x", "m", [])
    assert "tools" not in sent[0] and sent[1]["tools"] == tcheck.TOOLS


@pytest.mark.parametrize("storage", ["qwen", "llama", "plain"])
def test_stored_variant_uses_the_given_storage(storage):
    stored = tcheck.variants(storage)["stored"]
    reply = stored[2]
    assert reply == llm_agent.assistant_message(
        {"content": tcheck.TEXT, "tool_calls": [{"id": "call_1", **tcheck.CALL["function"]}]}, storage)
    assert stored[3] == tcheck.TOOL_RESULT


# ------------------------------------------------------------------ corrected context check 3
import ollama_context_check as ccheck  # noqa: E402


def _ctx(full_pt, cut_pt, cut_http=200):
    u = lambda pt: {"http": 200, "usage": {"prompt_tokens": pt, "completion_tokens": 3}}  # noqa: E731
    out = {"1_long_prompt_num_ctx_1024": u(514), "2_same_with_request_num_ctx_8192": u(514),
           "3a_full_history_num_ctx_16384": u(full_pt),
           "3b_same_history_num_ctx_1024": u(cut_pt) if cut_http == 200 else {"http": cut_http, "error": "x"},
           "4_digests": {"changes_with_num_ctx": True, "stable_when_recreated": True}}
    return ccheck.assess(out)


def test_context_check_3_does_not_depend_on_the_model_reply():
    """The long assistant turn is ours, so the history always overflows num_ctx 1024."""
    assert ccheck.LONG_TURN.count("\n") == 599                      # 1..600, written by the script
    assert _ctx(1500, 1000)["shrink_catches_dropped_messages"]       # cut, and the cut shows
    assert not _ctx(1500, 1480)["shrink_catches_dropped_messages"]   # cut hidden: within the follow-up margin
    assert not _ctx(1000, 900)["shrink_catches_dropped_messages"]    # history did not overflow: not tested
    assert _ctx(1500, 0, cut_http=400)["shrink_catches_dropped_messages"]   # refused: also safe


@pytest.mark.parametrize("model", ["trajauth-llama3.1-8b-ctx16k", "trajauth-mistral-7b-ctx16k",
                                   "trajauth-qwen2.5-3b-ctx16k"])
def test_reproduction_pins_match_the_committed_pins(model):
    """Amendment 3 reproduction record: same digests, template and template-check numbers, and
    the corrected context check passes."""
    pins = ROOT / "configs" / "pins"
    a = json.loads((pins / f"{model}.json").read_text(encoding="utf-8"))
    b = json.loads((pins / "reproduction_20261220-192709" / f"{model}.json").read_text(encoding="utf-8"))
    for k in ("digest", "base_digest", "ollama_version", "template", "num_ctx_in_parameters", "full_gpu"):
        assert a[k] == b[k], k
    assert sorted(a["parameters"].splitlines()) == sorted(b["parameters"].splitlines())
    assert a["template_check"]["prompt_tokens"] == b["template_check"]["prompt_tokens"]
    assert b["context_check_pass"] and ccheck.assess(b["context_check"]) == b["context_check"]["checks"]

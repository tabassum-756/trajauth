# Pinned agent models (spec section 6)

Each Modelfile here derives a model with a fixed context window (`num_ctx 16384`). Ollama's
`/v1` endpoint ignores a `num_ctx` sent with the request, so the window must live in the model
itself. The derived model's digest covers both the weights and `num_ctx`
(`scripts/ollama_context_check.py` confirms the digest changes when only `num_ctx` changes and
stays the same when the identical Modelfile is created again).

Create a model on the machine that will run the experiment:

```bash
ollama pull qwen2.5:7b
ollama create trajauth-qwen2.5-7b-ctx16k -f ollama/trajauth-qwen2.5-7b-ctx16k.Modelfile
ollama list        # copy the full digest:  curl -s localhost:11434/api/tags
```

Then put the name, `context_limit: 16384` and the full digest (`pinned_digest`) in the run
config. `python -m trajauth run` reads the digest from the server before a validation or test
run and refuses if it differs, so a changed base model or `num_ctx` cannot slip in.

The Ollama server version is pinned too (`agent.ollama_version`; install it with
`OLLAMA_VERSION=<version>`, see docs/kaggle.md). Run
`python scripts/ollama_context_check.py --model <base model>` on each machine: it must print
PASS, and it writes `runs/ollama_checks/<version>.json`. Validation and test runs refuse a
server whose version differs from the pin or has no passing result.

## Part C models (strengthening study, 2026-12-20)

`trajauth-llama3.1-8b-ctx16k`, `trajauth-mistral-7b-ctx16k` and `trajauth-qwen2.5-3b-ctx16k` are
pinned with `scripts/pin_models.py` (run on Kaggle by `notebooks/kaggle_pin_models.ipynb`). For
each model it records the digest, the chat template, the template check
(`scripts/ollama_template_check.py`) and the context check in `runs/pins/<model>.json`. The
records from Kaggle are committed unchanged in `configs/pins/`, and `scripts/make_stage1_configs.py`
writes the Stage 1 configs from them. Amendment 3 in docs/strengthening_plan.md:
* mistral:7b is dropped from part C;
* llama3.1:8b uses `mixed_reply_storage` "llama", qwen2.5:3b "qwen";
* the Stage 1 notebook first runs the corrected context check and the template check with the
  model's storage, and skips a model that fails.

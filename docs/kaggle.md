# Running the main experiment on a free Kaggle GPU

Kaggle notebooks give a weekly allowance of free GPU time. Running an open model there gives you
a pinned model version (better reproducibility than hosted APIs that change silently) at no cost.
Check Kaggle's current quota and rules before planning a big run.

The commands below were written for Ollama; tool versions change, so check the Ollama and Kaggle
documentation if a step fails.

## Steps

1. Create a Kaggle notebook. In Settings, turn on a GPU accelerator and internet access.
2. Put this repository in `/kaggle/working/trajauth`: clone this repository
   (`git clone https://github.com/tabassum-756/trajauth.git /kaggle/working/trajauth`), or upload
   it as a dataset and copy it from `/kaggle/input/` (input folders are read-only). The repository
   is public, so no token is needed. The Kaggle notebooks in `notebooks/` read an optional
   `GITHUB_TOKEN` secret, which was needed only while the repository was private. Without the
   secret they clone the public repository.
3. Install and start Ollama:

```bash
!curl -fsSL https://ollama.com/install.sh | OLLAMA_VERSION=0.40.21 sh
```

   The version must equal `agent.ollama_version` in the config (the install script reads
   `OLLAMA_VERSION`; it has to reach `sh`, not `curl`). Validation and test runs refuse a
   server of any other version.

   Start two Ollama servers, one per T4 GPU (spec section 6): the agent's on GPU 0 at the
   default port 11434, the judge's on GPU 1 at port 11435. The judge's `base_url` points at the
   second one (`http://localhost:11435/v1`). Both servers share the same model store, so each
   model is pulled once.

```python
import subprocess, time
import os
# One request at a time (the runner is sequential). Ollama reserves context memory for each
# parallel slot, so more slots only cost GPU memory.
def start_ollama(gpu: str, port: int) -> None:
    env = {**os.environ, "OLLAMA_NUM_PARALLEL": "1",
           "CUDA_VISIBLE_DEVICES": gpu,              # this server sees only one GPU
           "OLLAMA_HOST": f"127.0.0.1:{port}"}
    subprocess.Popen(["ollama", "serve"], stdout=open(f"ollama_{port}.log", "w"),
                     stderr=subprocess.STDOUT, env=env)
start_ollama("0", 11434)    # agent
start_ollama("1", 11435)    # judge
time.sleep(5)
```

```bash
!ollama pull qwen2.5:7b
!ollama pull llama3.1:8b
!pip install -e /kaggle/working/trajauth
!curl -s localhost:11434/api/version; curl -s localhost:11435/api/version
!cd /kaggle/working/trajauth && python scripts/ollama_context_check.py --model qwen2.5:7b
!cd /kaggle/working/trajauth && python scripts/ollama_context_check.py --model llama3.1:8b
!cd /kaggle/working/trajauth && python scripts/ollama_context_check.py --model qwen2.5:7b --base-url http://localhost:11435
!cd /kaggle/working/trajauth && ollama create trajauth-qwen2.5-7b-ctx16k -f ollama/trajauth-qwen2.5-7b-ctx16k.Modelfile
!cd /kaggle/working/trajauth && ollama create trajauth-llama3.1-8b-ctx16k -f ollama/trajauth-llama3.1-8b-ctx16k.Modelfile
!curl -s localhost:11434/api/tags; curl -s localhost:11435/api/tags
```

   Both servers must report the pinned version, every context check must print PASS (the
   checks write the same `runs/ollama_checks/<version>.json`, so read each printed result: one
   FAIL stops the setup), and both servers must list the derived models with the pinned
   digests. Once the judge model is chosen, its context check also runs against port 11435.
   Validation and test runs refuse without a passing result for the server's version. The
   digests are filled in locally and committed before Kaggle (`docs/pilot_plan.md`, step 2).
   `run.json` records the GPU type (`accelerator`); validation and test must use the same one.
   Today `run` checks the version and digest of the agent's server only; the same check for
   the judge's server is part of the LLM guard, built after the freeze.

4. Run the experiment:

```bash
!cd /kaggle/working/trajauth && python -m trajauth run --config configs/kaggle_ollama.json
```

5. Download `runs/` and `.cache/llm/` before the session ends. Keep `.cache/llm/` so the run can
   be reproduced exactly later.

## Budgeting GPU time

Measure seconds per agent step in a small pilot first, then:

```
GPU hours = sessions x steps per session x seconds per step / 3600
```

Split large runs across several sessions; the response cache means a restarted run skips
everything already done.

## LLM subset of the risk-memory study (one server)

`notebooks/kaggle_llm_subset.ipynb` runs `configs/kaggle_llm_subset.json` (28 tasks x 7 settings = 196 sessions,
qwen2.5:7b only, one Ollama server on GPU 0) end to end: clone, install Ollama 0.40.21, create the
pinned model from the committed Modelfile, refuse on a different version or digest, build
`tasks_subset/` with `python -m trajauth gen-attacks --subset`, run, and zip `runs/` and
`.cache/llm/` for download. It does not need the judge's second server.

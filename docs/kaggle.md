# Running the main experiment on a free Kaggle GPU

Kaggle notebooks give a weekly allowance of free GPU time. Running an open model there gives you
a pinned model version (better reproducibility than hosted APIs that change silently) at no cost.
Check Kaggle's current quota and rules before planning a big run.

The commands below were written for Ollama; tool versions change, so check the Ollama and Kaggle
documentation if a step fails.

## Steps

1. Create a Kaggle notebook. In Settings, turn on a GPU accelerator and internet access.
2. Put this repository in `/kaggle/working/trajauth`: clone your private GitHub repository with a
   token stored in Kaggle Secrets, or upload it as a dataset and copy it from `/kaggle/input/`
   (input folders are read-only).
3. Install and start Ollama:

```bash
!curl -fsSL https://ollama.com/install.sh | sh
```

```python
import subprocess, time
subprocess.Popen(["ollama", "serve"], stdout=open("ollama.log", "w"), stderr=subprocess.STDOUT)
time.sleep(5)
```

```bash
!ollama pull qwen2.5:7b
!pip install -e /kaggle/working/trajauth
```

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

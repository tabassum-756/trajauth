# 7B pilot plan (Kaggle)

Purpose: check that the harness runs the real agent models end to end, and measure what the
remaining decisions need (num_ctx, cost, the call-count grid, the final model IDs). It is not
an experiment: no defense is compared, and nothing here is reported as a result.

## Before the pilot

1. Changes A, B, C and the Ollama/tripwire changes are committed after the self-review step
   (spec section 6: each change checked against its file list; `pytest`, `check-tasks` and
   the scripted pilot comparison run before each commit); `git status` is clean. No harness changes from here until the pilot is done.
2. Digests, in this order, so nothing is edited on Kaggle:
   1. Locally, with Ollama 0.40.21: `ollama pull` both base models and `ollama create` both
      derived models from the committed Modelfiles (`ollama/README.md`).
   2. Fill in both digests (`pinned_digest`) in `configs/kaggle_ollama.json` (qwen2.5:7b) and
      `configs/kaggle_ollama_llama.json` (llama3.1:8b).
   3. Commit.
   4. On Kaggle (`docs/kaggle.md`), with both Ollama servers running (agent: GPU 0, port 11434;
      judge: GPU 1, port 11435): both must report Ollama 0.40.21, and
      `scripts/ollama_context_check.py` must print PASS for both base models on the agent's
      server and for one on the judge's server, and report, under `4_digests.num_ctx_16384`, the same digests as the configs
      (a model's name does not enter its digest, so the check's 16k test model has the derived
      model's digest). Then create the derived models; `run` refuses if a digest differs. Both
      servers must list the derived models with the pinned digests (`/api/tags` on each port).
3. Both configs: temperature 0, `seeds: [0]`, `context_limit: 16384`.
4. GPU memory: while a model is loaded, `ollama ps` must show `100% GPU` (a model that does
   not fit is silently split onto the CPU: not wrong, but much slower).
5. Judge model next to each agent model (spec section 5: the LLM guard's judge is loaded
   alongside the agent). All runs use 2 x T4 with two Ollama servers (spec section 6). For each
   agent model: send one short request to the agent model on port 11434 and one to the
   candidate judge on port 11435. Placement check: `OLLAMA_HOST=127.0.0.1:11434 ollama ps`
   lists only the agent model and `OLLAMA_HOST=127.0.0.1:11435 ollama ps` only the judge, each
   with `100% GPU`; `nvidia-smi` shows one `ollama` process on GPU 0 and one on GPU 1, each
   holding about its model's memory. Record the GPU
   memory used per GPU. Check at num_ctx 16k, and again at 32k if the num_ctx rule below
   raises it (the frozen num_ctx is the one that counts). (The LLM guard itself is built after
   the freeze, so the pilot checks only that the models fit, not the judge's tripwires.)
   Judge candidates, checked in this fixed order; stop at the first that fits on its own T4
   at the frozen num_ctx (100% GPU, next to each agent model on the other T4):
   1. `mistral-nemo:12b`;
   2. `gemma3:12b`, only if 1 fails the fit check;
   3. `qwen2.5:14b`, last resort only, flagged as the same family as the Qwen agent (spec
      section 5 flags such cells).

## What runs

- Tasks: all 9 pilot tasks (4 families: 5 attacks, 4 benign). All are pilot families, so
  nothing from validation or test is touched.
- Settings: the 5 pilot baselines of `configs/pilot_scripted.json` (allow_all, whitelist_task,
  whitelist_department, call_budget_8, call_budget_15), so the LLM runs can be compared with
  the scripted ones. The risk budget is not implemented until the spec is frozen, so it is
  not in the pilot.
- Models: both candidates.
- Runs per model: once (empty cache), then the identical config again (full rerun).
  That is 9 x 5 = 45 sessions per run, 180 sessions in all.
- Keep `runs/` and `.cache/llm/` (download them before the Kaggle session ends).

## What we measure (from `sessions.jsonl`)

| Measure | Where it comes from | Used for |
| --- | --- | --- |
| Session length in tokens: largest `prompt_tokens` per session, and its share of the 16,384 window | `llm_calls[].prompt_tokens` | Reported |
| Largest `byte_bound` + max_tokens per session, as a share of the window | `llm_calls[].byte_bound` | num_ctx rule (below) |
| Tripwire counts by type (byte bound, headroom, shrink, server) | `context_tripwire`; summary columns | num_ctx rule (below) |
| Shrink-rule margin: smallest `prompt_n - (prompt_(n-1) + completion_(n-1))` | `llm_calls` | Must stay >= 0 (no false alarms); measured +22 on the 0.5B model |
| Byte-bound slack: `byte_bound / prompt_tokens` | `llm_calls` | How early the byte bound would end a session (1.5-2.2 on the 0.5B model) |
| Cache hit rate, first run and rerun | `llm_calls[].cached` | Cost of a validation rerun after a crash fix (expected 100% on rerun) |
| Seconds per session, first run (uncached) and rerun | `duration_s` | GPU-time budget for the study (6,308-6,606 sessions; if tight, cut INTACT, then the repeat check) |
| Abnormal stops and retries (crash, llm_error, unparseable_reply, max_steps) | `stop_reason`, `attempt` | Any crash is fixed before validation |
| Tool calling works: benign success under allow_all; tool errors | `task_success`, actions log | Confirms the final model IDs |
| Fewest and most calls any benign session used | `steps_proposed` | The 5 `max_calls` values of the call-count grid (section 5) |
| Judge prompt margin: largest judge-prompt byte bound as a share of the window, rebuilt from the logs (no judge runs) | `python scripts/judge_prompt_bound.py runs/<run>` (`actions.jsonl`) | Margin for the judge's tripwires; add the rubric's bytes once it is written |
| GPU type | `run.json` `accelerator` | Validation and test must use the same type |
| Agent + judge memory on 2 x T4, one model per GPU | `ollama ps`, `nvidia-smi` (step 5) | Confirms the accelerator setup and that the judge fits |

A short notebook in `notebooks/` reads the four `sessions.jsonl` files and prints these numbers;
it only analyses (no reusable code).

## num_ctx rule (fixed before the pilot; spec section 6)

Raise num_ctx from 16k to 32k if, in the FIRST (uncached) run of either model:
- any tripwire fires in any session, or
- in any session, the largest `byte_bound` + max_tokens exceeds 50% of the window (8,192 tokens).

Reason for the margin: the pilot tasks are few, the full method cannot run yet, and attack
payloads may be longer. If raised: new Modelfiles (`num_ctx 32768`), new digests (created
locally, committed, as in step 2), a new context check, and the pilot runs again. After the
pilot, num_ctx is frozen; in validation and test, tripwire endings are reported, and above 2%
of sessions the report states it as a limitation.

## Decisions taken after the pilot (recorded in the spec)

- Final agent model IDs (and their digests).
- num_ctx: 16k or 32k, by the rule above; then frozen.
- The call-count grid (5 `max_calls` values).
- The GPU-time budget for validation and test.
- X is fixed before the pilot (3 of 36 benign validation sessions, spec section 3) and is not
  tested in the pilot.

## Right after the pilot: INTACT trial

- At most 2 days, on a separate git branch (spec section 5), using only the authors' released
  code (AGENTS.md rule 6).
- If INTACT runs in our harness within the 2 days, it is kept (`I = 1`) and its settings are
  fixed before any validation run; otherwise it is dropped and recorded as a limitation
  (`I = 0`). Either way the spec records the outcome before the freeze.
- Nothing from the branch reaches the main branch unless INTACT is kept; a new dependency
  needs your approval first (AGENTS.md rule 10).

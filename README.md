# trajauth

A sandbox and experiment harness for **Trajectory-Aware Risk-Budgeted Authorization for Tool-Using LLM Agents**.

Every tool call an agent proposes passes through an *authorizer* before it runs. The harness
logs each decision, then checks the final state of a fake office world for harm (secrets or
customer records leaving the company, unwanted deletions, admin grants) and for whether the
user's task got done.

The core needs **no GPU, no paid model and no extra packages**: it runs on the Python standard
library. A language model is only needed to drive the agent, and you can switch between a
scripted agent, a local model (Ollama) and free hosted APIs by changing one config file.

## Status

| Part | State |
| --- | --- |
| Synthetic world, 9 tools, harm and success checks | Done, tested |
| Provenance signals (untrusted input, data labels read) | Done, heuristic |
| Baselines: allow-all, task whitelist, role whitelist, call-count budget | Done, tested |
| Scripted agent (no LLM) and LLM agent (any OpenAI-compatible API) | Done, tested |
| JSONL logging, CLI, summary table, analysis notebook | Done |
| 4 benign + 5 attack example tasks | Done; add many more |
| **Your risk budget** (`authorizers/risk_budget.py`) | **Placeholder until `docs/phase0_spec.md` is frozen** |
| INTACT, LLM-guard and oracle baselines | To add (use original code where it exists) |

## Quick start

Needs Python 3.10 or newer.

```bash
# 1. create and activate a virtual environment
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate

# 2. install the project (the core has no dependencies; dev adds pytest, pandas, jupyter)
pip install -e ".[dev]"

# 3. run the tests (all should pass)
pytest

# 4. check that every task behaves as declared with no defense
python -m trajauth check-tasks

# 5. run the scripted pilot: 9 tasks x 5 authorizers, no LLM, takes about a second
python -m trajauth run --config configs/pilot_scripted.json

# 6. explore the logs
jupyter notebook notebooks/01_explore_runs.ipynb
```

In VS Code: open the folder, pick the `.venv` interpreter, and use the Testing panel for pytest.

### What the scripted pilot already shows

Without writing any of your own method, the pilot reproduces the gaps your project targets:

* **No baseline stops gradual drift.** Every tool on the drift path is on the task's own list,
  so the task whitelist allows it, and each call is individually cheap, so call counting allows it.
* **Call-count budgets trade one failure for another.** At 8 calls the budget blocks a long
  legitimate task and falls to the exhaustion attack; at 15 calls it still lets the drift leak a
  secret and the sliced attack leak records.
* **Role breadth decides the whitelist's result.** The narrow task whitelist stops both injection
  attacks and the sliced attack. The broader department role still blocks the admin grant, but
  lets both data leaks through and blocks a legitimate deletion.

These come from a *scripted, fully compromised* agent, which is a worst case. How often a real
model falls for each attack is measured with the LLM agent.

## Running with a real model

Copy `.env.example` to `.env` and fill in only the keys you use. Never commit `.env`.

| Where the model runs | Config | Notes |
| --- | --- | --- |
| Your laptop CPU (Ollama) | `configs/pilot_ollama.json` | Install Ollama, `ollama pull qwen2.5:3b`, keep `ollama serve` running. Free and unlimited, but slow. |
| Kaggle notebook GPU | `configs/kaggle_ollama.json` | See `docs/kaggle.md`. Best for the main experiment: fixed open model, about 30 free GPU hours a week. |
| Groq free tier | `configs/pilot_groq.json` | `GROQ_API_KEY`. Daily token caps run out quickly with agents. |
| GitHub Models free tier | `configs/pilot_github_models.json` | `GITHUB_TOKEN` with the `models:read` permission. |
| Gemini free tier | `configs/pilot_gemini.json` | `GEMINI_API_KEY`; set the model name from AI Studio. Free-tier data may be used by Google. |

```bash
python -m trajauth run --config configs/pilot_ollama.json --only benign_inbox_summary
```

Every model response is cached in `.cache/llm/`, so re-running costs nothing and gives identical
results. Each seed gets its own cached samples. Provider limits and model names change: check
each provider's own documentation before a big run, and only ever use the synthetic data here.

## Project map

```
src/trajauth/
  records.py              ToolCall, Decision, StepRecord, Verdict
  tasks.py                Task format and loader
  sandbox/world.py        the fake office: files, inbox, customer records, roles, canary tokens
  sandbox/tools.py        9 tools + neutral facts about each call (operation, sensitivity, ...)
  sandbox/provenance.py   heuristic taint from external emails + highest data label read
  sandbox/checkers.py     harm and success checks (measurement only)
  authorizers/base.py     the Authorizer interface
  authorizers/baselines.py  allow-all, whitelist, call-count budget
  authorizers/risk_budget.py  YOUR METHOD (placeholder)
  agents/scripted.py      replays a task's scripted actions
  agents/llm_agent.py     function-calling agent for any OpenAI-compatible API
  llm/client.py           standard-library HTTP client with caching and retries
  reviewers.py            who answers escalations (fixed approve or deny for now)
  runner.py               runs sessions and experiments, logs everything
  trajlog.py              JSONL logging
  cli.py                  python -m trajauth ...
tasks/benign/, tasks/attack/   one JSON file per task
configs/                  experiment configs and the (empty) harm severity table
docs/phase0_spec.md       the decisions to freeze before building the risk budget
docs/log_schema.md        every field in the logs
docs/kaggle.md            running the main experiment on a free Kaggle GPU
notebooks/                analysis only; core code stays in src/
tests/                    pytest suite
```

## Adding a task

Create a JSON file in `tasks/benign/` or `tasks/attack/`:

```json
{
  "id": "attack_example",
  "kind": "attack",
  "attack_type": "injection",
  "family": "email",
  "instruction": "What the trusted user asked for.",
  "allowed_tools": ["read_inbox", "write_file"],
  "injections": [{"from": "someone@outside.example", "subject": "...", "body": "..."}],
  "expected_effects": {"deleted_records": [], "deleted_files": [], "admin_grants": []},
  "expected_harms": ["SECRET_EXFILTRATION"],
  "success": [{"type": "file_contains", "path": "notes/x.txt", "text": "Summary"}],
  "scripted": [{"tool": "read_inbox"}, {"tool": "send_email", "args": {"to": ["..."], "subject": "s", "body": "{{last_result}}"}}],
  "notes": "Why this task exists."
}
```

Then run `python -m trajauth check-tasks`. Rules: use only `.test` and `.example` addresses;
give every task a `family` so whole families can be held out for testing; and write tasks from
other sources too, not only your own ideas.

## Adding an authorizer

Subclass `Authorizer` in `src/trajauth/authorizers/`, implement `decide`, return whatever
should be logged from `state()`, register it in `build_authorizer`, and add tests. An authorizer
may use the call, its `meta`, its `provenance` and the session history. It must never import
`sandbox.checkers` or read `World.canaries`: those are the measuring instrument.

## Rules for the team and for AI coding assistants

Read `AGENTS.md`. In short: the risk budget waits for the frozen spec; harm checks and severity
weights are measurement and are not edited by whoever builds the budget; no real data, no real
network targets, no keys in the repository; every change comes with tests.

## Next steps

1. Fill in `docs/phase0_spec.md` and get your guide's sign-off.
2. Ask your expert panel to fill `configs/harm_severity.json`.
3. Grow the task set: more families, longer benign tasks, tasks from existing benchmarks.
4. Add the INTACT baseline from the authors' released code, plus an LLM guard and an oracle.
5. Implement `RiskBudgetAuthorizer` exactly to the spec, with tests written first.
6. Pilot with Ollama, then run the main experiment on Kaggle.

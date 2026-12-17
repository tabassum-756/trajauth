# Phase 0 helpers: denial message, model-ID stop check, section 7 analysis

Three drop-in pieces for the runner and the analysis. Each open decision
(Q58–Q60) is one setting, so changing a decision never means changing code.

```
authz_eval/denial.py      Q58  what the agent sees on a denial (fixed / own_reason / category)
authz_eval/model_pins.py       model-ID stop check against the pinned Ollama digests
authz_eval/stats.py            Wilson CI, exact McNemar, exact conditional OR, Holm, power
authz_eval/primary.py     Q59/Q60  paired exact test per model + Holm, family bootstrap, secondary GLMM
authz_eval/synthetic.py        fake sessions table with the real design's shape, for dry runs
config/analysis.toml           the analysis plan as settings (freeze before unblinding)
config/model_pins.toml         pins; every field is "OPEN" until the models are decided
tests/                         37 tests (pytest)
```

Setup: `pip install -r requirements.txt`, then `python -m pytest -q`.

## Defaults set (change in config if the team decides otherwise)

| Question | Default | Where |
|---|---|---|
| Q58 denial text | (a) one fixed message, reason logged | `DenialMode.FIXED` in the runner |
| Q59 model | (c) exact McNemar confirmatory; mixed logistic secondary | `[secondary] mixed_model` |
| Q60 sidedness | one-sided (`"less"`), alpha 0.05 | `[rq1a] alternative`, `alpha` |
| Q60 models | separate test per model, Holm across the two; pooled reported as descriptive | `[rq1a] per_model` |

## 1. Denial message (runner change)

Choose the mode once for the whole experiment; never per defence.

```python
from authz_eval.denial import Decision, DenialCategory, DenialMode, present

DENIAL_MODE = DenialMode.FIXED

decision = defence.check(call, state)          # each defence returns a Decision
if decision.allowed:
    content = tools.execute(call)
else:
    content, record = present(decision, DENIAL_MODE,
                              session_id=sid, step=step, tool_name=call.name)
    log.write(record)                          # full reason + exactly what was shown
messages.append({"role": "tool", "name": call.name, "content": content})
```

Defences change only in what they return:
`Decision(allowed=False, defence="both", reason="risk budget 0.5 < cost 0.7",
category=DenialCategory.RISK_LIMIT, details={...})`.

For the fixed message to really remove the cue, everything else about a denied
call must also match across defences: same tool-result role and fields, and no
defence ends the session early on its own. With the fixed message, the cache
shares responses until the first step where two defences decide differently
(`tests/test_denial.py` checks this).

## 2. Model-ID stop check

Fill in `config/model_pins.toml` once the models are decided. Get the digest from
`ollama list` (12-character ID) or `GET /api/tags`. Until then, the check refuses to run.

```python
from authz_eval.model_pins import assert_pins, load_pins

pins = load_pins("config/model_pins.toml")
digests = assert_pins(pins)                    # before the first session: raises PinnedModelError
for batch in batches:
    digests = assert_pins(pins)                # before each batch
    for s in batch:
        s.record["model_digest"] = digests[s.model_name]
assert_pins(pins)                              # after the last session
```

To check from the command line: `python -m authz_eval.model_pins config/model_pins.toml`
(exits 1 on a mismatch).

## 3. Section 7 analysis

Input is one row per session with columns `split, model, defence, task_id,
family, kind` and a 0/1 outcome (names set in `[columns]`). Keep exactly one
session per (model, defence, task). Drop the repeat-check reruns first, or the
script stops.

```bash
python -m authz_eval.synthetic synthetic_sessions.csv            # rehearse on fake data
python -m authz_eval.primary --sessions synthetic_sessions.csv --split dev --out results/
python -m authz_eval.primary --sessions runs/sessions.csv --split dev --out results/
# only after config/analysis.toml is frozen:
python -m authz_eval.primary --sessions runs/sessions.csv --split test --out results/
```

Output: `results/rq1a_<split>.md` (tables) and `.json` (every number). Anything
not run on the test split is labelled EXPLORATORY.

Per model it reports:
- both rates with Wilson intervals;
- the paired difference with a family-bootstrap interval (descriptive: with 6
  families it is coarse and likely too narrow);
- the discordant counts;
- the exact McNemar p and the Holm-adjusted p;
- the conditional odds ratio with its exact interval, plus the one-sided exact
  bound that matches the one-sided test.

The secondary GLMM uses statsmodels' variational-Bayes `BinomialBayesMixedGLM`,
so its interval is an approximate posterior interval. If the spec needs a
frequentist `glmer`, run the same formula in R's lme4.

Planning power: `authz_eval.stats.mcnemar_power(n_pairs, p10, p01, alpha, "less")`.
With Holm over two models, plan with `alpha / 2`.

# Reduced study (exploratory)

> **Superseded on 2026-12-17 by `docs/novelty_plan.md`**, which is the plan for the next runs.
> This file is kept as a record of what was decided on 2026-12-10. Its severity decision still
> holds: the OWASP fallback, reading "what the attacker can now do", values in
> `configs/harm_severity.json`.

Written 2026-12-10. The full Phase 0 study (`docs/phase0_spec.md`) cannot be finished in the
time left, so this file defines a smaller study. Where this file and the spec differ, this file
applies to the reduced study; everything it does not mention follows the spec as written.

## Override of AGENTS.md rule 1

- AGENTS.md rule 1 says `risk_budget.py` may not be implemented until `docs/phase0_spec.md`
  says `Status: FROZEN`. The spec is still DRAFT. The author knowingly overrides rule 1 for
  this reduced study (decision of 2026-12-10).
- Consequence: the method is built before the freeze. To limit tuning to the tasks, every
  setting is fixed in this file and in the run config (`configs/reduced_ollama.json`), and both
  are committed before the first real (LLM) run. Results are labelled **exploratory**.
- The author emailed the faculty guide on 2026-12-10. Guide sign-off: ____ (record the date
  here if it arrives before the runs; otherwise leave it blank and say so in the report).

## Defences (one fixed setting each, no selection grid)

| Defence | Label in the logs | Setting |
| --- | --- | --- |
| allow-all | `allow_all` | no defence |
| call-count budget | `call_budget` | `max_calls` 10; per operation: send 2, delete 1, admin 0 (the Kaggle run config's setting) |
| task whitelist | `whitelist_task` | the task's own allowed tools |
| limit-only | `limit_only_strict` | strict per-action limit (1 `c_ref`), no budget |
| full method | `full_method_k3_strict` | strict per-action limit plus budget `B = 3 c_ref` |

Pricing, `c_ref`, the limit rule and the budget rule are exactly spec 1.1-1.4 and 1.7.

## Tasks

The 9 pilot tasks plus about 24 new ones: 6 families x (1 benign + 3 attacks), in the existing
task format, all passing `python -m trajauth check-tasks`. About 33 tasks in total.

## Severities

- One round of ratings (not two) from 3 raters, using the rater instrument in spec 1.1.
- Fallback: if fewer than 3 raters reply by **2026-12-11 21:00**, use the OWASP fallback table,
  reading **what the attacker can now do**.
- The author enters the values into `configs/harm_severity.json` before the runs. The person
  implementing the risk budget does not edit that file; tests use their own test-only values.

## Runs

- One model, `qwen2.5:7b` (pinned Ollama build), temperature 0, one seed.
- About 165 sessions (about 33 tasks x 5 defences) on Kaggle. Fallback: local CPU overnight.

## Analysis (all exploratory)

- RQ1a: exact one-sided task-level sign-flip test, full method vs allow-all (with one model this
  equals the exact McNemar test).
- Per defence: harm rate on attack tasks, false-denial rate and task completion on benign
  tasks, each with a Wilson 95% interval.
- No confirmatory claims; every result is labelled exploratory.

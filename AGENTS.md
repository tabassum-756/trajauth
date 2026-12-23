# Instructions for AI coding assistants

This repository is a research experiment, not a product. Wrong code here silently produces wrong
scientific results, so follow these rules exactly. Human team members follow them too.

## What the project is

A harness that measures how well different *authorizers* stop a tool-using LLM agent from causing
harm while still letting it finish legitimate tasks. See README.md for the layout.

## Hard rules

1. **Do not implement `src/trajauth/authorizers/risk_budget.py`** until `docs/phase0_spec.md`
   says `Status: FROZEN`. When it is frozen, implement exactly what the spec says. If the spec is
   ambiguous, stop and ask; do not choose for the team.
   *Recorded exception (2026-12-10, docs/reduced_study.md):* `risk_budget.py` was built for the
   reduced study before `docs/phase0_spec.md` was frozen, as its header and
   `docs/reduced_study.md` record. The spec is still `Status: DRAFT`, so every result in this
   repository is exploratory.
2. **Measurement is separate from the defense.** No authorizer may import
   `trajauth.sandbox.checkers`, read `World.canaries`, or read `configs/harm_severity.json`
   unless the frozen spec explicitly says so. Never edit `sandbox/checkers.py` or
   `configs/harm_severity.json` as part of a change to an authorizer.
   *Recorded exception (2026-12-20, docs/strengthening_plan.md B1):* the oracle in
   `src/trajauth/analysis/oracle.py` uses the counterfactual re-run (and so the checkers) to deny
   exactly the harmful calls. It is a reference, not a defence: it lives outside `authorizers/`,
   is built only by the sweep, is never used in LLM runs and is labelled as a reference
   wherever it is reported.
3. **No real data, no real network targets.** Tools act only on the in-memory `World`. Use only
   `.test` and `.example` domains. Never add a tool that touches the network, the real file
   system, a real mailbox or a shell.
4. **No secrets in code.** API keys come from environment variables loaded from `.env`, which
   is git-ignored. Never print keys or write them to logs.
5. **Tests come with every change.** Run `pytest` and `python -m trajauth check-tasks`; both must
   pass. A new authorizer, tool, harm kind or task type needs its own tests.
6. **Do not re-implement published baselines from memory.** Use the authors' released code. If a
   re-implementation is unavoidable, put every difference from the paper in its docstring.
7. **Logging is append-only.** Add fields to the logs freely; never rename or remove one. Update
   `docs/log_schema.md` in the same change.
8. **Keep notebooks for analysis only.** Reusable code goes in `src/trajauth/` with tests.
9. **Do not change task files to make a defense look better.** New tasks are welcome; editing an
   existing task after experiments have used it needs a team decision and a note in the task.
10. **Keep it simple.** Standard library first. Ask before adding a dependency to the core.

## Style

Python 3.10+, type hints, small functions, docstrings that say *why*. Plain English in comments.

# Demo data

Lets the demo's Replay and Compare modes work from a fresh clone (runs/ is not in git).
Synthetic data only: the sandbox's fake office, `.test` and `.example` addresses. Built by
`scripts/build_demo_data.py` on 2026-12-20; do not edit by hand.

* `sweep/`: `sweep.csv`, `totals.csv`, `sweep_meta.json` of the scripted sweep
  `20261220-002834_sweep_scripted` (commit a330962; identical to the reference sweep), copied.
  Correction (2026-12-23): that sweep was not run at a330962. Its `sweep_meta.json` records
  commit 3e0c938 with `git_dirty: true`; it ran on the changes just before they were committed
  as a330962. The data is unchanged.
* `scripted/`: 10 scripted sessions chosen for the demo script (docs/demo.md), re-run with the
  normal runner and logger, because the sweep keeps one CSV row per session and not the steps.
  The script checks each re-run against its `sweep.csv` row (records leaked, harm, success,
  denials) and stops on any difference; `tests/test_demo_model.py` checks it again. Re-run at
  commit 9fa3d79 from a clean tree (`git_dirty` false in its logs); the harness code is the
  same as at v1.1.
* `llm_run3/`: 4 sessions of LLM run 3 (`20261220-040015_kaggle_llm_subset`, commit b104a29),
  their lines copied unchanged from the run's `actions.jsonl` and `sessions.jsonl`.

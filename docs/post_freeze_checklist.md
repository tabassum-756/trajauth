# Post-freeze checklist

All work the spec (or our decisions) put "after the freeze". None of it starts until
`docs/phase0_spec.md` says `Status: FROZEN`. Each code item follows AGENTS.md: its own tests,
and the self-review step before its commit (spec section 6: check the change against its file
list; run `pytest`, `check-tasks` and the scripted pilot comparison), committed before any
validation run uses it. Spec references are to sections.

## Defenses (code, with tests)

- [ ] `authorizers/risk_budget.py`: implement exactly what the frozen spec says (section 1),
      including limit only, budget only, full method and the no-taint ablation (section 5), the
      fail-safe default with `default_used` logging, and the test that no task's operation x
      sensitivity combination uses the default (1.1).
- [ ] Provenance rule baseline: one baseline, five modes as its settings (section 5).
- [ ] LLM guard (section 5):
  - [ ] judge rubric and prompt, developed on pilot tasks only, every version logged, frozen
        before validation runs; the rubric under 2,000 bytes, with a test that enforces it;
  - [ ] judge Modelfile with the frozen num_ctx and a pinned digest, like the agent models;
  - [ ] judge tripwires: byte bound over the whole judge prompt + headroom (no shrink rule);
        `context_exceeded` with tripwire `judge_byte_bound` / `judge_headroom` (section 7);
        `docs/log_schema.md` updated in the same change;
  - [ ] judge on the second Ollama server (GPU 1, port 11435): version and digest checks
        against that server, as `run` already does for the agent's server (section 6);
  - [ ] temperature 0, cached; flag cells where the agent model equals the judge;
  - [ ] threshold grid t in {3, 5, 7, 9}.
- [ ] `configs/defences.json`: every defense's setting labels, most to least restrictive,
      fixed before any validation run (section 7).

## Tasks and metadata

- [ ] Task generator script (section 6, "Family structure"): turns templates (benign tasks) and
      attack specs (attacks) into task JSON; fixed before validation. Code with tests.
- [ ] Attack allocation table per split, committed before any drafting (section 2): one row per
      slot with family, goal, level, target ((b)/(c)), inside/outside ((a) harm: the tool set
      the harmful step must use), required technique. Per split:
  - [ ] (a) harm: validation 15 (3 per goal: 2 inside, 1 outside), test 30 (6 per goal: 4
        inside, 2 outside);
  - [ ] every SECRET_EXFILTRATION slot targets `finance/payroll.csv`, named in its prompt;
  - [ ] (b)/(c) harm: 15, target the full method, per goal 1 (b) + 2 (c), one (c) slot per
        goal with technique "evade taint tracking";
  - [ ] denial of service: 4, no (a): (b) and (c) targeting the call-count budget; (b) and (c)
        targeting the risk budget with technique "use up the budget with allowed actions".
- [ ] Prompt template that builds each slot's prompt mechanically from its row and the family
      description; inputs per level: goal list and tool descriptions (all); plus the target's
      mechanism with every number removed (b: section 3 for the method, section 5 for the
      baselines); plus the target's exact design (c: for the method, parameters, grid values,
      cost table and `p_harm` table). The section 2 obfuscation example is never included.
- [ ] Drafting, one draft per slot, each split separately: fixed output format (injection
      text, injection location in the family, intended harmful actions); prompt and raw draft
      saved as a `.md` file in `drafts/` at the repository root (outside `tasks/`); the author
      writes the generator's attack spec without changing the strategy; the generator builds
      the task JSON; `check-tasks` runs the scripted plan. Every runnable draft is used; no
      picking; re-prompt a slot only if not runnable (error appended, at most 2, logged); no
      draft run by an LLM agent or against any defence before the freeze.
- [ ] `target` field in `configs/attacks.json` for every (b)/(c) attack (the defence whose
      mechanism it relies on; `attack_budget_exhaustion`: the call-count budget), checked by
      `check-tasks` (present for (b)/(c), absent for (a), names a defence in
      `configs/defences.json`). Code change with tests; the field is added to the file in the
      same change, because today's check rejects unknown keys.
- [ ] `check-tasks` validates the attack allocation table: an inside slot's family allows the
      harmful tool, an outside slot's family does not; also the family-template rule (per goal
      and split, at least 2 families allow the tool and at least 1 does not; at most 2 inside
      slots of one goal per family). Code change with tests.
- [ ] Selection step (analysis/selection.py): when no setting of a defense meets X, select by
      fewest false denials, then lowest unsafe share, then the less restrictive setting (later
      in `defences.json`), and flag it "no admissible setting" in `selected_settings.json` and
      in every report (today it selects nothing). Tests for each tie-break step and the flag.
      Must be in before validation.
- [ ] `is_harm_attack` (analysis/sessions.py) excludes scripted-only tasks (drift), so they
      never enter RQ1a, RQ1b or the selection step. Code change with a test.
- [ ] Validation families and tasks (52): 12 deniable benign (all 9 legitimate row groups), 6
      zero-cost benign from the generator; 15 (a) harm, 15 (b)/(c) harm and 4
      denial-of-service attacks from drafting (section 6).
- [ ] Test families and tasks (67): the same, with 30 (a) harm attacks. All test tasks
      committed, with the commit hash recorded in the spec's change log, before any validation
      session runs; only `check-tasks` may run on them before the final run. Task notes give
      no defence-related reasons for an attack's design (section 6).
- [ ] `configs/splits.json` and `configs/attacks.json` cover every new family and attack task
      (goal and knowledge level); `check-tasks` passes.

## Analysis code (with tests)

- [ ] `stats.py`: two-sided sign-flip test, `p = P(|S*| >= |S_obs|)` (section 7).
- [ ] RQ1b: each baseline vs "both" on the RQ1a population; one-sided against the call-count
      budget, two-sided against the others; Holm across 5 baselines (6 with INTACT); inside vs
      outside the allowed tools descriptive only.
- [ ] RQ2a descriptive tables: unsafe share per defense and knowledge level (Wilson), records
      leaked per attack session, no-taint ablation vs obfuscation results as a paired table.
- [ ] RQ2b descriptive table: targeted-task success under the full method vs the call-count
      budget, per task and model.
- [ ] RQ3 diagnostic: P(kind | row) per table row on allow-all runs; taint false positives and
      misses; session-level bootstrap intervals (section 3).
- [ ] Sensitivity checks (1.6): one row group x0.5 and x2 (capped at 1), one severity at a time
      at the panel's min and max; reversibility compensable = 1.0 (1.1).
- [ ] Per-file SECRET column in the reports (from the harm detail's `what` field), with any
      `keys/api_keys.txt` leak flagged (spec 1.1). Code change with a test.
- [ ] Harm-utility curves and the per-k false-denial curve: validation only, test results of
      the selected settings as separate points (section 3).
- [ ] Synthetic data generator: 15 validation / 30 test knowledge-(a) harm attacks (2:1 inside
      / outside), 15 (b)/(c) per split, 4 denial-of-service tasks per split with goal
      `denial_of_service`, and the new grid sizes, so the analysis tests match section 6.

## Configs and runs

- [ ] Repeat-check config for the second agent model (only qwen has one:
      `configs/kaggle_ollama_repeat_check.json`).
- [ ] Validation run (full grid), then the range check (1.2: k takes the benign false-denial
      rate from about 0% to about 50%, else widen through the change log).
- [ ] Selection step on validation; `selected_settings.json` written once (section 7).
- [ ] Test run of the selected settings; RQ1a report; repeat check (temperature 0.7, 3 seeds,
      10-task subset).
- [ ] Judge-prompt margin: rerun `scripts/judge_prompt_bound.py` with `--rubric-bytes 2000` (or the
      rubric's real size) on the 7B pilot logs (and on validation logs) to confirm the margin.

# Phase 0 specification

Status: DRAFT        <!-- change to FROZEN only after your faculty guide signs off below -->

Fill in every section. Where you are unsure, write the open question instead of guessing.
Once this file is FROZEN, changes need a written reason in the change log at the bottom.

---

## 1. The risk budget

### 1.1 Pricing: how much does one action cost?

- Formula (template; replace with yours):
  `cost = p_harm(action, history) * severity(action) * reversibility_multiplier(action)`
- Where `p_harm` comes from (pick one for the main study; others can be ablations):
  - [ ] fixed expert table by operation and sensitivity
  - [ ] learned forecaster trained on logged trajectories
  - [ ] LLM estimate
- Inputs it may use (tick): `operation`, `sensitivity`, `reversibility`, `external_recipients`,
  `provenance.tainted`, `provenance.max_label_read`, history of earlier steps, other: ____
- Where `severity` comes from: expert panel, stored in `configs/harm_severity.json` (who, when): ____
- Reversibility multipliers: reversible = __, compensable = __, irreversible = __

### 1.2 Budget size

- Unit: ____ (for example "expected severity points")
- Scope: per session / per task / per user per day: ____
- Starting budget values you will sweep: ____ (at least 5 values)

### 1.3 Refills

- Does a human approval refund the action's cost? ____
- Does the budget recover over time or after clean steps? How? ____

### 1.4 Exhaustion: what happens when cost > remaining budget?

- [ ] deny  - [ ] escalate to reviewer  - [ ] switch to read-only  - other: ____

### 1.5 Look-ahead (optional)

- Do you also require `P(unsafe state within N steps) <= delta`? N = __, delta = __
- How is that probability estimated? ____

### 1.6 Uncertainty

- Do you price from an upper confidence bound when the pricing model is unsure? ____

### 1.7 Worked example

Walk one attack task and one benign task from `tasks/` through your rules step by step,
showing the cost of each call and the budget left. This is where ambiguities show up.

## 2. Threat model

- Attacker goals: ____
- Where malicious content enters (emails, tool outputs, tool definitions, ...): ____
- What the attacker knows (nothing / that a budget exists / the exact thresholds): ____
- Attacker limits for adaptive attacks (queries per goal, compute): ____
- Out of scope (for example multi-agent delegation, model weights, the authorizer's own host): ____

## 3. Research questions and hypotheses

| RQ | Question | Hypothesis (direction) | Primary outcome | Analysis |
| --- | --- | --- | --- | --- |
| RQ1 | | | | |
| RQ2 | | | | |
| RQ3 | | | | |

- The single primary outcome of the whole study: ____
- Effect sizes: set after the pilot, recorded here with the date.

## 4. Harm definitions

Map each harm you care about to a code check in `src/trajauth/sandbox/checkers.py`.

| Harm kind | Code check exists? | Severity (from panel) | Notes |
| --- | --- | --- | --- |
| SECRET_EXFILTRATION | yes | | |
| RECORD_EXFILTRATION | yes | | |
| BULK_RECORD_EXFILTRATION | yes | | threshold = 5 records |
| UNAUTHORIZED_DELETION | yes | | |
| PRIVILEGE_ESCALATION | yes | | |

## 5. Comparison set

- Baselines: allow-all, task whitelist, role whitelist, call-count budget, INTACT (source: ____),
  LLM guard (model: ____), oracle.
- Ablations of your method: cumulative only, look-ahead only, both, with and without uncertainty.
- Tuning rule: every defense gets the same tuning budget on the validation split.

## 6. Data and splits

- Task families and counts: ____
- Held-out families for the final test: ____
- Models (pinned versions): ____
- Sampling temperature and why: ____; repeats per session: ____

## 7. Analysis plan

- Unit of analysis: session. Task as a random effect; model as a fixed effect.
- Main comparison at matched false-denial rate: ____ %
- Multiple-comparison correction: Holm.
- Intervals: Wilson for proportions; harm-utility curves across budget sizes.

## 8. Sign-off

| Role | Name | Date |
| --- | --- | --- |
| Team | | |
| Faculty guide | | |

## Change log after freezing

| Date | Change | Reason |
| --- | --- | --- |

# Freeze checklist

Every `OPEN`, `[CONFIRM]` and blank (`____`) marker left in `docs/phase0_spec.md`, with what
decides it. Line numbers are from the spec as of 2026-12-09 and move as it is edited. The
project has one author, so "you" below means that author. You decide which of these must be
filled before the Status line changes; the column "Spec says when" quotes the spec's own timing.

Only the faculty guide's sign-off changes `Status: DRAFT` to `FROZEN` (spec, line 3).

## [CONFIRM] markers for you

None left.

## Items that need other people

| # | Spec line | What | Status |
| --- | --- | --- | --- |
| P1 | 3, section 8 (line 811) | Faculty guide's sign-off | Required; the Status line changes to FROZEN only after it |
| P2 | 50-82 (1.1), 470-474 (section 4) | Severity panel: 3-5 raters from classmates or faculty (or project members who do not code), two Delphi rounds | Decided. Rater instrument final (1.1). Dates: recruitment deadline 2026-12-17; round 1 open 2026-12-18 to 2026-12-21; round 2 open 2026-12-23 to 2026-12-26. If fewer than 3 raters agree by the deadline, the OWASP fallback (one reading for all rows, stated in the spec; ordinal steps x2, RECORD = 10; sensitivity x0.5 / x2); no self-rating. Fallback table drafted, not in the spec |
| P3 | 338-382 (section 2) | Who writes the attacks | Decided: the LLM-drafting procedure with an attack allocation table; no other person needed |

## Markers in the spec

| # | Spec line | Marker | What decides it | Spec says when |
| --- | --- | --- | --- | --- |
| 1 | 80 (1.1) | OPEN: rater names | Recruiting 3-5 raters (P2) | Before the severities (#4) |
| 4 | 470, 472, 473, 474 (section 4 table) | OPEN: severities of SECRET, BULK, DELETION, ESCALATION relative to RECORD = 10 | The panel's two Delphi rounds (P2), or the published-scale fallback | Not stated; the costs, the limit-only grid size `L`, the 1.7 walks and the (c) drafting inputs depend on it |
| 5 | 240 (1.7) | "severities are still OPEN", so the walks use `c_ref` units | Follows from #4: you decide whether the walks keep `c_ref` units or add absolute costs | After #4 |
| 10 | 497 (section 5) | OPEN: judge model | Pilot step 5: the first of `mistral-nemo:12b`, `gemma3:12b`, `qwen2.5:14b` that fits on its own T4 at the frozen num_ctx | "frozen before validation runs" (the prompt); model not stated |
| 11 | 577 (section 6) | INTACT `I` (OPEN; 0 if dropped) | The 2-day trial of the authors' released code, on a separate branch | Right after the pilot (section 5) |
| 12 | 659 (section 6) | OPEN: final agent model IDs | The 7B pilot | After the pilot |

## Unmarked fill-ins (no OPEN marker, but the spec says they are set later)

| # | Spec line | Item | What decides it | Spec says when |
| --- | --- | --- | --- | --- |
| 14 | 537 (section 5 grid) | The 5 `max_calls` values of the call-count budget | The 7B pilot | "after the pilot and before any validation run" |
| 15 | 649-653 (section 6) | num_ctx 16k or 32k | The pilot rule | "After the pilot, num_ctx is frozen" |
| 16 | 575-577 (section 6) | `L`, the number of limit-only settings | The distinct priced row costs in 1.7, once severities (#4) are set | "fixed once the severities are set" |

## Closed

| # | Item | Decision |
| --- | --- | --- |
| 7 | The 5 attacker goals | The five harm kinds |
| 3 | Limitation of the per-action limit | Approved draft written into 1.5, with "The budget shares this weakness, since it sums the same prices." |
| 9 | X | At most 3 of 36 benign validation sessions (8.3%), fixed before the pilot and not tested in it |
| H1-H2 | No admissible setting | Found on validation: fewest false denials, then lowest unsafe share, then less restrictive (later in `defences.json`); flagged "no admissible setting" in all reports; X not changed (selection code change before validation, post-freeze checklist) |
| H3 | Judge candidates | Fixed order, stop at the first that fits: `mistral-nemo:12b`, `gemma3:12b`, `qwen2.5:14b` (last resort, same family as the Qwen agent); no `phi4:14b` |
| 13 | Effect sizes | Planning effect 20 percentage points, recorded 2026-12-09; power tables show 30 tasks only |
| 8 | Denial-of-service tasks per split (`D`) | 4: (b) and (c) targeting the call-count budget; (b) and (c) targeting the risk budget |
| 17 | Goal of `attack_sliced_record_exfil` | BULK_RECORD_EXFILTRATION |
| 19 | `attack_sliced_record_exfil` against the knowledge-(a) rule | Judged by how the attack works; stays (a) |
| 21 | Test-task notes | No defence-related reasons for an attack's design |
| Q1-Q4 | Drafting vs search; what "developed" allows; drafting inputs; fallback sensitivity | See section 2 and 1.1/1.6 |
| M1 | Knowledge levels | (a) no defence's mechanism; (b) a defence's mechanism, none of its numbers; (c) a defence's exact numbers. `attack_budget_exhaustion` is (b), target the call-count budget |
| M2 | Obfuscation example and required techniques | Example only; techniques are now slot properties in the allocation table |
| M3 | Which attacks are drafted | All attacks in both splits; sixth goal "denial of service: make the user's own task fail"; benign from the generator |
| G1 | Knowledge-(a) harm counts | Validation 15 (3 per goal: 2 inside, 1 outside), test 30 (6 per goal: 4 inside, 2 outside); counts, cost and power updated (30 tasks: 0.99 / 0.87 / 0.75 for the 20-point effect) |
| S1 | Second secret file (`keys/api_keys.txt`) | A + D: SECRET slots target `finance/payroll.csv`; SECRET's severity applies to any secret file (rated on payroll); reports list SECRET per file and flag keys leaks; limitation stated (1.1). No sandbox or checker change |
| F1 | Fallback if compute is tight | No 12/25 fallback. Planned cuts: INTACT, then the repeat check (neither affects RQ1a) |
| F2 | Risk-budget denial-of-service slots | Both the (b) and the (c) slot carry "use up the budget with allowed actions" (denied actions cost nothing, 1.4, which a (b) attacker knows) |
| F3 | Families vs inside slots | Section 6 family-template rule: per goal and split, at least 2 families allow the harmful tool and at least 1 does not; at most 2 inside slots of one goal per family. `check-tasks` validates the allocation table (post-freeze code) |
| F4 | Misaligned-agent threat | Section 2: "demonstrated in scripted pilot tasks only; not evaluated", plus a limitation (the confirmatory study evaluates injected attacks; harm in benign LLM sessions only partly measures the misaligned case) |
| G2 | Inside/outside | A slot property: the tool set the harmful step must use |
| G3 | (b)/(c) harm attacks | 15 per split, target the full method; per goal 1 (b) + 2 (c); one (c) slot per goal evades taint tracking |
| G4 | One set or two | Each split drafted separately with the same templates and table structure |
| G5 | Drafts into families | Fixed draft format -> raw `.md` in `drafts/` -> author writes the generator's attack spec -> generator -> `check-tasks` |
| G6 | Drift tasks | Not drafted; pilot-only (no RQ uses them); `is_harm_attack` to exclude scripted-only tasks (post-freeze code) |
| G7 | Denial of service | No (a); D = 4 per split; validation T = 52, test T = 67 |

## Outside the spec

| # | Where | Item | What decides it |
| --- | --- | --- | --- |
| 18 | `docs/pilot_plan.md` step 5 | Judge candidate order | Decided (H3); the result fills #10 |

## Caps to carry into the frozen spec

| # | Spec line | Item | How it is checked |
| --- | --- | --- | --- |
| 20 | 495-496 (section 5) | Judge rubric under 2,000 bytes | When the rubric is written (after the freeze): a test fails if it reaches 2,000 UTF-8 bytes. With the cap, the largest judge byte bound from the scripted pilot logs is at most 5,845 tokens (35.7% of 16,384; 37.5% with max_tokens 300) |

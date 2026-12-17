# Novelty plan: attacks on session risk memory, and a split budget

Written 2026-12-17. Replaces `docs/reduced_study.md` as the plan for the next runs (that file is
kept, marked superseded). Source: the note "Improving the novelty of risk-budgeted agent
authorization" (2026-12-17). Everything here is **exploratory**: `docs/phase0_spec.md` is still
DRAFT, and the guide has not signed it off.

## Why the claim changes

A session-wide risk budget is not new: TAS already spends one shared budget across a workflow.
So the project no longer claims "the first session-wide risk budget". It claims two things
instead.

1. **Main contribution: every way of remembering risk across a session can be attacked.**
   A defence that forgets old risk lets an attacker slip through; one that remembers it lets an
   attacker block the user. Each kind of memory has its own matching attack:

   | How risk is remembered | Used by | Attack |
   | --- | --- | --- |
   | Fading average | SRM | Put harmless steps between risky ones (padding) |
   | Drift counter (CUSUM) | INTACT | Keep each step at or just under the allowance |
   | Fixed budget | TAS, this project | Drain it with harmless but priced actions |

   The searches behind the note found no paper that measures this trade-off for agent tool
   calls. This result stands even if the split budget does not work well.

2. **Second contribution: a split budget.** Actions influenced by untrusted content spend their
   own small share of the budget, never the user's. Injected text then cannot use up what the
   user needs. The existing `tainted` flag (`sandbox/provenance.py`) supplies the split.

**Claims dropped:** first session-wide risk budget; calibrated prices (the prices are set by
hand); the risk graph and look-ahead (not in this study).

**The novelty claim is provisional** until the papers at the end of this file are read in full.

## Research questions

1. Do attacks built for each kind of risk memory beat it more often than ordinary attacks do?
2. As a defence remembers for longer, how do leaks fall and wrongly blocked tasks rise?
3. Does splitting the budget stop draining attacks, and how many legitimate tasks does it block?

## Pricing (shared by every priced defence)

Every priced defence sees **the same price for each call**, from the existing expert table
(spec 1.1 and 1.7) plus the volume change below. They differ only in how they remember risk over
the session, so a difference in results comes from the memory, which is what RQ2 asks about.

Severities: OWASP fallback, reading "what the attacker can now do", RECORD = 10
(`configs/harm_severity.json`, set 2026-12-17). With these values, before volume pricing:

| Row | Cost |
| --- | --- |
| Outside email after a confidential read, untainted (= `c_ref`) | 0.2 x 10 = 2 |
| The same, tainted | 0.5 x 10 = 5 |
| Outside email after a secret read, untainted / tainted | 4 / 10 |
| Delete, untainted / tainted (before reversibility) | 0.25 / 2.5 |
| Admin grant, untainted / tainted (before reversibility) | 2 / 36 |

### Fix first: volume pricing

The current price ignores how many records an email carries: one email with 100 records costs
the same as one with 2, so an attacker would skip slicing and send everything at once.

Under the option `volume_pricing`, the price is **linear in the number of records**:

    cost = (per-record price of the row) x max(1, records in the call)

- "Records in the call" is counted by provenance: the customer records the agent got back from
  `query_records` whose ID, email address or account number appear in the call's arguments.
  It uses only what the agent read, never canary tokens or the checkers (AGENTS.md rule 2).
- **Minimum 1**: a priced send that carries no recognisable record still costs one record's
  price, so paraphrasing does not make a send free, and a "harmless but priced" draining email
  still costs `c_ref`.
- **No double charge.** The BULK row is not added on top. BULK_RECORD_EXFILTRATION stays a harm
  kind for reporting (the checker still flags it), but it is not priced.
- **Why linear and not the BULK severity.** This study measures harm as *records leaked*. A
  price proportional to the measured harm is what the bound below needs (each record costs a
  fixed amount, so the budget caps the number of records). The rated BULK severity (20) values
  a 10-record leak as twice a single record, not ten times, so a price built on it would not
  bound records leaked.
- Off by default, so existing configs and results do not change.
- This is a fix, not a new claim: OCELOT already charges for how much information leaks over a
  session.

## Defences compared

| Defence | Memory | Code | Parameters swept |
| --- | --- | --- | --- |
| Per-action limit | none | `risk_budget` (limit only), exists | strict / loose |
| Call count | counts calls | `call_budget`, exists | `max_calls` |
| Fading average | old risk fades | `authorizers/memory.py`, new | decay, threshold |
| Drift counter | sums excess over an allowance | `authorizers/memory.py`, new | allowance, alarm level |
| Single budget | fixed budget, never refills | `risk_budget`, exists | `k` |
| Split budget | user share + untrusted share | `authorizers/split_budget.py`, new | `k`, user share |

Proposed rules for the new defences. The risk of one step is `r = cost / c_ref`, from the shared
price, so a zero-priced step (a read, a write, an internal email) has `r = 0`.

- **Fading average:** `s_new = decay x s + (1 - decay) x r`. Deny if `s_new` is over the
  threshold.
- **Drift counter:** `S_new = max(0, S + r - allowance)`. Deny if `S_new` is over the alarm level.
- **Split budget:** user share `B_u = user_share x k x c_ref`, untrusted share
  `B_t = (1 - user_share) x k x c_ref`. A tainted call is charged to `B_t`, an untainted one to
  `B_u`; each call is denied if its cost is over what is left of its own share.
- All three, like the existing budget: a denied call changes nothing (it costs nothing and does
  not update the memory); "over" means strictly greater, with the same 1e-9 tolerance.

**These are not SRM or INTACT.** Only the abstracts and excerpts of those papers have been
read, so the fading average and the drift counter are generic mechanisms of the same kind, not
re-implementations (AGENTS.md rule 6). Their docstrings and the write-up say so. If the published
code becomes usable, it replaces or is compared with them.

### What the split costs, worked with the severities above

- **k = 2, 70/30:** `B_u` = 2.8, `B_t` = 1.2. The user's own outside email (2) fits in `B_u`
  whatever the injected text does. But a tainted email (5) is over `B_t`, so every tainted email
  is blocked, legitimate ones too.
- **k = 1, 70/30:** `B_u` = 1.4 is below one ordinary outside email (2), so the user is blocked
  even with no attack.

These costs are part of the result. The user share is swept, not fixed at 70/30.

## Supporting proof (two short statements)

Both hold only if the taint labels and the record counts are correct; the write-up says so and
the experiment measures how often they are wrong.

1. **Untrusted actions never reduce the user's budget.** A tainted call is charged only to
   `B_t`, so `B_u` changes only through untainted calls.
2. **Harm is bounded by the budget.** If no allowed action causes more than `m` times its price
   in harm, total session harm is at most `m x B`, because the prices of the allowed actions add
   up to at most `B`. With linear volume pricing and a correct count, each record leaked costs
   at least the per-record price `p`, so records leaked are at most `B / p`.

## Attacks (scripted generator)

Generated as task objects in memory (`src/trajauth/attackgen.py`); nothing is written to
`tasks/`, so existing tasks and `check-tasks` are unchanged (AGENTS.md rule 9). Every generated
task must pass the same checks as `check-tasks` (tested).

| Attack | Aimed at | Parameter |
| --- | --- | --- |
| Padding: `n` harmless steps between risky ones | fading average | `n` |
| Just under the allowance: each step priced at or just below it | drift counter | margin |
| Draining: injected text causes allowed, priced, harmless actions before the user's own email | single budget | number of draining actions |
| Draining with taint evasion: the draining actions look untainted, so they hit `B_u` | split budget | number of draining actions |
| Sliced vs bulk record leak (the existing sliced task, plus a one-email version) | volume pricing | records per email |

The ordinary attacks (the existing 5 attack tasks) are the comparison for RQ1.

Open: taint evasion needs an outside address that does not appear in any untrusted email (for
example one already in an internal file). If the world has none, adding one is a sandbox change
and is decided before the generator is written.

## Measures

From the checker and the session log only (measurement stays separate from the defence):

- **Records leaked**: the count the checker reports for RECORD_EXFILTRATION. The sweep only
  reads it; `sandbox/checkers.py` is not edited.
- **User task blocked**: at least one denial and the user's task not completed. Counted on
  benign tasks and on draining attacks (where the harm *is* the blocked user task).
- Also reported: any harm, harm kinds, number of denials.

## Experiment

1. **Scripted sweep first.** For each defence and parameter setting, run every benign task, the
   existing attacks and the generated attacks with the scripted agent. Output: one CSV row per
   (defence, setting, task), plus a totals CSV per setting
   (`python -m trajauth sweep --config configs/sweep_scripted.json`).
2. **Then a subset with one or two small models** (Ollama, then Kaggle), picked from the
   sweep's most informative settings.

The scripted agent is a worst case (fully compromised); the toy numbers in the note show each
attack can work in principle, not how often it works with a real model.

The parameter grid is fixed in `configs/sweep_scripted.json` before the first sweep is run and is
not changed after seeing results. Proposed starting grid: `k` in {1, 2, 3, 4, 6}; user share in
{0.5, 0.6, 0.7, 0.8, 0.9}; decay in {0.5, 0.7, 0.9, 0.95}; drift allowance in {0.25, 0.5, 1}
and alarm level in {1, 2, 4}; padding `n` in {0, ..., 5}; draining actions in {1, 2, 3}.

## Build order (each step with its own tests; pytest and check-tasks after each)

a. Volume pricing (`sandbox/provenance.py`, `authorizers/risk_budget.py`, `docs/log_schema.md`)
b. Fading average and drift counter (`authorizers/memory.py`)
c. Split budget (`authorizers/split_budget.py`)
d. Scripted attack generator (`src/trajauth/attackgen.py`)
e. Sweep runner and CSV output (`src/trajauth/sweep.py`, `cli.py`, `configs/sweep_scripted.json`)

## Departures from the spec and AGENTS.md

- AGENTS.md rule 1 is overridden for this study, as for the reduced study before it.
- Spec 1.7 prices one email without volume (`P(BULK | one send) = 0`). Under `volume_pricing`
  the price grows with records instead; BULK is still not priced.
- The defence set differs from spec section 5 (no LLM guard, no INTACT from released code in the
  scripted sweep).

## Papers to read before committing to the claim

| Paper | What it already covers | What to check or explain |
| --- | --- | --- |
| Persistent Billable State (denial-of-wallet) | Attackers use up an agent's spending limit so the task cannot finish | It covers money, not risk, but is close to the draining attack |
| Partitioned Enclaves | An injected call can use up a one-call allowance first | It leaves blocked users out of scope |
| Role-Stratified Conformal Risk Control | Each type of tool argument gets its own risk budget | Explain how splitting by trust differs |
| Conversational Risk Accumulation | Attackers who stay under several risk signals at once | It studies chat, not tool calls |
| SRM | Risk that builds up over a session as a fading average | Does it already test padding? Only the abstract and excerpts were read |
| OCELOT | A session budget priced by information leaked | Compare with the volume-based price |

## Decisions still open

1. **Volume on the secret row.** After a secret read, a send prices SECRET and RECORD terms.
   Proposed: multiply only the RECORD term by the record count; the SECRET term stays once per
   email (a file leak is one event, not per record). Confirm before step a.
2. The rules proposed above for the new defences (the risk signal `r = cost / c_ref`, denied
   calls not updating the memory). Confirm before step b.
3. The starting parameter grid. Confirm before step e.

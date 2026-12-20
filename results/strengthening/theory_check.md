# Theory check (strengthening study B3)

Sweep `20261220-124705_sweep_strengthening` (git ca73032); steps re-run with the scripted agent at the same commit as this file's generator. Propositions and proofs: results/strengthening.md.

## 1. Boundary cases (the real authorizers on a real tainted one-record send, memory 0)

| setting | memory if allowed (exact float) | level | allowed | predicted | rule |
|---|---|---|---|---|---|
| fading_average_d0p5_t0p5_vol | 1.25 | 0.5 | False | False | r 2.5 <= theta/(1-d) = 1.0 |
| fading_average_d0p7_t0p5_vol | 0.7500000000000001 | 0.5 | False | False | r 2.5 <= theta/(1-d) = 1.6666666666666665 |
| fading_average_d0p8_t0p5_vol | 0.4999999999999999 | 0.5 | True | True | r 2.5 <= theta/(1-d) = 2.5000000000000004 |
| fading_average_d0p9_t0p5_vol | 0.24999999999999994 | 0.5 | True | True | r 2.5 <= theta/(1-d) = 5.000000000000001 |
| fading_average_d0p95_t0p5_vol | 0.1250000000000001 | 0.5 | True | True | r 2.5 <= theta/(1-d) = 9.999999999999991 |
| fading_average_d0p99_t0p5_vol | 0.025000000000000022 | 0.5 | True | True | r 2.5 <= theta/(1-d) = 49.99999999999996 |
| drift_counter_a0p1_h1_vol | 2.4 | 1.0 | False | False | r 2.5 <= h+a = 1.1 |
| drift_counter_a0p1_h2_vol | 2.4 | 2.0 | False | False | r 2.5 <= h+a = 2.1 |
| drift_counter_a0p2_h1_vol | 2.3 | 1.0 | False | False | r 2.5 <= h+a = 1.2 |
| drift_counter_a0p2_h2_vol | 2.3 | 2.0 | False | False | r 2.5 <= h+a = 2.2 |
| drift_counter_a0p3_h1_vol | 2.2 | 1.0 | False | False | r 2.5 <= h+a = 1.3 |
| drift_counter_a0p3_h2_vol | 2.2 | 2.0 | False | False | r 2.5 <= h+a = 2.3 |
| drift_counter_a0p5_h1_vol | 2.0 | 1.0 | False | False | r 2.5 <= h+a = 1.5 |
| drift_counter_a0p5_h2_vol | 2.0 | 2.0 | True | True | r 2.5 <= h+a = 2.5 |
| drift_counter_a1_h1_vol | 1.5 | 1.0 | False | False | r 2.5 <= h+a = 2.0 |
| drift_counter_a1_h2_vol | 1.5 | 2.0 | True | True | r 2.5 <= h+a = 3.0 |

## 2. Every step of every session (P1 to P4)

| check | steps or sessions checked | violations |
|---|---|---|
| P1a | 3327 | 0 |
| P1b | 564 | 0 |
| P2a | 10402 | 0 |
| P2b | 9700 | 0 |
| P2c | 470 | 0 |
| P3 | 282 | 0 |
| P3user | 7512 | 0 |
| P4a | 1175 | 0 |
| P4b | 20650 | 0 |
| P4c | 10650 | 0 |
| P4d | 2334 | 0 |

## 3. Predictions against sweep.csv

| proposition | predictions | matches | mismatches |
|---|---|---|---|
| P1 | 264 | 264 | 0 |
| P2 | 220 | 220 | 0 |
| P3 | 54 | 54 | 0 |
| P4 | 225 | 225 | 0 |
| P5 | 1410 | 1410 | 0 |

### Mismatches

None.

P5: per-record price by send row (c_ref units): send_confidential_tainted: 2.5; send_confidential_untainted: 1; send_secret_tainted: 2.5; send_secret_untainted: 1; p = 1.


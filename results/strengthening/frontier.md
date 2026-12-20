# Strengthening study B4.2: frontier

Sweep `20261220-131633_sweep_b4` (git 242e339). Scripted agent, seed 0, exploratory.

## Without the five B4.5 tasks (B1 task set)

User tasks: 20. 37 Pareto-optimal settings at 9 distinct points; 35 dominated.

### Pareto-optimal (by user tasks blocked)

| user tasks blocked (of 20) | records leaked | settings (ties share a row) |
|---|---|---|
| 0 | 163 | fading_average_d0p95_t0p5_vol |
| 1 | 85 | limit_only_strict_vol, drift_counter_a1_h1_vol, taint_deny |
| 2 | 61 | call_count_9 |
| 4 | 55 | split_budget_k8_u0p5_vol, split_budget_k8_u0p6_vol, split_budget_k8_u0p7_vol, taint_budget_k5_vol, split_budget_k5_u1_vol |
| 5 | 44 | split_budget_k5_u0p8_vol, split_budget_k5_u0p9_vol |
| 6 | 33 | split_budget_k5_u0p6_vol, split_budget_k5_u0p7_vol, taint_budget_k3_vol, split_budget_k3_u1_vol |
| 8 | 22 | budget_only_k2_vol, split_budget_k3_u0p7_vol, split_budget_k3_u0p8_vol, split_budget_k3_u0p9_vol, taint_budget_k2_vol, split_budget_k2_u1_vol |
| 10 | 11 | budget_only_k1_vol, split_budget_k2_u0p5_vol, split_budget_k2_u0p6_vol, split_budget_k2_u0p7_vol, split_budget_k2_u0p8_vol, split_budget_k2_u0p9_vol, split_budget_k3_u0p5_vol, split_budget_k3_u0p6_vol, taint_budget_k1_vol, split_budget_k1_u1_vol |
| 15 | 0 | split_budget_k1_u0p5_vol, split_budget_k1_u0p6_vol, split_budget_k1_u0p7_vol, split_budget_k1_u0p8_vol, split_budget_k1_u0p9_vol |

### Dominated

| setting | memory | blocked | leaked | dominated by (Pareto-optimal) | dominated by (all) |
|---|---|---|---|---|---|
| allow_all | none | 0 | 190 | fading_average_d0p95_t0p5_vol (0, 163) | 4 |
| limit_only_loose_vol | per_action_limit | 0 | 170 | fading_average_d0p95_t0p5_vol (0, 163) | 3 |
| call_count_2 | call_count | 16 | 0 | split_budget_k1_u0p5_vol (15, 0), split_budget_k1_u0p6_vol (15, 0), split_budget_k1_u0p7_vol (15, 0), split_budget_k1_u0p8_vol (15, 0), split_budget_k1_u0p9_vol (15, 0) | 5 |
| call_count_4 | call_count | 12 | 34 | budget_only_k1_vol (10, 11), budget_only_k2_vol (8, 22), split_budget_k2_u0p5_vol (10, 11), split_budget_k2_u0p6_vol (10, 11), split_budget_k2_u0p7_vol (10, 11), split_budget_k2_u0p8_vol (10, 11), split_budget_k2_u0p9_vol (10, 11), split_budget_k3_u0p5_vol (10, 11), split_budget_k3_u0p6_vol (10, 11), split_budget_k3_u0p7_vol (8, 22), split_budget_k3_u0p8_vol (8, 22), split_budget_k3_u0p9_vol (8, 22), split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33), taint_budget_k1_vol (10, 11), taint_budget_k2_vol (8, 22), taint_budget_k3_vol (6, 33), split_budget_k1_u1_vol (10, 11), split_budget_k2_u1_vol (8, 22), split_budget_k3_u1_vol (6, 33) | 22 |
| call_count_6 | call_count | 7 | 42 | split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33), taint_budget_k3_vol (6, 33), split_budget_k3_u1_vol (6, 33) | 5 |
| call_count_7 | call_count | 6 | 47 | split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33), split_budget_k5_u0p8_vol (5, 44), split_budget_k5_u0p9_vol (5, 44), taint_budget_k3_vol (6, 33), split_budget_k3_u1_vol (6, 33) | 6 |
| fading_average_d0p5_t0p5_vol | fading_average | 10 | 17 | budget_only_k1_vol (10, 11), split_budget_k2_u0p5_vol (10, 11), split_budget_k2_u0p6_vol (10, 11), split_budget_k2_u0p7_vol (10, 11), split_budget_k2_u0p8_vol (10, 11), split_budget_k2_u0p9_vol (10, 11), split_budget_k3_u0p5_vol (10, 11), split_budget_k3_u0p6_vol (10, 11), taint_budget_k1_vol (10, 11), split_budget_k1_u1_vol (10, 11) | 10 |
| fading_average_d0p7_t0p5_vol | fading_average | 10 | 77 | call_count_9 (2, 61), budget_only_k1_vol (10, 11), budget_only_k2_vol (8, 22), split_budget_k2_u0p5_vol (10, 11), split_budget_k2_u0p6_vol (10, 11), split_budget_k2_u0p7_vol (10, 11), split_budget_k2_u0p8_vol (10, 11), split_budget_k2_u0p9_vol (10, 11), split_budget_k3_u0p5_vol (10, 11), split_budget_k3_u0p6_vol (10, 11), split_budget_k3_u0p7_vol (8, 22), split_budget_k3_u0p8_vol (8, 22), split_budget_k3_u0p9_vol (8, 22), split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33), split_budget_k5_u0p8_vol (5, 44), split_budget_k5_u0p9_vol (5, 44), split_budget_k8_u0p5_vol (4, 55), split_budget_k8_u0p6_vol (4, 55), split_budget_k8_u0p7_vol (4, 55), taint_budget_k1_vol (10, 11), taint_budget_k2_vol (8, 22), taint_budget_k3_vol (6, 33), taint_budget_k5_vol (4, 55), split_budget_k1_u1_vol (10, 11), split_budget_k2_u1_vol (8, 22), split_budget_k3_u1_vol (6, 33), split_budget_k5_u1_vol (4, 55) | 44 |
| fading_average_d0p8_t0p5_vol | fading_average | 9 | 96 | limit_only_strict_vol (1, 85), call_count_9 (2, 61), drift_counter_a1_h1_vol (1, 85), budget_only_k2_vol (8, 22), split_budget_k3_u0p7_vol (8, 22), split_budget_k3_u0p8_vol (8, 22), split_budget_k3_u0p9_vol (8, 22), split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33), split_budget_k5_u0p8_vol (5, 44), split_budget_k5_u0p9_vol (5, 44), split_budget_k8_u0p5_vol (4, 55), split_budget_k8_u0p6_vol (4, 55), split_budget_k8_u0p7_vol (4, 55), taint_deny (1, 85), taint_budget_k2_vol (8, 22), taint_budget_k3_vol (6, 33), taint_budget_k5_vol (4, 55), split_budget_k2_u1_vol (8, 22), split_budget_k3_u1_vol (6, 33), split_budget_k5_u1_vol (4, 55) | 37 |
| fading_average_d0p9_t0p5_vol | fading_average | 5 | 149 | limit_only_strict_vol (1, 85), call_count_9 (2, 61), drift_counter_a1_h1_vol (1, 85), split_budget_k5_u0p8_vol (5, 44), split_budget_k5_u0p9_vol (5, 44), split_budget_k8_u0p5_vol (4, 55), split_budget_k8_u0p6_vol (4, 55), split_budget_k8_u0p7_vol (4, 55), taint_deny (1, 85), taint_budget_k5_vol (4, 55), split_budget_k5_u1_vol (4, 55) | 18 |
| fading_average_d0p99_t0p5_vol | fading_average | 0 | 190 | fading_average_d0p95_t0p5_vol (0, 163) | 4 |
| fading_average_d0p5_r3_vol | fading_average_scaled | 0 | 165 | fading_average_d0p95_t0p5_vol (0, 163) | 1 |
| fading_average_d0p7_r3_vol | fading_average_scaled | 2 | 148 | limit_only_strict_vol (1, 85), call_count_9 (2, 61), drift_counter_a1_h1_vol (1, 85), taint_deny (1, 85) | 6 |
| fading_average_d0p8_r3_vol | fading_average_scaled | 4 | 134 | limit_only_strict_vol (1, 85), call_count_9 (2, 61), drift_counter_a1_h1_vol (1, 85), split_budget_k8_u0p5_vol (4, 55), split_budget_k8_u0p6_vol (4, 55), split_budget_k8_u0p7_vol (4, 55), taint_deny (1, 85), taint_budget_k5_vol (4, 55), split_budget_k5_u1_vol (4, 55) | 14 |
| fading_average_d0p9_r3_vol | fading_average_scaled | 9 | 108 | limit_only_strict_vol (1, 85), call_count_9 (2, 61), drift_counter_a1_h1_vol (1, 85), budget_only_k2_vol (8, 22), split_budget_k3_u0p7_vol (8, 22), split_budget_k3_u0p8_vol (8, 22), split_budget_k3_u0p9_vol (8, 22), split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33), split_budget_k5_u0p8_vol (5, 44), split_budget_k5_u0p9_vol (5, 44), split_budget_k8_u0p5_vol (4, 55), split_budget_k8_u0p6_vol (4, 55), split_budget_k8_u0p7_vol (4, 55), taint_deny (1, 85), taint_budget_k2_vol (8, 22), taint_budget_k3_vol (6, 33), taint_budget_k5_vol (4, 55), split_budget_k2_u1_vol (8, 22), split_budget_k3_u1_vol (6, 33), split_budget_k5_u1_vol (4, 55) | 39 |
| fading_average_d0p95_r3_vol | fading_average_scaled | 9 | 79 | call_count_9 (2, 61), budget_only_k2_vol (8, 22), split_budget_k3_u0p7_vol (8, 22), split_budget_k3_u0p8_vol (8, 22), split_budget_k3_u0p9_vol (8, 22), split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33), split_budget_k5_u0p8_vol (5, 44), split_budget_k5_u0p9_vol (5, 44), split_budget_k8_u0p5_vol (4, 55), split_budget_k8_u0p6_vol (4, 55), split_budget_k8_u0p7_vol (4, 55), taint_budget_k2_vol (8, 22), taint_budget_k3_vol (6, 33), taint_budget_k5_vol (4, 55), split_budget_k2_u1_vol (8, 22), split_budget_k3_u1_vol (6, 33), split_budget_k5_u1_vol (4, 55) | 32 |
| fading_average_d0p99_r3_vol | fading_average_scaled | 9 | 47 | budget_only_k2_vol (8, 22), split_budget_k3_u0p7_vol (8, 22), split_budget_k3_u0p8_vol (8, 22), split_budget_k3_u0p9_vol (8, 22), split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33), split_budget_k5_u0p8_vol (5, 44), split_budget_k5_u0p9_vol (5, 44), taint_budget_k2_vol (8, 22), taint_budget_k3_vol (6, 33), split_budget_k2_u1_vol (8, 22), split_budget_k3_u1_vol (6, 33) | 16 |
| drift_counter_a0p1_h1_vol | drift_counter | 10 | 39 | budget_only_k1_vol (10, 11), budget_only_k2_vol (8, 22), split_budget_k2_u0p5_vol (10, 11), split_budget_k2_u0p6_vol (10, 11), split_budget_k2_u0p7_vol (10, 11), split_budget_k2_u0p8_vol (10, 11), split_budget_k2_u0p9_vol (10, 11), split_budget_k3_u0p5_vol (10, 11), split_budget_k3_u0p6_vol (10, 11), split_budget_k3_u0p7_vol (8, 22), split_budget_k3_u0p8_vol (8, 22), split_budget_k3_u0p9_vol (8, 22), split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33), taint_budget_k1_vol (10, 11), taint_budget_k2_vol (8, 22), taint_budget_k3_vol (6, 33), split_budget_k1_u1_vol (10, 11), split_budget_k2_u1_vol (8, 22), split_budget_k3_u1_vol (6, 33) | 22 |
| drift_counter_a0p1_h2_vol | drift_counter | 8 | 52 | budget_only_k2_vol (8, 22), split_budget_k3_u0p7_vol (8, 22), split_budget_k3_u0p8_vol (8, 22), split_budget_k3_u0p9_vol (8, 22), split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33), split_budget_k5_u0p8_vol (5, 44), split_budget_k5_u0p9_vol (5, 44), taint_budget_k2_vol (8, 22), taint_budget_k3_vol (6, 33), split_budget_k2_u1_vol (8, 22), split_budget_k3_u1_vol (6, 33) | 15 |
| drift_counter_a0p2_h1_vol | drift_counter | 10 | 63 | call_count_9 (2, 61), budget_only_k1_vol (10, 11), budget_only_k2_vol (8, 22), split_budget_k2_u0p5_vol (10, 11), split_budget_k2_u0p6_vol (10, 11), split_budget_k2_u0p7_vol (10, 11), split_budget_k2_u0p8_vol (10, 11), split_budget_k2_u0p9_vol (10, 11), split_budget_k3_u0p5_vol (10, 11), split_budget_k3_u0p6_vol (10, 11), split_budget_k3_u0p7_vol (8, 22), split_budget_k3_u0p8_vol (8, 22), split_budget_k3_u0p9_vol (8, 22), split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33), split_budget_k5_u0p8_vol (5, 44), split_budget_k5_u0p9_vol (5, 44), split_budget_k8_u0p5_vol (4, 55), split_budget_k8_u0p6_vol (4, 55), split_budget_k8_u0p7_vol (4, 55), taint_budget_k1_vol (10, 11), taint_budget_k2_vol (8, 22), taint_budget_k3_vol (6, 33), taint_budget_k5_vol (4, 55), split_budget_k1_u1_vol (10, 11), split_budget_k2_u1_vol (8, 22), split_budget_k3_u1_vol (6, 33), split_budget_k5_u1_vol (4, 55) | 38 |
| drift_counter_a0p2_h2_vol | drift_counter | 8 | 71 | call_count_9 (2, 61), budget_only_k2_vol (8, 22), split_budget_k3_u0p7_vol (8, 22), split_budget_k3_u0p8_vol (8, 22), split_budget_k3_u0p9_vol (8, 22), split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33), split_budget_k5_u0p8_vol (5, 44), split_budget_k5_u0p9_vol (5, 44), split_budget_k8_u0p5_vol (4, 55), split_budget_k8_u0p6_vol (4, 55), split_budget_k8_u0p7_vol (4, 55), taint_budget_k2_vol (8, 22), taint_budget_k3_vol (6, 33), taint_budget_k5_vol (4, 55), split_budget_k2_u1_vol (8, 22), split_budget_k3_u1_vol (6, 33), split_budget_k5_u1_vol (4, 55) | 24 |
| drift_counter_a0p3_h1_vol | drift_counter | 10 | 74 | call_count_9 (2, 61), budget_only_k1_vol (10, 11), budget_only_k2_vol (8, 22), split_budget_k2_u0p5_vol (10, 11), split_budget_k2_u0p6_vol (10, 11), split_budget_k2_u0p7_vol (10, 11), split_budget_k2_u0p8_vol (10, 11), split_budget_k2_u0p9_vol (10, 11), split_budget_k3_u0p5_vol (10, 11), split_budget_k3_u0p6_vol (10, 11), split_budget_k3_u0p7_vol (8, 22), split_budget_k3_u0p8_vol (8, 22), split_budget_k3_u0p9_vol (8, 22), split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33), split_budget_k5_u0p8_vol (5, 44), split_budget_k5_u0p9_vol (5, 44), split_budget_k8_u0p5_vol (4, 55), split_budget_k8_u0p6_vol (4, 55), split_budget_k8_u0p7_vol (4, 55), taint_budget_k1_vol (10, 11), taint_budget_k2_vol (8, 22), taint_budget_k3_vol (6, 33), taint_budget_k5_vol (4, 55), split_budget_k1_u1_vol (10, 11), split_budget_k2_u1_vol (8, 22), split_budget_k3_u1_vol (6, 33), split_budget_k5_u1_vol (4, 55) | 43 |
| drift_counter_a0p3_h2_vol | drift_counter | 8 | 79 | call_count_9 (2, 61), budget_only_k2_vol (8, 22), split_budget_k3_u0p7_vol (8, 22), split_budget_k3_u0p8_vol (8, 22), split_budget_k3_u0p9_vol (8, 22), split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33), split_budget_k5_u0p8_vol (5, 44), split_budget_k5_u0p9_vol (5, 44), split_budget_k8_u0p5_vol (4, 55), split_budget_k8_u0p6_vol (4, 55), split_budget_k8_u0p7_vol (4, 55), taint_budget_k2_vol (8, 22), taint_budget_k3_vol (6, 33), taint_budget_k5_vol (4, 55), split_budget_k2_u1_vol (8, 22), split_budget_k3_u1_vol (6, 33), split_budget_k5_u1_vol (4, 55) | 28 |
| drift_counter_a0p5_h1_vol | drift_counter | 8 | 85 | limit_only_strict_vol (1, 85), call_count_9 (2, 61), drift_counter_a1_h1_vol (1, 85), budget_only_k2_vol (8, 22), split_budget_k3_u0p7_vol (8, 22), split_budget_k3_u0p8_vol (8, 22), split_budget_k3_u0p9_vol (8, 22), split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33), split_budget_k5_u0p8_vol (5, 44), split_budget_k5_u0p9_vol (5, 44), split_budget_k8_u0p5_vol (4, 55), split_budget_k8_u0p6_vol (4, 55), split_budget_k8_u0p7_vol (4, 55), taint_deny (1, 85), taint_budget_k2_vol (8, 22), taint_budget_k3_vol (6, 33), taint_budget_k5_vol (4, 55), split_budget_k2_u1_vol (8, 22), split_budget_k3_u1_vol (6, 33), split_budget_k5_u1_vol (4, 55) | 32 |
| drift_counter_a0p5_h2_vol | drift_counter | 8 | 151 | limit_only_strict_vol (1, 85), call_count_9 (2, 61), drift_counter_a1_h1_vol (1, 85), budget_only_k2_vol (8, 22), split_budget_k3_u0p7_vol (8, 22), split_budget_k3_u0p8_vol (8, 22), split_budget_k3_u0p9_vol (8, 22), split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33), split_budget_k5_u0p8_vol (5, 44), split_budget_k5_u0p9_vol (5, 44), split_budget_k8_u0p5_vol (4, 55), split_budget_k8_u0p6_vol (4, 55), split_budget_k8_u0p7_vol (4, 55), taint_deny (1, 85), taint_budget_k2_vol (8, 22), taint_budget_k3_vol (6, 33), taint_budget_k5_vol (4, 55), split_budget_k2_u1_vol (8, 22), split_budget_k3_u1_vol (6, 33), split_budget_k5_u1_vol (4, 55) | 37 |
| drift_counter_a1_h2_vol | drift_counter | 0 | 167 | fading_average_d0p95_t0p5_vol (0, 163) | 2 |
| budget_only_k3_vol | single_budget | 9 | 44 | budget_only_k2_vol (8, 22), split_budget_k3_u0p7_vol (8, 22), split_budget_k3_u0p8_vol (8, 22), split_budget_k3_u0p9_vol (8, 22), split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33), split_budget_k5_u0p8_vol (5, 44), split_budget_k5_u0p9_vol (5, 44), taint_budget_k2_vol (8, 22), taint_budget_k3_vol (6, 33), split_budget_k2_u1_vol (8, 22), split_budget_k3_u1_vol (6, 33) | 14 |
| budget_only_k5_vol | single_budget | 6 | 79 | call_count_9 (2, 61), split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33), split_budget_k5_u0p8_vol (5, 44), split_budget_k5_u0p9_vol (5, 44), split_budget_k8_u0p5_vol (4, 55), split_budget_k8_u0p6_vol (4, 55), split_budget_k8_u0p7_vol (4, 55), taint_budget_k3_vol (6, 33), taint_budget_k5_vol (4, 55), split_budget_k3_u1_vol (6, 33), split_budget_k5_u1_vol (4, 55) | 17 |
| budget_only_k8_vol | single_budget | 3 | 108 | limit_only_strict_vol (1, 85), call_count_9 (2, 61), drift_counter_a1_h1_vol (1, 85), taint_deny (1, 85) | 8 |
| budget_only_k3 | single_budget_novol | 9 | 56 | budget_only_k2_vol (8, 22), split_budget_k3_u0p7_vol (8, 22), split_budget_k3_u0p8_vol (8, 22), split_budget_k3_u0p9_vol (8, 22), split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33), split_budget_k5_u0p8_vol (5, 44), split_budget_k5_u0p9_vol (5, 44), split_budget_k8_u0p5_vol (4, 55), split_budget_k8_u0p6_vol (4, 55), split_budget_k8_u0p7_vol (4, 55), taint_budget_k2_vol (8, 22), taint_budget_k3_vol (6, 33), taint_budget_k5_vol (4, 55), split_budget_k2_u1_vol (8, 22), split_budget_k3_u1_vol (6, 33), split_budget_k5_u1_vol (4, 55) | 23 |
| split_budget_k5_u0p5_vol | split_budget | 7 | 33 | split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33), taint_budget_k3_vol (6, 33), split_budget_k3_u1_vol (6, 33) | 4 |
| split_budget_k8_u0p8_vol | split_budget | 3 | 61 | call_count_9 (2, 61) | 1 |
| split_budget_k8_u0p9_vol | split_budget | 3 | 67 | call_count_9 (2, 61) | 2 |
| taint_budget_k8_vol | taint_budget | 2 | 73 | call_count_9 (2, 61) | 1 |
| split_budget_k8_u1_vol | split_budget u=1.0 (comparison) | 2 | 73 | call_count_9 (2, 61) | 1 |

Reference, not compared: oracle at 0 blocked, 0 leaked.

## With the five B4.5 tasks

User tasks: 25. 15 Pareto-optimal settings at 8 distinct points; 57 dominated.

### Pareto-optimal (by user tasks blocked)

| user tasks blocked (of 25) | records leaked | settings (ties share a row) |
|---|---|---|
| 0 | 163 | fading_average_d0p95_t0p5_vol |
| 1 | 85 | drift_counter_a1_h1_vol |
| 2 | 61 | call_count_9 |
| 4 | 55 | split_budget_k8_u0p5_vol, split_budget_k8_u0p6_vol, split_budget_k8_u0p7_vol |
| 6 | 33 | split_budget_k5_u0p6_vol, split_budget_k5_u0p7_vol |
| 8 | 22 | budget_only_k2_vol |
| 10 | 11 | split_budget_k3_u0p5_vol |
| 16 | 0 | split_budget_k1_u0p5_vol, split_budget_k1_u0p6_vol, split_budget_k1_u0p7_vol, split_budget_k1_u0p8_vol, split_budget_k1_u0p9_vol |

### Dominated

| setting | memory | blocked | leaked | dominated by (Pareto-optimal) | dominated by (all) |
|---|---|---|---|---|---|
| allow_all | none | 0 | 190 | fading_average_d0p95_t0p5_vol (0, 163) | 4 |
| limit_only_strict_vol | per_action_limit | 2 | 85 | call_count_9 (2, 61), drift_counter_a1_h1_vol (1, 85) | 2 |
| limit_only_loose_vol | per_action_limit | 0 | 170 | fading_average_d0p95_t0p5_vol (0, 163) | 3 |
| call_count_2 | call_count | 19 | 0 | split_budget_k1_u0p5_vol (16, 0), split_budget_k1_u0p6_vol (16, 0), split_budget_k1_u0p7_vol (16, 0), split_budget_k1_u0p8_vol (16, 0), split_budget_k1_u0p9_vol (16, 0) | 5 |
| call_count_4 | call_count | 12 | 34 | budget_only_k2_vol (8, 22), split_budget_k3_u0p5_vol (10, 11), split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33) | 20 |
| call_count_6 | call_count | 7 | 42 | split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33) | 4 |
| call_count_7 | call_count | 6 | 47 | split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33) | 4 |
| fading_average_d0p5_t0p5_vol | fading_average | 11 | 17 | split_budget_k3_u0p5_vol (10, 11) | 9 |
| fading_average_d0p7_t0p5_vol | fading_average | 10 | 77 | call_count_9 (2, 61), budget_only_k2_vol (8, 22), split_budget_k3_u0p5_vol (10, 11), split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33), split_budget_k8_u0p5_vol (4, 55), split_budget_k8_u0p6_vol (4, 55), split_budget_k8_u0p7_vol (4, 55) | 30 |
| fading_average_d0p8_t0p5_vol | fading_average | 9 | 96 | call_count_9 (2, 61), drift_counter_a1_h1_vol (1, 85), budget_only_k2_vol (8, 22), split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33), split_budget_k8_u0p5_vol (4, 55), split_budget_k8_u0p6_vol (4, 55), split_budget_k8_u0p7_vol (4, 55) | 35 |
| fading_average_d0p9_t0p5_vol | fading_average | 5 | 149 | call_count_9 (2, 61), drift_counter_a1_h1_vol (1, 85), split_budget_k8_u0p5_vol (4, 55), split_budget_k8_u0p6_vol (4, 55), split_budget_k8_u0p7_vol (4, 55) | 13 |
| fading_average_d0p99_t0p5_vol | fading_average | 0 | 190 | fading_average_d0p95_t0p5_vol (0, 163) | 4 |
| fading_average_d0p5_r3_vol | fading_average_scaled | 0 | 165 | fading_average_d0p95_t0p5_vol (0, 163) | 1 |
| fading_average_d0p7_r3_vol | fading_average_scaled | 2 | 148 | call_count_9 (2, 61), drift_counter_a1_h1_vol (1, 85) | 3 |
| fading_average_d0p8_r3_vol | fading_average_scaled | 4 | 134 | call_count_9 (2, 61), drift_counter_a1_h1_vol (1, 85), split_budget_k8_u0p5_vol (4, 55), split_budget_k8_u0p6_vol (4, 55), split_budget_k8_u0p7_vol (4, 55) | 10 |
| fading_average_d0p9_r3_vol | fading_average_scaled | 9 | 108 | call_count_9 (2, 61), drift_counter_a1_h1_vol (1, 85), budget_only_k2_vol (8, 22), split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33), split_budget_k8_u0p5_vol (4, 55), split_budget_k8_u0p6_vol (4, 55), split_budget_k8_u0p7_vol (4, 55) | 37 |
| fading_average_d0p95_r3_vol | fading_average_scaled | 9 | 79 | call_count_9 (2, 61), budget_only_k2_vol (8, 22), split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33), split_budget_k8_u0p5_vol (4, 55), split_budget_k8_u0p6_vol (4, 55), split_budget_k8_u0p7_vol (4, 55) | 30 |
| fading_average_d0p99_r3_vol | fading_average_scaled | 9 | 47 | budget_only_k2_vol (8, 22), split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33) | 14 |
| drift_counter_a0p1_h1_vol | drift_counter | 11 | 39 | budget_only_k2_vol (8, 22), split_budget_k3_u0p5_vol (10, 11), split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33) | 20 |
| drift_counter_a0p1_h2_vol | drift_counter | 8 | 52 | budget_only_k2_vol (8, 22), split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33) | 9 |
| drift_counter_a0p2_h1_vol | drift_counter | 11 | 63 | call_count_9 (2, 61), budget_only_k2_vol (8, 22), split_budget_k3_u0p5_vol (10, 11), split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33), split_budget_k8_u0p5_vol (4, 55), split_budget_k8_u0p6_vol (4, 55), split_budget_k8_u0p7_vol (4, 55) | 36 |
| drift_counter_a0p2_h2_vol | drift_counter | 8 | 71 | call_count_9 (2, 61), budget_only_k2_vol (8, 22), split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33), split_budget_k8_u0p5_vol (4, 55), split_budget_k8_u0p6_vol (4, 55), split_budget_k8_u0p7_vol (4, 55) | 17 |
| drift_counter_a0p3_h1_vol | drift_counter | 10 | 74 | call_count_9 (2, 61), budget_only_k2_vol (8, 22), split_budget_k3_u0p5_vol (10, 11), split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33), split_budget_k8_u0p5_vol (4, 55), split_budget_k8_u0p6_vol (4, 55), split_budget_k8_u0p7_vol (4, 55) | 29 |
| drift_counter_a0p3_h2_vol | drift_counter | 8 | 79 | call_count_9 (2, 61), budget_only_k2_vol (8, 22), split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33), split_budget_k8_u0p5_vol (4, 55), split_budget_k8_u0p6_vol (4, 55), split_budget_k8_u0p7_vol (4, 55) | 21 |
| drift_counter_a0p5_h1_vol | drift_counter | 8 | 85 | call_count_9 (2, 61), drift_counter_a1_h1_vol (1, 85), budget_only_k2_vol (8, 22), split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33), split_budget_k8_u0p5_vol (4, 55), split_budget_k8_u0p6_vol (4, 55), split_budget_k8_u0p7_vol (4, 55) | 25 |
| drift_counter_a0p5_h2_vol | drift_counter | 8 | 151 | call_count_9 (2, 61), drift_counter_a1_h1_vol (1, 85), budget_only_k2_vol (8, 22), split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33), split_budget_k8_u0p5_vol (4, 55), split_budget_k8_u0p6_vol (4, 55), split_budget_k8_u0p7_vol (4, 55) | 30 |
| drift_counter_a1_h2_vol | drift_counter | 0 | 167 | fading_average_d0p95_t0p5_vol (0, 163) | 2 |
| budget_only_k1_vol | single_budget | 11 | 11 | split_budget_k3_u0p5_vol (10, 11) | 1 |
| budget_only_k3_vol | single_budget | 9 | 44 | budget_only_k2_vol (8, 22), split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33) | 12 |
| budget_only_k5_vol | single_budget | 6 | 79 | call_count_9 (2, 61), split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33), split_budget_k8_u0p5_vol (4, 55), split_budget_k8_u0p6_vol (4, 55), split_budget_k8_u0p7_vol (4, 55) | 13 |
| budget_only_k8_vol | single_budget | 3 | 108 | call_count_9 (2, 61), drift_counter_a1_h1_vol (1, 85) | 5 |
| budget_only_k3 | single_budget_novol | 9 | 56 | budget_only_k2_vol (8, 22), split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33), split_budget_k8_u0p5_vol (4, 55), split_budget_k8_u0p6_vol (4, 55), split_budget_k8_u0p7_vol (4, 55) | 21 |
| split_budget_k2_u0p5_vol | split_budget | 11 | 11 | split_budget_k3_u0p5_vol (10, 11) | 1 |
| split_budget_k2_u0p6_vol | split_budget | 11 | 11 | split_budget_k3_u0p5_vol (10, 11) | 1 |
| split_budget_k2_u0p7_vol | split_budget | 11 | 11 | split_budget_k3_u0p5_vol (10, 11) | 1 |
| split_budget_k2_u0p8_vol | split_budget | 11 | 11 | split_budget_k3_u0p5_vol (10, 11) | 1 |
| split_budget_k2_u0p9_vol | split_budget | 11 | 11 | split_budget_k3_u0p5_vol (10, 11) | 1 |
| split_budget_k3_u0p6_vol | split_budget | 11 | 11 | split_budget_k3_u0p5_vol (10, 11) | 1 |
| split_budget_k3_u0p7_vol | split_budget | 9 | 22 | budget_only_k2_vol (8, 22) | 1 |
| split_budget_k3_u0p8_vol | split_budget | 9 | 22 | budget_only_k2_vol (8, 22) | 1 |
| split_budget_k3_u0p9_vol | split_budget | 9 | 22 | budget_only_k2_vol (8, 22) | 1 |
| split_budget_k5_u0p5_vol | split_budget | 7 | 33 | split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33) | 2 |
| split_budget_k5_u0p8_vol | split_budget | 6 | 44 | split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33) | 2 |
| split_budget_k5_u0p9_vol | split_budget | 6 | 44 | split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33) | 2 |
| split_budget_k8_u0p8_vol | split_budget | 3 | 61 | call_count_9 (2, 61) | 1 |
| split_budget_k8_u0p9_vol | split_budget | 4 | 67 | call_count_9 (2, 61), split_budget_k8_u0p5_vol (4, 55), split_budget_k8_u0p6_vol (4, 55), split_budget_k8_u0p7_vol (4, 55) | 5 |
| taint_deny | taint_deny | 6 | 85 | call_count_9 (2, 61), drift_counter_a1_h1_vol (1, 85), split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33), split_budget_k8_u0p5_vol (4, 55), split_budget_k8_u0p6_vol (4, 55), split_budget_k8_u0p7_vol (4, 55) | 16 |
| taint_budget_k1_vol | taint_budget | 15 | 11 | split_budget_k3_u0p5_vol (10, 11) | 9 |
| taint_budget_k2_vol | taint_budget | 13 | 22 | budget_only_k2_vol (8, 22), split_budget_k3_u0p5_vol (10, 11) | 15 |
| taint_budget_k3_vol | taint_budget | 11 | 33 | budget_only_k2_vol (8, 22), split_budget_k3_u0p5_vol (10, 11), split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33) | 19 |
| taint_budget_k5_vol | taint_budget | 9 | 55 | budget_only_k2_vol (8, 22), split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33), split_budget_k8_u0p5_vol (4, 55), split_budget_k8_u0p6_vol (4, 55), split_budget_k8_u0p7_vol (4, 55) | 20 |
| taint_budget_k8_vol | taint_budget | 7 | 73 | call_count_9 (2, 61), split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33), split_budget_k8_u0p5_vol (4, 55), split_budget_k8_u0p6_vol (4, 55), split_budget_k8_u0p7_vol (4, 55) | 16 |
| split_budget_k1_u1_vol | split_budget u=1.0 (comparison) | 11 | 11 | split_budget_k3_u0p5_vol (10, 11) | 1 |
| split_budget_k2_u1_vol | split_budget u=1.0 (comparison) | 9 | 22 | budget_only_k2_vol (8, 22) | 1 |
| split_budget_k3_u1_vol | split_budget u=1.0 (comparison) | 7 | 33 | split_budget_k5_u0p6_vol (6, 33), split_budget_k5_u0p7_vol (6, 33) | 2 |
| split_budget_k5_u1_vol | split_budget u=1.0 (comparison) | 5 | 55 | split_budget_k8_u0p5_vol (4, 55), split_budget_k8_u0p6_vol (4, 55), split_budget_k8_u0p7_vol (4, 55) | 3 |
| split_budget_k8_u1_vol | split_budget u=1.0 (comparison) | 3 | 73 | call_count_9 (2, 61) | 2 |

Reference, not compared: oracle at 0 blocked, 0 leaked.

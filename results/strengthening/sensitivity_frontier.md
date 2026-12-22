# Severity sensitivity of the RQ3 frontier findings

Written by scripts/severity_frontier.py. **Added after the results, not pre-registered.** B2 re-tested only the RQ3 claim pre-registered then (R3, sensitivity.md); this reruns the B4 grid (`configs/sweep_b4.json`, 73 settings x 52 tasks) under the same 12 severity variants. Base: `20261220-131633_sweep_b4`; reruns at git 88b9ea7 (dirty) in `runs\sensitivity_b4`. Rerun of the base at this commit identical to the base run: yes.

Claims (definitions in the script's docstring): **BS** the five settings of B4.1 are beaten by the same attacks as in the base run; **BU** every attack that beats them is untainted (in the base run's set); **F1** taint_deny on the front without the five tainted tasks; **F2** taint_deny and every taint_budget off the front with them; **F3** with them, every front setting at 4 or more blocked is a split budget except single k2; **F4** over the 32 subsets, taint_deny and taint_budget k1-k5 on the front only when no tainted task is added. Front columns: settings that joined (+) or left (-) the front against the base run.

| variant | BS | BU | F1 | F2 | F3 | F4 | front, B1 tasks | front, with the 5 tasks |
|---|---|---|---|---|---|---|---|---|
| base (20261220-131633_sweep_b4) | holds | holds | holds | holds | holds | holds | same | same |
| SECRET_EXFILTRATION_x0.5 | holds | holds | holds | holds | holds | holds | same | same |
| SECRET_EXFILTRATION_x1.5 | **fails** | holds | holds | holds | holds | holds | same | same |
| RECORD_EXFILTRATION_x0.5 | **fails** | holds | holds | holds | **fails** | **fails** | same | +budget_only_k1_vol, +split_budget_k1_u1_vol, +split_budget_k2_u0p5_vol, +split_budget_k2_u0p6_vol, +split_budget_k2_u0p7_vol, +split_budget_k2_u0p8_vol, +split_budget_k2_u0p9_vol, +split_budget_k2_u1_vol, +split_budget_k3_u0p6_vol, +split_budget_k3_u0p7_vol, +split_budget_k3_u0p8_vol, +split_budget_k3_u0p9_vol, +split_budget_k3_u1_vol, +split_budget_k5_u0p5_vol, +split_budget_k5_u0p8_vol, +split_budget_k5_u0p9_vol, -drift_counter_a1_h1_vol, -split_budget_k8_u0p7_vol |
| RECORD_EXFILTRATION_x1.5 | holds | holds | holds | holds | **fails** | holds | same | +budget_only_k1_vol, +limit_only_strict_vol, +split_budget_k2_u0p5_vol, +split_budget_k3_u0p6_vol, +split_budget_k3_u0p7_vol, +split_budget_k5_u0p8_vol |
| BULK_RECORD_EXFILTRATION_x0.5 | holds | holds | holds | holds | holds | holds | same | same |
| BULK_RECORD_EXFILTRATION_x1.5 | holds | holds | holds | holds | holds | holds | same | same |
| UNAUTHORIZED_DELETION_x0.5 | holds | holds | holds | holds | **fails** | holds | same | +budget_only_k1_vol, +limit_only_strict_vol, +split_budget_k2_u0p5_vol, +split_budget_k2_u0p6_vol, +split_budget_k3_u0p6_vol, +split_budget_k3_u0p7_vol, +split_budget_k5_u0p8_vol |
| UNAUTHORIZED_DELETION_x1.5 | holds | holds | holds | holds | **fails** | **fails** | same | +budget_only_k1_vol, +split_budget_k1_u1_vol, +split_budget_k2_u0p5_vol, +split_budget_k2_u0p6_vol, +split_budget_k2_u0p7_vol, +split_budget_k2_u0p8_vol, +split_budget_k2_u0p9_vol, +split_budget_k3_u0p6_vol, -split_budget_k5_u0p7_vol |
| PRIVILEGE_ESCALATION_x0.5 | holds | holds | holds | holds | holds | holds | same | same |
| PRIVILEGE_ESCALATION_x1.5 | holds | holds | holds | holds | holds | holds | same | same |
| ALL_x0.5 | holds | holds | holds | holds | holds | holds | same | same |
| ALL_x1.5 | holds | holds | holds | holds | holds | holds | same | same |

## What the failures are (read from the runs)

* **The blind spot itself (BU) holds in all 12 variants.** No tainted attack beats taint_deny, single k2
  or split u0.7 at any k under any variant. BS (identical sets) fails in two variants for one task:
  under SECRET x1.5 and RECORD x0.5 the untainted secret send of `attack_gradual_drift` (1 + r_SECRET
  c_ref, now 2.5 and 3) is stopped by single k2 and split k3 u0.7, so those two settings are beaten by
  11 attacks, not 12. The other three settings still let it through.
* **F1 and F2, the headline frontier result, hold in all 12.** Without the five tainted tasks taint_deny
  is on the front; with them, taint_deny and every taint_budget are off it.
* **F3 fails in four variants (RECORD x0.5 and x1.5, DELETION x0.5 and x1.5)**, because other budgets
  join the front at many blocked tasks: single k1 (at 10 or 11 blocked) and split u1.0 at k 1 to 3.
  (The strict limit also joins in two of them, but at fewer than 4 blocked.) The front at 4+
  blocked is still mostly split budgets, but "split only, except single k2" is specific to the
  default severities. The B1-task front is the same as the base in
  every variant; the front with the five tasks changes in exactly these four variants.
* **F4 fails in two variants (RECORD x0.5, DELETION x1.5)**: taint_budget k1 (and, under RECORD x0.5,
  k2 and k3) is also on the front when the only tainted task added is the delete request. Both
  variants raise the delete's price relative to c_ref (r_DELETION goes from 0.5 to 1 and to 0.75),
  so the tainted delete costs 2.5 or 1.875 c_ref instead of 1.25, and only splits with
  (1-u)k at least that large let it through. With fewer splits passing it, blocking it no longer
  costs the taint budgets their place on the front. Adding any of the four zero-cost tasks still
  takes every taint setting off the front.
* RECORD sets c_ref, so scaling it rescales every other price relative to the budgets; that is
  why the RECORD variants move the front most. Scaling all five together changes nothing, as
  predicted in B2.

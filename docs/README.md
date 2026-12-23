# docs/

What each file in this folder is, and its status.

| File | What it is | Status |
| --- | --- | --- |
| [strengthening_plan.md](strengthening_plan.md) | The pre-registration of the strengthening study (parts B and C: taint baselines, oracle, severity sensitivity, theory check, frontier, stronger-attack study on Kaggle). | Pre-registered on 2026-12-20, with dated amendments 1 to 3. |
| [phase0_spec.md](phase0_spec.md) | The design spec: pricing, budgets, settings, tasks and analysis plan. Its section 1.7 is the source of the reasons for each P(h\|a) value given in the paper's Appendix A. | Still DRAFT, never frozen (see AGENTS.md, rule 1). |
| [novelty_plan.md](novelty_plan.md) | Notes on related work written before the paper, and the plan and dated decisions for the attacks on session risk memory and the split budget. It names INTACT, which the paper dropped because no reference for it could be found. | Planning record, kept as written. |
| [reduced_study.md](reduced_study.md) | The reduced exploratory study of 2026-12-10, and the recorded override of AGENTS.md rule 1. | Superseded on 2026-12-17 by novelty_plan.md; kept as written. |
| [pilot_plan.md](pilot_plan.md) | The plan for the 7B pilot on Kaggle. | Planning record, kept as written. |
| [freeze_checklist.md](freeze_checklist.md) | The items to settle before the spec could be frozen. | Planning record, kept as written. |
| [post_freeze_checklist.md](post_freeze_checklist.md) | The work planned for after the freeze. | Planning record, kept as written. |
| [log_schema.md](log_schema.md) | Every field in the logs and sweep outputs. | Current; updated with every log change (AGENTS.md, rule 7). |
| [kaggle.md](kaggle.md) | How to run the real-model experiments on a free Kaggle GPU, and the notebooks for the LLM subset. | Current. |
| [demo.md](demo.md) | The demo app (replay, compare and live modes) and a five-minute demo script. | Current. |

Where these documents differ from the paper or from results/, the paper and results/ are the final account.

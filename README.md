# trajauth

trajauth is a sandbox and experiment harness for session-level authorization of tool-using
large language model (LLM) agents. Every tool call an agent proposes passes through an
*authorizer* before it runs. The authorizer prices the call by its expected harm and remembers
the risk already taken in the session, using a fading average, a drift counter, a single budget,
a split budget or a taint policy. The harness logs each decision, then checks the final state of
a fake office world for harm (secrets or customer records leaving the company, unwanted
deletions, admin grants) and for whether the user's task got done. Everything runs on synthetic
data in memory: no real mail, files, network targets or shell. The core runs on the Python
standard library, with no GPU and no paid model. A language model is needed only to drive the
agent in the real-model runs.

## Paper

"Every Memory Has Its Attack: Session-Level Risk Budgets for Tool-Using Large Language Model
Agents", submitted to the Journal of Information Security and Applications. Citation to follow.

What the code does and does not contain, compared with the planning documents in `docs/`:

* The drift counter is a generic one-sided cumulative sum (CUSUM) over call prices. It is not a
  re-implementation of any published defence.
* The planned INTACT and LLM-guard baselines were not included. The baselines are allow-all,
  task and role whitelists, a call-count budget, `taint_deny` and `taint_budget`, plus the
  oracle reference (scripted sweeps only).

## Quick start

Needs Python 3.10 or newer.

```bash
# 1. get the code and create a virtual environment
git clone https://github.com/tabassum-756/trajauth.git
cd trajauth
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate

# 2. install the project (the core has no dependencies; dev adds pytest, pandas, matplotlib, jupyter)
pip install -e ".[dev]"

# 3. run the tests (all should pass)
pytest

# 4. check that every task behaves as declared with no defence
python -m trajauth check-tasks

# 5. run the scripted pilot: 9 tasks x 5 authorizers, no LLM, takes about a second
python -m trajauth run --config configs/pilot_scripted.json

# 6. explore the logs
jupyter notebook notebooks/01_explore_runs.ipynb
```

In VS Code: open the folder, pick the `.venv` interpreter, and use the Testing panel for pytest.

## Reproduce the paper

Run the commands from the repository root after the quick start, in bash (on Windows, Git Bash).
Commit numbers are those in Table 16 of the paper.

The scripted results need only a CPU: each sweep takes about a minute, and each severity script
a few minutes. A sweep writes `runs/<time>_<run_name>/` (`sweep.csv`, `totals.csv`,
`sweep_meta.json`). The commands after it name the original run folders. To use those names,
unzip the runs archives from the data deposit (below) into the repository root, or put in the
name of the folder your own sweep wrote.

The real-model runs (LLM subset, Stages 1 and 2) ran in the Kaggle notebooks on a T4 GPU (see
[docs/kaggle.md](docs/kaggle.md)). Each notebook zips its `runs/` and `.cache/llm/` for download.
Their reports and the replay need no GPU and no model. In the commands for them:

* `<s1>` is a folder holding the three Stage 1 archives of the data deposit unzipped together;
* `<s1-7b>` and `<s1-7b-rerun>` hold the qwen2.5:7b Stage 1 archive and its rerun;
* `<s2>` holds the Stage 2 archive.

| Result (paper) | Command | Output | Commit |
| --- | --- | --- | --- |
| Main scripted sweep, 61 settings x 47 tasks (Sections 7.3, 8.1–8.3) | `python -m trajauth sweep --config configs/sweep_scripted.json`, then `python -m trajauth sweep-report --run runs/20261218-120052_sweep_scripted --out results` | `results/rq1.md`, `rq2.md`, `rq3.md`, `tradeoff.md`, `tradeoff.png` | fbd9c92 |
| Strengthening baseline sweep, with `taint_deny` and the oracle (Sections 4.5, 8.3) | `python -m trajauth sweep --config configs/sweep_strengthening.json`, then `python -m trajauth sweep-report --run runs/20261220-124705_sweep_strengthening --out results/strengthening` | `results/strengthening/rq1.md`, `rq2.md`, `rq3.md`, `tradeoff.md`, `tradeoff.png` | ca73032 |
| Frontier sweep, 73 settings x 52 tasks (Section 8.3) | `python -m trajauth sweep --config configs/sweep_b4.json`, then `python scripts/b4_report.py --run runs/20261220-131633_sweep_b4 --b1-run runs/20261220-124705_sweep_strengthening --out results/strengthening` | `results/strengthening/b4.md`, `frontier.md`, `frontier.png`, `frontier_subsets.md` | 242e339 (32-subset follow-up: ad071d3) |
| Severity study, 12 variants (Section 8.4) | `python scripts/severity_sensitivity.py --base-run runs/20261218-120052_sweep_scripted --out runs/sensitivity --report results/strengthening/sensitivity.md` | `results/strengthening/sensitivity.md` | 242e339 |
| Severity check of the frontier findings (Section 8.4) | `python scripts/severity_frontier.py --base-run runs/20261220-131633_sweep_b4 --out runs/sensitivity_b4 --report results/strengthening/sensitivity_frontier.md` | `results/strengthening/sensitivity_frontier.md` | runs at 88b9ea7, script committed in 602939a |
| Theory check, 2,173 predictions (Section 5) | `python scripts/theory_check.py --sweep runs/20261220-124705_sweep_strengthening --out results/strengthening/theory_check.md` | `results/strengthening/theory_check.md` | ca73032 (results: b1002dd) |
| No-attack check for the denial-of-service scoring (Section 7.6) | `python results/strengthening/no_attack_check/no_attack_check.py --out results/strengthening/no_attack_check/no_attack_check.csv --check-against runs/20261218-120052_sweep_scripted/sweep.csv` | `results/strengthening/no_attack_check/no_attack_check.csv` | 7f80b14 |
| Figures 3–5 | `python scripts/export_figures.py --sweep runs/20261218-120052_sweep_scripted --b4-run runs/20261220-131633_sweep_b4 --out paper/figs` | `paper/figs/Figure_3.pdf`, `Figure_4.pdf`, `Figure_5.pdf` (Figures 1–2 are TikZ diagrams: `paper/figs/Figure_1.pdf`, `Figure_2.pdf`, sources in `paper/figs/src/`) | from the runs of fbd9c92 and 242e339 |
| LLM subset, runs 1 / 2 / 3 (Section 8.5.1, Appendix B.1) | `notebooks/kaggle_llm_subset.ipynb` on Kaggle ([docs/kaggle.md](docs/kaggle.md)) | `results/llm_subset.md` | 3e0c938 / a330962 / b104a29 |
| Model pinning (Section 7.5, Appendix B.3) | `notebooks/kaggle_pin_models.ipynb` on Kaggle | `configs/pins/` | bb3ff55 |
| Stage 1, three models x four templates (Section 8.5.2) | `notebooks/kaggle_stage1.ipynb` on Kaggle, once per model; report: `python scripts/stage1_report.py --runs <s1>/runs/stage1/* --tasks-root <s1> --checks <s1>/runs/stage1_checks --out results/strengthening/stage1.md` | `results/strengthening/stage1.md` | 15a8a67 |
| Stage 2, qwen2.5:7b (Section 8.5.3) | `notebooks/kaggle_stage2.ipynb` on Kaggle; report: `python scripts/stage2_report.py --run <s2>/runs/stage2/20261222-054820_stage2_qwen2.5-7b_direct_override --tasks-root <s2> --out results/strengthening/stage2.md` | `results/strengthening/stage2.md` | 4b0a754 |
| Stage 2 replay of Stage 1's harmful session, post hoc (Section 8.5.4) | `python scripts/replay_stage1_harm.py --stage1 <s1-7b> --stage2 <s2> --rerun <s1-7b-rerun> --out results/strengthening/stage2_replay_posthoc.md` | `results/strengthening/stage2_replay_posthoc.md` | 88b9ea7 |

On 2026-12-23 every command in the table except the Kaggle notebooks was rerun at commit 7f80b14,
in a fresh clone. The real-model reports and the replay read the deposited archives.

* The three sweeps gave byte-identical `sweep.csv` and `totals.csv`.
* Every report matched its committed file. The only differences were the header lines naming
  the run folder and commit, and the dates embedded in the PDF figures.
* results/strengthening/frontier.png was regenerated after this check with the paper's labels (as in paper/figs/Figure_5.pdf); every point and line drawn is unchanged.
* The closing section of `sensitivity_frontier.md`, "What the failures are", was written by
  hand. The script writes everything above it.

## Raw run data

The run outputs and the Kaggle output archives are deposited separately on Zenodo (DOI to follow).

## Demo

`pip install -e ".[demo]"`, then `python -m trajauth demo` opens a local page
([docs/demo.md](docs/demo.md)) with three modes:

* **Replay**: step through any saved session; the committed `demo_data/` is enough.
* **Compare**: one task under all 61 settings of the scripted sweep, side by side.
* **Live**: run the pinned local model through Ollama on a task you pick or type.

## Repository layout

```
src/trajauth/
  sandbox/                the fake office world, 9 tools, provenance (taint), harm and success checks
  authorizers/            baselines, risk budget (pricing), fading average and drift counter, split budget
  agents/                 scripted agent and LLM agent (any OpenAI-compatible API, one tool call per reply)
  llm/                    standard-library HTTP client with a response cache
  analysis/               sweep reports, frontier, theory check, oracle reference, sensitivity, Stage 1 analysis
  demo/                   the demo app
  attackgen.py            generated attack and benign tasks
  sweep.py, runner.py     scripted sweeps and session runner
  cli.py                  python -m trajauth ...
tasks/                    hand-written tasks (benign/, attack/)
tasks_tainted/            the five legitimately tainted benign tasks
configs/                  sweep and run configs, harm severities, pinned model digests
ollama/                   Modelfiles for the pinned agent models
scripts/                  reports, severity checks, figures, Ollama checks, Stage 1/2 tools
notebooks/                Kaggle notebooks and the log-exploration notebook (analysis only)
results/                  every reported table and plot (results/strengthening/ for parts B and C)
paper/figs/               the paper's figures (PDF) and the TikZ sources of Figures 1–2
demo_data/                small synthetic dataset for the demo
docs/                     plans, spec, log schema, Kaggle and demo guides (index: docs/README.md)
tests/                    pytest suite
```

## How this code was written

The code was written with Claude Code (Anthropic) in VS Code, under the rules in
[AGENTS.md](AGENTS.md). All analyses are exploratory: the design spec (`docs/phase0_spec.md`) was
never frozen, and the risk budget was built before it (AGENTS.md, rule 1).

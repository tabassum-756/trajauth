Follow every rule in AGENTS.md at the repository root. The most important ones:

- Do not implement `src/trajauth/authorizers/risk_budget.py` until `docs/phase0_spec.md` says `Status: FROZEN`.
- Authorizers must never import `trajauth.sandbox.checkers`, read `World.canaries` or edit `configs/harm_severity.json`.
- Tools act only on the in-memory World; use only `.test` and `.example` domains; never add network, shell or real file access.
- API keys come from `.env` via environment variables; never hard-code or log them.
- Every change ships with tests; `pytest` and `python -m trajauth check-tasks` must pass.
- Use the original authors' code for published baselines; do not re-implement them from memory.
- Never rename or remove a log field; update `docs/log_schema.md` when adding one.

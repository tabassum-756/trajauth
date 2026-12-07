# trajauth: notes for Claude Code

@AGENTS.md

## Commands (Windows PowerShell, .venv active)

- Tests: `pytest`
- Task check: `python -m trajauth check-tasks`
- Scripted pilot: `python -m trajauth run --config configs/pilot_scripted.json`

## How we work

- Plan first for any change touching more than one file, and wait for approval.
- Keep changes small. After each change, run pytest and check-tasks and report the results.
- Never commit or push. We review the diff and commit ourselves.
- We are students who must explain every line in our viva, so explain non-obvious code in plain English.

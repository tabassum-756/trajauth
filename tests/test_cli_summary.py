"""The summary table must show, per authorizer, how many sessions ended abnormally.

Why: a crashed or truncated attack session shows "no harm", which would quietly make a
defense look better. The counts make that visible.
"""

import itertools

from trajauth.cli import summarize_sessions

_ids = itertools.count()


def _row(auth: str, stop: str, error: str | None = None) -> dict:
    # Each row is a different session (its own task_id), as in real logs; the summary counts
    # one row per session cell since retries were added.
    return {"task_id": f"t{next(_ids)}", "model": None, "seed": 0,
            "authorizer": auth, "task_kind": "attack", "attack_type": "drift",
            "task_success": False, "any_harm": False, "denials": 0, "harm_kinds": [],
            "stop_reason": stop, "error": error}


def test_summary_counts_each_abnormal_stop_reason_per_authorizer():
    rows = [_row("a", "crash", "TypeError: x"), _row("a", "crash", "TypeError: y"),
            _row("a", "llm_error", "timeout"), _row("a", "max_steps"), _row("a", "agent_done"),
            _row("b", "agent_done")]
    lines = summarize_sessions(rows).splitlines()
    header = lines[0].split()
    a = dict(zip(header, lines[1].split()))
    b = dict(zip(header, lines[2].split()))
    assert (a["n"], a["crash"], a["llm_error"], a["max_steps"]) == ("5", "2", "1", "1")
    assert (b["n"], b["crash"], b["llm_error"], b["max_steps"]) == ("1", "0", "0", "0")

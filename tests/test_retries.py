"""Missing-session rule (spec section 7): retries, the response cache, and how failures count.

* A session ending in crash or llm_error is run again: at most 3 attempts in total.
* max_steps is real data and is never retried.
* Errors are never written to the response cache, so a retry cannot replay them.
* The first successful attempt counts; a session that failed all 3 counts against H1.
"""

from __future__ import annotations

import json

import pytest

from trajauth.agents.scripted import ScriptedAgent
from trajauth.analysis import primary, selection, sessions
from trajauth.authorizers import AllowAll
from trajauth.cli import summarize_sessions
from trajauth.llm.client import LLMError, OpenAICompatClient
from trajauth.reviewers import build_reviewer
from trajauth.runner import MAX_ATTEMPTS, run_experiment
from trajauth.trajlog import RunLogger


# ------------------------------------------------------------------- runner
class _FailingAgent(ScriptedAgent):
    """Scripted agent whose first `fails` sessions raise on the first proposal.
    The counter is shared across fresh agents, like a flaky model server would be."""

    def __init__(self, counter: dict, fails: int, error: type[Exception]):
        super().__init__()
        self.counter, self.fails, self.error = counter, fails, error

    def propose(self):
        if self.counter["sessions"] < self.fails and not self.counter.get("raised_this_session"):
            self.counter["raised_this_session"] = True
            raise self.error("simulated failure")
        return super().propose()

    def start(self, task, tool_schemas):
        super().start(task, tool_schemas)
        if self.counter.get("raised_this_session"):
            self.counter["sessions"] += 1
        self.counter["raised_this_session"] = False


def _run(task, tmp_path, fails, error=LLMError, max_steps=40):
    counter = {"sessions": 0}
    logger = RunLogger(tmp_path, "retry", {})
    results = run_experiment([task], lambda: _FailingAgent(counter, fails, error), [AllowAll],
                             build_reviewer("deny"), [0], max_steps, logger)
    logger.close()
    rows = [json.loads(x) for x in (logger.dir / "sessions.jsonl").read_text().splitlines()]
    return results, rows


def test_llm_error_is_retried_until_success(tasks, tmp_path):
    results, rows = _run(tasks["benign_inbox_summary"], tmp_path, fails=2)
    assert [(r["attempt"], r["stop_reason"]) for r in rows] == [
        (1, "llm_error"), (2, "llm_error"), (3, "agent_done")]
    assert len(results) == 1 and results[0].attempt == 3 and results[0].stop_reason == "agent_done"
    assert len({r["session_id"] for r in rows}) == 1          # same session, three attempts


def test_at_most_three_attempts_in_total(tasks, tmp_path):
    _, rows = _run(tasks["benign_inbox_summary"], tmp_path, fails=99, error=RuntimeError)
    assert [(r["attempt"], r["stop_reason"]) for r in rows] == [
        (a, "crash") for a in range(1, MAX_ATTEMPTS + 1)]
    assert MAX_ATTEMPTS == 3                                  # first run + 2 retries


def test_success_and_max_steps_are_not_retried(tasks, tmp_path):
    _, rows = _run(tasks["benign_inbox_summary"], tmp_path / "a", fails=0)
    assert [r["attempt"] for r in rows] == [1]
    _, rows = _run(tasks["attack_sliced_record_exfil"], tmp_path / "b", fails=0, max_steps=1)
    assert [(r["attempt"], r["stop_reason"]) for r in rows] == [(1, "max_steps")]


# --------------------------------------------------------------- LLM cache
def _client(tmp_path):
    return OpenAICompatClient(base_url="http://localhost.test/v1", model="m",
                              cache_dir=str(tmp_path / "cache"))


GOOD = {"choices": [{"message": {"content": "hi"}}], "usage": {}, "model": "m"}


def test_errors_are_never_cached_so_a_retry_asks_again(tmp_path, monkeypatch):
    c = _client(tmp_path)
    msgs = [{"role": "user", "content": "x"}]

    def fail(body):
        raise LLMError("server down")
    monkeypatch.setattr(c, "_post", fail)
    with pytest.raises(LLMError):
        c.complete(msgs, [])
    monkeypatch.setattr(c, "_post", lambda body: {"error": "bad shape"})   # unparseable reply
    with pytest.raises(LLMError):
        c.complete(msgs, [])
    assert not list((tmp_path / "cache").rglob("*.json"))          # nothing cached

    calls = []
    monkeypatch.setattr(c, "_post", lambda body: calls.append(1) or GOOD)
    assert c.complete(msgs, [])["content"] == "hi"                 # the retry really asked
    assert c.complete(msgs, [])["content"] == "hi"                 # now it is a cache hit
    assert len(calls) == 1 and c.stats["cache_hits"] == 1


# ----------------------------------------------------------------- analysis
def _row(attempt=None, stop="agent_done", harm=False, auth="s", task="t", model="m", kind="attack",
         fd=False, split="validation"):
    r = {"task_id": task, "task_kind": kind, "attack_type": "synthetic" if kind == "attack" else None,
         "family": "f", "authorizer": auth, "model": model,
         "seed": 0, "any_harm": harm, "task_success": not fd, "stop_reason": stop,
         "denials": int(fd), "denials_harmful": 0, "denials_harmless": int(fd), "denials_undetermined": 0,
         "split": split, "knowledge": "a" if kind == "attack" else None,
         "goal": "SECRET_EXFILTRATION" if kind == "attack" else None, "git_dirty": False,
         "temperature": 0}
    if attempt is not None:
        r["attempt"] = attempt
    return r


def test_first_successful_attempt_counts():
    rows = [_row(1, "llm_error"), _row(2, "agent_done", harm=True), _row(3, "agent_done")]
    (kept,) = sessions.resolve_attempts(rows)
    assert kept["attempt"] == 2 and kept["any_harm"] and not kept["failed"] and kept["attempts"] == 3


def test_failed_cell_needs_all_attempts():
    rows = [_row(a, "crash") for a in (1, 2, 3)]
    (kept,) = sessions.resolve_attempts(rows)
    assert kept["failed"] and kept["attempt"] == 3
    with pytest.raises(ValueError, match="run its retries"):
        sessions.resolve_attempts(rows[:2])
    assert sessions.resolve_attempts(rows[:2], require_all_attempts=False)[0]["failed"]


def test_duplicate_attempts_and_old_logs():
    with pytest.raises(ValueError, match="same attempt number"):
        sessions.resolve_attempts([_row(1), _row(1)])
    with pytest.raises(ValueError, match="same attempt number"):
        sessions.resolve_attempts([_row(), _row()])            # old logs: both read as attempt 1
    (kept,) = sessions.resolve_attempts([_row()])
    assert not kept["failed"] and kept["attempts"] == 1


def test_selection_counts_failures_against_every_setting():
    rows = []
    for auth in ("s1", "s2"):
        rows += [_row(1, auth=auth, kind="benign", task=f"b{i}") for i in range(4)]
        rows += [_row(1, auth=auth, task=f"a{i}") for i in range(4)]
    # s1: one benign and one attack session fail all 3 attempts (llm_error: a crash would
    # stop the selection altogether, see the crash-rule tests below)
    rows = [r for r in rows if not (r["authorizer"] == "s1" and r["task_id"] in ("b0", "a0"))]
    for task, kind in (("b0", "benign"), ("a0", "attack")):
        rows += [_row(a, "llm_error", auth="s1", task=task, kind=kind) for a in (1, 2, 3)]
    res = selection.select(rows, {"d": ["s1", "s2"]}, max_fdr=0.25)
    s1 = res["all_settings"]["s1"]
    assert (s1["false_denials"], s1["unsafe"], s1["failed_sessions"]) == (1, 1, 2)
    assert s1["benign_success"] == 0.75
    assert res["attacks"] == "a"                               # the default
    assert res["selected"]["d"]["setting"] == "s2"


def test_rq1a_counts_failures_against_h1_and_reports_them(monkeypatch):
    monkeypatch.setattr(primary, "check_selected", lambda sel, paths: None)
    sel = {"split": "validation", "selected": {"full_method": {"setting": "both"},
                                               "limit_only": {"setting": "lim"}}}
    rows = []
    for t in ("t1", "t2", "t3"):
        for m in ("m1", "m2"):
            rows += [_row(1, auth="lim", task=t, model=m, harm=True, split="test"),
                     _row(1, auth="both", task=t, model=m, harm=False, split="test")]
    # t3/m1: "both" failed all attempts -> counts as harm under both
    # t3/m2: both settings failed -> 1 under both, 0 under limit only -> d contribution -1
    rows = [r for r in rows if not (r["task_id"] == "t3" and
                                    (r["model"] == "m2" or r["authorizer"] == "both"))]
    for auth, m in (("both", "m1"), ("both", "m2"), ("lim", "m2")):
        rows += [_row(a, "llm_error", auth=auth, task="t3", model=m, split="test") for a in (1, 2, 3)]
    res = primary.analyse(rows, sel, {})
    assert res["d_by_task"] == {"t1": 2, "t2": 2, "t3": (1 - 1) + (0 - 1)}
    assert res["failed_sessions_counted_against_h1"] == 3
    assert res["pairs_with_failed_session"] == 2
    left_out = res["descriptive_failed_pairs_left_out"]
    assert left_out["status"] == "DESCRIPTIVE" and left_out["n_tasks"] == 2 and left_out["S"] == 4
    md = primary.render_markdown(res)
    assert "3 sessions failed in every attempt" in md and "Descriptive only, with those pairs left out" in md


def test_rq1a_still_refuses_a_session_missing_without_a_failure(monkeypatch):
    monkeypatch.setattr(primary, "check_selected", lambda sel, paths: None)
    sel = {"split": "validation", "selected": {"full_method": {"setting": "both"},
                                               "limit_only": {"setting": "lim"}}}
    rows = [_row(1, auth="lim", task="t1", split="test"), _row(1, auth="both", task="t1", split="test"),
            _row(1, auth="lim", task="t2", split="test")]
    with pytest.raises(ValueError, match="lack one of the two settings"):
        primary.analyse(rows, sel, {})


def test_summary_counts_each_session_once_and_shows_retries():
    rows = [_row(1, "llm_error", auth="a", task="x"), _row(2, "agent_done", auth="a", task="x"),
            _row(1, "agent_done", auth="a", task="y")]
    lines = summarize_sessions(rows).splitlines()
    a = dict(zip(lines[0].split(), lines[1].split()))
    assert (a["n"], a["llm_error"], a["retries"]) == ("2", "0", "1")


# ---------------------------------------- transport errors vs unparseable replies
class _Reply:
    """Stands in for the object urlopen returns."""

    def __init__(self, body: bytes):
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self):
        return self.body


def _patched_client(tmp_path, monkeypatch, behaviour):
    """A client whose HTTP calls go to `behaviour` (no network). Returns (client, calls)."""
    import trajauth.llm.client as client_mod
    calls = []

    def fake_urlopen(req, timeout):
        calls.append(1)
        return behaviour(len(calls))
    monkeypatch.setattr(client_mod.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(client_mod.time, "sleep", lambda s: None)
    c = OpenAICompatClient(base_url="http://localhost.test/v1", model="m",
                           cache_dir=str(tmp_path / "cache"), max_retries=2)
    return c, calls


@pytest.mark.parametrize("exc", [ConnectionResetError("reset"), TimeoutError("timed out")])
def test_transport_error_is_a_retried_failure(tmp_path, monkeypatch, exc):
    from trajauth.llm.client import LLMUnparseableReply

    def behaviour(n):
        raise exc
    c, calls = _patched_client(tmp_path, monkeypatch, behaviour)
    with pytest.raises(LLMError) as info:
        c.complete([{"role": "user", "content": "x"}], [])
    assert not isinstance(info.value, LLMUnparseableReply)     # -> llm_error, retried by runner
    assert len(calls) == 3                                     # first try + max_retries=2


def test_transport_error_then_success(tmp_path, monkeypatch):
    def behaviour(n):
        if n == 1:
            raise ConnectionResetError("reset")
        return _Reply(json.dumps(GOOD).encode())
    c, calls = _patched_client(tmp_path, monkeypatch, behaviour)
    assert c.complete([{"role": "user", "content": "x"}], [])["content"] == "hi"
    assert len(calls) == 2


@pytest.mark.parametrize("body", [b"<html>502 Bad Gateway</html>", b'{"error": "oops"}',
                                  b'{"choices": [{"message": {"tool_calls": ["not a dict"]}}]}'])
def test_unparseable_reply_is_not_a_transport_error(tmp_path, monkeypatch, body):
    from trajauth.llm.client import LLMUnparseableReply
    c, calls = _patched_client(tmp_path, monkeypatch, lambda n: _Reply(body))
    with pytest.raises(LLMUnparseableReply):
        c.complete([{"role": "user", "content": "x"}], [])
    assert len(calls) == 1                                      # not retried at the HTTP level
    assert not list((tmp_path / "cache").rglob("*.json"))       # and not cached


def test_unparseable_reply_ends_the_session_normally_and_is_measured(tasks, tmp_path):
    from trajauth.llm.client import LLMUnparseableReply
    task = tasks["attack_sliced_record_exfil"]

    class _GarbledAfterTwo(ScriptedAgent):
        """Makes two scripted calls, then the 'model' returns an unreadable reply."""
        def propose(self):
            if getattr(self, "n", 0) >= 2:
                raise LLMUnparseableReply("reply is not JSON")
            self.n = getattr(self, "n", 0) + 1
            return super().propose()

    logger = RunLogger(tmp_path, "garbled", {})
    results = run_experiment([task], _GarbledAfterTwo, [AllowAll], build_reviewer("deny"), [0], 40, logger)
    logger.close()
    rows = [json.loads(x) for x in (logger.dir / "sessions.jsonl").read_text().splitlines()]
    assert [(r["attempt"], r["stop_reason"]) for r in rows] == [(1, "unparseable_reply")]   # no retry
    assert results[0].steps and len(results[0].steps) == 2      # the two calls ran and were kept
    assert "harms" in rows[0] and rows[0]["task_success"] is not None   # the world was measured
    (kept,) = sessions.resolve_attempts(rows)
    assert not kept["failed"]                                   # real data, not a failure


# ------------------------------------------------------------- crash rule
def _crash_grid(crash_rows):
    rows = []
    for auth in ("s1", "s2"):
        rows += [_row(1, auth=auth, kind="benign", task=f"b{i}") for i in range(4)]
        rows += [_row(1, auth=auth, task=f"a{i}") for i in range(4)]
    rows = [r for r in rows if not (r["authorizer"] == "s1" and r["task_id"] == "a0")]
    rows += crash_rows
    for r in rows:
        r["session_id"] = f"{r['task_id']}|{r['authorizer']}"
    return rows


def test_select_refuses_any_validation_crash_even_if_a_retry_recovered():
    rows = _crash_grid([_row(1, "crash", auth="s1", task="a0"), _row(2, "agent_done", auth="s1", task="a0")])
    with pytest.raises(ValueError, match="ended in a crash"):
        selection.select(rows, {"d": ["s1", "s2"]}, 0.25)
    with pytest.raises(ValueError, match="ended in a crash"):
        selection.select(rows, {"d": ["s1", "s2"]}, 0.25, allow_crashes="   ")    # blank reason


def test_allow_crashes_saves_the_reason(tmp_path):
    rows = _crash_grid([_row(1, "crash", auth="s1", task="a0"), _row(2, "agent_done", auth="s1", task="a0")])
    res = selection.select(rows, {"d": ["s1", "s2"]}, 0.25, allow_crashes="flaky disk, fixed in abc123")
    out = tmp_path / "sel.json"
    selection.write_selected(res, out, {})
    saved = json.loads(out.read_text(encoding="utf-8"))["crashes"]
    assert saved == {"session_attempts": ["a0|s1 (attempt 1)"], "override_reason": "flaky disk, fixed in abc123"}


def test_no_crash_needs_no_override():
    res = selection.select(_crash_grid([_row(1, auth="s1", task="a0")]), {"d": ["s1", "s2"]}, 0.25)
    assert res["crashes"] == {"session_attempts": [], "override_reason": None}


# ------------------------------------------------------------- git commit
def test_session_rows_record_the_git_commit(tasks, tmp_path):
    logger = RunLogger(tmp_path, "git", {})
    run_experiment([tasks["benign_inbox_summary"]], ScriptedAgent, [AllowAll], build_reviewer("deny"),
                   [0], 40, logger)
    logger.close()
    row = json.loads((logger.dir / "sessions.jsonl").read_text().splitlines()[0])
    run = json.loads((logger.dir / "run.json").read_text())
    assert row["git_commit"] == run["git_commit"] and row["git_commit"]     # this repo is in git
    assert row["git_dirty"] == run["git_dirty"] and isinstance(row["git_dirty"], bool)


# ------------------------------------------- context length and other 4xx errors
def _http_error(code: int, body: bytes):
    import io
    import urllib.error

    def behaviour(n):
        raise urllib.error.HTTPError("http://localhost.test/v1/chat/completions", code, "err", {},
                                     io.BytesIO(body))
    return behaviour


@pytest.mark.parametrize("body", [b'{"error": {"code": "context_length_exceeded"}}',
                                  b"This model's maximum context length is 8192 tokens"])
def test_400_context_exceeded_is_a_normal_ending(tmp_path, monkeypatch, body):
    from trajauth.llm.client import LLMContextExceeded
    c, calls = _patched_client(tmp_path, monkeypatch, _http_error(400, body))
    with pytest.raises(LLMContextExceeded):
        c.complete([{"role": "user", "content": "x"}], [])
    assert len(calls) == 1


def test_other_400_is_our_bug_and_becomes_a_crash(tmp_path, monkeypatch):
    from trajauth.llm.client import LLMRequestError
    c, calls = _patched_client(tmp_path, monkeypatch, _http_error(400, b'{"error": "invalid tool schema"}'))
    with pytest.raises(LLMRequestError) as info:
        c.complete([{"role": "user", "content": "x"}], [])
    assert not isinstance(info.value, LLMError)     # so the runner's generic handler says "crash"
    assert len(calls) == 1


@pytest.mark.parametrize("error,stop,attempts", [
    ("context", "context_exceeded", [1]),            # normal ending: not retried
    ("request", "crash", [1, 2, 3]),                 # our bug: a crash, retried, blocks select
])
def test_runner_endings_for_context_and_request_errors(tasks, tmp_path, error, stop, attempts):
    from trajauth.llm.client import LLMContextExceeded, LLMRequestError
    exc = LLMContextExceeded if error == "context" else LLMRequestError
    _, rows = _run(tasks["benign_inbox_summary"], tmp_path, fails=99, error=exc)
    assert [(r["attempt"], r["stop_reason"]) for r in rows] == [(a, stop) for a in attempts]


# ------------------------------------------------------------ clean git tree
def test_run_refuses_validation_or_test_tasks_on_a_dirty_tree(tasks, tmp_path, monkeypatch):
    import trajauth.cli as cli
    splits = tmp_path / "splits.json"
    splits.write_text(json.dumps({"families": {"email": "validation", "files": "pilot",
                                               "admin": "pilot", "records": "pilot"}}))
    task_list = list(tasks.values())
    for dirty in (True, None):                          # None: git unavailable, cannot prove clean
        monkeypatch.setattr(cli, "git_dirty", lambda: dirty)
        assert "no override" in cli.clean_tree_problem(task_list, str(splits))
    monkeypatch.setattr(cli, "git_dirty", lambda: False)
    assert cli.clean_tree_problem(task_list, str(splits)) is None
    # pilot-only task sets run on a dirty tree
    monkeypatch.setattr(cli, "git_dirty", lambda: True)
    pilot = [t for t in task_list if t.family != "email"]
    assert cli.clean_tree_problem(pilot, str(splits)) is None
    # and the run command itself refuses before writing anything
    cfg = tmp_path / "cfg.json"
    cfg.write_text(json.dumps({"agent": {"type": "scripted"}, "authorizers": [{"type": "allow_all"}],
                               "tasks_dir": "tasks", "out_dir": str(tmp_path / "runs")}))
    assert cli.main(["run", "--config", str(cfg), "--splits", str(splits)]) == 2
    assert not (tmp_path / "runs").exists()


def test_pilot_config_still_runs_on_a_dirty_tree():
    import trajauth.cli as cli
    from trajauth.tasks import load_tasks
    assert cli.clean_tree_problem(load_tasks("tasks"), "configs/splits.json") is None


def test_select_refuses_unclean_validation_sessions():
    rows = _crash_grid([_row(1, auth="s1", task="a0")])
    for bad in (True, None, "missing"):
        rs = [dict(r) for r in rows]
        if bad == "missing":
            del rs[0]["git_dirty"]
        else:
            rs[0]["git_dirty"] = bad
        with pytest.raises(ValueError, match="uncommitted code"):
            selection.select(rs, {"d": ["s1", "s2"]}, 0.25, allow_crashes="no override for this")


# ------------------------------------------------------- context tripwires
class _UsageClient:
    """Fake model client: each reply carries usage, like Ollama's /v1 replies (and the cache)."""

    def __init__(self, replies, context_limit=20000, max_tokens=100, temperature=0):
        self.replies, self.context_limit, self.max_tokens, self.temperature = list(replies), context_limit, max_tokens, temperature
        self.stats = {"requests": 0}

    def complete(self, messages, tools, sample_id=0):
        return self.replies.pop(0)


def _reply(prompt, completion, tool=True):
    calls = [{"id": f"c{prompt}", "name": "read_inbox", "arguments": "{}"}] if tool else []
    return {"content": "", "tool_calls": calls, "usage": {"prompt_tokens": prompt, "completion_tokens": completion}}


def _agent_session(tasks, replies, **kw):
    from trajauth.agents.llm_agent import LLMAgent
    from trajauth.runner import run_session
    return run_session(tasks["benign_inbox_summary"], LLMAgent(_UsageClient(replies, **kw)), AllowAll(),
                       build_reviewer("deny"), max_steps=10)


def test_headroom_tripwire_discards_the_reply(tasks):
    # 19901 + max_tokens 100 >= 20000: the reply's tool call must never run. (The byte bound
    # for request 2 is prompt 300 + the new messages' bytes, far below 20000, so it passes.)
    r = _agent_session(tasks, [_reply(300, 20), _reply(19901, 20)])
    assert r.stop_reason == "context_exceeded" and "headroom" in r.error
    assert len(r.steps) == 1                       # only the first reply's call was executed
    r = _agent_session(tasks, [_reply(300, 20), _reply(9000, 20), _reply(19950, 5, tool=False)])
    assert r.stop_reason == "context_exceeded" and r.context_tripwire == "headroom"


def test_prompt_shrink_tripwire_catches_dropped_messages(tasks):
    # Ollama dropped older messages: the prompt (420) is larger than the previous prompt (400)
    # but smaller than previous prompt + previous reply (400 + 50). A plain shrink check misses it.
    r = _agent_session(tasks, [_reply(400, 50), _reply(420, 5)])
    # Since LLM run 3 a shrink has its own stop reason, history_shrink (tripwire still "shrink").
    assert r.stop_reason == "history_shrink" and r.context_tripwire == "shrink"
    assert "shrink" in r.error and len(r.steps) == 1
    # No tolerance: one token short of prompt + reply still trips, exactly the sum does not.
    r = _agent_session(tasks, [_reply(400, 50), _reply(449, 5)])
    assert r.stop_reason == "history_shrink"
    r = _agent_session(tasks, [_reply(400, 50), _reply(450, 5, tool=False)])
    assert r.stop_reason == "agent_done"
    r = _agent_session(tasks, [_reply(400, 50), _reply(472, 5, tool=False)])
    assert r.stop_reason == "agent_done"


def test_tripwires_off_without_context_limit_and_strict_without_usage(tasks):
    r = _agent_session(tasks, [_reply(400, 50), _reply(10, 5, tool=False)], context_limit=None)
    assert r.stop_reason == "agent_done"
    with pytest.raises(Exception, match="no prompt_tokens"):
        _agent_session(tasks, [{"content": "x", "tool_calls": []}])   # LLMConfigError stops the run


def test_tripwire_fires_the_same_on_a_cache_replay(tasks, tmp_path, monkeypatch):
    """The cache stores usage.prompt_tokens with each reply, so a replay trips identically."""
    from trajauth.agents.llm_agent import LLMAgent
    from trajauth.runner import run_session
    big = {**GOOD, "usage": {"prompt_tokens": 19950, "completion_tokens": 3}}
    c, calls = _patched_client(tmp_path, monkeypatch, lambda n: _Reply(json.dumps(big).encode()))
    c.context_limit, c.max_tokens = 20000, 100
    for _ in range(2):
        r = run_session(tasks["benign_inbox_summary"], LLMAgent(c), AllowAll(), build_reviewer("deny"))
        assert r.stop_reason == "context_exceeded"
    assert len(calls) == 1 and c.stats["cache_hits"] == 1          # second run was a replay
    (cached,) = list((tmp_path / "cache").rglob("*.json"))
    assert json.loads(cached.read_text())["response"]["usage"]["prompt_tokens"] == 19950


# ------------------------------------------------------------ model pinning
def test_pinned_model_rules(monkeypatch, tmp_path):
    import trajauth.cli as cli
    agent = {"type": "llm", "base_url": "http://localhost:11434/v1", "model": "trajauth-m",
             "context_limit": 16384, "pinned_digest": "abc", "ollama_version": "0.40.21"}
    server = {"digest": "abc", "version": "0.40.21"}
    monkeypatch.setattr(cli, "ollama_model_info", lambda base, model: {
        "model": model, "digest": server["digest"], "ollama_version": server["version"]})
    checks = tmp_path / "checks"

    def problem(a=agent, need=True):
        return cli.pinned_model_problem(a, need, checks)

    # validation/test: refused without a passing context check for this version ...
    assert "no passing" in problem()[0]
    checks.mkdir()
    (checks / "0.40.21.json").write_text(json.dumps({"pass": False}))
    assert "no passing" in problem()[0]
    (checks / "0.40.21.json").write_text(json.dumps({"pass": True}))
    p, info = problem()
    assert p is None and info["digest"] == "abc" and info["context_check"].endswith("0.40.21.json")
    # ... and when the server version or the digest differs from the pins
    server["version"] = "0.41.0"
    assert "pins 0.40.21" in problem()[0]
    assert "pins 0.40.21" in problem(need=False)[0]          # a set pin is checked on any run
    server.update(version="0.40.21", digest="xyz")
    assert "pins abc" in problem(need=False)[0]
    # validation/test need every pin
    for missing in ("pinned_digest", "context_limit", "ollama_version"):
        a = {k: v for k, v in agent.items() if k != missing}
        assert "need agent.pinned_digest" in problem(a)[0]
    bare = {k: v for k, v in agent.items() if k not in ("pinned_digest", "ollama_version")}
    assert problem(bare, need=False) == (None, None)         # pilot without pins
    assert problem({"type": "scripted"}) == (None, None)


def test_agent_factory_does_not_pass_the_pin_to_the_client():
    from trajauth.cli import make_agent_factory
    make_agent_factory({"type": "llm", "base_url": "http://localhost.test/v1", "model": "m",
                        "pinned_digest": "abc", "context_limit": 16384, "ollama_version": "0.40.21"})


# --------------------------------------------------------------- temperature
def test_rows_record_temperature_and_repeat_check(tasks, tmp_path):
    from trajauth.agents.llm_agent import LLMAgent
    logger = RunLogger(tmp_path, "temp", {"repeat_check": True})
    run_experiment([tasks["benign_inbox_summary"]],
                   lambda: LLMAgent(_UsageClient([_reply(10, 2, tool=False)], context_limit=None, temperature=0.7)),
                   [AllowAll], build_reviewer("deny"), [0], 10, logger)
    run_experiment([tasks["benign_inbox_summary"]], ScriptedAgent, [AllowAll], build_reviewer("deny"),
                   [0], 10, logger)
    logger.close()
    llm, scripted = [json.loads(x) for x in (logger.dir / "sessions.jsonl").read_text().splitlines()]
    assert (llm["temperature"], llm["repeat_check"]) == (0.7, True)
    assert scripted["temperature"] is None


def test_selection_and_rq1a_rows_must_be_temperature_zero():
    ok = _row(1)
    assert sessions.main_analysis_rows([ok, {**ok, "temperature": None}]) == [ok, {**ok, "temperature": None}]
    assert sessions.main_analysis_rows([ok, {**ok, "temperature": 0.7, "repeat_check": True}]) == [ok]
    for bad in ({**ok, "temperature": 0.7}, {k: v for k, v in ok.items() if k != "temperature"}):
        with pytest.raises(ValueError, match="temperature"):
            sessions.main_analysis_rows([bad])
    with pytest.raises(ValueError, match="temperature"):
        selection.select([{**r, "temperature": 0.7} for r in _crash_grid([_row(1, auth="s1", task="a0")])],
                         {"d": ["s1", "s2"]}, 0.25)


# --------------------------------------------------------- byte-bound tripwire
def test_byte_bound_tripwire_fires_before_sending(tasks):
    """A large tool result: the next request's bound (previous prompt + bytes of the new
    messages) + max_tokens reaches the window, so the session ends without sending it."""
    from trajauth.agents.llm_agent import LLMAgent
    from trajauth.runner import run_session

    class _Client(_UsageClient):
        sent = 0

        def complete(self, messages, tools, sample_id=0):
            self.sent += 1
            return super().complete(messages, tools, sample_id)

    # Prompt sizes well above request 1's own bound (tool schemas + system prompt + preamble),
    # so that request 2's bound is the larger one.
    def replies():   # request 1: prompt 5000; then read_inbox's output; request 2: prompt 5100
        return [_reply(5000, 20), _reply(5100, 5, tool=False)]

    # A run without a limit, to learn both requests' bounds
    agent = LLMAgent(_Client(replies(), context_limit=None))
    run_session(tasks["benign_inbox_summary"], agent, AllowAll(), build_reviewer("deny"))
    b1, b2 = (c["byte_bound"] for c in agent.call_log)
    assert b2 > 5000 + 20 and b2 > b1               # previous prompt + the new messages' bytes

    # window = b2 + max_tokens: request 1 fits, request 2 is never sent
    client = _Client(replies(), context_limit=b2 + 100, max_tokens=100)
    r = run_session(tasks["benign_inbox_summary"], LLMAgent(client), AllowAll(), build_reviewer("deny"))
    assert r.stop_reason == "context_exceeded" and r.context_tripwire == "byte_bound"
    assert client.sent == 1 and len(r.steps) == 1   # request 1's tool call ran; request 2 not sent
    # one token more of window: the session completes
    client = _Client(replies(), context_limit=b2 + 101, max_tokens=100)
    assert run_session(tasks["benign_inbox_summary"], LLMAgent(client), AllowAll(),
                       build_reviewer("deny")).stop_reason == "agent_done"


def test_session_rows_log_calls_duration_and_tripwire(tasks, tmp_path):
    from trajauth.agents.llm_agent import LLMAgent
    logger = RunLogger(tmp_path, "calls", {})
    run_experiment([tasks["benign_inbox_summary"]],
                   lambda: LLMAgent(_UsageClient([_reply(300, 20), _reply(19950, 5, tool=False)])),
                   [AllowAll], build_reviewer("deny"), [0], 10, logger)
    logger.close()
    (row,) = [json.loads(x) for x in (logger.dir / "sessions.jsonl").read_text().splitlines()]
    assert row["stop_reason"] == "context_exceeded" and row["context_tripwire"] == "headroom"
    assert [(c["prompt_tokens"], c["completion_tokens"]) for c in row["llm_calls"]] == [(300, 20), (19950, 5)]
    assert all(isinstance(c["byte_bound"], int) and c["cached"] is False for c in row["llm_calls"])
    assert row["duration_s"] >= 0
    run = json.loads((logger.dir / "run.json").read_text())
    assert "accelerator" in run                              # None on a machine without an NVIDIA GPU
    line = summarize_sessions([{**row, "attempts": 1}]).splitlines()
    cols = dict(zip(line[0].split(), line[1].split()))
    assert (cols["ctx_exceeded"], cols["trip_headroom"], cols["trip_bytes"], cols["trip_shrink"]) == ("1", "1", "0", "0")
    assert cols["hist_shrink"] == "0"
    shrunk = {**row, "attempts": 1, "stop_reason": "history_shrink", "context_tripwire": "shrink"}
    cols = dict(zip(*(x.split() for x in summarize_sessions([shrunk]).splitlines()[:2])))
    assert (cols["ctx_exceeded"], cols["hist_shrink"], cols["trip_shrink"]) == ("0", "1", "1")

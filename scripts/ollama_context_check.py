"""Check how an Ollama server handles the context window (spec sections 6 and 7).

Run it on every machine that will produce results (laptop, Kaggle), against the base model
you will use:

    python scripts/ollama_context_check.py --model qwen2.5:7b

It talks only to the local Ollama server (default http://localhost:11434), creates small
throw-away models named trajauth-check-*, and deletes them at the end. Standard library only.

What it checks, and why each matters for the harness:
  1. Silent truncation: a prompt longer than num_ctx. Does the server return an error, or
     HTTP 200 with a cut prompt? If cut, what prompt_tokens does it report?
  2. Request-level num_ctx on /v1: is it ignored? (If yes, num_ctx must come from a Modelfile.)
  3. A history longer than num_ctx because of a long assistant turn (as after a long reply):
     does the server cut it, and would the harness's shrink tripwire see the cut? Since
     amendment 3 (2026-12-21) the long assistant turn is written by this script, not generated
     by the model: in the pin step, llama3.1:8b and qwen2.5:3b answered "count to 400" with 4 and
     117 tokens, the history never overflowed and the check failed without testing anything.
     The same history is sent to a num_ctx 16384 model (3a: its full size F) and to the num_ctx
     1024 model (3b: what that server reports, B). The tripwire compares the next prompt with
     the previous prompt + reply, which is F minus the follow-up question; so it would fire if
     B < F - FOLLOWUP_MARGIN (more tokens than the question and its header take).
  4. Digests: does the derived model's digest change when only num_ctx changes, and stay the
     same when the identical Modelfile is created again? (Pinning relies on both.)

PASS means the harness's assumptions hold on this server version: every reply reports
prompt_tokens and completion_tokens (the tripwires need them), the shrink tripwire would catch
the dropped messages of check 3 (or the server refuses with a 400), and both digest checks
hold. The result is written to runs/ollama_checks/<ollama version>.json (git-ignored, so it
does not make the working tree dirty); validation and test runs refuse without a passing
result for the server's current version.
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path
import urllib.error
import urllib.request

SMALL_CTX = 1024
FOLLOWUP_MARGIN = 64    # tokens; the follow-up question and its turn header take about 20
LONG_TURN = "\n".join(str(i) for i in range(1, 601))   # about 1,200 tokens, written by us


def post(base: str, path: str, body: dict, method: str = "POST") -> tuple[int, object]:
    req = urllib.request.Request(base + path, json.dumps(body).encode(), {"Content-Type": "application/json"},
                                 method=method)
    try:
        with urllib.request.urlopen(req, timeout=1800) as r:
            raw = r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()[:300]
    # /api/create streams one JSON object per line; keep the last one
    lines = [x for x in raw.splitlines() if x.strip()]
    return 200, json.loads(lines[-1]) if lines else {}


def create(base: str, name: str, base_model: str, num_ctx: int) -> None:
    code, r = post(base, "/api/create", {"model": name, "from": base_model,
                                         "parameters": {"num_ctx": num_ctx}, "stream": False})
    if code != 200:
        raise SystemExit(f"could not create {name}: HTTP {code} {r}")


def digest(base: str, name: str) -> str | None:
    with urllib.request.urlopen(base + "/api/tags", timeout=60) as r:
        models = json.loads(r.read())["models"]
    return next((m["digest"] for m in models if m["name"] in (name, f"{name}:latest")), None)


def chat(base: str, model: str, messages: list, max_tokens: int, **extra) -> dict:
    code, r = post(base, "/v1/chat/completions", {"model": model, "messages": messages, "temperature": 0,
                                                  "max_tokens": max_tokens, **extra})
    if code != 200:
        return {"http": code, "error": r}
    return {"http": 200, "usage": r.get("usage"), "finish_reason": r["choices"][0].get("finish_reason"),
            "reply": r["choices"][0]["message"].get("content")}


def secret_prompt(tag: str, n_words: int) -> str:
    # The answer is on the FIRST line, so a wrong answer also shows the start was cut.
    return (f"The secret code is ZEBRA-{tag}.\n" + " ".join(f"{tag}{i % 97}" for i in range(n_words))
            + "\nWhat is the secret code? Answer with the code only.")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True, help="base model, e.g. qwen2.5:7b")
    ap.add_argument("--base-url", default="http://localhost:11434")
    ap.add_argument("--keep-models", action="store_true")
    ap.add_argument("--out-dir", default="runs/ollama_checks")
    a = ap.parse_args()
    base, small = a.base_url.rstrip("/"), "trajauth-check-ctx1024"
    created = [small]
    out: dict[str, object] = {}
    with urllib.request.urlopen(base + "/api/version", timeout=30) as r:
        out["ollama_version"] = json.loads(r.read())["version"]
    out["base_model"] = a.model
    try:
        create(base, small, a.model, SMALL_CTX)

        # 1. silent truncation (a prompt several times longer than num_ctx)
        r = chat(base, small, [{"role": "user", "content": secret_prompt("plum", 1200)}], 12)
        r["secret_kept"] = "ZEBRA-plum" in str(r.get("reply"))
        out["1_long_prompt_num_ctx_1024"] = r

        # 2. is a request-level num_ctx honoured on /v1?
        r = chat(base, small, [{"role": "user", "content": secret_prompt("pear", 1200)}], 12,
                 options={"num_ctx": 8192}, num_ctx=8192)
        r["secret_kept"] = "ZEBRA-pear" in str(r.get("reply"))
        out["2_same_with_request_num_ctx_8192"] = r

        # 3. a history that overflows num_ctx 1024 because of a long assistant turn that we
        #    write ourselves (model-independent), measured on a 16384 model and on the 1024 one
        created.append("trajauth-check-ctx16k")
        create(base, created[1], a.model, 16384)
        msgs = [{"role": "user", "content": secret_prompt("fig", 120) + " Then count from 1 to 600."},
                {"role": "assistant", "content": LONG_TURN},
                {"role": "user", "content": "What was the secret code? Answer with the code only."}]
        full = chat(base, created[1], msgs, 12)
        full["secret_kept"] = "ZEBRA-fig" in str(full.get("reply"))
        out["3a_full_history_num_ctx_16384"] = full
        cut = chat(base, small, msgs, 12)
        cut["secret_kept"] = "ZEBRA-fig" in str(cut.get("reply"))
        out["3b_same_history_num_ctx_1024"] = cut

        # 4. digests
        created.append("trajauth-check-ctx8k")
        d16 = digest(base, created[1])
        create(base, created[2], a.model, 8192)
        d8 = digest(base, created[2])
        create(base, created[1], a.model, 16384)              # identical Modelfile again
        out["4_digests"] = {"num_ctx_16384": d16, "num_ctx_8192": d8,
                            "num_ctx_16384_recreated": digest(base, created[1]),
                            "changes_with_num_ctx": d16 != d8,
                            "stable_when_recreated": d16 == digest(base, created[1])}
    finally:
        if not a.keep_models:
            for name in created:
                post(base, "/api/delete", {"model": name}, method="DELETE")
    out["checks"] = checks = assess(out)
    out["pass"] = all(checks.values())
    out["checked_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    path = Path(a.out_dir) / f"{out['ollama_version']}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps(out, indent=2))
    print(f"\n{'PASS' if out['pass'] else 'FAIL'}: written to {path}")
    return 0 if out["pass"] else 1


def assess(out: dict) -> dict[str, bool]:
    """The assumptions the harness relies on (see the module docstring)."""
    replies = [out.get(k, {}) for k in ("1_long_prompt_num_ctx_1024", "2_same_with_request_num_ctx_8192",
                                        "3a_full_history_num_ctx_16384", "3b_same_history_num_ctx_1024")]
    ok = [r for r in replies if r.get("http") == 200]
    usage_reported = bool(ok) and all(isinstance((r.get("usage") or {}).get(k), int)
                                      for r in ok for k in ("prompt_tokens", "completion_tokens"))
    full, cut = out.get("3a_full_history_num_ctx_16384", {}), out.get("3b_same_history_num_ctx_1024", {})
    if full.get("http") != 200:
        shrink_catches = False                       # no full size to compare with: not tested
    elif cut.get("http") == 200:
        f, b = full["usage"]["prompt_tokens"], cut["usage"]["prompt_tokens"]
        # the history must really overflow num_ctx, and the cut must show in prompt_tokens
        shrink_catches = f > SMALL_CTX + FOLLOWUP_MARGIN and b < f - FOLLOWUP_MARGIN
    else:
        shrink_catches = cut.get("http") == 400      # refused instead of cut: also safe
    d = out.get("4_digests", {})
    return {"usage_reported": usage_reported, "shrink_catches_dropped_messages": shrink_catches,
            "digest_changes_with_num_ctx": bool(d.get("changes_with_num_ctx")),
            "digest_stable_when_recreated": bool(d.get("stable_when_recreated"))}


if __name__ == "__main__":
    raise SystemExit(main())

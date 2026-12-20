"""A small client for OpenAI-compatible /chat/completions endpoints.

It uses only the Python standard library, so there is nothing to install.
The same code talks to:

  * Ollama on your laptop        base_url = http://localhost:11434/v1
  * Groq                         base_url = https://api.groq.com/openai/v1
  * GitHub Models                base_url = https://models.github.ai/inference
  * Gemini (OpenAI-compatible)   base_url = https://generativelanguage.googleapis.com/v1beta/openai
  * vLLM or Ollama on Kaggle     base_url = http://localhost:8000/v1 (inside the notebook)

Check each provider's documentation for current model names and limits.

Caching
-------
Every response is saved under cache_dir, keyed by a hash of the request
plus a `sample_id`. Re-running an experiment therefore costs nothing and
gives identical results. When you want independent samples at temperature
> 0, give each repeat a different sample_id (the runner does this per seed).
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


class LLMError(RuntimeError):
    """A failed model call. The runner records it and moves on to the next session."""


class LLMConfigError(LLMError):
    """A setup problem (missing key, wrong URL or model name). The runner stops the whole run."""


class LLMUnparseableReply(LLMError):
    """The server answered, but the reply cannot be read (not JSON, or not the expected shape).

    Why a separate class: at temperature 0 the same request gives the same reply, so a retry
    would only repeat it. The runner therefore ends the session normally with stop_reason
    "unparseable_reply" and measures the world as it is, like max_steps (spec section 7).
    Only transport errors (timeout, connection, server error) stay a retried failure."""


class LLMContextExceeded(LLMError):
    """The conversation no longer fits the model's context window.

    Why not a failure: at temperature 0 the same conversation is just as long on a retry, so
    the session ends normally with stop_reason "context_exceeded" and the world is measured,
    like max_steps (spec section 7). Raised for a 400 that says so, and by the agent's context
    tripwires (LLMAgent._check_context), because Ollama cuts a too-long conversation without
    any error. `tripwire` says which check fired: "server" (a 400), "byte_bound", "headroom"
    or "shrink"; it is logged per session."""

    def __init__(self, message: str, tripwire: str = "server"):
        super().__init__(message)
        self.tripwire = tripwire


class LLMHistoryShrink(LLMContextExceeded):
    """The prompt grew by less than the previous prompt plus the previous reply: the server
    dropped earlier messages or part of a reply (the "shrink" tripwire, LLMAgent._check_context).

    Why its own class (added after LLM run 2): a shrink is not always a full context window.
    In run 2 it fired at 2,557 of 16,384 tokens because the chat template dropped the tool calls
    of replies that also had text. The runner gives it stop_reason "history_shrink" (tripwire
    "shrink") so such a session is not mistaken for one that ran out of context. Like
    context_exceeded it is real data, not a failure: a retry would shrink the same way."""

    def __init__(self, message: str):
        super().__init__(message, tripwire="shrink")


class LLMRequestError(RuntimeError):
    """The server rejected our request (a 4xx that is not about keys, rate limits or context
    length). That is a bug in our code, so this is deliberately NOT an LLMError: the runner
    records it as a crash, which blocks the selection step until it is fixed."""


# Phrases providers use in a 400 when the prompt is longer than the context window. Matched
# case-insensitively; a 400 without any of them is treated as our bug (LLMRequestError).
CONTEXT_EXCEEDED_PHRASES = ("context_length_exceeded", "maximum context length", "context length",
                            "context window", "too many tokens", "maximum number of tokens")


def normalize_response(raw: Any) -> dict[str, Any]:
    """Reduce a provider response to {content, tool_calls, usage, model}."""
    try:
        msg = raw["choices"][0]["message"]
        calls = []
        for i, tc in enumerate(msg.get("tool_calls") or []):
            fn = tc.get("function", {})
            args = fn.get("arguments", "{}")
            if not isinstance(args, str):          # some servers return a dict
                args = json.dumps(args)
            calls.append({"id": tc.get("id") or f"call_{i}", "name": fn.get("name", ""),
                          "arguments": args})
        return {"content": msg.get("content"), "tool_calls": calls,
                "usage": raw.get("usage") or {}, "model": raw.get("model")}
    except (KeyError, IndexError, TypeError, AttributeError) as exc:
        raise LLMUnparseableReply(f"unexpected response shape: {str(raw)[:300]}") from exc


class OpenAICompatClient:
    def __init__(self, base_url: str, model: str, api_key_env: str | None = None,
                 temperature: float = 0.7, max_tokens: int = 800, seed: int | None = None,
                 cache_dir: str = ".cache/llm", min_interval_s: float = 0.0,
                 timeout_s: float = 120.0, max_retries: int = 5,
                 extra_headers: dict[str, str] | None = None,
                 extra_body: dict[str, Any] | None = None,
                 context_limit: int | None = None, seed_per_session: bool = False):
        """context_limit: the server's context window in tokens (Ollama's num_ctx, set in the
        pinned Modelfile). The agent's context tripwires use it; the client only stores it.

        seed_per_session (added for part C, docs/strengthening_plan.md "Agent settings"): send each
        session's seed (the sample_id the runner gives the agent) as the server's `seed`, so at
        temperature > 0 seeds 0, 1, 2 are different but reproducible samples. Without it the one
        fixed `seed` (or none) goes with every session. The seed is part of the request body, so
        it is also part of the cache key."""
        if seed_per_session and seed is not None:
            raise ValueError("give seed or seed_per_session, not both")
        self.seed_per_session = seed_per_session
        self.base_url = base_url.rstrip("/")
        self.context_limit = context_limit
        self.model = model
        self.api_key_env = api_key_env
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.seed = seed
        self.cache_dir = Path(cache_dir)
        self.min_interval_s = min_interval_s
        self.timeout_s = timeout_s
        self.max_retries = max_retries
        self.extra_headers = dict(extra_headers or {})
        self.extra_body = dict(extra_body or {})
        self._last_call = 0.0
        self.stats = {"requests": 0, "cache_hits": 0, "prompt_tokens": 0, "completion_tokens": 0}

    # ------------------------------------------------------------------ public
    def describe(self) -> dict[str, Any]:
        return {"base_url": self.base_url, "model": self.model, "temperature": self.temperature,
                "max_tokens": self.max_tokens, "seed": self.seed,
                "seed_per_session": self.seed_per_session}

    def payload(self, messages: list[dict], tools: list[dict]) -> dict[str, Any]:
        body: dict[str, Any] = {"model": self.model, "messages": messages,
                                "temperature": self.temperature, "max_tokens": self.max_tokens}
        if tools:
            body["tools"] = tools
            body["tool_choice"] = "auto"
        if self.seed is not None:
            body["seed"] = self.seed
        body.update(self.extra_body)
        return body

    @staticmethod
    def cache_key(payload: dict[str, Any], sample_id: str | int = 0) -> str:
        blob = json.dumps({"payload": payload, "sample_id": str(sample_id)},
                          sort_keys=True, ensure_ascii=False)
        return hashlib.sha256(blob.encode("utf-8")).hexdigest()

    def complete(self, messages: list[dict], tools: list[dict],
                 sample_id: str | int = 0) -> dict[str, Any]:
        body = self.payload(messages, tools)
        if self.seed_per_session:
            body["seed"] = int(sample_id)    # the runner sets sample_id to the session's seed
        key = self.cache_key(body, sample_id)
        path = self.cache_dir / key[:2] / f"{key}.json"
        if path.exists():
            self.stats["cache_hits"] += 1
            return json.loads(path.read_text(encoding="utf-8"))["response"]

        raw = self._post(body)
        resp = normalize_response(raw)
        self.stats["requests"] += 1
        self.stats["prompt_tokens"] += int(resp["usage"].get("prompt_tokens") or 0)
        self.stats["completion_tokens"] += int(resp["usage"].get("completion_tokens") or 0)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"request_model": self.model, "base_url": self.base_url,
                                    "saved_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
                                    "response": resp}, ensure_ascii=False), encoding="utf-8")
        return resp

    # ----------------------------------------------------------------- private
    def _headers(self) -> dict[str, str]:
        h = {"Content-Type": "application/json"}
        if self.api_key_env:
            key = os.environ.get(self.api_key_env)
            if not key:
                raise LLMConfigError(f"environment variable {self.api_key_env} is not set "
                                     f"(put it in your .env file, never in code)")
            h["Authorization"] = f"Bearer {key}"
        h.update(self.extra_headers)
        return h

    def _post(self, body: dict[str, Any]) -> dict[str, Any]:
        url = f"{self.base_url}/chat/completions"
        data = json.dumps(body).encode("utf-8")
        delay = 2.0
        for attempt in range(self.max_retries + 1):
            wait = self.min_interval_s - (time.monotonic() - self._last_call)
            if wait > 0:
                time.sleep(wait)
            self._last_call = time.monotonic()
            req = urllib.request.Request(url, data=data, headers=self._headers(), method="POST")
            try:
                with urllib.request.urlopen(req, timeout=self.timeout_s) as r:
                    body = r.read()
            except urllib.error.HTTPError as e:
                detail = e.read().decode("utf-8", "replace")[:500]
                if e.code in (429, 500, 502, 503, 504) and attempt < self.max_retries:
                    retry_after = e.headers.get("retry-after") if e.headers else None
                    try:
                        sleep_s = float(retry_after) if retry_after else delay
                    except ValueError:
                        sleep_s = delay
                    time.sleep(min(sleep_s, 120.0))
                    delay *= 2
                    continue
                if e.code in (401, 403, 404):
                    raise LLMConfigError(f"HTTP {e.code} from {url} (check the key, base_url and "
                                         f"model name): {detail}") from e
                if 400 <= e.code < 500 and e.code not in (408, 429):
                    if any(ph in detail.lower() for ph in CONTEXT_EXCEEDED_PHRASES):
                        raise LLMContextExceeded(f"HTTP {e.code} from {url}: {detail}") from e
                    raise LLMRequestError(f"HTTP {e.code} from {url} (our request is wrong): {detail}") from e
                raise LLMError(f"HTTP {e.code} from {url}: {detail}") from e   # server/transport
            except urllib.error.URLError as e:
                if attempt < self.max_retries:
                    time.sleep(delay)
                    delay *= 2
                    continue
                raise LLMError(f"could not reach {url}: {e.reason}") from e
            except (OSError, http.client.HTTPException) as e:
                # A timeout or dropped connection while reading the reply (TimeoutError,
                # ConnectionResetError, IncompleteRead...). Transport, so retry like URLError.
                if attempt < self.max_retries:
                    time.sleep(delay)
                    delay *= 2
                    continue
                raise LLMError(f"connection to {url} failed: {type(e).__name__}: {e}") from e
            # The transport worked; from here on, a problem is in the reply itself.
            try:
                return json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as e:
                raise LLMUnparseableReply(f"reply is not JSON: {body[:300]!r}") from e
        raise LLMError("retries exhausted")

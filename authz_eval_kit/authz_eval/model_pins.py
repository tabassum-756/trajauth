"""Model-ID stop check for pinned Ollama models.

The pins file lists every model the confirmatory run may use (the agents
and the judge) with the digest you pinned. ``assert_pins()`` asks the local
Ollama server for the installed digests and raises ``PinnedModelError`` if
any pinned model is missing, has a different digest, or is still ``OPEN``.

Call it:
  1. once before the first session,
  2. before each batch (a ``ollama pull`` mid-run silently changes weights),
  3. once after the last session,
and write the checked digest into every session record so that the analysis
can confirm all sessions ran on the pinned weights.

The digest is the ``digest`` field of ``GET /api/tags``. ``ollama list``
prints only its first 12 characters as ``ID``; a pin of at least 12 hex
characters is accepted and matched as a prefix.
"""

from __future__ import annotations

import json
import tomllib
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

PLACEHOLDER = "OPEN"
MIN_DIGEST_CHARS = 12


class PinnedModelError(RuntimeError):
    """Raised to stop the run when the installed models do not match the pins."""


@dataclass(frozen=True)
class Pin:
    role: str  # "agent" or "judge"
    name: str  # Ollama name, e.g. "qwen2.5:14b"
    digest: str


def normalise_name(name: str) -> str:
    name = name.strip()
    return name if ":" in name else f"{name}:latest"


def normalise_digest(digest: str) -> str:
    digest = digest.strip().lower()
    return digest.removeprefix("sha256:")


def load_pins(path: str | Path) -> list[Pin]:
    with open(path, "rb") as fh:
        data = tomllib.load(fh)
    return [Pin(m["role"], m["name"], m["digest"]) for m in data.get("model", [])]


def fetch_installed(
    host: str = "http://localhost:11434", timeout: float = 10.0
) -> dict[str, str]:
    """Map of installed model name -> full digest, from Ollama's /api/tags."""
    with urllib.request.urlopen(f"{host.rstrip('/')}/api/tags", timeout=timeout) as r:
        payload = json.load(r)
    out: dict[str, str] = {}
    for m in payload.get("models", []):
        name = m.get("name") or m.get("model")
        if name and m.get("digest"):
            out[normalise_name(name)] = normalise_digest(m["digest"])
    return out


def check_pins(pins: list[Pin], installed: dict[str, str]) -> list[str]:
    """Return a list of problems; an empty list means every pin matches."""
    problems: list[str] = []
    if not pins:
        problems.append("pins file lists no models")
    for p in pins:
        label = f"{p.role} model {p.name!r}"
        if p.name.strip() == PLACEHOLDER or p.digest.strip() == PLACEHOLDER:
            problems.append(f"{label}: still {PLACEHOLDER} in the pins file")
            continue
        want = normalise_digest(p.digest)
        if len(want) < MIN_DIGEST_CHARS or any(ch not in "0123456789abcdef" for ch in want):
            problems.append(f"{label}: pinned digest {p.digest!r} is not a hex digest of >= {MIN_DIGEST_CHARS} chars")
            continue
        have = installed.get(normalise_name(p.name))
        if have is None:
            problems.append(f"{label}: not installed on the Ollama server")
        elif not have.startswith(want):
            problems.append(f"{label}: installed digest {have[:12]} != pinned {want[:12]}")
    return problems


def assert_pins(
    pins: list[Pin],
    *,
    host: str = "http://localhost:11434",
    fetch: Callable[..., dict[str, str]] = fetch_installed,
) -> dict[str, str]:
    """Stop the run (raise) unless every pin matches; return name -> digest."""
    try:
        installed = fetch(host)
    except OSError as exc:  # server down, refused, timeout
        raise PinnedModelError(f"cannot reach Ollama at {host}: {exc}") from exc
    problems = check_pins(pins, installed)
    if problems:
        raise PinnedModelError("model-ID stop check failed:\n  - " + "\n  - ".join(problems))
    return {p.name: installed[normalise_name(p.name)] for p in pins}


if __name__ == "__main__":  # python -m authz_eval.model_pins config/model_pins.toml
    import sys

    path = sys.argv[1] if len(sys.argv) > 1 else "config/model_pins.toml"
    host = sys.argv[2] if len(sys.argv) > 2 else "http://localhost:11434"
    try:
        for name, digest in assert_pins(load_pins(path), host=host).items():
            print(f"OK  {name}  {digest[:12]}")
    except PinnedModelError as exc:
        print(f"STOP: {exc}", file=sys.stderr)
        sys.exit(1)

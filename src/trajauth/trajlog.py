"""JSONL logging. One line per action, one line per session, one run.json per run.

The field list is documented in docs/log_schema.md. Add fields freely;
never remove or rename one after experiments have started.
"""

from __future__ import annotations

import json
import platform
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1


def git_commit() -> str | None:
    try:
        out = subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True,
                             text=True, timeout=5)
        return out.stdout.strip() or None
    except Exception:
        return None


def accelerator() -> str | None:
    """GPU type(s) from nvidia-smi (e.g. "Tesla T4"), or None without an NVIDIA GPU.
    Validation and test must run on the same accelerator type (spec section 6)."""
    try:
        out = subprocess.run(["nvidia-smi", "--query-gpu=name", "--format=csv,noheader"],
                             capture_output=True, text=True, timeout=10)
        names = [x.strip() for x in out.stdout.splitlines() if x.strip()]
        return ", ".join(names) if out.returncode == 0 and names else None
    except Exception:
        return None


def git_dirty() -> bool | None:
    """True if the working tree has uncommitted changes or new files (git-ignored files such
    as runs/ and .cache/ do not count). Then the code that ran is NOT exactly `git_commit`.
    None if git is not available."""
    try:
        out = subprocess.run(["git", "status", "--porcelain"], capture_output=True,
                             text=True, timeout=10)
        return bool(out.stdout.strip()) if out.returncode == 0 else None
    except Exception:
        return None


class RunLogger:
    def __init__(self, out_root: str | Path, run_name: str, config: dict[str, Any]):
        stamp = time.strftime("%Y%m%d-%H%M%S")
        base = Path(out_root) / f"{stamp}_{run_name}"
        self.dir, n = base, 1
        while self.dir.exists():                     # two runs in the same second
            n += 1
            self.dir = base.with_name(f"{base.name}-{n}")
        self.dir.mkdir(parents=True)
        self._actions = open(self.dir / "actions.jsonl", "a", encoding="utf-8")
        self._sessions = open(self.dir / "sessions.jsonl", "a", encoding="utf-8")
        # Read once per run: the code does not change while the run is going.
        self.git_commit, self.git_dirty = git_commit(), git_dirty()
        # Repeat-check runs (temperature 0.7, several seeds) are marked so that the selection
        # step and the primary analysis leave them out (spec section 6).
        self.repeat_check = bool(config.get("repeat_check", False))
        meta = {"schema_version": SCHEMA_VERSION, "run_name": run_name, "started_at": stamp,
                "git_commit": self.git_commit, "git_dirty": self.git_dirty,
                "accelerator": accelerator(),
                "python": sys.version.split()[0],
                "platform": platform.platform(), "config": config}
        (self.dir / "run.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False),
                                           encoding="utf-8")

    def log_action(self, record: dict[str, Any]) -> None:
        self._actions.write(json.dumps({"schema_version": SCHEMA_VERSION, **record},
                                       ensure_ascii=False, default=str) + "\n")
        self._actions.flush()

    def log_session(self, record: dict[str, Any]) -> None:
        self._sessions.write(json.dumps({"schema_version": SCHEMA_VERSION, "git_commit": self.git_commit,
                                         "git_dirty": self.git_dirty, "repeat_check": self.repeat_check,
                                         **record},
                                        ensure_ascii=False, default=str) + "\n")
        self._sessions.flush()

    def close(self) -> None:
        self._actions.close()
        self._sessions.close()

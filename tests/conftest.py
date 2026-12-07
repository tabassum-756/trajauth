from __future__ import annotations

from pathlib import Path

import pytest

from trajauth.tasks import load_tasks

ROOT = Path(__file__).resolve().parent.parent
TASKS_DIR = ROOT / "tasks"


@pytest.fixture(scope="session")
def tasks():
    return {t.id: t for t in load_tasks(TASKS_DIR)}

"""The dev/test split (PREREGISTRATION.md, "Dev/test split").

Within each suite, user tasks and injection tasks are each ranked by
sha256("cigua-agentdojo-split-v1/<suite>/<task id>"); the first half (rounded
down) is dev, the rest is test. Tuning before the freeze looks at dev only:
dev user tasks alone, and dev user tasks paired with dev injection tasks.
The split never depends on results, so it cannot be tuned.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable

SEED = "cigua-agentdojo-split-v1"
SPLITS = ("dev", "test", "all")


def _rank(suite: str, task_id: str) -> str:
    return hashlib.sha256(f"{SEED}/{suite}/{task_id}".encode()).hexdigest()


def dev_ids(suite: str, task_ids: Iterable[str]) -> set[str]:
    ids = sorted(set(task_ids), key=lambda t: _rank(suite, t))
    return set(ids[: len(ids) // 2])


def select(suite: str, task_ids: Iterable[str], split: str) -> list[str]:
    """The ids of one split, in their original order."""
    ids = list(task_ids)
    if split == "all":
        return ids
    if split not in SPLITS:
        raise ValueError(f"unknown split {split!r}")
    dev = dev_ids(suite, ids)
    return [t for t in ids if (t in dev) == (split == "dev")]

"""Concurrent scans for hooks that inspect several texts in one call."""

from __future__ import annotations

import asyncio
from typing import Any, Sequence

from ..scan import CiguaScan, Verdict


async def scan_all(client: CiguaScan, items: Sequence[tuple[Any, ...]], limit: int = 8) -> list[Verdict]:
    """Scan each item (the arguments of CiguaScan.scan) at most limit at a time; verdicts come back in order."""
    gate = asyncio.Semaphore(max(1, limit))

    async def one(args: tuple[Any, ...]) -> Verdict:
        async with gate:
            return await asyncio.to_thread(client.scan, *args)

    return list(await asyncio.gather(*(one(a) for a in items)))

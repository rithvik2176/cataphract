"""Fire-and-forget background work that is safe from garbage collection.

The event loop holds only weak references to tasks, so `loop.create_task(coro)` with the result thrown away
can be collected while it is still running: a scan, assessment or job would then stop silently. `spawn` keeps
a strong reference until the task finishes and logs any exception the task did not handle itself.
"""
from __future__ import annotations

import asyncio
import logging
from typing import Coroutine, Set

log = logging.getLogger("cataphract.background")
_running: Set[asyncio.Task] = set()


def _finished(task: asyncio.Task) -> None:
    _running.discard(task)
    if not task.cancelled() and task.exception() is not None:
        log.error("background task %s failed", task.get_name(), exc_info=task.exception())


def spawn(coro: Coroutine, name: str = "") -> asyncio.Task:
    """Start `coro` on the running loop and keep it alive until it finishes."""
    task = asyncio.get_running_loop().create_task(coro, name=name or None)
    _running.add(task)
    task.add_done_callback(_finished)
    return task


def running() -> int:
    return len(_running)

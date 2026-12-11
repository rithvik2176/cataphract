"""One retry policy for requests to outside services (GitHub, GitLab, trackers, vulnerability feeds, registries).

Only requests that are safe to repeat: reads, and POSTs that only query. A write is never retried here, because the
service may have acted before the connection broke, and a second ticket, pull request or subscription is worse than an
error message. Requests to a scan target don't use this either: what a target answers is the test result.

Tried again: no answer (connection errors, timeouts), 429, 500, 502, 503, 504, and 403 with a Retry-After (GitHub's
secondary rate limit). `Retry-After` is honoured up to MAX_WAIT_S; a service that asks for longer gets no second request
now. After GIVE_UP_S no new attempt starts, so a hanging service can't multiply a caller's own timeout.
"""
from __future__ import annotations

import asyncio
import random
import time
from email.utils import parsedate_to_datetime
from typing import Awaitable, Callable, Mapping, Optional

import httpx

from .net import PolicyBlocked

TRIES = 3
MAX_WAIT_S = 20.0
GIVE_UP_S = 30.0
STATUS = {429, 500, 502, 503, 504}
STOP_AFTER = 3   # loops over many small requests stop after this many failures in a row, each already retried


def retry_after(headers: Mapping[str, str]) -> Optional[float]:
    """Seconds the service asked for, from either form of the header; None when absent or unreadable."""
    v = (headers.get("retry-after") or "").strip()
    if not v:
        return None
    if v.isdigit():
        return float(v)
    try:
        return max(0.0, parsedate_to_datetime(v).timestamp() - time.time())
    except (TypeError, ValueError):
        return None


def delay(attempt: int, headers: Optional[Mapping[str, str]] = None) -> Optional[float]:
    """How long to wait after attempt number `attempt` (from 0), or None when the service asked for longer than we wait."""
    asked = retry_after(headers) if headers is not None else None
    if asked is not None:
        return asked if asked <= MAX_WAIT_S else None
    return (1.0, 3.0)[min(attempt, 1)] * random.uniform(0.75, 1.25)   # spread out: many workers share one service


def _next(attempt: int, started: float, r: Optional[httpx.Response]) -> Optional[float]:
    if attempt + 1 >= TRIES or time.monotonic() - started > GIVE_UP_S:
        return None
    if r is not None and not (r.status_code in STATUS or (r.status_code == 403 and "retry-after" in r.headers)):
        return None
    return delay(attempt, r.headers if r is not None else None)


async def send(call: Callable[[], Awaitable[httpx.Response]]) -> httpx.Response:
    """Run `call`, which makes one request, until it gets an answer worth having. Returns the last response whatever its
    status, or raises the last connection error, so callers handle failure exactly as without retries."""
    started = time.monotonic()
    for attempt in range(TRIES):
        try:
            r = await call()
        except PolicyBlocked:
            raise
        except httpx.TransportError:
            wait = _next(attempt, started, None)
            if wait is None:
                raise
        else:
            wait = _next(attempt, started, r)
            if wait is None:
                return r
            await r.aclose()
        await asyncio.sleep(wait)
    raise AssertionError("unreachable")


def send_sync(call: Callable[[], httpx.Response]) -> httpx.Response:
    """send() for the clients that run in threads."""
    started = time.monotonic()
    for attempt in range(TRIES):
        try:
            r = call()
        except httpx.TransportError:
            wait = _next(attempt, started, None)
            if wait is None:
                raise
        else:
            wait = _next(attempt, started, r)
            if wait is None:
                return r
            r.close()
        time.sleep(wait)
    raise AssertionError("unreachable")

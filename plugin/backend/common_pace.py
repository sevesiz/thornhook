"""One request rate for everything Thornhook sends. Shared helper, not a module.

Bug bounty programs and clients set a limit for all testing traffic, so the
limit is one number per project, shared by every module and every job:
scans running side by side do not add up to more. A scan job's own rate
still applies to what is sent through that job; the lower one wins.

Requests from Lanius's own tools and the browser are not counted.
"""

from __future__ import annotations

import asyncio
import math
import time
from typing import Any, Callable
from weakref import WeakKeyDictionary

from lanius_sdk import PluginContext, SettingDefinition

RATE_KEY = "max_requests_per_second"
DEFAULT_RATE = 5.0
MIN_RATE = 0.1
MAX_RATE = 50.0
REREAD_SECONDS = 1.0

RATE_SETTING = SettingDefinition(
    RATE_KEY,
    "Maximum requests per second",
    description=(f"For everything Thornhook sends in this project, all modules together ({MIN_RATE} to {MAX_RATE:g}). "
                 "Lanius Replay, Fuzzer and the browser are not counted."),
    kind="number",
    default=DEFAULT_RATE,
    scope="project",
)


class RateError(ValueError):
    pass


def clamp(value: Any) -> float:
    """A usable rate. Too low or meaningless values give the slowest, never a faster one."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or math.isnan(value):
        return MIN_RATE
    return min(MAX_RATE, max(MIN_RATE, float(value)))


class Pacer:
    """Even spacing between requests, across every task that waits on it."""

    def __init__(self, read_rate: Callable[[], Any]) -> None:
        self._read_rate = read_rate
        self._rate = MIN_RATE
        self._read_at = -math.inf
        self._last = -math.inf
        self._lock = asyncio.Lock()

    async def rate(self) -> float:
        if time.monotonic() - self._read_at >= REREAD_SECONDS:
            # A project setting: read from the database, so not on the event loop.
            self._rate = clamp(await asyncio.to_thread(self._read_rate))
            self._read_at = time.monotonic()
        return self._rate

    async def wait(self) -> None:
        async with self._lock:
            while True:
                left = self._last + 1.0 / await self.rate() - time.monotonic()
                if left <= 0:
                    break
                # Short sleeps, so a changed rate applies to requests already waiting.
                await asyncio.sleep(min(left, REREAD_SECONDS))
            self._last = time.monotonic()


_pacers: WeakKeyDictionary[PluginContext, Pacer] = WeakKeyDictionary()


def shared_pacer(context: PluginContext) -> Pacer:
    pacer = _pacers.get(context)
    if pacer is None:
        pacer = _pacers[context] = Pacer(lambda: context.settings.get(RATE_KEY))
    return pacer


def set_rate(context: PluginContext, value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not MIN_RATE <= value <= MAX_RATE:
        raise RateError(f"requests per second must be between {MIN_RATE} and {MAX_RATE:g}")
    context.settings.set(RATE_KEY, float(value))
    return float(value)

"""One request rate for everything Thornhook sends. Shared helper, not a module.

Bug bounty programs and clients set a limit for all testing traffic, so the
limit is one number per project, shared by every module and every job:
scans running side by side do not add up to more. A scan job's own rate
still applies to what is sent through that job; the lower one wins.

Jitter makes the spacing uneven, so requests do not arrive like a metronome
or in step with something else on the server. It only ever lengthens a gap:
the rate stays an upper limit, and the average falls below it.

Requests from Lanius's own tools and the browser are not counted.
"""

from __future__ import annotations

import asyncio
import math
import random
import time
from typing import Any, Callable
from weakref import WeakKeyDictionary

from lanius_sdk import PluginContext, SettingDefinition

RATE_KEY = "max_requests_per_second"
JITTER_KEY = "request_jitter_percent"
DEFAULT_RATE = 5.0
DEFAULT_JITTER = 50.0
MAX_JITTER = 200.0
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

JITTER_SETTING = SettingDefinition(
    JITTER_KEY,
    "Request jitter (%)",
    description=(f"Lengthens each gap between requests by a random 0 to this many percent (0 to {MAX_JITTER:g}). "
                 "It never shortens one, so the maximum rate still holds."),
    kind="number",
    default=DEFAULT_JITTER,
    scope="project",
)


class RateError(ValueError):
    pass


def clamp(value: Any) -> float:
    """A usable rate. Too low or meaningless values give the slowest, never a faster one."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or math.isnan(value):
        return MIN_RATE
    return min(MAX_RATE, max(MIN_RATE, float(value)))


def clamp_jitter(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or math.isnan(value):
        return 0.0
    return min(MAX_JITTER, max(0.0, float(value)))


class Pacer:
    """Spacing between requests, across every task that waits on it."""

    def __init__(self, read_rate: Callable[[], Any], read_jitter: Callable[[], Any] = lambda: 0) -> None:
        self._read = lambda: (clamp(read_rate()), clamp_jitter(read_jitter()))
        self._rate = MIN_RATE
        self._jitter = 0.0
        self._read_at = -math.inf
        self._last = -math.inf
        self._lock = asyncio.Lock()

    async def rate(self) -> float:
        if time.monotonic() - self._read_at >= REREAD_SECONDS:
            # Project settings: read from the database, so not on the event loop.
            self._rate, self._jitter = await asyncio.to_thread(self._read)
            self._read_at = time.monotonic()
        return self._rate

    async def wait(self) -> None:
        async with self._lock:
            share = random.random()  # once per request: drawing again while waiting would favor short gaps
            while True:
                gap = 1.0 / await self.rate()
                gap *= 1.0 + share * self._jitter / 100
                left = self._last + gap - time.monotonic()
                if left <= 0:
                    break
                # Short sleeps, so a changed rate applies to requests already waiting.
                await asyncio.sleep(min(left, REREAD_SECONDS))
            self._last = time.monotonic()


_pacers: WeakKeyDictionary[PluginContext, Pacer] = WeakKeyDictionary()


def shared_pacer(context: PluginContext) -> Pacer:
    pacer = _pacers.get(context)
    if pacer is None:
        pacer = _pacers[context] = Pacer(
            lambda: context.settings.get(RATE_KEY), lambda: context.settings.get(JITTER_KEY))
    return pacer


def set_rate(context: PluginContext, value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not MIN_RATE <= value <= MAX_RATE:
        raise RateError(f"requests per second must be between {MIN_RATE} and {MAX_RATE:g}")
    context.settings.set(RATE_KEY, float(value))
    return float(value)


def set_jitter(context: PluginContext, value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value <= MAX_JITTER:
        raise RateError(f"jitter must be between 0 and {MAX_JITTER:g} percent")
    context.settings.set(JITTER_KEY, float(value))
    return float(value)

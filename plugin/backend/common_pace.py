"""One request rate for everything Thornhook sends. Shared helper, not a module.

Bug bounty programs and clients set a limit for all testing traffic, so the
limit is one number per project, shared by every module and every job:
scans running side by side do not add up to more. A scan job's own rate
still applies to what is sent through that job; the lower one wins.

Jitter makes the spacing uneven, so requests do not arrive like a metronome
or in step with something else on the server. It only ever lengthens a gap:
the rate stays an upper limit, and the average falls below it.

Back-off: when the server says it is getting too much (429, or 503 with
Retry-After, or three 503 in a row), everything waits as long as it asked,
then goes on at half the rate and recovers slowly. The refused request is sent
again, because its answer says nothing about what was being tested.

Requests from Lanius's own tools and the browser are not counted.
"""

from __future__ import annotations

import asyncio
import math
import random
import time
from email.utils import parsedate_to_datetime
from typing import Any, Awaitable, Callable, Mapping, TypeVar
from weakref import WeakKeyDictionary

from lanius_sdk import PluginApiError, PluginContext, SettingDefinition

RATE_KEY = "max_requests_per_second"
JITTER_KEY = "request_jitter_percent"
DEFAULT_RATE = 5.0
DEFAULT_JITTER = 50.0
MAX_JITTER = 200.0
MIN_RATE = 0.1
MAX_RATE = 50.0
REREAD_SECONDS = 1.0
ATTEMPTS = 3  # times one request is sent while the server keeps refusing it
FIRST_PAUSE = 30.0  # without Retry-After; doubles each time in a row
LONGEST_PAUSE = 600.0  # for our own guess; a Retry-After is followed up to a day
LONGEST_ASKED = 86400.0
PLAIN_503 = 3  # one 503 can be our payload breaking the page, a run of them is load
RECOVER_AFTER = 20  # good answers before the rate goes up again

T = TypeVar("T")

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


class RateError(PluginApiError):
    pass


class Throttled(RuntimeError):
    """The server kept refusing one request; nothing was learned from it."""


def retry_after(headers: Any) -> float | None:
    """Seconds from a Retry-After header, which holds seconds or a date."""
    value = next((str(v).strip() for k, v in headers or [] if str(k).lower() == "retry-after"), "")
    if value.isdigit():
        return min(LONGEST_ASKED, float(value))
    try:
        return min(LONGEST_ASKED, max(0.0, parsedate_to_datetime(value).timestamp() - time.time()))
    except (TypeError, ValueError):
        return None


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
        self._slow = 1.0  # share of the rate in use, below 1 after a back-off
        self._paused_until = -math.inf
        self._reason = ""
        self._in_a_row = 0
        self._good = 0
        self._plain_503 = 0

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
                gap = 1.0 / max(MIN_RATE, await self.rate() * self._slow)
                gap *= 1.0 + share * self._jitter / 100
                left = max(self._last + gap, self._paused_until) - time.monotonic()
                if left <= 0:
                    break
                # Short sleeps, so a changed rate applies to requests already waiting.
                await asyncio.sleep(min(left, REREAD_SECONDS))
            self._last = time.monotonic()

    async def send(self, make: Callable[[], Awaitable[T]]) -> T:
        """Send when it is this request's turn, and again if the server was too busy."""
        for _ in range(ATTEMPTS):
            await self.wait()
            answer = await make()
            if isinstance(answer, Mapping):  # a scan job's response
                status, headers = answer.get("status_code"), answer.get("response_headers")
            else:  # common_replay.replay_send
                status, headers = answer[0], answer[1]
            if not self.refused(status, headers):
                return answer
        raise Throttled(f"the server answered {status} (too busy) {ATTEMPTS} times; not tested")

    def refused(self, status: Any, headers: Any) -> bool:
        """Take note of an answer. True when the server was too busy for the request."""
        asked = retry_after(headers) if status in (429, 503) else None
        self._plain_503 = self._plain_503 + 1 if status == 503 else 0
        if status == 429 or (status == 503 and (asked is not None or self._plain_503 >= PLAIN_503)):
            self._back_off(status, asked)
            return True
        self._good += 1
        self._in_a_row = 0
        if self._slow < 1.0 and self._good >= RECOVER_AFTER:
            self._good = 0
            self._slow = min(1.0, self._slow * 1.5)
        return False

    def _back_off(self, status: int, asked: float | None) -> None:
        now = time.monotonic()
        self._good = 0
        if now >= self._paused_until:  # later answers to requests already under way are the same event
            self._in_a_row += 1
            self._slow = max(0.05, self._slow / 2)
        pause = asked if asked is not None else min(LONGEST_PAUSE, FIRST_PAUSE * 2 ** (self._in_a_row - 1))
        self._paused_until = max(self._paused_until, now + max(1.0, pause))
        self._reason = f"the server answered {status}" + (" and asked for this pause" if asked is not None else "")

    def burst(self, count: int) -> None:
        """Count requests that were sent together: what follows waits until the
        average is back within the rate."""
        rate = max(MIN_RATE, self._rate * self._slow)
        self._last = time.monotonic() + (count - 1) / rate

    def paused_for(self) -> float:
        return max(0.0, self._paused_until - time.monotonic())

    def state(self) -> dict[str, Any]:
        paused = self.paused_for()
        return {"paused_for": round(paused, 1), "reason": self._reason if paused else "", "speed_percent": round(self._slow * 100)}

    def resume(self) -> dict[str, Any]:
        """End the pause now. The lower rate stays until answers are good again."""
        self._paused_until = -math.inf
        return self.state()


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

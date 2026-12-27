"""Sequencer: how random are a site's tokens?

Three ways to get a sample, then one analysis (see sequencer_analysis.py):

- paste tokens in the Thornhook tab;
- collect them from captured history: every earlier response to the same
  request, with the token at a chosen location (see sequencer_extract.py);
- live capture: resend the selected request up to 1,000 times through
  Lanius's own active-scan path, which keeps its scope, rate and request
  limits, and read the token from each response.
"""

from __future__ import annotations

import asyncio
import math
import time
from dataclasses import dataclass, field
from typing import Any, Mapping

from lanius_sdk import ActiveScanContext, PluginApiError, PluginContext

from .checks import BEGIN_WITHIN
from .common_pace import Pacer, shared_pacer
from .sequencer_analysis import SampleError, analyze as analyze_sample
from .sequencer_extract import candidates, extract, needs_body, validate, whole
from .spec import ModuleSpec

MAX_COLLECT_FLOWS = 20000
DEFAULT_COLLECT_FLOWS = 5000
COLLECT_BUDGET_SECONDS = 20.0  # actions have a 30 s host timeout
MAX_LIVE_REQUESTS = 1000  # the host's per-job limit
LIVE_CHECK = "sequencer-live"


class SequencerError(PluginApiError):
    pass


@dataclass
class LiveCapture:
    location: dict[str, str]
    target: int
    concurrency: int
    tokens: list[str] = field(default_factory=list)
    sent: int = 0
    missing: int = 0
    done: bool = False
    error: str | None = None
    job: Mapping[str, Any] | None = None
    begun: bool = False
    queued: float = math.inf  # when the scan job was started

    def settle(self) -> LiveCapture:
        """End a capture whose scan job was stopped before it reached the check: nothing else would."""
        if not self.begun and not self.done and time.monotonic() - self.queued > BEGIN_WITHIN:
            self.done, self.error = True, "the scan was stopped before it began"
        return self


def _int(value: Any, name: str, low: int, high: int, default: int) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, (int, float)) or int(value) != value:
        raise SequencerError(f"{name} must be a whole number")
    if not low <= int(value) <= high:
        raise SequencerError(f"{name} must be between {low} and {high}")
    return int(value)


def _flow_id(event: Mapping[str, Any]) -> str:
    flow_id = event.get("flow_id")
    if not isinstance(flow_id, str) or not flow_id:
        raise SequencerError("select a captured request first")
    return flow_id


def _request_key(item: Mapping[str, Any]) -> tuple[Any, ...]:
    return (
        str(item.get("method") or "GET").upper(),
        item.get("scheme"),
        (item.get("host") or "").lower(),
        item.get("port"),
        item.get("path") or "/",
    )


class Sequencer:
    def __init__(self, context: PluginContext, pacer: Pacer) -> None:
        self.context = context
        self.pacer = pacer
        self.live: dict[str, LiveCapture] = {}

    # -- actions --------------------------------------------------------------

    def open(self, event: Mapping[str, Any]) -> dict[str, Any]:
        # The tab reads its context by polling; "opened" tells a repeat of the
        # same request apart from the context it already handled.
        return {"ui": {"view": "main", "mode": "tab", "context": {
            "module": "sequencer", "flow_id": _flow_id(event), "opened": time.time(),
        }}}

    def candidates(self, event: Mapping[str, Any]) -> dict[str, Any]:
        flow = self._flow(_flow_id(event))
        return {
            "request": {k: flow.get(k) for k in ("method", "scheme", "host", "port", "path")},
            "candidates": candidates(whole(flow)),
        }

    def collect(self, event: Mapping[str, Any]) -> dict[str, Any]:
        flow_id = _flow_id(event)
        location = validate(event.get("token_location") or {})
        limit = _int(event.get("max_flows"), "max_flows", 1, MAX_COLLECT_FLOWS, DEFAULT_COLLECT_FLOWS)
        key = _request_key(self._flow(flow_id))
        body_limit = 65536 if needs_body(location) else 0
        started = time.monotonic()
        tokens: list[str] = []
        scanned = 0
        cursor: str | None = None
        anchor: int | None = None
        complete = True
        while scanned < limit:
            if time.monotonic() - started > COLLECT_BUDGET_SECONDS:
                complete = False
                break
            page = self.context.flows.page(
                limit=min(100, limit - scanned), cursor=cursor, anchor=anchor,
                in_scope_only=False, body_limit=body_limit,
            )
            anchor = page.get("anchor", anchor)
            for item in page.get("items", []):
                scanned += 1
                if _request_key(item) != key:
                    continue
                value = extract(item, location)
                if not value and body_limit and time.monotonic() - started < COLLECT_BUDGET_SECONDS:
                    try:  # a page has the first 64 KB of a body
                        value = extract(whole(self._flow(str(item.get("flow_id") or item.get("id")))), location)
                    except PluginApiError:
                        pass  # too large, or gone
                if value:
                    tokens.append(value)
            cursor = page.get("next_cursor")
            if not page.get("has_more") or not cursor:
                break
        else:
            complete = False
        # History pages run newest first; the tests read the sample in the
        # order the server issued it.
        tokens.reverse()
        return {"tokens": tokens, "scanned": scanned, "complete": complete}

    def analyze(self, event: Mapping[str, Any]) -> dict[str, Any]:
        tokens = event.get("tokens")
        if not isinstance(tokens, list):
            raise SequencerError("tokens must be a list of strings")
        significance = event.get("significance", 0.01)
        if isinstance(significance, bool) or not isinstance(significance, (int, float)):
            raise SequencerError("significance must be a number")
        try:
            return analyze_sample([str(t) for t in tokens], float(significance))
        except SampleError as exc:
            raise SequencerError(str(exc)) from exc

    async def live_start(self, event: Mapping[str, Any]) -> dict[str, Any]:
        flow_id = _flow_id(event)
        location = validate(event.get("token_location") or {})
        current = self.live.get(flow_id)
        if current is not None and not current.settle().done:
            raise SequencerError("a live capture is already running for this request")
        capture = LiveCapture(
            location=location,
            target=_int(event.get("count"), "count", 2, MAX_LIVE_REQUESTS, 200),
            concurrency=_int(event.get("concurrency"), "concurrency", 1, 10, 2),
        )
        rate = event.get("requests_per_second", 5.0)
        if isinstance(rate, bool) or not isinstance(rate, (int, float)) or not 0 < rate <= 50:
            raise SequencerError("requests_per_second must be above 0 and at most 50")
        self.live[flow_id] = capture
        try:
            capture.job = dict(await self.context.scanner.start(
                LIVE_CHECK, flow_id, concurrency=capture.concurrency, requests_per_second=float(rate),
            ))
        except asyncio.CancelledError:  # the caller did not wait for it
            raise
        except Exception:
            self.live.pop(flow_id, None)
            raise
        finally:
            capture.queued = time.monotonic()
        return self._live_state(capture)

    def live_status(self, event: Mapping[str, Any]) -> dict[str, Any]:
        capture = self.live.get(_flow_id(event))
        if capture is None:
            raise SequencerError("no live capture for this request")
        return {**self._live_state(capture.settle()), "tokens": list(capture.tokens)}

    # -- the request-level active check behind live capture --------------------

    async def live_check(self, scan: ActiveScanContext) -> None:
        capture = self.live.get(str(scan.request.get("flow_id") or ""))
        if capture is None or capture.done or capture.begun:
            # Started from the Scanner without the Thornhook tab: nothing to do.
            return None
        capture.begun = True
        pending = capture.target
        lock = asyncio.Lock()

        async def worker() -> None:
            nonlocal pending
            while True:
                async with lock:
                    if pending <= 0 or capture.error:
                        return
                    pending -= 1
                try:
                    response = await self.pacer.send(scan.send_with)
                except Exception as exc:  # job limit, cancellation, network
                    capture.error = str(exc) or type(exc).__name__
                    return
                capture.sent += 1
                value = extract(response, capture.location)
                if value:
                    capture.tokens.append(value)
                else:
                    capture.missing += 1

        try:
            await asyncio.gather(*(worker() for _ in range(capture.concurrency)))
        except asyncio.CancelledError:
            capture.error = "the scan was stopped"
            raise
        finally:
            capture.done = True
        return None

    # -- helpers --------------------------------------------------------------

    def _flow(self, flow_id: str) -> Mapping[str, Any]:
        try:
            return self.context.flows.get(flow_id, in_scope_only=False)
        except PluginApiError as exc:
            raise SequencerError(str(exc)) from exc

    @staticmethod
    def _live_state(capture: LiveCapture) -> dict[str, Any]:
        return {
            "collected": len(capture.tokens),
            "sent": capture.sent,
            "missing": capture.missing,
            "target": capture.target,
            "done": capture.done,
            "error": capture.error,
            "job": capture.job,
        }


def start(context: PluginContext) -> list[Any]:
    sequencer = Sequencer(context, shared_pacer(context))
    actions = context.actions
    actions.register("sequencer-open", "Send to Thornhook Sequencer", sequencer.open,
                     locations=("history", "flow", "response"))
    actions.register("sequencer-candidates", "Sequencer: token locations", sequencer.candidates, locations=("plugin",))
    actions.register("sequencer-collect", "Sequencer: collect from history", sequencer.collect, locations=("plugin",))
    actions.register("sequencer-analyze", "Sequencer: analyze", sequencer.analyze, locations=("plugin",))
    actions.register("sequencer-live-start", "Sequencer: start live capture", sequencer.live_start, locations=("plugin",))
    actions.register("sequencer-live-status", "Sequencer: live capture status", sequencer.live_status, locations=("plugin",))
    context.scanner.register_active(
        LIVE_CHECK,
        "Thornhook Sequencer live capture",
        sequencer.live_check,
        description="Resends the selected request to sample a token. Start it from the Thornhook tab.",
        request_level=True,
    )

    def sequencer_analyze(tokens: list[str], significance: float = 0.01) -> dict[str, Any]:
        """Estimate how random a list of tokens is (character, bit and FIPS 140-2 tests)."""
        return sequencer.analyze({"tokens": tokens, "significance": significance})

    def sequencer_collect(flow_id: str, kind: str, name: str, max_flows: int = DEFAULT_COLLECT_FLOWS) -> dict[str, Any]:
        """Collect a token from every captured response to the same request as flow_id."""
        return sequencer.collect({"flow_id": flow_id, "token_location": {"kind": kind, "name": name}, "max_flows": max_flows})

    context.mcp.register_tool("sequencer_analyze", sequencer_analyze,
                              description="Estimate the randomness of tokens such as session IDs.", read_only=True)
    context.mcp.register_tool("sequencer_collect", sequencer_collect,
                              description="Collect one token from captured responses to the same request.", read_only=True)
    return []


SPEC = ModuleSpec(
    id="sequencer",
    title="Sequencer",
    summary="Token randomness analysis: paste, collect from history, or capture live.",
    start=start,
)

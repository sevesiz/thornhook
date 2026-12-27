"""Race conditions: the same moment for several requests (see race_engine.py).

For limits that are checked and then used up: a coupon redeemed twice, a
balance withdrawn twice, one vote counted several times. The same requests
can also be sent one after another, to see what the server does without a
race.

These requests do not go through mitmproxy, so everything that decides about
traffic is asked first through the same hooks: scope guard, public IP pin,
match and replace, session handling. Any refusal stops the whole group. The
upstream proxy is used, or the race is refused. Answers go back through the
hooks as well and appear in HTTP history.

A race exceeds the request rate on purpose, for one moment. It waits its
turn, it is counted afterwards so the average holds, it does not start while
a server has asked for a pause, and each one has to be confirmed.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import time
from typing import Any, Mapping
from urllib.parse import urlsplit

from lanius_sdk import PluginApiError, PluginContext, SettingDefinition

from .common_pace import Pacer, agent_limits, shared_pacer
from .common_replay import decompressed, replay_send, stored_request
from .common_text import text_of
from .race_engine import RaceError
from .race_policies import MAX_REQUESTS, Policies, RaceInputError, send_together, summarize
from .spec import ModuleSpec

MAX_ENTRIES = 10
MCP_WAIT = 25.0  # an MCP call has 30 s
LONGEST_PAUSE = 60.0  # sending in turn waits for a pause up to this long
AGENTS_KEY = "agents_may_race"
AGENTS_SETTING = SettingDefinition(
    AGENTS_KEY, "AI agents may start races",
    description=f"Lets an agent connected over MCP send up to {MAX_REQUESTS} copies of a captured in-scope request at one moment, without asking each time. A race can change data several times.",
    kind="boolean", default=False, scope="project")


class Race:
    def __init__(self, context: PluginContext, pacer: Pacer, policies: Any = Policies, send: Any = None) -> None:
        self.context = context
        self.pacer = pacer
        self.policies = policies
        self.send = send or (lambda *args: replay_send(*args, source="replay"))
        self.entries: list[dict[str, Any]] = []
        self.runs: list[dict[str, Any]] = []
        self.busy = False

    # -- the group ------------------------------------------------------------------------

    def _stored(self, flow_id: Any) -> dict[str, Any]:
        if not isinstance(flow_id, str) or not flow_id:
            raise RaceInputError("select a captured request first")
        # In scope only: other modules leave this to the scope guard, which is
        # not always on, and this one is the most likely to do damage.
        return stored_request(self.context.flows.get(flow_id, in_scope_only=True), flow_id)

    def open(self, event: Mapping[str, Any]) -> dict[str, Any]:
        self.add(event)
        return {"ui": {"view": "main", "mode": "tab", "context": {"module": "race", "opened": time.time()}}}

    def add(self, event: Mapping[str, Any]) -> dict[str, Any]:
        item = self._stored(event.get("flow_id"))
        if any(e["flow_id"] == item["flow_id"] for e in self.entries):
            return self.view({})
        if len(self.entries) >= MAX_ENTRIES:
            raise RaceInputError(f"at most {MAX_ENTRIES} different requests")
        origin = self._origin(item["url"])
        if self.entries and self._origin(self.entries[0]["url"]) != origin:
            self.entries.clear()  # another site: a new group
        self.entries.append({"flow_id": item["flow_id"], "method": item["method"], "url": item["url"],
                             "status": item["status"], "copies": 1 if self.entries else 10})
        return self.view({})

    @staticmethod
    def _origin(url: str) -> tuple[Any, ...]:
        parts = urlsplit(url)
        return parts.scheme, parts.hostname, parts.port

    def group(self, event: Mapping[str, Any]) -> dict[str, Any]:
        """Set how many copies of each request are sent; 0 removes it."""
        copies = event.get("copies")
        if not isinstance(copies, Mapping):
            raise RaceInputError("copies must map requests to numbers")
        for count in copies.values():
            if isinstance(count, bool) or not isinstance(count, int) or not 0 <= count <= MAX_REQUESTS:
                raise RaceInputError(f"copies must be whole numbers from 0 to {MAX_REQUESTS}")
        self.entries = [{**e, "copies": copies.get(e["flow_id"], e["copies"])} for e in self.entries]
        self.entries = [e for e in self.entries if e["copies"]]
        return self.view({})

    def view(self, _event: Mapping[str, Any]) -> dict[str, Any]:
        return {"entries": [dict(e) for e in self.entries], "total": sum(e["copies"] for e in self.entries),
                "limit": MAX_REQUESTS, "busy": self.busy, "runs": self.runs, "agents": self.context.settings.get(AGENTS_KEY) is True}

    def agents(self, event: Mapping[str, Any]) -> dict[str, Any]:
        """Set by the person in the tab; no MCP tool reaches this."""
        if not isinstance(event.get("allowed"), bool):
            raise RaceInputError("allowed must be true or false")
        self.context.settings.set(AGENTS_KEY, event["allowed"])
        return self.view({})

    async def by_agent(self, flow_id: str, copies: int, together: bool, body: Any = None) -> dict[str, Any]:
        if self.context.settings.get(AGENTS_KEY) is not True:
            raise RaceInputError("the person has not allowed agents to start races (Thornhook tab, Race conditions)")
        if self.busy:
            raise RaceInputError("a race is already running")
        kept = self.entries
        self.entries = []
        try:
            self.add({"flow_id": flow_id})
            self.group({"copies": {flow_id: copies}})
            if body is not None:
                self.entries[0]["body"] = body if isinstance(body, str) else json.dumps(body)  # a code that has not been used up yet
            agent_limits(self.entries[0]["url"], copies)
            try:
                await self.start({"together": together, "confirmed": copies})
            except PluginApiError:  # nothing was sent
                with contextlib.suppress(PluginApiError):  # the person stopped the agent just now
                    agent_limits(self.entries[0]["url"], -copies)
                raise
        finally:
            self.entries = kept  # the person's own group stays as it was
        run = self.runs[0]
        end = time.monotonic() + MCP_WAIT
        while not run["done"] and time.monotonic() < end:
            await asyncio.sleep(0.1)
        return run

    # -- sending -----------------------------------------------------------------------------

    async def start(self, event: Mapping[str, Any]) -> dict[str, Any]:
        together = event.get("together", True) is True
        total = sum(e["copies"] for e in self.entries)
        if not 2 <= total <= MAX_REQUESTS:
            raise RaceInputError(f"a race needs 2 to {MAX_REQUESTS} requests")
        if event.get("confirmed") != total:
            raise RaceInputError(f"confirm that {total} requests may be sent")
        if self.busy:
            raise RaceInputError("a race is already running")
        if self.pacer.paused_for():
            raise RaceInputError(f"sending is paused for another {self.pacer.paused_for():.0f} s: the server asked for less traffic")
        items = [{**self._stored(e["flow_id"]), **({"body": e["body"].encode()} if "body" in e else {})}
                 for e in self.entries for _ in range(e["copies"])]
        self.busy = True
        run: dict[str, Any] = {"at": time.time(), "together": together, "total": total, "version": None,
                               "answers": [], "kinds": [], "error": None, "done": False}
        self.runs = [run, *self.runs[:9]]
        self.context.tasks.create(self._run(run, items, together))
        return self.view({})

    async def _run(self, run: dict[str, Any], items: list[dict[str, Any]], together: bool) -> None:
        try:
            await (self._together(run, items) if together else self._in_turn(run, items))
        except (RaceError, PluginApiError) as exc:
            run["error"] = str(exc)
        except Exception as exc:
            run["error"] = str(exc) or type(exc).__name__
            self.context.log.warning("race failed", exc_info=True)
        finally:
            run["kinds"] = summarize(run["answers"])
            run["done"] = True
            self.busy = False

    async def _together(self, run: dict[str, Any], items: list[dict[str, Any]]) -> None:
        run["version"], answers = await send_together(self.policies, self.pacer, items)
        for item, (flow_id, answer) in zip(items, answers):
            run["answers"].append(self._answer(item, flow_id, answer.status, answer.headers, answer.body, answer.after_ms, answer.error))

    async def _in_turn(self, run: dict[str, Any], items: list[dict[str, Any]]) -> None:
        for item in items:
            started = 0.0

            async def send() -> Any:
                nonlocal started
                started = time.monotonic()
                return await self.send(item["method"], item["url"], item["headers"], item["body"], item["http_version"])

            # Not pacer.send: that repeats a refused request, and here every request counts.
            if self.pacer.paused_for() > LONGEST_PAUSE:
                raise RaceInputError(f"stopped after {len(run['answers'])}: sending is paused for another {self.pacer.paused_for():.0f} s, the server asked for less traffic")
            await self.pacer.wait()
            error = None
            try:
                status, headers, body, flow_id = await send()
            except (OSError, PluginApiError) as exc:  # OSError: also a timeout; the others still count
                status, headers, body, flow_id = None, [], b"", None
                error = str(exc) or "no answer in time"
            self.pacer.refused(status, headers)
            run["answers"].append(self._answer(item, flow_id, status, headers, body, (time.monotonic() - started) * 1000, error))

    @staticmethod
    def _answer(item: Mapping[str, Any], flow_id: Any, status: Any, headers: Any, body: bytes, ms: Any, error: Any) -> dict[str, Any]:
        text = decompressed(body, headers)
        return {"request": f"{item['method']} {urlsplit(item['url']).path or '/'}", "flow_id": flow_id, "status": status,
                "length": len(text), "ms": None if ms is None else round(ms), "error": error,
                "text": " ".join(text_of(text[:2000], headers).split())[:160]}


def start(context: PluginContext) -> list[Any]:
    races = Race(context, shared_pacer(context))
    context.settings.define(AGENTS_SETTING)
    actions = context.actions
    actions.register("race-agents", "Race: may AI agents start one", races.agents, locations=("plugin",))
    actions.register("race-add", "Add to Thornhook race", races.open, locations=("history", "flow", "request"))
    actions.register("race-view", "Race: group and results", races.view, locations=("plugin",))
    actions.register("race-group", "Race: number of copies", races.group, locations=("plugin",))
    actions.register("race-start", "Race: send", races.start, locations=("plugin",))

    async def race_start(flow_id: str, copies: int = 10, together: bool = True, body: Any = None) -> dict[str, Any]:
        return await races.by_agent(flow_id, copies, together, body)

    def race_results() -> dict[str, Any]:
        """The current race group and the answers of recent races."""
        return races.view({})

    context.mcp.register_tool("race_start", race_start, description=(
        "Send copies of one captured request at the same moment (single packet or last byte), for limits that are checked and then used up: codes, balances, votes, invitations. "
        "A value that is already used up proves nothing: give a body with a fresh one. together false sends them in turn, to compare. If done is false, read the rest with race_results. The person must have allowed this."))
    context.mcp.register_tool("race_results", race_results, description="Results of Thornhook races.", read_only=True)
    return []


SPEC = ModuleSpec(
    id="race",
    title="Race conditions",
    summary="Send requests so that they complete at the same moment, and compare with sending them in turn.",
    start=start,
)

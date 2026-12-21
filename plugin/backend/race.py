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

import ssl
import time
from collections import Counter
from typing import Any, Mapping
from urllib.parse import urlsplit

from lanius_sdk import PluginApiError, PluginContext

from .common_pace import Pacer, shared_pacer
from .common_replay import decompressed, replay_send, stored_request
from .race_engine import Answer, Prepared, RaceError, Target, race
from .spec import ModuleSpec

MAX_REQUESTS = 30
MAX_ENTRIES = 10
TIMEOUT = 20.0


class RaceInputError(PluginApiError):
    pass


def tls_context(options: Any) -> ssl.SSLContext:
    """Verifies servers as Lanius is set to: its extra CA, or no check at all."""
    if options.ssl_insecure:
        context = ssl._create_unverified_context()
    else:
        import certifi

        context = ssl.create_default_context(cafile=certifi.where())
        context.load_default_certs()
        extra = getattr(options, "ssl_verify_upstream_trusted_ca", None)
        if extra:
            context.load_verify_locations(cafile=extra)
    context.set_alpn_protocols(["h2", "http/1.1"])
    return context


def upstream_proxy(options: Any) -> tuple[str, int] | None:
    """The proxy Lanius sends through, or None. Refuses what cannot be followed."""
    mode = next((str(m) for m in options.mode or [] if str(m).startswith("upstream:")), None)
    if mode is None:
        return None
    parts = urlsplit(mode.removeprefix("upstream:").split("@")[0])
    if parts.scheme != "http" or not parts.hostname or getattr(options, "upstream_auth", None):
        raise RaceInputError("a race cannot use this upstream proxy, and going around it would show your own address to the target")
    return parts.hostname, parts.port or 80


class Policies:
    """Runs a request past everything in Lanius that may change or refuse it."""

    @staticmethod
    def build(item: Mapping[str, Any]) -> Any:
        from mitmproxy import connection, http

        parts = urlsplit(item["url"])
        port = parts.port or (443 if parts.scheme == "https" else 80)
        client = connection.Client(peername=("127.0.0.1", 0), sockname=("127.0.0.1", 0), timestamp_start=time.time())
        flow = http.HTTPFlow(client, connection.Server(address=(parts.hostname or "", port)))
        flow.request = http.Request.make(item["method"], item["url"], b"", [(k.encode(), v.encode()) for k, v in item["headers"]])
        flow.request.path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        flow.request.raw_content = item["body"]
        flow.request.timestamp_start = flow.request.timestamp_end = time.time()
        flow.is_replay = "request"
        flow.metadata["lanius.source"] = "replay"  # so session handling rules apply
        return flow

    @staticmethod
    async def ask(flow: Any) -> None:
        from mitmproxy import ctx
        from mitmproxy.proxy import server_hooks
        from mitmproxy.proxy.layers import http as layer

        flow.live = True  # a policy can only kill a live flow
        try:
            for hook in (layer.HttpRequestHeadersHook(flow), layer.HttpRequestHook(flow)):
                await ctx.master.addons.handle_lifecycle(hook)
                if flow.error is not None or flow.response is not None:
                    raise RaceInputError(f"Lanius did not let the request out: {flow.error or 'an add-on answered it'}")
            data = server_hooks.ServerConnectionHookData(server=flow.server_conn, client=flow.client_conn)
            await ctx.master.addons.handle_lifecycle(server_hooks.ServerConnectHook(data))
            if data.server.error:
                raise RaceInputError(f"Lanius did not allow the connection: {data.server.error}")
        finally:
            flow.live = None

    @staticmethod
    async def record(flow: Any, answer: Answer, version: str, released: float) -> None:
        """Hand the answer to the add-ons, which put it into history."""
        from mitmproxy import ctx, http
        from mitmproxy.flow import Error
        from mitmproxy.proxy.layers import http as layer

        flow.request.http_version = version
        flow.request.timestamp_start = flow.request.timestamp_end = released
        if answer.status is None:
            flow.error = Error(answer.error or "no answer")
            await ctx.master.addons.handle_lifecycle(layer.HttpErrorHook(flow))
            return
        flow.response = http.Response(
            version.encode(), answer.status, b"", http.Headers([(k.encode(), v.encode()) for k, v in answer.headers]),
            answer.body, None, released, released + (answer.after_ms or 0) / 1000)
        await ctx.master.addons.handle_lifecycle(layer.HttpResponseHook(flow))

    @staticmethod
    def options() -> Any:
        from mitmproxy import ctx

        return ctx.options


def summarize(answers: list[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Answers that look alike together, most frequent first."""
    kinds = Counter((a["status"], a["length"], a["error"]) for a in answers)
    return [{"status": s, "length": n, "error": e, "count": c} for (s, n, e), c in kinds.most_common()]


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
                "limit": MAX_REQUESTS, "busy": self.busy, "runs": self.runs}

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
        items = [self._stored(e["flow_id"]) for e in self.entries for _ in range(e["copies"])]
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
        options = self.policies.options()
        proxy = upstream_proxy(options)
        flows = [self.policies.build(item) for item in items]
        for flow in flows:
            await self.policies.ask(flow)
        origins = {(f.request.scheme, f.request.host, f.request.port) for f in flows}
        if len(origins) != 1:
            raise RaceInputError("after Lanius's rules the requests no longer go to the same server")
        scheme, host, port = origins.pop()
        tls = scheme == "https"
        requests = [Prepared(
            f.request.method, f.request.headers.get("host") or f.request.pretty_host, f.request.path,
            [(k, v) for k, v in f.request.headers.items(multi=True)], f.request.raw_content or b"") for f in flows]
        await self.pacer.wait()
        released = time.time()
        try:
            version, answers = await race(
                Target(host, port, tls, proxy, getattr(options, "connect_addr", None)), requests,
                tls_context(options) if tls else None, timeout=TIMEOUT)
        finally:
            self.pacer.burst(len(flows))
        run["version"] = version
        for item, flow, answer in zip(items, flows, answers):
            await self.policies.record(flow, answer, version, released)
            run["answers"].append(self._answer(item, flow.id, answer.status, answer.headers, answer.body, answer.after_ms, answer.error))
        refused = next((a for a in answers if a.status == 429), None)
        if refused is not None:
            self.pacer.refused(429, refused.headers)

    async def _in_turn(self, run: dict[str, Any], items: list[dict[str, Any]]) -> None:
        for item in items:
            started = 0.0

            async def send() -> Any:
                nonlocal started
                started = time.monotonic()
                return await self.send(item["method"], item["url"], item["headers"], item["body"], item["http_version"])

            # Not pacer.send: that repeats a refused request, and here every request counts.
            await self.pacer.wait()
            status, headers, body, flow_id = await send()
            self.pacer.refused(status, headers)
            run["answers"].append(self._answer(item, flow_id, status, headers, body, (time.monotonic() - started) * 1000, None))

    @staticmethod
    def _answer(item: Mapping[str, Any], flow_id: Any, status: Any, headers: Any, body: bytes, ms: Any, error: Any) -> dict[str, Any]:
        text = decompressed(body, headers)
        return {"request": f"{item['method']} {urlsplit(item['url']).path or '/'}", "flow_id": flow_id, "status": status,
                "length": len(text), "ms": None if ms is None else round(ms), "error": error,
                "text": " ".join(text[:2000].decode("utf-8", "replace").split())[:160]}


def start(context: PluginContext) -> list[Any]:
    races = Race(context, shared_pacer(context))
    actions = context.actions
    actions.register("race-add", "Add to Thornhook race", races.open, locations=("history", "flow", "request"))
    actions.register("race-view", "Race: group and results", races.view, locations=("plugin",))
    actions.register("race-group", "Race: number of copies", races.group, locations=("plugin",))
    actions.register("race-start", "Race: send", races.start, locations=("plugin",))

    # Results only: starting a race needs a person's confirmation.
    def race_results() -> dict[str, Any]:
        """The current race group and the answers of recent races."""
        return races.view({})

    context.mcp.register_tool("race_results", race_results, description="Results of Thornhook races.", read_only=True)
    return []


SPEC = ModuleSpec(
    id="race",
    title="Race conditions",
    summary="Send requests so that they complete at the same moment, and compare with sending them in turn.",
    start=start,
)

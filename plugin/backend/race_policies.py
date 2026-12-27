"""Everything around a race: Lanius's own say in the traffic, and its history.

The requests do not go through mitmproxy (see race_engine.py), so scope guard,
public IP pin, match and replace and session handling are asked first, through
the hooks mitmproxy would call, and get the answers afterwards. This file and
race_engine.py are the same in Thornhook and Thornhook AI.
"""

from __future__ import annotations

import ssl
import time
from collections import Counter
from typing import Any, Mapping
from urllib.parse import urlsplit

from lanius_sdk import PluginApiError

from .common_replay import wire_headers
from .race_engine import Answer, Prepared, RaceError, Target, race

MAX_REQUESTS = 30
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
        flow.request = http.Request.make(item["method"], item["url"], b"")
        flow.request.headers = http.Headers(wire_headers(item["headers"], item["url"]))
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


async def send_together(policies: Any, pacer: Any, items: list[dict[str, Any]]) -> tuple[str, list[tuple[str, Answer]]]:
    """Send the requests at one moment; the HTTP version and, in order, each flow id and answer."""
    options = policies.options()
    proxy = upstream_proxy(options)
    flows = [policies.build(item) for item in items]
    asked: list[Any] = []
    try:
        return await _send(policies, pacer, options, proxy, flows, asked)
    except Exception as exc:
        # They are in the history since they were asked about: end them there too.
        for flow in asked:
            if flow.response is None:
                await policies.record(flow, Answer(error=str(exc) or type(exc).__name__), flow.request.http_version, time.time())
        raise


async def _send(policies: Any, pacer: Any, options: Any, proxy: Any, flows: list[Any], asked: list[Any]) -> tuple[str, list[tuple[str, Answer]]]:
    for flow in flows:
        asked.append(flow)
        await policies.ask(flow)
    origins = {(f.request.scheme, f.request.host, f.request.port) for f in flows}
    if len(origins) != 1:
        raise RaceInputError("after Lanius's rules the requests no longer go to the same server")
    scheme, host, port = origins.pop()
    tls = scheme == "https"
    requests = [Prepared(
        f.request.method, f.request.headers.get("host") or f.request.pretty_host, f.request.path,
        [(k, v) for k, v in f.request.headers.items(multi=True)], f.request.raw_content or b"") for f in flows]
    await pacer.wait()
    released = time.time()
    try:
        version, answers = await race(
            Target(host, port, tls, proxy, getattr(options, "connect_addr", None)), requests,
            tls_context(options) if tls else None, timeout=TIMEOUT)
    except RaceError:
        raise  # nothing was completed, so nothing is counted
    except BaseException:
        pacer.burst(len(flows))
        raise
    pacer.burst(len(flows))
    for answer in answers:
        if answer.status in (429, 503):
            pacer.refused(answer.status, answer.headers)
    for flow, answer in zip(flows, answers):
        await policies.record(flow, answer, version, released)
    return version, [(flow.id, answer) for flow, answer in zip(flows, answers)]

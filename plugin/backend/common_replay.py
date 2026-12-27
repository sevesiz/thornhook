"""Sending a request again through the running engine. Shared helper, not a module.

Lanius Replay sends with mitmproxy's ReplayHandler, so the request passes
every addon (the scope guard included) and is captured in history. The SDK
has no request-sending facade yet, so modules that must resend with changed
credentials do the same here.
"""

from __future__ import annotations

import asyncio
import base64
import re
import time
import zlib
from datetime import timezone
from email.utils import parsedate_to_datetime
from typing import Any, Awaitable, Callable, Mapping, Sequence
from urllib.parse import urlsplit, urlunsplit

TIMEOUT = 30.0
LOGIN_PROBE = 20.0  # s; what starts a scan must answer within 30
MAX_BODY = 16 * 1024 * 1024  # of a body once decompressed: 16 MiB can unpack to 16 GiB


def wire_headers(headers: Sequence[Sequence[str]], url: str) -> list[tuple[bytes, bytes]]:
    """The headers as given, with a Host if there is none: HTTP/2 keeps the
    host outside the headers, so a request captured there comes without."""
    fields = [(str(k).encode(), str(v).encode()) for k, v in headers]
    if not any(k.lower() == b"host" for k, _ in fields):
        fields.insert(0, (b"Host", urlsplit(url).netloc.rpartition("@")[2].encode()))
    return fields


async def replay_send(
    method: str, url: str, headers: list[list[str]], body: bytes, http_version: str,
    *, source: str, marks: Mapping[str, Any] = {},
) -> tuple[int | None, list[list[str]], bytes, str | None]:
    """Send one request; return (status, headers, body, flow id). Status None: no response."""
    from mitmproxy import connection, ctx, http
    from mitmproxy.addons.clientplayback import ReplayHandler

    parts = urlsplit(url)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    client = connection.Client(peername=("127.0.0.1", 0), sockname=("127.0.0.1", 0), timestamp_start=time.time())
    flow = http.HTTPFlow(client, connection.Server(address=(parts.hostname or "", port)))
    flow.request = http.Request.make(method, url, body)
    # After the URL, which would replace a Host that differs from it on purpose.
    flow.request.headers = http.Headers(wire_headers(headers, url))
    # Request.make normalizes the URL; the path must go out exactly as given
    # ("//admin", "/admin;/", "/admin?" are different requests on purpose).
    after_host = url.split("://", 1)[-1]
    cut = min((i for i in (after_host.find("/"), after_host.find("?")) if i >= 0), default=-1)
    target = after_host[cut:].split("#", 1)[0] if cut >= 0 else "/"
    flow.request.path = target if target.startswith("/") else f"/{target}"
    flow.request.http_version = http_version or "HTTP/1.1"
    flow.request.headers.pop("transfer-encoding", None)
    flow.request.raw_content = body  # as captured: setting .content would compress it once more
    if body or "content-length" in flow.request.headers:
        flow.request.headers["content-length"] = str(len(body))
    flow.is_replay = "request"
    flow.metadata["lanius.source"] = source
    flow.metadata.update(marks)

    class Handler(ReplayHandler):
        given_up = ""  # why, once it was

        async def handle_hook(self, hook: Any) -> None:
            # The history would blame the server for a connection that was closed here.
            if self.given_up and flow.error is not None:
                flow.error.msg = self.given_up
            await super().handle_hook(hook)

    handler, timed_out = Handler(flow, ctx.options), False
    try:
        await asyncio.wait_for(handler.replay(), timeout=TIMEOUT)
    except TimeoutError:
        timed_out = True
        raise
    finally:
        # The handler closes its connections after an answer or an error only.
        # Given up earlier, they would stay open for as long as the server likes.
        handler.given_up = f"no answer within {TIMEOUT:.0f} s, given up" if timed_out else "stopped before an answer came"
        left = [io.handler for io in handler.transports.values() if io.handler and not io.handler.done()]
        for connection_task in left:
            connection_task.cancel("given up")
        await asyncio.gather(*left, return_exceptions=True)
    if flow.response is None:
        return None, [], b"", flow.id
    return (
        flow.response.status_code,
        [[k, v] for k, v in flow.response.headers.items(multi=True)],
        decompressed(flow.response.raw_content or b"", flow.response.headers.items(multi=True)),
        flow.id,
    )


def set_cookie(header: str) -> tuple[str, str, bool] | None:
    """(name, value, expired) from one Set-Cookie header."""
    pair, _, attributes = header.partition(";")
    if "=" not in pair:
        return None
    name, _, value = pair.partition("=")
    name, value = name.strip(), value.strip()
    if not name:
        return None
    expired = False
    for attribute in attributes.split(";"):
        key, _, setting = attribute.strip().partition("=")
        key = key.lower()
        if key == "max-age" and re.fullmatch(r"-[0-9]+|0+", setting.strip()):
            expired = True
        elif key == "expires":
            try:
                until = parsedate_to_datetime(setting.strip())
                if until.tzinfo is None:  # "-0000"; as local time, Windows cannot convert old dates
                    until = until.replace(tzinfo=timezone.utc)
                expired = expired or until.timestamp() < time.time()
            except (TypeError, ValueError, OverflowError):
                pass
    return name, value, expired


CREDENTIALS = ("cookie", "authorization", "proxy-authorization", "x-api-key", "x-auth-token")
REFUSED = (401, 403)
GATEWAY = 502  # from here on the answer comes from something in front of the application


def unanswered(answers: Sequence[Any], before: int | None, worst: int = GATEWAY) -> str | None:
    """Why these statuses say nothing about the target, or None. before: when captured."""
    lost = sum(status is None for status in answers)
    if lost:
        return f"not tested: {lost} of {len(answers)} requests got no answer"
    if answers and all(status >= worst for status in answers) and (before or 0) < worst:
        return f"not tested: the server answered every request with {answers[0]}"
    return None


async def ended_login(item: Mapping[str, Any], send: Callable[[], Awaitable[Any]]) -> str | None:
    """Why testing this captured request is pointless now, or None.

    With a login that has ended every probe gets the same refusal, and "nothing
    found" would be a lie. send repeats the request unchanged. Requests that
    could change data are not repeated for this.
    """
    before = item["status"]
    if item["method"] not in ("GET", "HEAD") or before in REFUSED or not any(str(h[0]).lower() in CREDENTIALS for h in item["headers"]):
        return None
    try:
        now = (await asyncio.wait_for(send(), LOGIN_PROBE))[0]
    except TimeoutError:
        return "no answer in time to the request that tries whether its login still works; try again later"
    if now in REFUSED or (now in (301, 302, 303, 307, 308) and before and before < 300):
        return (f"the login in this captured request no longer works: {before} when captured, {now} now. "
                "Send the request with a working login and test that one, or set up session handling")
    return None


def with_cache_buster(url: str, token: str) -> str:
    """The URL under a cache key of its own, so a probe cannot end up in a
    shared cache and be served to the site's real users."""
    parts = urlsplit(url)
    query = f"{parts.query}&" if parts.query else ""
    return urlunsplit(parts._replace(query=f"{query}thcb={token}"))


def unpack(raw: bytes, encoding: str) -> bytes:
    """Decompress at most MAX_BODY. ValueError when it cannot be done."""
    if not raw:
        return b""
    if encoding == "br":
        import brotli

        decoder = brotli.Decompressor()
        parts, size = [], 0
        try:
            part = decoder.process(raw, output_buffer_limit=MAX_BODY)
            while part and size < MAX_BODY:
                parts.append(part)
                size += len(part)
                part = decoder.process(b"", output_buffer_limit=max(1, MAX_BODY - size))
        except brotli.error as exc:
            raise ValueError(f"not a br body: {exc}") from exc
        return b"".join(parts)[:MAX_BODY]
    make: Callable[[], Any]
    if encoding in ("gzip", "x-gzip"):
        make, broken = lambda: zlib.decompressobj(31), zlib.error
    elif encoding == "deflate":
        # Meant to be zlib; some servers send it without the zlib header.
        bare = (raw[0] & 15) != 8 or int.from_bytes(raw[:2], "big") % 31 != 0
        make, broken = lambda: zlib.decompressobj(-15 if bare else 15), zlib.error
    elif encoding == "zstd":
        try:
            from compression import zstd
        except ImportError:
            from backports import zstd
        make, broken = zstd.ZstdDecompressor, zstd.ZstdError
    else:
        raise ValueError(f"unknown encoding {encoding}")
    out = b""
    try:
        while raw and len(out) < MAX_BODY:  # a body can be several streams in a row
            decoder = make()
            part = decoder.decompress(raw, MAX_BODY - len(out))
            out += part
            if not decoder.eof:
                break
            raw = decoder.unused_data
    except broken as exc:
        if not out:
            raise ValueError(f"not a {encoding} body: {exc}") from exc
    return out


def decompressed(raw: bytes, headers: Sequence[Sequence[str]]) -> bytes:
    """A body without its Content-Encoding, at most MAX_BODY of it; as it is when that fails."""
    encoding = next((str(v).strip().lower() for k, v in headers or [] if str(k).lower() == "content-encoding"), "")
    if not encoding or encoding == "identity":
        return raw
    try:
        return unpack(raw, encoding)
    except ValueError:
        return raw


def location_of(headers: Sequence[Sequence[str]]) -> str:
    return next((str(v) for k, v in headers or [] if str(k).lower() == "location"), "")


def stored_request(flow: Mapping[str, Any], flow_id: str) -> dict[str, Any]:
    """A captured exchange (context.flows.get) as the parts needed to send it again."""
    query = flow.get("query")
    scheme = flow.get("scheme") or "http"
    url = f"{scheme}://{flow.get('host')}"
    if flow.get("port") not in (None, 443 if scheme == "https" else 80):
        url += f":{flow['port']}"
    url += (flow.get("path") or "/") + (f"?{query}" if query else "")
    return {
        "flow_id": flow_id, "method": str(flow.get("method") or "GET").upper(), "url": url,
        "headers": [[str(k), str(v)] for k, v in flow.get("request_headers") or []],
        "body": base64.b64decode(flow.get("request_body_base64") or ""),
        "http_version": flow.get("http_version") or "HTTP/1.1",
        "status": int(flow.get("status_code") or 0), "location": location_of(flow.get("response_headers") or []),
        # Decompressed, like the answers it is compared with.
        "response": decompressed(base64.b64decode(flow.get("response_body_base64") or ""), flow.get("response_headers") or []),
    }

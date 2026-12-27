"""Getting several requests to a server at the same moment.

HTTP/2: every request on one connection, complete except for its last frame;
then all last frames in one write, so they arrive in one packet and network
jitter cannot spread them (the single-packet attack). HTTP/1.1: a connection
per request, each complete except for its last byte; then all last bytes at
once.

This opens its own connections, since mitmproxy cannot hold back the end of
a request. The caller asks Lanius's policies first (race.py). An upstream
proxy is used by a CONNECT tunnel, never skipped.
"""

from __future__ import annotations

import asyncio
import ssl
import time
from dataclasses import dataclass, field
from typing import Any, Sequence

from lanius_sdk import PluginApiError

MAX_BODY = 1024 * 1024
READ = 65536
SETTLE = 0.1  # lets the withheld parts reach the server before the release
_HOP_HEADERS = {"connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade", "host", "content-length", "te"}


class RaceError(PluginApiError):
    """The race did not happen: no request was completed."""


@dataclass(frozen=True)
class Prepared:
    method: str
    authority: str
    path: str
    headers: Sequence[tuple[str, str]]
    body: bytes = b""


@dataclass
class Answer:
    status: int | None = None
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""
    after_ms: float | None = None  # from the release to the end of the response
    error: str | None = None

    def add(self, data: bytes) -> None:
        if len(self.body) < MAX_BODY:
            self.body += data[:MAX_BODY - len(self.body)]


@dataclass(frozen=True)
class Target:
    host: str
    port: int
    tls: bool
    proxy: tuple[str, int] | None = None  # an HTTP proxy to tunnel through
    local_address: str | None = None


# --- connecting --------------------------------------------------------------------------

async def connect(target: Target, context: ssl.SSLContext | None, timeout: float) -> tuple[Any, Any]:
    """(reader, writer), TLS included. Nothing of the request is sent yet."""
    local = (target.local_address, 0) if target.local_address else None
    try:
        async with asyncio.timeout(timeout):
            if target.proxy is None:
                extra: dict[str, Any] = {"ssl": context, "server_hostname": target.host} if target.tls else {}
                return await asyncio.open_connection(target.host, target.port, local_addr=local, **extra)
            reader, writer = await asyncio.open_connection(*target.proxy, local_addr=local)
            try:
                host = f"[{target.host}]" if ":" in target.host else target.host
                writer.write(f"CONNECT {host}:{target.port} HTTP/1.1\r\nHost: {host}:{target.port}\r\n\r\n".encode())
                head = await reader.readuntil(b"\r\n\r\n")
                if head.split(b" ", 2)[1:2] != [b"200"]:
                    raise RaceError(f"the upstream proxy refused the tunnel: {head.splitlines()[0].decode('latin-1')[:100]}")
                if target.tls:
                    await writer.start_tls(context, server_hostname=target.host)
            except BaseException:
                writer.close()
                raise
            return reader, writer
    except TimeoutError as exc:
        raise RaceError(f"no connection to {target.host}:{target.port} within {timeout:.0f} s") from exc
    except ssl.SSLCertVerificationError as exc:
        raise RaceError(f"the server's certificate is not trusted: {exc.verify_message}") from exc
    except (OSError, asyncio.IncompleteReadError, asyncio.LimitOverrunError) as exc:
        raise RaceError(f"cannot connect to {target.host}:{target.port}: {exc}") from exc


async def race(
    target: Target, requests: Sequence[Prepared], context: ssl.SSLContext | None, *, timeout: float = 30.0,
) -> tuple[str, list[Answer]]:
    """Send every request so that all of them complete together. (HTTP version, answers)"""
    reader, writer = await connect(target, context, timeout)
    try:
        tls = writer.get_extra_info("ssl_object")
        if tls is not None and tls.selected_alpn_protocol() == "h2":
            return "HTTP/2.0", await _race_h2(reader, writer, requests, timeout)
        return "HTTP/1.1", await _race_h1(target, requests, context, (reader, writer), timeout)
    finally:
        writer.close()


# --- HTTP/2: one packet ---------------------------------------------------------------------

def _text(value: Any) -> str:
    """A header as text; servers also send bytes that are not UTF-8."""
    try:
        return bytes(value).decode()
    except UnicodeDecodeError:
        return bytes(value).decode("latin-1")


async def _race_h2(reader: Any, writer: Any, requests: Sequence[Prepared], timeout: float) -> list[Answer]:
    import h2.config
    import h2.connection
    import h2.events
    import h2.exceptions
    import h2.settings

    conn = h2.connection.H2Connection(h2.config.H2Configuration(
        client_side=True, header_encoding=None, validate_outbound_headers=False))
    conn.initiate_connection()
    conn.update_settings({h2.settings.SettingCodes.INITIAL_WINDOW_SIZE: MAX_BODY, h2.settings.SettingCodes.ENABLE_PUSH: 0})
    conn.increment_flow_control_window(16 * MAX_BODY)
    answers = [Answer() for _ in requests]
    streams: dict[int, Answer] = {}
    open_streams: set[int] = set()
    released: float | None = None
    settled = False

    async def pump() -> None:
        """Read once and account for what came in."""
        nonlocal settled
        writer.write(conn.data_to_send())
        data = await reader.read(READ)
        if not data:
            for stream in open_streams:
                streams[stream].error = streams[stream].error or "the server closed the connection"
            open_streams.clear()
            raise RaceError("the server closed the connection")
        for event in conn.receive_data(data):
            answer = streams.get(getattr(event, "stream_id", None) or 0)
            if isinstance(event, h2.events.RemoteSettingsChanged):
                settled = True
            elif isinstance(event, h2.events.ConnectionTerminated):
                for stream in open_streams:
                    streams[stream].error = f"the server ended the connection (error {int(event.error_code)})"
                open_streams.clear()
            elif answer is None:
                continue
            elif isinstance(event, h2.events.ResponseReceived):
                pairs = [(_text(k), _text(v)) for k, v in event.headers]
                answer.status = int(next(v for k, v in pairs if k == ":status"))
                answer.headers = [(k, v) for k, v in pairs if not k.startswith(":")]
            elif isinstance(event, h2.events.DataReceived):
                answer.add(event.data)
                if event.flow_controlled_length:
                    conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
            elif isinstance(event, (h2.events.StreamEnded, h2.events.StreamReset)):
                if isinstance(event, h2.events.StreamReset):
                    answer.error = f"the server refused the request (error {int(event.error_code)})"
                if released is not None:
                    answer.after_ms = (time.monotonic() - released) * 1000
                open_streams.discard(event.stream_id)

    try:
        async with asyncio.timeout(timeout):
            while not settled:
                await pump()
            limit = conn.remote_settings.max_concurrent_streams
            if limit < len(requests):
                raise RaceError(f"the server allows {limit} requests at once on a connection; use fewer copies")
            last: list[tuple[int, bytes]] = []
            for request, answer in zip(requests, answers):
                stream = conn.get_next_available_stream_id()
                streams[stream] = answer
                open_streams.add(stream)
                headers = [(":method", request.method), (":authority", request.authority), (":scheme", "https"), (":path", request.path)]
                headers += [(k.lower(), v) for k, v in request.headers if k.lower() not in _HOP_HEADERS]
                if request.body:
                    headers.append(("content-length", str(len(request.body))))
                conn.send_headers(stream, headers)
                early, final = request.body[:-1], request.body[-1:]
                while early:
                    room = min(conn.local_flow_control_window(stream), conn.max_outbound_frame_size, len(early))
                    if room <= 0:
                        await pump()
                        continue
                    conn.send_data(stream, early[:room])
                    early = early[room:]
                last.append((stream, final))
            # The last byte of every body needs window too, or it would wait for the server.
            while any(final for _, final in last) and (
                    conn.outbound_flow_control_window < len(last) or any(final and conn.local_flow_control_window(s) < 1 for s, final in last)):
                await pump()
            writer.write(conn.data_to_send())
            await writer.drain()
            await asyncio.sleep(SETTLE)
            for stream, final in last:
                conn.send_data(stream, final, end_stream=True)
            writer.write(conn.data_to_send())  # one write: one TLS record, one packet
            released = time.monotonic()
            await writer.drain()
            while open_streams:
                await pump()
    except TimeoutError:
        if released is None:
            raise RaceError("the server did not take the requests in time; nothing was released") from None
        for stream in open_streams:
            streams[stream].error = f"no answer within {timeout:.0f} s"
    except (OSError, h2.exceptions.ProtocolError) as exc:
        if released is None:
            raise RaceError(f"HTTP/2 failed before the release: {exc}") from exc
        for stream in open_streams:
            streams[stream].error = str(exc) or type(exc).__name__
    except RaceError:
        if released is None:
            raise
    return answers


# --- HTTP/1.1: last-byte sync -------------------------------------------------------------------

def _h1_bytes(request: Prepared) -> tuple[Any, bytes]:
    import h11

    conn = h11.Connection(h11.CLIENT)
    headers = [("Host", request.authority)]
    headers += [(k, v) for k, v in request.headers if k.lower() not in ("host", "content-length", "transfer-encoding", "connection")]
    if request.body or request.method not in ("GET", "HEAD", "OPTIONS"):
        headers.append(("Content-Length", str(len(request.body))))
    try:
        data = conn.send(h11.Request(method=request.method, target=request.path, headers=headers)) or b""
        if request.body:
            data += conn.send(h11.Data(data=request.body)) or b""
        data += conn.send(h11.EndOfMessage()) or b""
    except h11.LocalProtocolError as exc:
        raise RaceError(f"the request cannot be sent over HTTP/1.1: {exc}") from exc
    return conn, data


async def _race_h1(
    target: Target, requests: Sequence[Prepared], context: ssl.SSLContext | None, first: tuple[Any, Any], timeout: float,
) -> list[Answer]:
    import h11

    prepared = [_h1_bytes(request) for request in requests]
    opened = await asyncio.gather(*(connect(target, context, timeout) for _ in requests[1:]), return_exceptions=True)
    links = [first, *(link for link in opened if not isinstance(link, BaseException))]
    try:
        failure = next((link for link in opened if isinstance(link, BaseException)), None)
        if failure is not None:
            raise failure if isinstance(failure, RaceError) else RaceError(str(failure))
        for (_, writer), (_, data) in zip(links, prepared):
            writer.write(data[:-1])
        try:
            async with asyncio.timeout(timeout):
                await asyncio.gather(*(writer.drain() for _, writer in links))
        except TimeoutError:
            raise RaceError("the server did not take the requests in time; nothing was released") from None
        except OSError as exc:
            raise RaceError(f"the server closed a connection before the release: {exc}") from exc
        await asyncio.sleep(SETTLE)
        for (_, writer), (_, data) in zip(links, prepared):
            writer.write(data[-1:])
        released = time.monotonic()

        async def read(reader: Any, conn: Any) -> Answer:
            answer = Answer()
            try:
                async with asyncio.timeout(timeout):
                    while True:
                        event = conn.next_event()
                        if event is h11.NEED_DATA:
                            conn.receive_data(await reader.read(READ))
                        elif event is h11.PAUSED:  # another protocol from here on; without this it asks forever
                            break
                        elif isinstance(event, h11.Response) or (isinstance(event, h11.InformationalResponse) and event.status_code == 101):
                            answer.status = event.status_code
                            answer.headers = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in event.headers.raw_items()]
                        elif isinstance(event, h11.Data):
                            answer.add(bytes(event.data))
                        elif isinstance(event, (h11.EndOfMessage, h11.ConnectionClosed)):
                            break
                if answer.status is None:
                    answer.error = "the server closed the connection without an answer"
            except TimeoutError:
                answer.error = f"no answer within {timeout:.0f} s"
            except (OSError, h11.RemoteProtocolError) as exc:
                answer.error = str(exc) or type(exc).__name__
            answer.after_ms = (time.monotonic() - released) * 1000
            return answer

        return list(await asyncio.gather(*(read(reader, conn) for (reader, _), (conn, _) in zip(links, prepared))))
    finally:
        for _, writer in links:
            writer.close()

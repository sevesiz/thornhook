"""What a request that is sent again looks like when it leaves."""

from __future__ import annotations

import importlib.util
import sys
from types import SimpleNamespace
from typing import Any

import pytest

from conftest import ROOT

spec = importlib.util.spec_from_file_location("th_replay", ROOT / "plugin" / "backend" / "common_replay.py")
replay = importlib.util.module_from_spec(spec)
sys.modules["th_replay"] = replay
spec.loader.exec_module(replay)


async def _sent(monkeypatch, headers: list[list[str]], body: bytes = b"", method: str = "GET", version: str = "HTTP/2.0") -> Any:
    from mitmproxy import ctx
    from mitmproxy.addons import clientplayback

    flows = []

    class Handler:
        def __init__(self, flow: Any, _options: Any) -> None:
            flows.append(flow)
            self.transports: dict[Any, Any] = {}

        async def replay(self) -> None:
            pass

    monkeypatch.setattr(clientplayback, "ReplayHandler", Handler)
    monkeypatch.setattr(ctx, "options", SimpleNamespace(), raising=False)
    await replay.replay_send(method, "https://a.test:8443//x?q=%2e", headers, body, version, source="replay")
    return flows[0]


@pytest.mark.asyncio
async def test_a_request_captured_over_http2_gets_its_host_back(monkeypatch) -> None:
    flow = await _sent(monkeypatch, [["cookie", "s=1"]])
    assert list(flow.request.headers.items(multi=True)) == [("Host", "a.test:8443"), ("cookie", "s=1")]
    assert (flow.request.host, flow.request.port, flow.request.path) == ("a.test", 8443, "//x?q=%2e")


@pytest.mark.asyncio
async def test_a_host_header_that_was_set_is_kept(monkeypatch) -> None:
    flow = await _sent(monkeypatch, [["Host", "other.test"]], version="HTTP/1.1")
    assert flow.request.headers["host"] == "other.test"
    assert (flow.request.host, flow.server_conn.address) == ("a.test", ("a.test", 8443))


@pytest.mark.asyncio
async def test_the_length_is_that_of_the_body(monkeypatch) -> None:
    for body, length in ((b"abc", "3"), (b"", "0")):
        flow = await _sent(monkeypatch, [["Host", "a.test"], ["Content-Length", "99"]], body, "POST")
        assert flow.request.headers.get_all("content-length") == [length]


# --- bodies made to fill the memory ---------------------------------------------------------------------

def _packed(kind: str, size: int) -> bytes:
    import gzip
    import zlib

    import brotli

    data = b"\0" * size
    if kind == "gzip":
        return gzip.compress(data)
    if kind == "deflate":
        return zlib.compress(data)
    if kind == "raw deflate":
        packer = zlib.compressobj(wbits=-15)
        return packer.compress(data) + packer.flush()
    if kind == "br":
        return brotli.compress(data)
    from mitmproxy.net import encoding

    return encoding.encode(data, "zstd")


@pytest.mark.parametrize("kind", ["gzip", "deflate", "raw deflate", "br", "zstd"])
def test_a_compression_bomb_is_cut(kind: str, monkeypatch) -> None:
    monkeypatch.setattr(replay, "MAX_BODY", 1_000_000)
    header = [["Content-Encoding", kind.split()[-1]]]
    assert replay.decompressed(_packed(kind, 5000), header) == b"\0" * 5000
    assert len(replay.decompressed(_packed(kind, 60_000_000), header)) == 1_000_000


def test_compressed_bodies_in_parts_and_broken_ones() -> None:
    import gzip

    header = [["Content-Encoding", "gzip"]]
    assert replay.decompressed(gzip.compress(b"one ") + gzip.compress(b"two"), header) == b"one two"
    assert replay.decompressed(b"not gzip", header) == b"not gzip"
    assert replay.decompressed(b"plain", [["Content-Encoding", "identity"]]) == b"plain"
    assert replay.decompressed(b"odd", [["Content-Encoding", "unknown"]]) == b"odd"
    assert replay.decompressed(b"", header) == b""


# --- bodies as text --------------------------------------------------------------------------------------

@pytest.mark.parametrize("body, content_type, expected", [
    ("로그인".encode("euc-kr"), "text/html; charset=EUC-KR", "로그인"),
    ("로그인".encode("euc-kr"), "", "로그인"),
    ("로그인".encode("euc-kr"), "text/html; charset=utf-8", "로그인"),
    ('<meta charset="shift_jis">ログイン'.encode("shift_jis"), "text/html", '<meta charset="shift_jis">ログイン'),
    ("로그인".encode()[:-1], "text/html", "로그\ufffd"),
    ("é".encode("latin-1"), "text/html; charset=iso-8859-1", "é"),
    ("a로".encode("utf-16"), "text/html", "a로"),
    ("\ufeff{}".encode(), "application/json", "{}"),
    (b"a\xffb", "text/html; charset=base64", "a\ufffdb"),
    (b"abc", "text/html; charset=no-such-thing", "abc"),
])
def test_text_of(body: bytes, content_type: str, expected: str) -> None:
    spec = importlib.util.spec_from_file_location("th_text", ROOT / "plugin" / "backend" / "common_text.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.text_of(body, [["Content-Type", content_type]]) == expected


# --- a request that is given up -------------------------------------------------------------------------

@pytest.mark.asyncio
@pytest.mark.parametrize("how", ["timeout", "cancelled", "answered"])
async def test_a_request_given_up_closes_its_connection(how: str, monkeypatch) -> None:
    import asyncio

    from mitmproxy.addons.proxyserver import Proxyserver
    from mitmproxy.test import taddons

    arrived, closed, ended = asyncio.Event(), asyncio.Event(), []

    async def server(reader: Any, writer: Any) -> None:
        await reader.readuntil(b"\r\n\r\n")
        arrived.set()
        if how == "answered":
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        await reader.read()  # until the other side closes
        closed.set()
        writer.close()

    class Watch:
        def error(self, flow: Any) -> None:
            ended.append(flow.error.msg)

    listening = await asyncio.start_server(server, "127.0.0.1", 0)
    url = f"http://127.0.0.1:{listening.sockets[0].getsockname()[1]}/"
    monkeypatch.setattr(replay, "TIMEOUT", 0.3 if how == "timeout" else 20)
    with taddons.context(Proxyserver(), Watch()):
        sending = asyncio.create_task(replay.replay_send("GET", url, [], b"", "HTTP/1.1", source="replay"))
        await asyncio.wait_for(arrived.wait(), 5)
        if how == "cancelled":
            sending.cancel()
        if how == "answered":
            assert (await sending)[0] == 200
        else:
            with pytest.raises(TimeoutError if how == "timeout" else asyncio.CancelledError):
                await sending
        await asyncio.wait_for(closed.wait(), 2)
        await asyncio.sleep(0.05)
        assert ended == {"timeout": ["no answer within 0 s, given up"], "cancelled": ["stopped before an answer came"], "answered": []}[how]  # and the history does not show it as under way
    listening.close()


@pytest.mark.asyncio
async def test_trying_a_login_without_an_answer_is_given_up_in_time(monkeypatch) -> None:
    import asyncio

    monkeypatch.setattr(replay, "LOGIN_PROBE", 0.1)

    async def silent() -> Any:
        await asyncio.sleep(20)

    item = {"method": "GET", "status": 200, "headers": [["Cookie", "s=1"]]}
    assert "no answer in time" in await asyncio.wait_for(replay.ended_login(item, silent), 2)

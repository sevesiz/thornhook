"""Races: real sockets against small servers, and the policies around them."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import datetime
import importlib.util
import ssl
import sys
from types import SimpleNamespace
from typing import Any

import pytest

from conftest import FREE, ROOT

PLUGIN_ID = "sevesiz.thornhook"


def _backend():
    spec = importlib.util.spec_from_file_location(
        "th_race_backend", ROOT / "plugin" / "backend" / "__init__.py",
        submodule_search_locations=[str(ROOT / "plugin" / "backend")],
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules["th_race_backend"] = module
    spec.loader.exec_module(module)
    from th_race_backend import race, race_engine, race_policies

    return race, race_engine, race_policies


race_module, engine, policies_module = _backend()


@pytest.fixture(scope="module")
def certificate(tmp_path_factory):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False).sign(key, hashes.SHA256()))
    path = tmp_path_factory.mktemp("cert") / "cert.pem"
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return str(path)


def _client_context(certificate: str) -> ssl.SSLContext:
    context = ssl.create_default_context(cafile=certificate)
    context.set_alpn_protocols(["h2", "http/1.1"])
    return context


class Shop:
    """A coupon that may be redeemed once, checked and then used up."""

    def __init__(self) -> None:
        self.used = False
        self.bodies: list[bytes] = []

    async def redeem(self, body: bytes) -> tuple[int, bytes]:
        self.bodies.append(body)
        if self.used:
            return 409, b"already used"
        await asyncio.sleep(0.02)  # the window between the check and the use
        self.used = True
        return 200, b"discount applied"


@contextlib.asynccontextmanager
async def h2_server(certificate: str, shop: Shop, *, streams: int = 100, window: int = 65535, refuse: bool = False):
    """Yields (port, finished): how many requests were completed by each read."""
    import h2.config
    import h2.connection
    import h2.events
    import h2.settings

    finished: list[int] = []
    tasks: set[Any] = set()

    async def handle(reader: Any, writer: Any) -> None:
        conn = h2.connection.H2Connection(h2.config.H2Configuration(client_side=False, header_encoding="utf-8"))
        conn.local_settings = h2.settings.Settings(client=False, initial_values={
            h2.settings.SettingCodes.MAX_CONCURRENT_STREAMS: streams, h2.settings.SettingCodes.INITIAL_WINDOW_SIZE: window})
        conn.initiate_connection()
        writer.write(conn.data_to_send())
        bodies: dict[int, bytes] = {}

        async def answer(stream: int) -> None:
            if refuse and stream != 1:
                conn.reset_stream(stream, 7)
            else:
                status, body = await shop.redeem(bodies[stream])
                conn.send_headers(stream, [(":status", str(status)), ("content-type", "text/plain")])
                conn.send_data(stream, body, end_stream=True)
            writer.write(conn.data_to_send())

        with contextlib.suppress(OSError):
            while data := await reader.read(65536):
                ended = 0
                for event in conn.receive_data(data):
                    if isinstance(event, h2.events.RequestReceived):
                        bodies[event.stream_id] = b""
                    elif isinstance(event, h2.events.DataReceived):
                        bodies[event.stream_id] += event.data
                        conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                    elif isinstance(event, h2.events.StreamEnded):
                        ended += 1
                        task = asyncio.create_task(answer(event.stream_id))
                        tasks.add(task)
                        task.add_done_callback(tasks.discard)
                if ended:
                    finished.append(ended)
                writer.write(conn.data_to_send())
        writer.close()

    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.load_cert_chain(certificate)
    context.set_alpn_protocols(["h2"])
    server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=context)
    try:
        yield server.sockets[0].getsockname()[1], finished
    finally:
        server.close()


@contextlib.asynccontextmanager
async def h1_server(shop: Shop):
    """Yields (port, completed): when each request became complete."""
    completed: list[float] = []

    async def handle(reader: Any, writer: Any) -> None:
        with contextlib.suppress(asyncio.IncompleteReadError, OSError):
            head = await reader.readuntil(b"\r\n\r\n")
            length = next((int(line.split(b":")[1]) for line in head.lower().splitlines() if line.startswith(b"content-length:")), 0)
            body = await reader.readexactly(length)
            completed.append(asyncio.get_running_loop().time())
            status, answer = await shop.redeem(body)
            writer.write(b"HTTP/1.1 %d X\r\nContent-Length: %d\r\n\r\n%s" % (status, len(answer), answer))
            await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    try:
        yield server.sockets[0].getsockname()[1], completed
    finally:
        server.close()


def _requests(count: int, body: bytes = b"code=SAVE10") -> list[Any]:
    headers = [("Host", "localhost"), ("Cookie", "s=1"), ("Connection", "keep-alive"), ("Content-Type", "application/x-www-form-urlencoded")]
    return [engine.Prepared("POST" if body else "GET", "localhost", "/redeem", headers, body) for _ in range(count)]


# --- arriving together ------------------------------------------------------------------------

@pytest.mark.asyncio
@pytest.mark.parametrize("body", [b"code=SAVE10", b""])
async def test_http2_requests_complete_in_one_packet(certificate: str, body: bytes) -> None:
    shop = Shop()
    async with h2_server(certificate, shop) as (port, finished):
        version, answers = await engine.race(engine.Target("localhost", port, True), _requests(20, body), _client_context(certificate))
    assert version == "HTTP/2.0"
    assert finished == [20]  # one read of the server completed every request
    assert [a.status for a in answers].count(200) == 20 and shop.bodies == [body] * 20
    assert all(a.after_ms is not None and a.error is None for a in answers)


@pytest.mark.asyncio
async def test_http1_requests_complete_together() -> None:
    shop = Shop()
    async with h1_server(shop) as (port, completed):
        version, answers = await engine.race(engine.Target("127.0.0.1", port, False), _requests(20), None)
    assert version == "HTTP/1.1" and len(completed) == 20
    assert max(completed) - min(completed) < 0.02
    assert [a.status for a in answers].count(200) > 1  # the coupon was meant for one


@pytest.mark.asyncio
async def test_large_bodies_wait_for_flow_control(certificate: str) -> None:
    shop, body = Shop(), b"x" * 50_000  # ten of them exceed the first connection window
    async with h2_server(certificate, shop, window=20_000) as (port, finished):
        _, answers = await engine.race(engine.Target("localhost", port, True), _requests(10, body), _client_context(certificate), timeout=10)
    assert [a.error for a in answers] == [None] * 10 and shop.bodies == [body] * 10
    assert finished == [10]


# --- things that go wrong ----------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_too_many_for_the_server_sends_nothing(certificate: str) -> None:
    shop = Shop()
    async with h2_server(certificate, shop, streams=5) as (port, _):
        with pytest.raises(engine.RaceError, match="allows 5"):
            await engine.race(engine.Target("localhost", port, True), _requests(6), _client_context(certificate))
    assert shop.bodies == []


@pytest.mark.asyncio
async def test_a_reset_is_reported_for_its_request_only(certificate: str) -> None:
    async with h2_server(certificate, Shop(), refuse=True) as (port, _):
        _, answers = await engine.race(engine.Target("localhost", port, True), _requests(3), _client_context(certificate))
    assert [a.status for a in answers] == [200, None, None] and "refused" in answers[1].error


@pytest.mark.asyncio
async def test_an_untrusted_certificate_is_refused(certificate: str) -> None:
    shop = Shop()
    async with h2_server(certificate, shop) as (port, _):
        with pytest.raises(engine.RaceError, match="not trusted"):
            await engine.race(engine.Target("localhost", port, True), _requests(2), ssl.create_default_context())
    assert shop.bodies == []


@pytest.mark.asyncio
@pytest.mark.parametrize("allowed", [True, False])
async def test_the_upstream_proxy_is_used_and_never_skipped(certificate: str, allowed: bool) -> None:
    shop, asked = Shop(), []

    async def proxy(reader: Any, writer: Any) -> None:
        head = await reader.readuntil(b"\r\n\r\n")
        asked.append(head.split(b" ")[1].decode())
        if not allowed:
            writer.write(b"HTTP/1.1 403 Forbidden\r\n\r\n")
            writer.close()
            return
        other_reader, other_writer = await asyncio.open_connection("127.0.0.1", int(asked[-1].rsplit(":", 1)[1]))
        writer.write(b"HTTP/1.1 200 OK\r\n\r\n")

        async def copy(source: Any, to: Any) -> None:
            with contextlib.suppress(OSError):
                while data := await source.read(65536):
                    to.write(data)
            to.close()

        await asyncio.gather(copy(reader, other_writer), copy(other_reader, writer))

    server = await asyncio.start_server(proxy, "127.0.0.1", 0)
    async with h2_server(certificate, shop) as (port, _):
        target = engine.Target("localhost", port, True, ("127.0.0.1", server.sockets[0].getsockname()[1]))
        if allowed:
            _, answers = await engine.race(target, _requests(5), _client_context(certificate))
            assert [a.status for a in answers] == [200] * 5
        else:
            with pytest.raises(engine.RaceError, match="refused the tunnel"):
                await engine.race(target, _requests(5), _client_context(certificate))
            assert shop.bodies == []
        assert asked == [f"localhost:{port}"]
    server.close()


def _options(**changes: Any) -> Any:
    return SimpleNamespace(**{"mode": ["regular"], "ssl_insecure": False, "connect_addr": None, "upstream_auth": None,
                              "ssl_verify_upstream_trusted_ca": None, **changes})


def test_upstream_settings() -> None:
    assert policies_module.upstream_proxy(_options()) is None
    assert policies_module.upstream_proxy(_options(mode=["upstream:http://127.0.0.1:3128"])) == ("127.0.0.1", 3128)
    assert policies_module.upstream_proxy(_options(mode=["upstream:http://127.0.0.1:3128@8080"])) == ("127.0.0.1", 3128)
    for changes in ({"mode": ["upstream:https://p.test:443"]}, {"mode": ["upstream:http://p.test:80"], "upstream_auth": "a:b"}):
        with pytest.raises(race_module.RaceInputError, match="own address"):
            policies_module.upstream_proxy(_options(**changes))


# --- the module --------------------------------------------------------------------------------------------

def make(port: int = 80, *, options: Any = None, hooks: Any = None, count: int = 5, pacer: Any = FREE):
    """A Race whose policies are Lanius's hooks, reduced to ``hooks(name, data)``."""
    seen: list[str] = []
    stored = {"method": "POST", "scheme": "http", "host": "127.0.0.1", "port": port, "path": "/redeem", "status_code": 200,
              "request_headers": [["Host", f"127.0.0.1:{port}"], ["Cookie", "s=old"]],
              "request_body_base64": base64.b64encode(b"code=SAVE10").decode(), "response_body_base64": ""}
    scopes: list[bool] = []

    def get(_flow_id: str, *, in_scope_only: bool) -> Any:
        scopes.append(in_scope_only)
        return stored

    class Policies(race_module.Policies):
        @staticmethod
        def options() -> Any:
            return options or _options()

    async def lifecycle(hook: Any) -> None:
        seen.append(type(hook).__name__)
        if hooks:
            hooks(type(hook).__name__, hook.args()[0])

    from mitmproxy import ctx
    ctx.master = SimpleNamespace(addons=SimpleNamespace(handle_lifecycle=lifecycle))
    context = SimpleNamespace(settings=SimpleNamespace(get=lambda _key: False), flows=SimpleNamespace(get=get), log=SimpleNamespace(warning=lambda *_a, **_k: None),
                              tasks=SimpleNamespace(create=lambda c: context.running.append(asyncio.ensure_future(c))), running=[])
    races = race_module.Race(context, pacer, policies=Policies)
    races.add({"flow_id": "f"})
    races.group({"copies": {"f": count}})
    return races, seen, scopes


async def _finish(races: Any, **event: Any) -> dict[str, Any]:
    await races.start({"confirmed": sum(e["copies"] for e in races.entries), **event})
    await asyncio.gather(*races.context.running)
    return races.runs[0]


@pytest.mark.asyncio
async def test_a_race_finds_what_sending_in_turn_does_not() -> None:
    async with h1_server(Shop()) as (port, _):
        races, seen, scopes = make(port)
        run = await _finish(races, together=True)
    assert run["error"] is None and next(k for k in run["kinds"] if k["status"] == 200)["count"] > 1
    assert seen.count("HttpRequestHook") == seen.count("ServerConnectHook") == seen.count("HttpResponseHook") == 5
    assert all(scopes) and not races.busy

    shop = Shop()

    async def in_turn(_method: str, _url: str, _headers: Any, body: bytes, _version: str) -> Any:
        status, answer = await shop.redeem(body)
        return status, [], answer, "f"

    races, _, _ = make()
    races.send = in_turn
    run = await _finish(races, together=False)
    assert {k["status"]: k["count"] for k in run["kinds"]} == {200: 1, 409: 4}


@pytest.mark.asyncio
@pytest.mark.parametrize("where", ["HttpRequestHook", "ServerConnectHook"])
async def test_a_policy_that_refuses_one_request_stops_all(where: str) -> None:
    calls = []

    def hooks(name: str, data: Any) -> None:
        if name == where:
            calls.append(name)
            if len(calls) == 3:
                if name == "HttpRequestHook":
                    data.kill()
                else:
                    data.server.error = "public IP pin blocked"

    shop = Shop()
    async with h1_server(shop) as (port, _):
        races, _, _ = make(port, hooks=hooks)
        run = await _finish(races)
    assert "Lanius did not" in run["error"] and shop.bodies == [] and run["answers"] == []


@pytest.mark.asyncio
async def test_changes_made_by_rules_are_sent() -> None:
    def hooks(name: str, flow: Any) -> None:
        if name == "HttpRequestHook":
            flow.request.headers["Cookie"] = "s=fresh"
            flow.request.content = b"code=OTHER"

    shop = Shop()
    async with h1_server(shop) as (port, _):
        races, _, _ = make(port, hooks=hooks, count=2)
        await _finish(races)
    assert shop.bodies == [b"code=OTHER"] * 2


@pytest.mark.asyncio
async def test_starting_needs_a_matching_confirmation() -> None:
    races, _, _ = make(count=5)
    for confirmed in (None, True, 4):
        with pytest.raises(race_module.RaceInputError, match="confirm that 5"):
            await races.start({"confirmed": confirmed})
    races.group({"copies": {"f": 1}})
    with pytest.raises(race_module.RaceInputError, match="2 to 30"):
        await races.start({"confirmed": 1})
    with pytest.raises(race_module.RaceInputError, match="0 to 30"):
        races.group({"copies": {"f": 31}})
    races.group({"copies": {"f": 0}})
    assert races.entries == []


@pytest.mark.asyncio
async def test_a_race_waits_for_a_pause_and_is_counted() -> None:
    from th_race_backend.common_pace import Pacer

    pacer = Pacer(lambda: 5)
    async with h1_server(Shop()) as (port, _):
        races, _, _ = make(port, count=10, pacer=pacer)
        await _finish(races)
        assert pacer._last - __import__("time").monotonic() > 1.0
    pacer.refused(429, [["Retry-After", "60"]])
    with pytest.raises(race_module.RaceInputError, match="paused"):
        await races.start({"confirmed": 10})


@pytest.mark.asyncio
async def test_mcp_tools_and_scope(host) -> None:
    host.enable(PLUGIN_ID)
    listed = host.registry.list()
    assert [t["id"] for t in listed["mcp_tools"] if "race" in t["id"]] == [f"{PLUGIN_ID}.race_start", f"{PLUGIN_ID}.race_results"]
    seen = await host.registry.invoke_action(f"{PLUGIN_ID}.race-view", {"location": "plugin"})
    assert seen["result"]["agents"] is False if "result" in seen else seen["agents"] is False  # off until the person allows it
    host.registry.scope_predicate = lambda *_: False
    from app.db.store import FlowRecord

    host.store.upsert(FlowRecord(id="f", method="GET", scheme="https", host="other.test", port=443, path="/", started_at=1.0, status_code=200))
    with pytest.raises(Exception, match="outside project scope"):
        await host.registry.invoke_action(f"{PLUGIN_ID}.race-add", {"location": "history", "flow_id": "f"})


@pytest.mark.asyncio
async def test_agents_need_the_persons_permission() -> None:
    shop = Shop()
    async with h1_server(shop) as (port, _):
        races, *_ = make(port)
        allowed: dict[str, Any] = {}
        races.context.settings = SimpleNamespace(get=allowed.get, set=allowed.__setitem__)
        with pytest.raises(race_module.RaceInputError, match="not allowed agents"):
            await races.by_agent("f", 5, True)
        races.agents({"allowed": True})
        kept = races.entries
        run = await races.by_agent("f", 5, True, "code=FRESH")
    assert run["done"] and run["error"] is None and sum(k["count"] for k in run["kinds"]) == 5
    assert shop.bodies == [b"code=FRESH"] * 5
    assert races.entries is kept


@pytest.mark.asyncio
async def test_an_agent_may_give_the_body_as_json() -> None:
    shop = Shop()
    async with h1_server(shop) as (port, _):
        races, *_ = make(port)
        races.context.settings = SimpleNamespace(get=lambda _key: True)
        await races.by_agent("f", 3, True, {"code": "FRESH"})
    assert shop.bodies == [b'{"code": "FRESH"}'] * 3


@pytest.mark.asyncio
async def test_a_switch_of_protocols_ends_the_answer(tmp_path) -> None:
    """In a process of its own: when this fails, it never comes back."""
    script = tmp_path / "switch.py"
    script.write_text(f"""
import asyncio, sys
sys.path[:0] = {[str(ROOT / "tests")]!r}
import test_race as t
async def handle(reader, writer):
    await reader.readuntil(b"\\r\\n\\r\\n")
    writer.write(b"HTTP/1.1 101 Switching Protocols\\r\\nUpgrade: websocket\\r\\nConnection: Upgrade\\r\\n\\r\\n")
async def main():
    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    asked = [t.engine.Prepared("GET", "localhost", "/ws", [("Upgrade", "websocket")])] * 2
    _, answers = await t.engine.race(t.engine.Target("127.0.0.1", port, False), asked, None, timeout=2)
    print([(a.status, a.error) for a in answers])
asyncio.run(main())
""", encoding="utf-8")
    process = await asyncio.create_subprocess_exec(sys.executable, str(script), stdout=asyncio.subprocess.PIPE)
    try:
        out, _ = await asyncio.wait_for(process.communicate(), 15)
    except TimeoutError:
        process.kill()
        await process.wait()
        pytest.fail("the race never ended")
    assert out.decode().strip() == "[(101, None), (101, None)]"


@pytest.mark.asyncio
async def test_a_connection_that_takes_no_data_ends_the_race(monkeypatch) -> None:
    async def never(_self: Any) -> None:
        await asyncio.sleep(3600)

    monkeypatch.setattr(asyncio.StreamWriter, "drain", never)
    async with h1_server(Shop()) as (port, _):
        with pytest.raises(engine.RaceError):
            await asyncio.wait_for(engine.race(engine.Target("127.0.0.1", port, False), _requests(2), None, timeout=0.3), 5)


def test_a_race_names_the_host_of_a_request_captured_over_http2() -> None:
    item = {"method": "GET", "url": "https://a.test:8443/x", "headers": [["cookie", "s=1"]], "body": b""}
    assert policies_module.Policies.build(item).request.headers["host"] == "a.test:8443"
    assert policies_module.Policies.build({**item, "headers": [["Host", "b.test"]]}).request.headers["host"] == "b.test"


@pytest.mark.asyncio
async def test_a_header_that_is_not_utf8_does_not_lose_the_race(certificate: str) -> None:
    import h2.connection

    original = h2.connection.H2Connection.send_headers

    def with_latin1(self: Any, stream: int, headers: Any, *args: Any, **kwargs: Any) -> Any:
        if not self.config.client_side:
            headers = [*headers, (b"x-name", b"caf\xe9"), (b"x-utf8", "한글".encode())]
        return original(self, stream, headers, *args, **kwargs)

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(h2.connection.H2Connection, "send_headers", with_latin1)
        async with h2_server(certificate, Shop()) as (port, _):
            requests = [engine.Prepared("POST", "localhost", "/redeem", [("X-Name", "한글")], b"code=A")] * 3
            version, answers = await engine.race(engine.Target("localhost", port, True), requests, _client_context(certificate), timeout=5)
    assert version == "HTTP/2.0" and [a.error for a in answers] == [None] * 3
    assert dict(answers[0].headers)["x-name"] == "caf\xe9" and dict(answers[0].headers)["x-utf8"] == "한글"


# --- what a race leaves behind -----------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_a_body_one_byte_over_the_window_is_sent(certificate: str) -> None:
    shop, body = Shop(), b"x" * 20_001
    async with h2_server(certificate, shop, window=20_000) as (port, _):
        _, answers = await engine.race(engine.Target("localhost", port, True), _requests(2, body), _client_context(certificate), timeout=5)
    assert [a.error for a in answers] == [None] * 2 and shop.bodies == [body] * 2


@pytest.mark.asyncio
async def test_a_race_that_sent_nothing_is_not_charged_and_ends_in_the_history() -> None:
    import time

    from th_race_backend.common_pace import Pacer

    server = await asyncio.start_server(lambda *_: None, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    server.close()
    await server.wait_closed()
    pacer = Pacer(lambda: 1)
    races, seen, _ = make(port, count=20, pacer=pacer)
    run = await _finish(races)
    assert "cannot connect" in run["error"] and pacer._last <= time.monotonic()
    assert seen.count("HttpErrorHook") == 20


@pytest.mark.asyncio
async def test_a_busy_server_slows_down_what_follows_a_race() -> None:
    from th_race_backend.common_pace import Pacer

    class Busy(Shop):
        async def redeem(self, body: bytes) -> tuple[int, bytes]:
            return 503, b"overloaded"

    pacer = Pacer(lambda: 50)
    async with h1_server(Busy()) as (port, _):
        races, _, _ = make(port, count=5, pacer=pacer)
        await _finish(races)
    assert pacer.paused_for() > 0 and pacer._slow < 1


@pytest.mark.asyncio
async def test_sending_in_turn_survives_a_timeout_and_stops_for_a_long_pause() -> None:
    from th_race_backend.common_pace import Pacer

    answers: list[Any] = [TimeoutError(), (200, [], b"ok", "f"), (429, [["Retry-After", "3600"]], b"", "g")]

    async def send(*_: Any) -> Any:
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    races, _, _ = make(count=5, pacer=Pacer(lambda: 50))
    races.send = send
    await races.start({"confirmed": 5, "together": False})
    await asyncio.wait_for(asyncio.gather(*races.context.running), 5)
    run = races.runs[0]
    assert [a["status"] for a in run["answers"]] == [None, 200, 429] and "no answer" in run["answers"][0]["error"]
    assert "paused" in run["error"] and run["done"]

@pytest.mark.asyncio
async def test_a_race_that_did_not_start_costs_the_agent_nothing(monkeypatch) -> None:
    races, *_ = make(pacer=SimpleNamespace(paused_for=lambda: 60))
    races.context.settings = SimpleNamespace(get=lambda _key: True)
    charged = []
    monkeypatch.setattr(race_module, "agent_limits", lambda _url, count: charged.append(count))
    with pytest.raises(race_module.RaceInputError, match="paused"):
        await races.by_agent("f", 5, True)
    assert charged == [5, -5]


@pytest.mark.asyncio
async def test_headers_of_an_answer_are_read_as_utf8() -> None:
    async def handle(reader: Any, writer: Any) -> None:
        await reader.readuntil(b"\r\n\r\n")
        writer.write("HTTP/1.1 200 OK\r\nX-Name: 로그인\r\nContent-Length: 0\r\n\r\n".encode())
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    races, *_ = make(server.sockets[0].getsockname()[1], count=2)
    seen = []
    races.context.flows = races.context.flows
    original = race_module.send_together

    async def watched(*args: Any, **kwargs: Any) -> Any:
        out = await original(*args, **kwargs)
        seen.append(out)
        return out

    race_module.send_together = watched
    try:
        await races.start({"confirmed": 2})
        await asyncio.gather(*races.context.running)
    finally:
        race_module.send_together = original
        server.close()
    assert "로그인" in repr(seen)

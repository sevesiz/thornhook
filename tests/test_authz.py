"""Authorization testing: verdicts, profiles, the capture hook and reporting."""

from __future__ import annotations

import asyncio
import base64
import importlib.util
import logging
import sys
from typing import Any

import pytest
from lanius_sdk import Disposable

from conftest import FREE, ROOT

PLUGIN_ID = "sevesiz.thornhook"


def _backend():
    spec = importlib.util.spec_from_file_location(
        "th_authz_backend", ROOT / "plugin" / "backend" / "__init__.py",
        submodule_search_locations=[str(ROOT / "plugin" / "backend")],
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules["th_authz_backend"] = module
    spec.loader.exec_module(module)
    from th_authz_backend import authz, authz_compare

    return authz, authz_compare


authz_module, compare = _backend()


# --- pure logic ------------------------------------------------------------------

def test_verdicts() -> None:
    page = b"<h1>Account of alice</h1><p>balance 1000</p>"
    assert compare.verdict(200, page, 200, page) == ("bypassed", 1.0)
    assert compare.verdict(200, page, 403, b"Forbidden")[0] == "enforced"
    assert compare.verdict(200, page, 302, b"", location="/login?next=/account")[0] == "enforced"
    assert compare.verdict(200, page, 302, b"", location="/home")[0] == "unclear"
    assert compare.verdict(200, page, 500, b"oops")[0] == "enforced"
    assert compare.verdict(200, page, 200, b"<h1>Welcome, please sign in</h1>")[0] == "unclear"
    assert compare.verdict(200, page, 200, b"Please sign in", detector=r"(?i)sign in")[0] == "enforced"
    assert compare.verdict(200, page, None, b"")[0] == "error"


def test_profiles_replace_and_drop_headers() -> None:
    headers = [["Host", "a.test"], ["Cookie", "s=alice"], ["Authorization", "Bearer A"], ["Accept", "*/*"]]
    bob = compare.validate_profile({"id": "bob", "name": "Bob", "set": [["Cookie", "s=bob"]], "remove": ["Authorization"]})
    assert compare.apply_profile(headers, bob) == [["Host", "a.test"], ["Accept", "*/*"], ["Cookie", "s=bob"]]
    assert compare.apply_profile(headers, compare.ANONYMOUS) == [["Host", "a.test"], ["Accept", "*/*"]]
    for bad in ({"id": "anonymous", "name": "x", "set": [["A", "b"]]}, {"id": "b", "name": "", "set": [["A", "b"]]},
                {"id": "b", "name": "B"}, {"id": "b", "name": "B", "set": [["Bad Header", "x"]]},
                {"id": "b", "name": "B", "set": [["X", "a\r\nInjected: 1"]]}):
        with pytest.raises(compare.ProfileError):
            compare.validate_profile(bad)


def test_what_is_tested() -> None:
    config = {"hosts": ["app.test"], "unsafe_methods": False}
    auth = [["Cookie", "s=1"]]
    assert compare.should_test("GET", "api.app.test", "/me", auth, config) is None
    assert compare.should_test("GET", "evil-app.test", "/me", auth, config) == "host not in the list"
    assert compare.should_test("POST", "app.test", "/me", auth, config) == "method can change state"
    assert compare.should_test("POST", "app.test", "/me", auth, {**config, "unsafe_methods": True}) is None
    assert compare.should_test("GET", "app.test", "/app.js", auth, config) == "static file"
    assert compare.should_test("GET", "app.test", "/me", [["Accept", "*/*"]], config) == "sent without credentials"
    assert compare.should_test("GET", "app.test", "/me", auth, {"hosts": []}) == "host not in the list"


# --- the module with a stand-in sender ---------------------------------------------

class Storage:
    def __init__(self) -> None:
        self.values: dict[str, Any] = {}

    def get(self, key: str, default: Any = None, **_: Any) -> Any:
        import copy

        return copy.deepcopy(self.values.get(key, default))

    def set(self, key: str, value: Any, **_: Any) -> None:
        self.values[key] = value


class Tasks:
    def __init__(self) -> None:
        self.created: list[asyncio.Task[Any]] = []

    def create(self, coroutine: Any) -> Any:
        # Like the SDK: the caller gets a Disposable, not the task.
        task = asyncio.get_running_loop().create_task(coroutine)
        self.created.append(task)
        return Disposable(task.cancel)


class Flows:
    def __init__(self, items: dict[str, dict[str, Any]]) -> None:
        self.items = items

    def get(self, flow_id: str, *, in_scope_only: bool = True) -> dict[str, Any]:
        return self.items[flow_id]


class Context:
    def __init__(self, flows: dict[str, dict[str, Any]] | None = None) -> None:
        self.storage = Storage()
        self.tasks = Tasks()
        self.flows = Flows(flows or {})
        self.log = logging.getLogger("authz-test")


def server(rules: dict[str, tuple[int, bytes]]):
    """A fake target: answers by the Cookie header sent."""
    calls: list[tuple[str, str, list[list[str]]]] = []

    async def send(method: str, url: str, headers: list[list[str]], body: bytes, version: str):
        calls.append((method, url, headers))
        cookie = next((v for k, v in headers if k.lower() == "cookie"), "")
        status, payload = rules.get(cookie, (401, b"login required"))
        return status, [["Content-Type", "text/html"]], payload, f"replay-{len(calls)}"

    return send, calls


def _flow(path: str = "/account", cookie: str = "s=alice", method: str = "GET"):
    from mitmproxy.test import tflow, tutils

    flow = tflow.tflow(req=tutils.treq(host="app.test", port=443, path=path.encode(), method=method.encode()), resp=True)
    flow.request.scheme = "https"
    flow.request.headers["Cookie"] = cookie
    flow.response.status_code = 200
    flow.response.content = b"<h1>Account of alice</h1>"
    return flow


@pytest.mark.asyncio
async def test_captured_requests_are_tested_once_per_profile() -> None:
    send, calls = server({"s=alice": (200, b"<h1>Account of alice</h1>"), "s=bob": (200, b"<h1>Account of alice</h1>")})
    context = Context()
    authz = authz_module.Authz(context, FREE, send=send)
    with pytest.raises(authz_module.AuthzError, match="hosts"):
        authz.save_config({"running": True})
    authz.save_config({"hosts": ["app.test"], "profiles": [{"id": "bob", "name": "Bob", "set": [["Cookie", "s=bob"]]}], "running": True})

    authz.response(_flow())
    authz.response(_flow())  # the same request again: not queued twice
    authz.response(_flow(path="/app.js"))  # static
    authz.response(_flow(method="POST"))  # unsafe by default
    replay = _flow()
    replay.is_replay = "request"
    authz.response(replay)  # Lanius's own replays are not tested
    await asyncio.wait_for(authz.queue.join(), 5)

    assert authz.stats["queued"] == 1 and authz.stats["skipped"] == 2
    assert [c[2] for c in calls][0] == [h for h in calls[0][2] if h[0].lower() != "cookie"]  # anonymous first
    results = authz.results({})["results"]
    assert len(results) == 1
    verdicts = {o["profile"]: o["verdict"] for o in results[0]["results"]}
    assert verdicts == {"anonymous": "enforced", "bob": "bypassed"}
    assert authz.results({"verdict": "bypassed"})["results"] == results

    authz.save_config({"running": False})
    authz.response(_flow(path="/other"))
    assert authz.stats["queued"] == 1
    for task in context.tasks.created:
        task.cancel()


@pytest.mark.asyncio
async def test_masked_values_survive_a_save() -> None:
    authz = authz_module.Authz(Context(), FREE, send=server({})[0])
    secret = "session=0123456789abcdef"
    authz.save_config({"hosts": ["app.test"], "profiles": [{"id": "bob", "name": "Bob", "set": [["Cookie", secret]]}]})
    shown = authz.state({})["profiles"][0]
    assert shown["set"][0][1] != secret
    authz.save_config({"profiles": [{**shown, "name": "Bob B"}]})  # the UI sends back what it was shown
    assert authz.profile_values({"id": "bob"})["set"] == [["Cookie", secret]]
    assert authz.profile_values({"id": "bob"})["name"] == "Bob B"


def test_results_recorded_from_threads_are_all_kept() -> None:
    import threading
    import time as clock

    class SlowStorage(Storage):
        def get(self, key: str, default: Any = None, **_: Any) -> Any:
            value = super().get(key, default)
            clock.sleep(0.01)  # widen the read-modify-write window
            return value

    context = Context()
    context.storage = SlowStorage()
    authz = authz_module.Authz(context, FREE, send=server({})[0])
    threads = [threading.Thread(target=authz._record, args=({"n": n, "results": []},)) for n in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(r["n"] for r in context.storage.values["authz.results"]) == list(range(8))


def _stored(method: str = "GET") -> dict[str, Any]:
    return {
        "method": method, "scheme": "https", "host": "app.test", "port": 443, "path": "/account", "query": "id=7",
        "http_version": "HTTP/1.1", "status_code": 200,
        "request_headers": [["Host", "app.test"], ["Cookie", "s=alice"]],
        "request_body_base64": "", "response_body_base64": base64.b64encode(b"<h1>Account of alice</h1>").decode(),
    }


@pytest.mark.asyncio
async def test_report_check_raises_issues_for_access_that_is_not_refused() -> None:
    send, calls = server({"": (200, b"<h1>Account of alice</h1>"), "s=bob": (403, b"no")})
    context = Context({"f1": _stored(), "f2": _stored("DELETE")})
    authz = authz_module.Authz(context, FREE, send=send)
    authz.save_config({"hosts": ["app.test"], "profiles": [{"id": "bob", "name": "Bob", "set": [["Cookie", "s=bob"]]}]})

    class Scan:
        request = {"flow_id": "f1"}

    issues = await authz.report_check(Scan())
    assert [(i.title, i.severity, i.confidence) for i in issues] == [("Access without credentials", "high", "firm")]
    assert calls[0][1] == "https://app.test/account?id=7"
    assert len(authz.results({})["results"]) == 1

    Scan.request = {"flow_id": "f2"}
    assert await authz.report_check(Scan()) == []  # DELETE is not resent by default
    with pytest.raises(authz_module.AuthzError, match="can change data"):
        authz.test_flow({"flow_id": "f2"})


@pytest.mark.asyncio
async def test_a_compressed_original_is_compared_decompressed() -> None:
    import gzip

    page = b"<h1>Account of alice</h1>"
    stored = {**_stored(), "response_headers": [["Content-Encoding", "gzip"]],
              "response_body_base64": base64.b64encode(gzip.compress(page)).decode()}
    authz = authz_module.Authz(Context({"f1": stored}), FREE, send=server({"": (200, page)})[0])
    (outcome,) = (await authz.test(authz._stored("f1")))["results"]
    assert (outcome["verdict"], outcome["similarity"]) == ("bypassed", 1.0)


def test_module_registers_in_the_real_host(host) -> None:
    host.enable(PLUGIN_ID)
    listed = host.registry.list()
    actions = {a["id"] for a in listed["actions"]}
    assert {f"{PLUGIN_ID}.authz-test", f"{PLUGIN_ID}.authz-save", f"{PLUGIN_ID}.authz-report"} <= actions
    assert f"{PLUGIN_ID}.authz-report" in {c["id"] for c in listed["active_scanners"]}
    assert f"{PLUGIN_ID}.authz_results" in {t["id"] for t in listed["mcp_tools"]}
    assert any(type(item).__name__ == "_Addon" for item in host.addons.items)


# --- for agents: several accounts at once -----------------------------------------------------

def test_comparing_accounts_from_captured_requests() -> None:
    from types import SimpleNamespace

    def flow(cookie: str, path: str = "/orders/1", port: int = 80) -> dict[str, Any]:
        return {"method": "GET", "scheme": "http", "host": "app.test", "port": port, "path": path, "status_code": 200,
                "request_headers": [["Host", "app.test"], ["Cookie", cookie]], "response_headers": [],
                "response_body_base64": base64.b64encode(b"order of alice").decode()}

    stored = {"a": flow("s=alice"), "b": flow("s=bob"), "a2": flow("s=alice", "/orders/2"), "far": flow("s=bob", port=81)}
    sent = []

    async def send(method: str, url: str, headers: Any, _body: bytes, _version: str) -> Any:
        sent.append((url, dict(headers).get("Cookie")))
        ok = dict(headers).get("Cookie") == "s=bob" and url.endswith("/1")
        return (200, [], b"order of alice", "n") if ok else (403, [], b"no", "n")

    context = SimpleNamespace(flows=SimpleNamespace(get=lambda flow_id, **_: stored[flow_id]))
    authz = authz_module.Authz(context, FREE, send)
    out = asyncio.run(authz.compare(["a", "a2"], {"bob": "b"}))
    assert out["requests_up_to"] == len(sent)
    assert [(r["flow_id"], r["accounts"]) for r in out["same_answer_for_others"]] == [("a", {"bob": "n"})]
    assert out["refused_for_all"] == 1 and len(sent) == 4
    with pytest.raises(authz_module.AuthzError, match="same host"):
        asyncio.run(authz.compare(["a"], {"bob": "far"}))


def test_requests_for_an_agent_are_counted_by_the_other_plugin() -> None:
    from types import SimpleNamespace

    from th_authz_backend import common_pace as pace

    counted: list[int] = []

    class Gate:
        def charge(self, _url: str, count: int) -> None:
            if len(counted) == 2:
                raise pace.RateError("the budget is used up")
            counted.append(count)

    gate = Gate()
    pace._peers().agent_gate = __import__("weakref").WeakMethod(gate.charge)
    pacer = pace.Pacer(lambda: 50)

    async def answer() -> Any:
        return 200, []

    async def run() -> None:
        await pacer.send(answer)  # started by the person: not counted
        assert counted == []
        pace.BY_AGENT.set(True)
        await pacer.send(answer)
        await pacer.send(answer)
        with pytest.raises(pace.RateError, match="used up"):
            await pacer.send(answer)
        nonlocal gate
        del gate  # the plugin was disabled
        await pacer.send(answer)

    try:
        asyncio.run(run())
        assert counted == [1, 1]
    finally:
        pace._peers().agent_gate = None


@pytest.mark.asyncio
async def test_testing_one_request_starts_the_queue_from_the_menu_and_the_tool(host) -> None:
    from app.db.store import FlowRecord

    host.enable(PLUGIN_ID)
    host.store.upsert(FlowRecord(id="one", method="GET", scheme="http", host="127.0.0.1", port=9, path="/x", started_at=1.0, status_code=200,
                                 request_headers=[("Cookie", "s=1")]))
    out = await host.registry.invoke_action(f"{PLUGIN_ID}.authz-test", {"location": "history", "flow_id": "one"})
    assert out["queued"] is True  # the first use, before any capture started the queue
    tool = next(i for k, i in host.registry._items["mcp_tools"].items() if k.endswith("authz_test"))
    assert (await tool.handler.callback(flow_id="one"))["queued"] is True


@pytest.mark.asyncio
async def test_one_wrong_id_does_not_stop_a_comparison() -> None:
    from types import SimpleNamespace

    from lanius_sdk import PluginApiError

    good, other = "aaaaaaaa-1111-4111-8111-111111111111", "bbbbbbbb-2222-4222-8222-222222222222"
    stored = {good: {**_stored(), "flow_id": good}, other: {**_stored(), "flow_id": other, "path": "/other", "request_headers": [["Cookie", "s=bob"]]}}

    def get(flow_id: str, **_: Any) -> Any:
        if flow_id not in stored:
            raise PluginApiError("HTTP exchange not found")
        return stored[flow_id]

    send, calls = server({"s=bob": (200, b"<h1>Account of alice</h1>")})
    context = SimpleNamespace(flows=SimpleNamespace(get=get, page=lambda **_: {"items": list(stored.values()), "has_more": False}))
    authz = authz_module.Authz(context, FREE, send)
    typo = "aaaaaaaa-9999-4111-8111-111111111111"
    out = await authz.compare([good, typo, "nonsense-id"], {"bob": other})
    assert [r["flow_id"] for r in out["same_answer_for_others"]] == [good] and len(calls) == 2
    assert f"did you mean {good} (GET /account)?" in out["not_tested"][typo]
    assert out["not_tested"]["nonsense-id"] == "no captured request has the id nonsense-id"
    with pytest.raises(authz_module.AuthzError, match="account bob: no captured request.*did you mean bbbbbbbb"):
        await authz.compare([good], {"bob": "bbbbbbbb-0000"})
    with pytest.raises(authz_module.AuthzError, match="did you mean"):
        await authz.compare([typo], {})
    stored[other]["flow_id"] = other
    stored["aaaaaaaa-7777-4111-8111-111111111112"] = {**_stored(), "flow_id": "aaaaaaaa-7777-4111-8111-111111111112"}
    assert "did you mean" not in (await authz.compare([good, "aaaaaaaa-0000"], {"bob": other}))["not_tested"]["aaaaaaaa-0000"]  # two are alike


@pytest.mark.asyncio
async def test_stop_ends_what_was_captured_but_not_what_was_asked_for() -> None:
    calls: list[str] = []
    first, go = asyncio.Event(), asyncio.Event()

    async def send(_method: str, url: str, *_rest: Any) -> Any:
        calls.append(url)
        first.set()
        await go.wait()
        return 401, [], b"", "r"

    context = Context({"f1": {**_stored(), "path": "/asked"}})
    authz = authz_module.Authz(context, FREE, send=send)
    authz.save_config({"hosts": ["app.test"], "running": True, "profiles": [{"id": "bob", "name": "Bob", "set": [["Cookie", "s=bob"]]}]})
    for number in range(20):
        authz.response(_flow(path=f"/p{number}"))
    authz.test_flow({"flow_id": "f1"})
    await asyncio.wait_for(first.wait(), 5)
    under_way = len(calls)
    authz.save_config({"running": False})
    authz.save_config({"running": True})  # what waited from before the stop stays stopped
    go.set()
    await asyncio.wait_for(authz.queue.join(), 5)
    assert [url for url in calls[under_way:] if "/asked" not in url] == []
    assert len([url for url in calls if "/asked" in url]) == 2
    authz.response(_flow(path="/p19"))  # never tested, so it is taken again
    await asyncio.wait_for(authz.queue.join(), 5)
    assert calls[-1].endswith("/p19")
    for task in context.tasks.created:
        task.cancel()


def test_a_detector_that_can_hang_or_is_too_long_is_refused() -> None:
    authz = authz_module.Authz(Context(), FREE, send=server({})[0])
    for detector, message in ((r"(\w+\s?)*;", "hang"), ("(" + "a" * 600 + ")", "500")):
        with pytest.raises(authz_module.AuthzError, match=message):
            authz.save_config({"detector": detector})
    context = Context()
    context.storage.set("authz.config", {"detector": r"(\w+\s?)*;"})  # saved by an older version
    assert authz_module.Authz(context, FREE, send=server({})[0]).config()["detector"] == ""

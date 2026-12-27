"""Extra scanner checks, against small stand-in servers."""

from __future__ import annotations

import base64
import importlib.util
import sys
from types import SimpleNamespace
from typing import Any

import pytest

from conftest import FREE, ROOT

PLUGIN_ID = "sevesiz.thornhook"


def _backend():
    spec = importlib.util.spec_from_file_location(
        "th_checks_backend", ROOT / "plugin" / "backend" / "__init__.py",
        submodule_search_locations=[str(ROOT / "plugin" / "backend")],
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules["th_checks_backend"] = module
    spec.loader.exec_module(module)
    from th_checks_backend import checks, checks_logic, common_replay

    return checks, checks_logic, common_replay


checks_module, logic, common_replay = _backend()
FRONT = b"<h1>Welcome to the shop</h1> browse our products today"
REFUSED = b"403 forbidden: administrators only"
ADMIN = b"<h1>Admin</h1> users alice bob carol revenue 991234"


def make(handler: Any, *, status: int = 200, method: str = "GET", path: str = "/admin/panel", headers: Any = ()):
    """(checks, scan, requests seen) for a request answered by handler(path, headers)."""
    seen: list[tuple[str, dict[str, str]]] = []
    stored = {
        "method": method, "scheme": "https", "host": "app.test", "port": 443, "path": path, "query": "",
        "http_version": "HTTP/1.1", "status_code": status, "request_headers": [["Host", "app.test"], *headers],
        "request_body_base64": "", "response_body_base64": base64.b64encode(REFUSED).decode(),
    }

    async def send(method: str, url: str, sent: list[list[str]], body: bytes, version: str):
        target = url.split("app.test", 1)[1]
        names = [k.lower() for k, _ in sent]
        assert len(names) == len(set(names)), "a header was sent twice"
        assert "thcb=" in target, "a probe could land in a shared cache"
        seen.append((target.split("?")[0], {k.lower(): v for k, v in sent}))
        answer = handler(target.split("?")[0], seen[-1][1])
        return (*answer, "flow")

    context = SimpleNamespace(flows=SimpleNamespace(get=lambda *_a, **_k: stored))
    checks = checks_module.Checks(context, FREE, send=send)
    return checks, SimpleNamespace(request={"flow_id": "f1"}), seen


# --- CORS ---------------------------------------------------------------------------------

@pytest.mark.asyncio
@pytest.mark.parametrize(("trusts", "expected"), [
    (lambda o: True, ["https://thornhook.example"]),
    (lambda o: o == "null", ["null"]),
    (lambda o: o.startswith("https://app.test"), ["https://app.test.thornhook.example"]),
    (lambda o: o.endswith("app.test"), ["https://thornhookapp.test"]),
    (lambda o: o == "https://app.test", None),
])
async def test_cors(trusts: Any, expected: list[str] | None) -> None:
    def server(_path: str, headers: dict[str, str]):
        ok = trusts(headers["origin"])
        return 200, [["Access-Control-Allow-Origin", headers["origin"]], ["Access-Control-Allow-Credentials", "true"]] if ok else [], b""

    checks, scan, _ = make(server, headers=[["Origin", "https://app.test"]])
    issues = await checks.cors(scan)
    assert (issues[0].evidence["origins"] if issues else None) == expected


def test_cors_needs_credentials_to_matter() -> None:
    assert not logic.cors_trusts("https://x", [["Access-Control-Allow-Origin", "https://x"]])
    assert not logic.cors_trusts("https://x", [["Access-Control-Allow-Origin", "*"], ["Access-Control-Allow-Credentials", "true"]])


# --- host override ---------------------------------------------------------------------------

@pytest.mark.asyncio
@pytest.mark.parametrize(("control", "severity"), [("public, max-age=60", "high"), ("no-store", "medium"), ("private, max-age=60", "medium")])
async def test_host_override(control: str, severity: str) -> None:
    def server(_path: str, headers: dict[str, str]):
        host = headers.get("x-forwarded-host", "app.test")
        return 200, [["Cache-Control", control]], f'<link rel="canonical" href="https://{host}/">'.encode()

    checks, scan, _ = make(server)
    (issue,) = await checks.host_override(scan)
    assert issue.severity == severity and issue.evidence["header"] == "X-Forwarded-Host"


@pytest.mark.asyncio
async def test_host_override_ignored_by_the_server() -> None:
    checks, scan, seen = make(lambda *_: (200, [], FRONT))
    assert await checks.host_override(scan) == []
    assert len(seen) == len(logic.HOST_HEADERS)


# --- 401/403 bypass -----------------------------------------------------------------------------

def _guarded(opens: Any):
    def server(path: str, headers: dict[str, str]):
        if opens(path, headers):
            return 200, [], ADMIN
        if path == "/admin/panel":
            return 403, [], REFUSED
        return (200, [], FRONT) if path == "/" else (404, [], b"not found")
    return server


@pytest.mark.asyncio
@pytest.mark.parametrize(("opens", "evidence"), [
    (lambda p, h: h.get("x-original-url") == "/admin/panel" and p == "/", {"header": "X-Original-URL"}),
    (lambda p, h: h.get("x-forwarded-for") == "127.0.0.1" and p == "/admin/panel", {"header": "X-Forwarded-For"}),
    (lambda p, h: p == "/admin/panel..;/", {"path": "/admin/panel..;/"}),
    (lambda p, h: p == "//admin/panel", {"path": "//admin/panel"}),
])
async def test_bypass_is_found(opens: Any, evidence: dict[str, str]) -> None:
    checks, scan, _ = make(_guarded(opens), status=403)
    (issue,) = await checks.access_bypass(scan)
    assert evidence.items() <= issue.evidence.items()


@pytest.mark.asyncio
async def test_bypass_reports_nothing_without_a_real_opening() -> None:
    # A single page app answers 200 with its shell for any unknown path.
    def spa(path: str, _headers: dict[str, str]):
        return (403, [], REFUSED) if path == "/admin/panel" else (200, [], FRONT)

    checks, scan, seen = make(spa, status=403)
    assert await checks.access_bypass(scan) == []
    assert len(seen) <= 22  # the figure the tab shows
    # The refusal page itself, sent with 200, is not an opening either.
    checks, scan, _ = make(lambda p, h: (403, [], REFUSED) if p == "/admin/panel" and "x-real-ip" not in h else (200, [], REFUSED), status=403)
    assert await checks.access_bypass(scan) == []
    # Nothing to get around.
    checks, scan, seen = make(lambda *_: (200, [], ADMIN), status=200)
    assert await checks.access_bypass(scan) == [] and seen == []


@pytest.mark.asyncio
async def test_resending_checks_leave_unsafe_methods_alone() -> None:
    checks, scan, seen = make(lambda *_: (200, [], ADMIN), status=403, method="DELETE")
    assert [*await checks.cors(scan), *await checks.host_override(scan), *await checks.access_bypass(scan)] == []
    assert seen == []


def test_paths_and_cache_keys() -> None:
    assert logic.with_path("https://a.test/admin?x=1", "/admin/") == "https://a.test/admin/?x=1"
    assert logic.with_path("https://a.test/admin", "//admin") == "https://a.test//admin"
    assert common_replay.with_cache_buster("https://a.test/a?x=1", "k") == "https://a.test/a?x=1&thcb=k"
    assert logic.bypass_paths("/") == []
    assert "/%61dmin" in logic.bypass_paths("/admin")


@pytest.mark.asyncio
async def test_the_path_leaves_exactly_as_written(monkeypatch) -> None:
    from mitmproxy import ctx
    from mitmproxy.addons import clientplayback

    sent = []

    class Handler:
        def __init__(self, flow: Any, _options: Any) -> None:
            self.transports: dict[Any, Any] = {}
            sent.append((flow.request.path, flow.request.host))

        async def replay(self) -> None:
            pass

    monkeypatch.setattr(clientplayback, "ReplayHandler", Handler)
    monkeypatch.setattr(ctx, "options", None, raising=False)
    urls = ["//admin?thcb=1", "/admin..;/?thcb=1", "/admin%09?a=%2e", "/a;b=1/c", "/%2e/x", "?q=1", ""]
    for tail in urls:
        await common_replay.replay_send("GET", f"https://app.test{tail}", [["Host", "app.test"]], b"", "HTTP/1.1", source="replay")
    assert sent == [(p, "app.test") for p in [*urls[:5], "/?q=1", "/"]]


# --- insertion point checks -------------------------------------------------------------------------

def _point(kind: str, name: str, value: str, server: Any, before: str = ""):
    sent: list[str] = []

    async def send(payload: str) -> dict[str, Any]:
        sent.append(payload)
        headers, body = server(payload)
        return {"status_code": 200, "response_headers": headers, "response_body": body}

    return SimpleNamespace(request={"flow_id": "f1", "response_body": before}, send=send,
                           insertion_point=SimpleNamespace(kind=kind, name=name, base_value=value)), sent


@pytest.mark.asyncio
async def test_traversal() -> None:
    checks = checks_module.Checks(SimpleNamespace(), FREE)
    passwd = "root:x:0:0:root:/root:/bin/bash"
    scan, _ = _point("query", "file", "a.txt", lambda p: ([], passwd if p.startswith("....//") else "no such file"))
    (issue,) = await checks.traversal(scan)
    assert issue.parameter == "file" and issue.evidence["file"] == "/etc/passwd"
    # A page that shows the same text anyway (a tutorial) proves nothing.
    scan, _ = _point("query", "page", "help", lambda p: ([], passwd), before=passwd)
    assert await checks.traversal(scan) == []
    scan, sent = _point("query", "q", "shoes", lambda p: ([], passwd))
    assert await checks.traversal(scan) == [] and sent == []


@pytest.mark.asyncio
async def test_header_injection() -> None:
    checks = checks_module.Checks(SimpleNamespace(), FREE)

    def splits_on_lf(payload: str):
        lines = payload.split("\n") if "\r" not in payload else [payload]
        return [["Location", lines[0]], *([lines[1].split(": ", 1)] if len(lines) > 1 else [])], ""

    scan, _ = _point("query", "next", "/home", splits_on_lf)
    (issue,) = await checks.header_injection(scan)
    assert issue.parameter == "next" and "\\n" in issue.evidence["payload"]
    scan, sent = _point("query", "next", "/home", lambda p: ([["Location", p.replace("\r", "").replace("\n", "")]], ""))
    assert await checks.header_injection(scan) == [] and len(sent) == 3
    scan, sent = _point("header", "User-Agent", "x", splits_on_lf)
    assert await checks.header_injection(scan) == [] and sent == []


# --- starting and registration -------------------------------------------------------------------

@pytest.mark.asyncio
async def test_starting_reports_progress_and_guards_unsafe_methods() -> None:
    checks, scan, _ = make(lambda *_: (200, [], FRONT))

    async def start(check_id: str, flow_id: str, **_: Any) -> dict[str, Any]:
        if check_id == "check-traversal":
            raise RuntimeError("request has no insertion points")
        await checks.tracked(check_id, checks.cors)(scan)  # done before start() returns
        return {"total": 1}

    checks.context.scanner = SimpleNamespace(start=start)
    runs = (await checks.begin({"flow_id": "f1", "checks": ["check-cors", "check-traversal"]}))["runs"]
    assert {(r["check"], r["done"], r["error"]) for r in runs} == {
        ("check-cors", 1, None), ("check-traversal", 0, "request has no insertion points")}
    with pytest.raises(checks_module.ChecksError, match="at least one"):
        await checks.begin({"flow_id": "f1", "checks": ["nope"]})
    unsafe, _, _ = make(lambda *_: (200, [], FRONT), method="POST")
    with pytest.raises(checks_module.ChecksError, match="can change data"):
        await unsafe.begin({"flow_id": "f1", "checks": ["check-traversal"]})


def test_checks_register_in_the_real_host(host) -> None:
    host.enable(PLUGIN_ID)
    listed = {c["id"] for c in host.registry.list()["active_scanners"]}
    assert {f"{PLUGIN_ID}.{c[0]}" for c in checks_module.CATALOGUE} <= listed


@pytest.mark.asyncio
async def test_an_ended_login_is_not_reported_as_clean() -> None:
    checks, _, _ = make(lambda *_: (401, [], b"log in"))
    stored = checks.context.flows.get("f1", in_scope_only=False)
    stored.update(status_code=200, request_headers=[["Host", "app.test"], ["Cookie", "s=1"]])
    checks.context.flows = SimpleNamespace(get=lambda *_a, **_k: stored)
    with pytest.raises(checks_module.LoginEnded, match="200 when captured, 401 now"):
        await checks.begin({"flow_id": "f1", "checks": ["check-traversal"]})
    result = await checks.sweep(["f1"], [])
    assert "no longer works" in result["not_scanned"]["f1"] and result["nothing_found"] == 0


@pytest.mark.asyncio
async def test_a_login_that_ends_during_the_scan_is_an_error() -> None:
    checks = checks_module.Checks(SimpleNamespace(log=SimpleNamespace(warning=lambda *_: None)), FREE)
    scan, _ = _point("query", "file", "a.txt", lambda p: ([], "log in"))
    inner = scan.send

    async def refused(payload: str) -> Any:
        return {**await inner(payload), "status_code": 401}

    scan.send = refused
    scan.request["status_code"] = 200
    checks.runs[("check-traversal", "f1")] = entry = {"done": 0, "total": 1, "issues": [], "error": None}
    assert await checks.tracked("check-traversal", checks.traversal)(scan) == []
    assert "refuses these requests, or the login" in entry["error"]


@pytest.mark.asyncio
async def test_a_sweep_answers_with_findings_only() -> None:
    checks, scan, _ = make(lambda *_: (200, [], FRONT))

    async def start(check_id: str, flow_id: str, **_: Any) -> dict[str, Any]:
        if check_id == "check-traversal":
            raise RuntimeError("request has no insertion points")
        checks.runs[(check_id, flow_id)].update(done=1, issues=["CORS"] if check_id == "check-cors" else [])
        return {"total": 1}

    checks.context.scanner = SimpleNamespace(start=start)
    result = await checks.sweep(["f1"], [])
    assert [f["check"] for f in result["found"]] == ["check-cors"]
    assert (result["still_running"], result["nothing_found"], result["errors"], result["not_scanned"]) == (0, 6, [], {})
    with pytest.raises(checks_module.ChecksError, match="checks are"):
        await checks.sweep(["f1"], ["list"])


def test_the_number_of_requests_is_known_before_a_scan() -> None:
    everything = [c[0] for c in checks_module.CATALOGUE]
    item = {"url": "http://app.test/api/orders/7?file=a.txt&n=2", "status": 200, "method": "GET"}
    needed = checks_module.requests_needed(item, everything)
    assert needed["check-header-injection"] == 3 * 5  # three segments, two values
    assert needed["check-traversal"] == len(checks_module.TRAVERSAL_PAYLOADS) and needed["check-bypass"] == 0
    assert 15 < checks_module.requests_needed({**item, "status": 403}, everything)["check-bypass"] <= 30
    assert (needed["check-sql"], needed["check-xss"], needed["check-ssti"]) == (17 * 3, 7 * 3, 8 * 3)  # not /api/orders
    assert checks_module.requests_needed(item, ["check-cors"]) == {"check-cors": 4}


@pytest.mark.asyncio
async def test_a_sweep_that_does_not_fit_sends_nothing() -> None:
    import weakref

    from th_checks_backend import common_pace as pace

    class Gate:
        def left(self) -> int:
            return 5

    gate = Gate()
    checks, _, sent = make(lambda *_: (200, [], FRONT))
    pace._peers().agent_room = weakref.WeakMethod(gate.left)
    try:
        with pytest.raises(pace.RateError, match="and 5 of the budget are left.*check-cors 4"):
            await checks.sweep(["f1"], [])
        assert not sent and not checks.runs
    finally:
        pace._peers().agent_room = None


@pytest.mark.asyncio
async def test_a_sweep_says_what_agents_cannot_scan_and_what_each_request_costs() -> None:
    import weakref

    from lanius_sdk import PluginApiError
    from th_checks_backend import common_pace as pace

    checks, _, sent = make(lambda *_: (200, [], FRONT))
    stored = {"f1": checks.context.flows.get("f1", in_scope_only=False)}
    stored["p1"] = {**stored["f1"], "method": "POST"}

    def get(flow_id: str, **_: Any) -> Any:
        if flow_id not in stored:
            raise PluginApiError("HTTP exchange not found")
        return stored[flow_id]

    async def start(check_id: str, flow_id: str, **_: Any) -> dict[str, Any]:
        checks.runs[(check_id, flow_id)].update(done=1)
        return {"total": 1}

    checks.context.flows = SimpleNamespace(get=get, page=lambda **_: {"items": [], "has_more": False})
    checks.context.scanner = SimpleNamespace(start=start)
    result = await checks.sweep(["f1", "p1", "gone"], ["cors", "header_injection"])
    assert "the person can" in result["not_scanned"]["p1"] and "confirm" not in result["not_scanned"]["p1"]
    assert "no captured request has the id gone" in result["not_scanned"]["gone"]
    assert {r["check"] for r in checks.runs.values()} == {"check-cors", "check-header-injection"}

    class Gate:
        def left(self) -> int:
            return 1

    gate = Gate()
    pace._peers().agent_room = weakref.WeakMethod(gate.left)
    try:
        with pytest.raises(pace.RateError, match=r"By flow_id: f1 \d+\."):
            await checks.sweep(["f1", "p1"], [])
    finally:
        pace._peers().agent_room = None


# --- no answer is not a clean answer ------------------------------------------------------------------

def _run(checks: Any, check_id: str, **changes: Any) -> dict[str, Any]:
    checks.context.log = SimpleNamespace(warning=lambda *_a, **_k: None)
    entry = checks.runs[(check_id, "f1")] = {"done": 0, "total": 1, "issues": [], "error": None, **changes}
    return entry


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [None, 500, 502])
@pytest.mark.parametrize("check", ["cors", "host_override", "access_bypass"])
async def test_a_dead_server_is_not_reported_as_clean(check: str, status: int | None) -> None:
    checks, scan, _ = make(lambda *_: (status, [], b""), status=403 if check == "access_bypass" else 200)
    entry = _run(checks, check)
    assert await checks.tracked(check, getattr(checks, check))(scan) == []
    assert entry["error"] and ("no answer" in entry["error"] or str(status) in entry["error"])


@pytest.mark.asyncio
async def test_a_bypass_is_not_judged_without_its_controls() -> None:
    # The page for a wrong path never came: whatever opens later cannot be told apart from it.
    def server(path: str, headers: dict[str, str]):
        if path == "/admin/panel":
            return 403, [], REFUSED
        return (None, [], b"") if path.startswith("/admin/th") else (200, [], ADMIN)

    checks, scan, _ = make(server, status=403)
    entry = _run(checks, "check-bypass")
    assert await checks.tracked("check-bypass", checks.access_bypass)(scan) == []
    assert "no answer" in entry["error"]


@pytest.mark.asyncio
@pytest.mark.parametrize(("status", "said"), [(None, "no answer"), (502, "502"), (302, "redirected"), (500, None), (404, None)])
async def test_inputs_are_only_clean_when_the_server_answered(status: int | None, said: str | None) -> None:
    checks = checks_module.Checks(SimpleNamespace(), FREE)
    scan, _ = _point("query", "file", "a.txt", lambda p: ([], ""))
    inner = scan.send

    async def send(payload: str) -> Any:
        return {**await inner(payload), "status_code": status}

    scan.send, scan.request["status_code"] = send, 200
    entry = _run(checks, "check-traversal")
    assert await checks.tracked("check-traversal", checks.traversal)(scan) == []
    assert (said in entry["error"]) if said else entry["error"] is None


@pytest.mark.asyncio
async def test_a_stopped_scan_says_so_and_can_start_again() -> None:
    import asyncio

    async def hangs(*_: Any) -> Any:
        await asyncio.sleep(60)

    checks, scan, _ = make(lambda *_: (200, [], FRONT))
    started = []

    async def start(check_id: str, _flow_id: str, **_: Any) -> dict[str, Any]:
        started.append(check_id)
        return {"total": 5}

    checks.context.scanner = SimpleNamespace(start=start)
    checks.context.log = SimpleNamespace(warning=lambda *_a, **_k: None)
    await checks.begin({"flow_id": "f1", "checks": ["check-cors"]})
    task = asyncio.create_task(checks.tracked("check-cors", hangs)(scan))
    await asyncio.sleep(0)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    (run,) = checks.status({})["runs"]
    assert "stopped" in run["error"]
    await checks.begin({"flow_id": "f1", "checks": ["check-cors"]})
    assert started == ["check-cors"] * 2


@pytest.mark.asyncio
async def test_an_error_on_one_input_does_not_end_the_wait_for_the_others() -> None:
    import asyncio

    checks, _, _ = make(lambda *_: (200, [], FRONT))
    entry = _run(checks, "check-traversal", check="check-traversal", url="u", flow_id="f1", total=2, done=1, error="one input failed")

    async def finish() -> None:
        await asyncio.sleep(0.3)
        entry.update(done=2, issues=["Path traversal"])

    task = asyncio.create_task(finish())
    out = await checks.outcome(5, {"f1"})
    await task
    assert out["found"] and out["still_running"] == 0


@pytest.mark.asyncio
async def test_a_busy_server_ends_a_sweep_with_what_was_done() -> None:
    from th_checks_backend.common_pace import Throttled

    checks, _, _ = make(lambda *_: (200, [], FRONT))
    begun = []

    async def begin(event: Any) -> Any:
        begun.append(event["flow_id"])
        if event["flow_id"] == "b":
            raise Throttled("the server answered 429")
        return {}

    checks.begin = begin
    out = await checks.sweep(["a", "b", "c"], [])
    assert begun == ["a", "b"] and "429" in out["not_scanned"]["b"] and "429" in out["not_scanned"]["c"]


@pytest.mark.asyncio
async def test_a_login_form_is_not_a_bypass() -> None:
    form = b'<h1>Sign in</h1><form action="/session"><input name="user"><input type="password" name="p"><button>Go</button></form>'
    inside = b'<h1>Users</h1><a href="/logout">Log out</a><form>New user <input name=login> <input type=password name=p></form>'
    for real, expected in ((None, []), (ADMIN, ["//admin/panel"]), (inside, ["//admin/panel"])):
        def server(path: str, _headers: dict[str, str]):
            if path == "/admin/panel":
                return 403, [], REFUSED
            if real is not None and path == "//admin/panel":
                return 200, [], real
            return (200, [], form) if path.startswith("/admin/panel") or path.startswith("//") else (404, [], b"no such page")

        checks, scan, _ = make(server, status=403)
        assert [i.evidence.get("path") for i in await checks.access_bypass(scan)] == expected


@pytest.mark.asyncio
async def test_a_sweep_answers_within_its_time(monkeypatch) -> None:
    import asyncio
    import time

    monkeypatch.setattr(checks_module, "MCP_WAIT", 0.3)
    monkeypatch.setattr(checks_module, "MCP_GRACE", 0.2)
    checks, _, _ = make(lambda *_: (200, [], FRONT))

    async def begin(_event: Any) -> Any:
        await asyncio.sleep(20)

    checks.begin = begin
    started = time.monotonic()
    out = await checks.sweep(["a", "b", "c"], [])
    assert time.monotonic() - started < 2 and set(out["not_scanned"]) == {"a", "b", "c"}
    assert "time" in out["not_scanned"]["c"]


@pytest.mark.asyncio
async def test_a_check_whose_scan_never_began_can_be_started_again() -> None:
    checks, _, _ = make(lambda *_: (200, [], FRONT))
    started = []

    async def start(check_id: str, *_a: Any, **_k: Any) -> dict[str, Any]:
        started.append(check_id)
        return {"total": 3}

    checks.context.scanner = SimpleNamespace(start=start)
    event = {"flow_id": "f1", "checks": ["check-cors"]}
    await checks.begin(event)
    await checks.begin(event)
    assert len(started) == 1
    checks.runs[("check-cors", "f1")]["queued"] -= 60
    run = checks.status({})["runs"][0]
    assert run["over"] and "before it began" in run["error"]
    await checks.begin(event)
    assert len(started) == 2


@pytest.mark.parametrize("before, answers, complaint", [
    (200, [200] * 6 + [302] * 5, "not fully tested: the last 5 of 11"),
    (200, [200, 302, 302, 200, 401, 302, 401, 401, 302], "not fully tested"),
    (200, [200] * 6 + [302] * 4, None),
    (302, [302] * 9, None),
    (200, [302] * 5 + [200], None),
])
def test_a_login_that_ends_half_way_is_said(before: int, answers: list[int], complaint: str | None) -> None:
    if complaint is None:
        checks_module.usable(before, answers)
    else:
        with pytest.raises(checks_module.ChecksError, match=complaint):
            checks_module.usable(before, answers)

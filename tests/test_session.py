"""Session handling: rules, the jar, setters, expiry and automatic login."""

from __future__ import annotations

import asyncio
import base64
import importlib.util
import json
import logging
import sys
from typing import Any

import pytest
from lanius_sdk import Disposable

from conftest import FREE, ROOT

PLUGIN_ID = "sevesiz.thornhook"


def _backend():
    spec = importlib.util.spec_from_file_location(
        "th_session_backend", ROOT / "plugin" / "backend" / "__init__.py",
        submodule_search_locations=[str(ROOT / "plugin" / "backend")],
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules["th_session_backend"] = module
    spec.loader.exec_module(module)
    from th_session_backend import session, session_rules

    return session, session_rules


session_module, rules = _backend()

RULE = {
    "id": "app", "name": "App", "hosts": ["app.test"], "tools": ["replay", "fuzzer"],
    "extract": [{"name": "csrf", "pattern": r'name="csrf" value="([^"]+)"'},
                {"name": "token", "pattern": r'"access_token":\s*"([^"]+)"'}],
    "set": [{"kind": "header", "name": "X-CSRF-Token", "value": "{{csrf}}"},
            {"kind": "header", "name": "Authorization", "value": "Bearer {{token}}"},
            {"kind": "form", "name": "csrf", "value": "{{csrf}}"},
            {"kind": "json", "name": "csrf", "value": "{{csrf}}"},
            {"kind": "query", "name": "csrf", "value": "{{csrf}}"}],
    "expired": {"status": [401], "pattern": "(?i)session expired"},
    "login": "login-flow",
}


# --- pure rules --------------------------------------------------------------------

def test_rule_validation() -> None:
    rule = rules.validate_rule(RULE)
    assert rule["jar"] and rule["enabled"] and rule["expired"]["login_redirect"]
    for bad in ({**RULE, "id": "Bad Id"}, {**RULE, "hosts": []}, {**RULE, "tools": ["scanner"]},
                {**RULE, "extract": [{"name": "x", "pattern": "("}]},
                {**RULE, "set": [{"kind": "header", "name": "X", "value": "a\r\nInjected: 1"}]},
                {**RULE, "set": [{"kind": "cookie", "name": "x", "value": "y"}]}):
        with pytest.raises(rules.RuleError):
            rules.validate_rule(bad)


def test_learning_cookies_and_values() -> None:
    rule = rules.validate_rule(RULE)
    state: dict[str, Any] = {}
    changed = rules.learn(rule, state, [["Set-Cookie", "sid=abc; Path=/; HttpOnly"], ["Set-Cookie", "theme=dark"]],
                          b'<input name="csrf" value="t0k3n">{"access_token": "eyJx"}')
    assert state["jar"] == {"sid": "abc", "theme": "dark"}
    assert state["values"] == {"csrf": "t0k3n", "token": "eyJx"}
    assert set(changed) == {"cookie sid", "cookie theme", "value csrf", "value token"}
    assert rules.learn(rule, state, [["Set-Cookie", "sid=abc; Path=/"]], b"") == []  # unchanged
    rules.learn(rule, state, [["Set-Cookie", "theme=; Max-Age=0"], ["Set-Cookie", "sid=x; Expires=Thu, 01 Jan 1970 00:00:00 GMT"]], b"")
    assert state["jar"] == {}


def test_applying_to_a_request() -> None:
    rule = rules.validate_rule(RULE)
    state = {"jar": {"sid": "new", "extra": "1"}, "values": {"csrf": "T", "token": "B"}}
    url, headers, body, changed = rules.apply(
        rule, state, "https://app.test/save?csrf=old&x=1",
        [["Cookie", "sid=old; other=keep"], ["Content-Type", "application/x-www-form-urlencoded"], ["X-CSRF-Token", "old"]],
        b"name=a&csrf=old",
    )
    assert url == "https://app.test/save?csrf=T&x=1"
    assert ["Cookie", "sid=new; other=keep; extra=1"] in headers
    assert ["X-CSRF-Token", "T"] in headers and ["Authorization", "Bearer B"] in headers
    assert body == b"name=a&csrf=T"
    _, _, json_body, _ = rules.apply(rule, state, "https://app.test/a", [["Content-Type", "application/json"]], b'{"csrf": "old", "n": 1}')
    assert json.loads(json_body) == {"csrf": "T", "n": 1}
    # Values not learned yet: those setters wait, nothing else changes.
    _, headers, _, changed = rules.apply(rule, {"values": {}}, "https://app.test/a", [["Accept", "*/*"]], b"")
    assert headers == [["Accept", "*/*"]] and changed == []


def test_expiry() -> None:
    rule = rules.validate_rule(RULE)
    assert rules.expired(rule, 401, [], b"")
    assert rules.expired(rule, 200, [], b"<p>Session expired</p>")
    assert rules.expired(rule, 302, [["Location", "/login?next=/a"]], b"")
    assert not rules.expired(rule, 302, [["Location", "/home"]], b"")
    assert not rules.expired(rule, 200, [], b"ok")


# --- the module with mitmproxy test flows --------------------------------------------

class Storage(dict):
    def get(self, key: str, default: Any = None, **_: Any) -> Any:
        return super().get(key, default)

    def set(self, key: str, value: Any, **_: Any) -> None:
        self[key] = value


class Context:
    def __init__(self, flows: dict[str, Any]) -> None:
        self.storage = Storage()
        self.log = logging.getLogger("session-test")
        self.created: list[asyncio.Task[Any]] = []
        context = self

        class Tasks:
            def create(self, coroutine: Any) -> Any:
                # Like the SDK: the caller gets a Disposable, not the task.
                task = asyncio.get_running_loop().create_task(coroutine)
                context.created.append(task)
                return Disposable(task.cancel)

        class Flows:
            def get(self, flow_id: str, *, in_scope_only: bool = True) -> Any:
                return flows[flow_id]

        self.tasks = Tasks()
        self.flows = Flows()


LOGIN = {
    "method": "POST", "scheme": "https", "host": "app.test", "port": 443, "path": "/login", "query": "",
    "http_version": "HTTP/1.1", "status_code": 200,
    "request_headers": [["Content-Type", "application/x-www-form-urlencoded"]],
    "request_body_base64": base64.b64encode(b"user=alice&pass=x").decode(), "response_body_base64": "",
}


def _flow(path: str = "/save", *, tool: str | None = "replay", status: int = 200, body: bytes = b"ok", headers=()):
    from mitmproxy.test import tflow, tutils

    flow = tflow.tflow(req=tutils.treq(host="app.test", port=443, path=path.encode()), resp=True)
    flow.request.scheme = "https"
    flow.request.headers["Cookie"] = "sid=stale"
    if tool:
        flow.is_replay = "request"
        flow.metadata["lanius.source"] = tool
    flow.response.status_code = status
    flow.response.content = body
    for name, value in headers:
        flow.response.headers.add(name, value)
    return flow


@pytest.mark.asyncio
async def test_expired_session_logs_in_once_and_later_requests_use_it() -> None:
    sent: list[tuple[str, str]] = []

    async def send(method: str, url: str, headers: Any, body: bytes, version: str):
        sent.append((method, url))
        return 200, [["Set-Cookie", "sid=fresh; Path=/"]], b'<input name="csrf" value="c1">', "login-replay"

    context = Context({"login-flow": LOGIN})
    session = session_module.Session(context, FREE, send=send)
    session.save({"rules": [RULE]})

    # Two expired answers in a row: one login.
    session.response(_flow(status=401))
    session.response(_flow(status=401))
    await asyncio.gather(*context.created)
    assert sent == [("POST", "https://app.test/login")]
    assert session.state["app"]["jar"]["sid"] == "fresh"

    request = _flow()
    session.request(request)
    assert request.request.headers["Cookie"] == "sid=fresh"
    assert request.request.headers["X-CSRF-Token"] == "c1"
    # The browser's own traffic is not this rule's tool: left alone.
    proxied = _flow(tool=None)
    session.request(proxied)
    assert proxied.request.headers["Cookie"] == "sid=stale"
    # The authorization module's requests carry other users' credentials on purpose.
    other_user = _flow()
    other_user.metadata["thornhook.authz"] = True
    session.request(other_user)
    assert other_user.request.headers["Cookie"] == "sid=stale"

    view = session.view({})
    assert view["state"]["app"]["jar"]["sid"] == "fresh"  # short values are shown as they are
    assert any("logging in again" in e["message"] for e in view["events"])


@pytest.mark.asyncio
async def test_a_later_expiry_logs_in_again_after_the_gap(monkeypatch) -> None:
    clock = [1000.0]
    monkeypatch.setattr(session_module.time, "monotonic", lambda: clock[0])
    logins = []

    async def send(*_args: Any):
        logins.append(clock[0])
        return 200, [["Set-Cookie", f"sid=s{len(logins)}"]], b"", f"login-{len(logins)}"

    context = Context({"login-flow": LOGIN})
    session = session_module.Session(context, FREE, send=send)
    session.save({"rules": [RULE]})
    session.response(_flow(status=401))
    await asyncio.gather(*context.created)
    clock[0] += 2  # inside the gap: no second login
    session.response(_flow(status=401))
    await asyncio.gather(*context.created)
    clock[0] += session_module.LOGIN_GAP
    session.response(_flow(status=401))
    await asyncio.gather(*context.created)
    assert logins == [1000.0, 1000.0 + 2 + session_module.LOGIN_GAP]
    assert session.state["app"]["jar"]["sid"] == "s2"
    assert not session.logging_in


@pytest.mark.asyncio
async def test_login_reports_what_it_changed_even_if_the_hook_learned_first() -> None:
    context = Context({"login-flow": LOGIN})

    async def send(*_args: Any):
        reply = _flow(path="/login", tool="thornhook-session", headers=[("Set-Cookie", "sid=fresh")])
        reply.metadata["thornhook.session"] = True
        session.response(reply)  # the engine runs the hook before the reply comes back
        return 200, [["Set-Cookie", "sid=fresh"]], b"", "login-1"

    session = session_module.Session(context, FREE, send=send)
    session.save({"rules": [RULE]})
    assert (await session.login({"rule": "app"}))["learned"] == ["cookie sid"]
    assert (await session.login({"rule": "app"}))["learned"] == []


@pytest.mark.asyncio
async def test_a_failed_login_does_not_block_the_next_one(monkeypatch) -> None:
    clock = [0.0]
    monkeypatch.setattr(session_module.time, "monotonic", lambda: clock[0])
    attempts = []

    async def send(*_args: Any):
        attempts.append(clock[0])
        raise ConnectionError("refused")

    context = Context({"login-flow": LOGIN})
    session = session_module.Session(context, FREE, send=send)
    session.save({"rules": [RULE]})
    session.response(_flow(status=401))
    await asyncio.gather(*context.created)
    clock[0] += session_module.LOGIN_GAP + 1
    session.response(_flow(status=401))
    await asyncio.gather(*context.created)
    assert len(attempts) == 2
    assert any("login failed" in e["message"] for e in session.view({})["events"])


@pytest.mark.asyncio
async def test_form_body_is_rewritten_with_its_length() -> None:
    context = Context({})
    session = session_module.Session(context, FREE, send=None)
    session.save({"rules": [{**RULE, "login": None}]})
    session.state["app"] = {"jar": {}, "values": {"csrf": "a-much-longer-token"}}
    flow = _flow()
    flow.request.method = "POST"
    flow.request.headers["Content-Type"] = "application/x-www-form-urlencoded"
    flow.request.content = b"csrf=x&n=1"
    session.request(flow)
    assert flow.request.content == b"csrf=a-much-longer-token&n=1"
    assert flow.request.headers["content-length"] == str(len(flow.request.content))


def test_module_registers_in_the_real_host(host) -> None:
    host.enable(PLUGIN_ID)
    listed = host.registry.list()
    assert f"{PLUGIN_ID}.session-use-login" in {a["id"] for a in listed["actions"]}
    assert f"{PLUGIN_ID}.session_login" in {t["id"] for t in listed["mcp_tools"]}


@pytest.mark.parametrize(("entry", "kept", "covered", "not_covered"), [
    ("app.test:8080", "app.test:8080", [("app.test", 8080), ("api.app.test", 8080)], [("app.test", 80), ("app.test", None)]),
    ("http://App.test:8080/login", "app.test:8080", [("app.test", 8080)], [("app.test", 81)]),
    ("*.app.test", "app.test", [("a.app.test", 1), ("app.test", 80)], [("xapp.test", 80)]),
    ("app_dev.test", "app_dev.test", [("app_dev.test", 5)], []),
    ("[::1]:8080", "[::1]:8080", [("::1", 8080)], [("::1", 80)]),
    ("::1", "::1", [("::1", 8080)], [("::2", 80)]),
])
def test_a_rule_may_name_a_port(entry: str, kept: str, covered: list, not_covered: list) -> None:
    rule = rules.validate_rule({"id": "a", "hosts": [entry], "tools": ["replay"]})
    assert rule["hosts"] == [kept]
    assert all(rules.covers(rule, h, "replay", p) for h, p in covered)
    assert not any(rules.covers(rule, h, "replay", p) for h, p in not_covered)


@pytest.mark.parametrize("entry", ["app test", "a@b", "app.test:http", "http://"])
def test_what_is_not_a_host_is_refused(entry: str) -> None:
    with pytest.raises(rules.RuleError, match="not a host"):
        rules.validate_rule({"id": "a", "hosts": [entry], "tools": ["replay"]})


def test_new_hosts_do_not_get_the_old_hosts_session() -> None:
    session = session_module.Session(Context({}), FREE)
    session.save({"rules": [RULE]})
    session.state["app"] = {"jar": {"sid": "secret"}, "values": {"csrf": "c", "token": "t"}}
    session.save({"rules": [{**RULE, "name": "Renamed"}]})
    assert session.state["app"]["jar"] == {"sid": "secret"}
    session.save({"rules": [{**RULE, "extract": RULE["extract"][:1]}]})
    assert session.state["app"]["values"] == {"csrf": "c"}
    session.save({"rules": [{**RULE, "hosts": ["other.test"]}]})
    assert "app" not in session.state


@pytest.mark.asyncio
async def test_a_login_that_ends_after_the_hosts_changed_teaches_nothing() -> None:
    async def send(*_args: Any) -> Any:
        session.save({"rules": [{**RULE, "hosts": ["other.test"]}]})
        return 200, [["Set-Cookie", "sid=secret"]], b"", "r"

    session = session_module.Session(Context({"login-flow": LOGIN}), FREE, send=send)
    session.save({"rules": [RULE]})
    with pytest.raises(session_module.SessionError, match="changed"):
        await session.login({"rule": "app"})
    assert "app" not in session.state


def test_a_setter_does_not_send_the_request_to_its_host_header() -> None:
    session = session_module.Session(Context({}), FREE)
    session.save({"rules": [RULE]})
    session.state["app"] = {"values": {"csrf": "new", "token": "t"}}
    flow = _flow(path="/save?csrf=old")
    flow.request.headers["Host"] = "other.test"
    session.request(flow)
    assert (flow.request.host, flow.request.path, flow.request.headers["Host"]) == ("app.test", "/save?csrf=new", "other.test")


def test_patterns_that_can_hang_are_refused_and_switched_off_when_stored() -> None:
    bad = {**RULE, "expired": {"status": [401], "pattern": r"(\w+\s?)*;"}}
    with pytest.raises(rules.RuleError, match="hang"):
        rules.validate_rule(bad)
    context = Context({})
    context.storage.set("session.rules", [{**rules.validate_rule(RULE), "expired": {**bad["expired"], "login_redirect": True}},
                                          {**rules.validate_rule(RULE), "id": "good"}, {"id": "half"}])
    session = session_module.Session(context, FREE)
    assert [(r["id"], r["enabled"]) for r in session.rules()] == [("app", False), ("good", True), ("half", False)]
    session.response(_flow(body=b"a" * 40 + b"!"))  # would hang
    session.request(_flow())
    assert any("switched off" in e["message"] for e in session.view({})["events"])


@pytest.mark.parametrize("pattern", [r"(?:(?:b?)*a)*c", r"(?:(?>[^a]?)*a)*?c"])
def test_a_repeat_that_can_end_with_an_empty_round_is_refused(pattern: str) -> None:
    with pytest.raises(rules.RuleError, match="hang"):
        rules.validate_rule({**RULE, "extract": [{"name": "x", "pattern": pattern}]})


# --- automatic logins that do not help ----------------------------------------------------------------------

async def _hours(monkeypatch: Any, reply: Any, answer: Any, seconds: int = 3600) -> tuple[Any, list[float]]:
    """A rule whose tool sends a request every 5 s; answer(path, logins) -> status."""
    clock, logins = [0.0], []
    monkeypatch.setattr(session_module.time, "monotonic", lambda: clock[0])

    async def send(*_args: Any):
        logins.append(clock[0])
        return reply(len(logins))

    context = Context({"login-flow": LOGIN})
    session = session_module.Session(context, FREE, send=send)
    session.save({"rules": [RULE]})
    while clock[0] < seconds:
        for path in ("/account", "/public"):
            session.response(_flow(path=path, status=answer(path, logins, clock[0])))
        await asyncio.gather(*context.created)
        context.created.clear()
        clock[0] += 5
    return session, logins


@pytest.mark.asyncio
async def test_a_refused_login_is_not_repeated_all_day(monkeypatch) -> None:
    session, logins = await _hours(monkeypatch, lambda n: (401, [], b"wrong password", "l"), lambda path, *_: 401 if path == "/account" else 200)
    assert len(logins) == session_module.MAX_REFUSED_LOGINS
    assert any("stopped" in e["message"] for e in session.view({})["events"])
    for again in (lambda: session.save({"rules": [RULE]}), lambda: session.forget({"rule": "app"})):
        before = len(logins)
        again()
        session.response(_flow(path="/account", status=401))
        await asyncio.gather(*session.context.created)
        session.context.created.clear()
        assert len(logins) == before + 1


@pytest.mark.asyncio
async def test_a_login_that_looks_fine_but_does_not_help_slows_down(monkeypatch) -> None:
    # A refused login often answers 200 with the form and a new anonymous cookie.
    _, logins = await _hours(monkeypatch, lambda n: (200, [["Set-Cookie", f"sid=anon{n}"]], b"form", "l"),
                             lambda path, *_: 401 if path == "/account" else 200)
    assert 3 <= len(logins) <= 12


@pytest.mark.asyncio
async def test_a_login_that_works_is_repeated_whenever_the_session_ends(monkeypatch) -> None:
    # A session of 60 s.
    def answer(path: str, logins: list[float], now: float) -> int:
        return 401 if path == "/account" and (not logins or now - logins[-1] >= 60) else 200

    _, logins = await _hours(monkeypatch, lambda n: (200, [["Set-Cookie", f"sid=s{n}"]], b"", "l"), answer)
    assert 55 <= len(logins) <= 61


@pytest.mark.asyncio
async def test_a_working_login_that_answers_like_an_expired_one_is_not_stopped(monkeypatch) -> None:
    def answer(path: str, logins: list[float], now: float) -> int:
        return 401 if path == "/account" and (not logins or now - logins[-1] >= 60) else 200

    _, logins = await _hours(monkeypatch, lambda n: (302, [["Set-Cookie", f"sid=s{n}"], ["Location", "/login/done"]], b"", "l"), answer)
    assert len(logins) >= 55


@pytest.mark.parametrize("attribute", [
    "Expires=Thu, 01 Jan 1970 00:00:00 -0000", "Expires=Mon, 01 Jan 0001 00:00:00 -0000", "Expires=Fri, 31 Dec 99999 23:59:59 GMT",
    "Expires=Fri, 31 Dec 9999 23:59:59 -2359", "Max-Age=²", "Max-Age=" + "9" * 5000, "Expires=", "Max-Age=-"])
def test_odd_cookie_dates_are_harmless(attribute: str) -> None:
    rule = rules.validate_rule(RULE)
    state: dict[str, Any] = {}
    rules.learn(rule, state, [["Set-Cookie", f"sid=a; {attribute}"], ["Set-Cookie", "other=b"]], b"")
    assert state["jar"]["other"] == "b"
    assert ("sid" in state["jar"]) is not ("1970" in attribute or "0001" in attribute)


@pytest.mark.parametrize("depth", [900, 990, 3000, 100_000])
def test_deeply_nested_json_is_harmless(depth: int) -> None:
    from th_session_backend import graphql_schema as schema, scripts_analysis as sa, sequencer_extract as extract

    text = "[" * depth + "]" * depth
    assert sa.source_map(text) is None and sa.source_map('{"version": 3, "x": ' + text + "}") is None
    assert extract.candidates({"response_body": text}) == []
    assert schema.is_graphql("POST", "/x", "", ('{"extensions": ' + text + "}").encode()) is False
    rule = rules.validate_rule({"id": "a", "name": "A", "hosts": ["a.test"], "tools": ["replay"], "set": [{"kind": "json", "name": "csrf", "value": "v"}]})
    rules.apply(rule, {}, "https://a.test/", [["Content-Type", "application/json"]], ('{"csrf": 1, "x": ' + text + "}").encode())


# --- only the value changes ------------------------------------------------------------------------------

def _set(kind: str, value: str = "n&w ü", name: str = "csrf") -> dict[str, Any]:
    return rules.validate_rule({"id": "a", "name": "A", "hosts": ["a.test"], "tools": ["replay"], "set": [{"kind": kind, "name": name, "value": value}]})


@pytest.mark.parametrize(("before", "after"), [
    ("a=%2e%2E&b=x y'(~)*&csrf=old&c&d=&&e=%ff", "a=%2e%2E&b=x y'(~)*&csrf=n%26w+%C3%BC&c&d=&&e=%ff"),
    ("%63srf=old&csrf=2&CSRF=3", "%63srf=n%26w+%C3%BC&csrf=n%26w+%C3%BC&CSRF=3"),
    ("csrf", "csrf=n%26w+%C3%BC"),
    ("a=csrf", "a=csrf"),
])
def test_the_rest_of_a_query_or_form_stays_as_written(before: str, after: str) -> None:
    url, _, _, changed = rules.apply(_set("query"), {}, f"https://a.test//x/%2e/?{before}#f?csrf=1", [], b"")
    assert url == f"https://a.test//x/%2e/?{after}#f?csrf=1" and bool(changed) == (before != after)
    form = [["Content-Type", "application/x-www-form-urlencoded"]]
    _, _, body, _ = rules.apply(_set("form"), {}, "https://a.test/", form, before.encode() + b"&raw=\xff\xfe")
    assert body == after.encode() + b"&raw=\xff\xfe"


@pytest.mark.parametrize(("before", "after"), [
    ('{ "n": 1.0,\n  "big": 1e2, "csrf" : "o\\"ld" , "u": "\\u00fc/\\/", "in": {"csrf": "stays"} }\n',
     '{ "n": 1.0,\n  "big": 1e2, "csrf" : "n&w \\u00fc" , "u": "\\u00fc/\\/", "in": {"csrf": "stays"} }\n'),
    ('{"csrf":{"a":[1]},"\\u0063srf":null}', '{"csrf":"n&w \\u00fc","\\u0063srf":"n&w \\u00fc"}'),
    ('{"other": "csrf"}', '{"other": "csrf"}'),
    ('[{"csrf": 1}]', '[{"csrf": 1}]'),
    ('{"csrf": 1', '{"csrf": 1'),
    ('{}', '{}'),
])
def test_the_rest_of_a_json_body_stays_as_written(before: str, after: str) -> None:
    for encoding in ("utf-8", "utf-8-sig", "utf-16-le"):
        _, _, body, changed = rules.apply(_set("json"), {}, "https://a.test/", [["Content-Type", "application/json"]], before.encode(encoding))
        assert body == after.encode(encoding) and bool(changed) == (before != after)


@pytest.mark.asyncio
async def test_a_login_without_an_answer_is_given_up_in_time(monkeypatch) -> None:
    monkeypatch.setattr(session_module, "LOGIN_WAIT", 0.1)

    async def send(*_args: Any):
        await asyncio.sleep(20)

    session = session_module.Session(Context({"login-flow": LOGIN}), FREE, send=send)
    session.save({"rules": [RULE]})
    with pytest.raises(session_module.SessionError, match="login failed: no answer in time"):
        await asyncio.wait_for(session.login({"rule": "app"}), 2)
    assert "no answer in time" in session.view({})["events"][0]["message"]


def test_an_extracted_value_cannot_start_another_header() -> None:
    raw = {"id": "a", "name": "A", "hosts": ["a.test"], "tools": ["replay"], "extract": [{"name": "t", "pattern": r"<b>([^<]*)</b>"}],
           "set": [{"kind": "header", "name": "X-T", "value": "v {{t}}"}, {"kind": "form", "name": "t", "value": "{{t}}"}]}
    rule, form = rules.validate_rule(raw), ["Content-Type", "application/x-www-form-urlencoded"]
    for page, header, body in ((b"<b>\r\n  tok \n</b>", "v tok", b"t=%0D%0A++tok+%0A"), (b"<b>a\r\nEvil: 1</b>", None, b"t=a%0D%0AEvil%3A+1"), (b"<b>a\0b</b>", None, b"t=a%00b")):
        state: dict[str, Any] = {}
        rules.learn(rule, state, [], page)
        _, headers, sent, _ = rules.apply(rule, state, "https://a.test/", [form], b"t=1")
        assert dict(map(tuple, headers)).get("X-T") == header and sent == body

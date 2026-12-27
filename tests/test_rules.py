"""User-written rules: the format, matching, false positive guards, trying one."""

from __future__ import annotations

import base64
import gzip
import importlib.util
import sys
from types import SimpleNamespace
from typing import Any

import pytest

from conftest import FREE, ROOT

PLUGIN_ID = "sevesiz.thornhook"
EXAMPLES = (ROOT / "plugin" / "resources" / "example_rules.yaml").read_text(encoding="utf-8")


def _backend():
    spec = importlib.util.spec_from_file_location(
        "th_rules_backend", ROOT / "plugin" / "backend" / "__init__.py",
        submodule_search_locations=[str(ROOT / "plugin" / "backend")],
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules["th_rules_backend"] = module
    spec.loader.exec_module(module)
    from th_rules_backend import rules, rules_logic

    return rules, rules_logic


rules_module, logic = _backend()


def rule(**changes: Any) -> dict[str, Any]:
    return logic.validate({"id": "r", "type": "passive", "severity": "low", "match": {"body": "x"}, **changes})


# --- the format ------------------------------------------------------------------------------

def test_examples_are_valid_and_cover_every_type() -> None:
    parsed = logic.parse(EXAMPLES)
    assert {r["type"] for r in parsed} == set(logic.TYPES)
    assert logic.parse('{"id": "j", "type": "passive", "severity": "low", "match": {"status": 500}}')[0]["match"] == [{"status": [500]}]
    assert logic.parse("") == [] and logic.parse("# only a comment\n---\n") == []


@pytest.mark.parametrize(("changes", "message"), [
    ({"id": "Bad Id"}, "id:"), ({"severity": "huge"}, "severity"), ({"type": "active"}, "type"),
    ({"macth": {}}, "unknown key"), ({"match": {}}, "at least one"), ({"match": []}, "empty"), ({"match": {"boddy": "x"}}, "unknown match"),
    ({"match": {"body": "("}}, "invalid regular"), ({"match": {"body": []}}, "empty"), ({"match": {"status": "200"}}, "status"),
    ({"match": {"body": "(a+)+$"}}, "can hang"), ({"match": {"body": r"(?:\w*,)*x"}}, "can hang"),
    ({"match": {"body": "{{value}}"}}, "unknown variable"), ({"enabled": "no"}, "true or false"),
    ({"send": [{"path": "/x"}]}, "unknown key"),
    ({"type": "request"}, "send must be"), ({"type": "request", "send": [{"path": "https://other.test/"}]}, "must start with"),
    ({"type": "request", "send": [{"method": "DELETE"}]}, "method"), ({"type": "request", "send": [{"path": "/a b"}]}, "spaces"),
    ({"type": "request", "send": [{"headers": {"X": "a\r\nY: b"}}]}, "single line"),
    ({"type": "request", "send": [{"headers": {"Content-Length": 5}}]}, "cannot be set"),
    ({"type": "input"}, "payloads"), ({"type": "input", "payloads": ["x"], "in": ["header"]}, "in must be"),
    ({"type": "input", "payloads": ["{{nope}}"]}, "unknown variable"),
])
def test_mistakes_are_explained(changes: dict[str, Any], message: str) -> None:
    with pytest.raises(logic.RuleError, match=message):
        rule(**changes)


def test_errors_name_the_rule() -> None:
    good = "id: a\ntype: passive\nseverity: low\nmatch: {status: 500}\n"
    with pytest.raises(logic.RuleError, match=r"rule 2 \(b\): severity"):
        logic.parse(good + "---\nid: b\ntype: passive\nmatch: {status: 500}\n")
    with pytest.raises(logic.RuleError, match="rule 1 line 2"):
        logic.parse("id: a\n  type: [\n")
    with pytest.raises(logic.RuleError, match="two rules"):
        logic.parse(good + "---\n" + good)


def test_ordinary_regexes_are_allowed() -> None:
    for pattern in (r"a+b+", r"(?i)error: \w+", r"(?:\w{1,50},)*x", r"[^<]*<b>.*?</b>", r"^ref: refs/"):
        rule(match={"body": pattern})


def test_match_conditions() -> None:
    values = logic.location("a.test", "/x/y")
    headers = [["Content-Type", "text/html"], ["Set-Cookie", "a=1"], ["Set-Cookie", "sid=2"]]

    def hit(match: Any, status: int = 200, body: str = "hello world") -> bool:
        return logic.matches(rule(match=match), status, headers, body, values) is not None

    assert hit({"status": [200, 201]}) and not hit({"status": 404})
    assert hit({"body": ["hello", "world"]}) and not hit({"body": ["hello", "nope"]})
    assert hit({"status": 200, "not_body": "nope"}) and not hit({"status": 200, "not_body": ["nope", "world"]})
    assert hit({"header": {"set-cookie": "^sid="}}) and not hit({"header": {"X-None": "."}})
    assert hit({"missing_header": "X-Frame-Options"}) and not hit({"missing_header": ["X-None", "content-type"]})
    assert hit({"content_type": "HTML"}) and not hit({"content_type": "json"})
    assert hit([{"status": 500}, {"body": "world"}])


# --- running, against stand-in servers -------------------------------------------------------------

class Storage(dict):
    def get(self, key: str, default: Any = None, *, scope: str = "project") -> Any:
        return super().get((scope, key), default)

    def set(self, key: str, value: Any, *, scope: str = "project") -> None:
        self[(scope, key)] = value


def make(text: str, handler: Any = None, *, method: str = "GET", original: bytes = b"front page", status: int = 200, headers: Any = ()):
    sent: list[tuple[str, str, dict[str, str]]] = []
    stored = {"method": method, "scheme": "https", "host": "a.test", "port": 443, "path": "/app/page", "query": "q=1",
              "status_code": status, "request_headers": [["Host", "a.test"], ["Cookie", "s=1"]], "request_body_base64": "",
              "response_headers": list(headers), "response_body_base64": base64.b64encode(original).decode()}

    async def send(method: str, url: str, sent_headers: Any, body: bytes, version: str) -> Any:
        assert "thcb=" in url and url.startswith("https://a.test/")
        path = url.split("a.test", 1)[1].replace("?thcb", "&thcb").split("&thcb")[0]
        sent.append((method, path, dict(sent_headers)))
        return (*handler(path, dict(sent_headers)), "f")

    context = SimpleNamespace(storage=Storage(), flows=SimpleNamespace(get=lambda *_a, **_k: stored),
                              log=SimpleNamespace(warning=lambda *_a, **_k: None),
                              resources=SimpleNamespace(read_text=lambda _name: EXAMPLES))
    rules = rules_module.Rules(context, FREE, send=send)
    rules.save({"text": text})
    return rules, sent


GIT = """
id: git
type: request
severity: high
send: [{path: /.git/HEAD}, {path: '{{dir}}/.git/HEAD'}]
match: {status: 200, body: '^ref: refs/'}
"""
SCAN = SimpleNamespace(request={"flow_id": "f"})


@pytest.mark.asyncio
async def test_request_rule() -> None:
    rules, sent = make(GIT, lambda path, _h: (200, [], b"ref: refs/heads/main") if path == "/app/.git/HEAD" else (404, [], b""))
    (issue,) = await rules.request_check(SCAN)
    assert issue.evidence["sent"] == "GET /app/.git/HEAD" and issue.severity == "high"
    assert [s[1] for s in sent][:2] == ["/.git/HEAD", "/app/.git/HEAD"] and sent[0][2]["Cookie"] == "s=1"


@pytest.mark.asyncio
async def test_a_site_that_answers_everything_alike_trips_nothing() -> None:
    rules, _ = make(GIT.replace("'^ref: refs/'", "page"), lambda *_: (200, [], b"some page"), original=b"x")
    assert await rules.request_check(SCAN) == []
    # Nor does an answer the original already looks like.
    text = "id: h\ntype: request\nseverity: low\nsend: [{headers: {X-Debug: 1}}]\nmatch: {body: debug}\n"
    rules, _ = make(text, lambda _p, h: (200, [], b"debug on" if h.get("X-Debug") else b""), original=b"debug on")
    assert await rules.request_check(SCAN) == []
    rules, _ = make(text, lambda _p, h: (200, [], b"debug on" if h.get("X-Debug") else b""))
    assert len(await rules.request_check(SCAN)) == 1


@pytest.mark.asyncio
async def test_requests_that_change_data_are_not_repeated() -> None:
    text = "id: h\ntype: request\nseverity: low\nsend: [{headers: {X: 1}}]\nmatch: {status: 200}\n"
    rules, sent = make(text, lambda *_: (200, [], b""), method="POST")
    assert await rules.request_check(SCAN) == [] and sent == []


def _point(kind: str, answer: Any, body: str = "") -> Any:
    async def send(payload: str) -> dict[str, Any]:
        return {"status_code": 200, "response_headers": [["Content-Type", "text/html"]], "response_body": answer(payload)}
    return SimpleNamespace(request={"flow_id": "f", "url": "https://a.test/app", "status_code": 200, "response_body": body}, send=send,
                           insertion_point=SimpleNamespace(kind=kind, name="q", base_value="shoes"))


@pytest.mark.asyncio
async def test_input_rule_with_a_random_marker() -> None:
    rules, _ = make(EXAMPLES)
    (issue,) = await rules.input_check(_point("query", lambda p: f"<p>results for {p}</p>"))
    assert issue.parameter == "q" and "shoesth" in issue.evidence["sent"]
    assert await rules.input_check(_point("query", lambda p: p.replace("<", "&lt;"))) == []
    assert await rules.input_check(_point("json", lambda p: p)) == []  # not in this rule's inputs


def test_passive_rules_and_the_off_switch() -> None:
    rules, _ = make(EXAMPLES)
    snapshot = {"url": "https://a.test/x", "host": "a.test", "path": "/x", "status_code": 500, "response_headers": [],
                "response_body": "Traceback (most recent call last):\n  File"}
    assert [i.evidence["rule"] for i in rules.passive(snapshot)] == ["debug-trace"]
    rules.save({"text": EXAMPLES.replace("id: debug-trace", "id: debug-trace\nenabled: false")})
    assert rules.passive(snapshot) == []


# --- saving, adding and trying ------------------------------------------------------------------------

def test_a_bad_text_is_refused_and_the_old_one_kept() -> None:
    rules, _ = make(EXAMPLES)
    with pytest.raises(rules_module.RulesError, match="rule 1"):
        rules.save({"text": "id: x\n"})
    assert rules.text() == EXAMPLES and len(rules.rules()) == 4


def test_adding_replaces_by_id_and_keeps_the_rest_as_written() -> None:
    rules, _ = make(EXAMPLES)
    changed = "id: exposed-git\ntype: passive\nseverity: info\nmatch: {status: 418}  # mine now"
    view = rules.add(changed)
    assert len(view["rules"]) == 4 and "# mine now" in view["text"] and "/.git/HEAD" not in view["text"]
    assert "# Reads captured responses only. Sends nothing." in view["text"]
    with pytest.raises(rules_module.RulesError, match="no rule"):
        rules.add("")


@pytest.mark.asyncio
async def test_trying_one_rule() -> None:
    text = GIT + "---\nid: other\ntype: request\nseverity: low\nenabled: false\nsend: [{path: /other}]\nmatch: {body: other}\n"
    rules, sent = make(text, lambda path, _h: (200, [], b"other") if path == "/other" else (404, [], b""))

    async def start(check: str, flow_id: str, **_: Any) -> dict[str, Any]:
        await rules.request_check(SCAN)  # over before start() returns
        return {"total": 1}

    rules.context.scanner = SimpleNamespace(start=start)
    result = (await rules.attempt({"rule": "other", "flow_id": "f"}))["tries"]["other"]
    assert result["matched"] == ["other"] and (result["done"], result["error"]) == (1, None)
    assert "/.git/HEAD" not in [s[1] for s in sent] and rules.only == {}
    # An ordinary scan afterwards runs the enabled rules again, not the tried one.
    sent.clear()
    await rules.request_check(SCAN)
    assert [s[1] for s in sent] == ["/.git/HEAD", "/app/.git/HEAD"]

    async def broken(*_a: Any, **_k: Any) -> Any:
        raise RuntimeError("out of scope")

    rules.context.scanner = SimpleNamespace(start=broken)
    assert (await rules.attempt({"rule": "git", "flow_id": "f"}))["tries"]["git"]["error"] == "out of scope"
    assert rules.only == {}


@pytest.mark.asyncio
async def test_trying_a_passive_rule_reads_the_compressed_body() -> None:
    rules, _ = make(EXAMPLES, original=gzip.compress(b"Traceback (most recent call last)"), headers=[["Content-Encoding", "gzip"]])
    assert (await rules.attempt({"rule": "debug-trace", "flow_id": "f"}))["tries"]["debug-trace"]["matched"]
    unsafe, _ = make(EXAMPLES, method="POST")
    with pytest.raises(rules_module.RulesError, match="can change data"):
        await unsafe.attempt({"rule": "html-in-input", "flow_id": "f"})


@pytest.mark.asyncio
async def test_rules_in_the_real_host(host) -> None:
    host.enable(PLUGIN_ID)

    async def invoke(action: str, **payload: Any) -> Any:
        return await host.registry.invoke_action(f"{PLUGIN_ID}.{action}", {"location": "plugin", **payload})

    text = (await invoke("rules-examples"))["text"]
    assert len((await invoke("rules-save", text=text))["rules"]) == 4
    assert (await invoke("rules-view"))["text"] == text
    assert f"{PLUGIN_ID}.rules-request" in {c["id"] for c in host.registry.list()["active_scanners"]}


@pytest.mark.asyncio
async def test_agents_are_not_told_to_confirm_what_they_cannot() -> None:
    from th_rules_backend import common_pace as pace

    unsafe, _ = make(EXAMPLES, method="POST")
    rule = next(r["id"] for r in unsafe.rules() if r["type"] == "input")
    token = pace.BY_AGENT.set(True)
    try:
        with pytest.raises(rules_module.RulesError, match="agents do not try input rules on it; the person can"):
            await unsafe.attempt({"rule": rule, "flow_id": "f"})
    finally:
        pace.BY_AGENT.reset(token)


@pytest.mark.asyncio
async def test_an_empty_folder_does_not_change_the_host() -> None:
    text = "id: b\ntype: request\nseverity: low\nsend: [{path: '{{dir}}.bak'}]\nmatch: {status: 200}\n"
    rules, sent = make(text, lambda *_: (404, [], b""))
    rules.context.flows.get("f")["path"] = "/page"
    await rules.request_check(SCAN)
    assert [s[1] for s in sent] == ["/.bak"]


@pytest.mark.parametrize("pattern", [
    r"(?:\w{1,50})+$", r"(?:a|aa)+$", r"(?>(?:a+)+$)", r"(\w+\s?)*;", r"(?:a|b|ab)*c", r"(?:a?b?)*c", r"(?:\s*\w+\s*)*;",
    r"(?i:xa|Xa)+y", r"(?=(?:a|aa)*b)", r"(?:[a-c]x|[b-d]x)*e", r"(?:\d{1,3}\.?){20}x",
])
def test_regexes_that_can_hang_are_refused(pattern: str) -> None:
    with pytest.raises(logic.RuleError, match="can hang"):
        rule(match={"body": pattern})


def test_regexes_that_only_look_dangerous_are_allowed() -> None:
    for pattern in (r"(?:.*\n)?x", r"(?:\d{1,3}\.){3}\d{1,3}", r"(?:[^\"\\]|\\.)*\"", r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}",
                    r"(?:foo|bar|baz)+", r"\w+@\w+\.\w{2,10}", r"(?:,\d{3})*\.", r"(?:<li>[^<]{1,80}</li>\s?)+", r"[A-Za-z0-9+/]{40}"):
        rule(match={"body": pattern})


def test_one_stored_rule_that_is_now_refused_does_not_take_the_others_along() -> None:
    good = "id: a\ntype: passive\nseverity: low\nmatch: {status: 500}\n"
    rules, _ = make(good)
    rules.context.storage.set(rules_module.TEXT_KEY, good + "---\n" + good.replace("id: a", "id: b").replace("{status: 500}", "{body: '(?:a|aa)+$'}"), scope="user")
    fresh = rules_module.Rules(rules.context, FREE)
    view = fresh.view({})
    assert [r["id"] for r in view["rules"]] == ["a"] and "hang" in view["refused"][0] and "(b)" in view["refused"][0]
    assert "id: b" in view["text"]


# --- failures ----------------------------------------------------------------------------------------------

SECOND = "---\nid: other\ntype: request\nseverity: low\nsend: [{path: /other}]\nmatch: {body: other}\n"


@pytest.mark.asyncio
@pytest.mark.parametrize("error", [TimeoutError(), rules_module.RulesError("no"), RuntimeError("odd")])
async def test_a_later_failure_does_not_take_findings_along(error: Exception) -> None:
    def server(path: str, _headers: Any) -> Any:
        if path == "/other":
            raise error
        return (200, [], b"ref: refs/heads/main") if path == "/.git/HEAD" else (404, [], b"")

    rules, _ = make(GIT + SECOND, server)
    assert [i.evidence["rule"] for i in await rules.request_check(SCAN)] == ["git"]


@pytest.mark.asyncio
async def test_a_later_failure_on_an_input_keeps_findings_too() -> None:
    text = "".join(f"---\nid: {i}\ntype: input\nseverity: low\npayloads: ['{i}']\nmatch: {{body: '^{i}$'}}\n" for i in ("one", "two"))
    rules, _ = make(text)
    point = _point("query", lambda p: p)
    inner = point.send

    async def send(payload: str) -> Any:
        if payload == "two":
            raise TimeoutError
        return await inner(payload)

    point.send = send
    assert [i.evidence["rule"] for i in await rules.input_check(point)] == ["one"]


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [None, 502])
async def test_trying_a_rule_on_a_dead_server_is_an_error(status: int | None) -> None:
    rules, _ = make(GIT, lambda *_: (status, [], b""))

    async def start(*_a: Any, **_k: Any) -> dict[str, Any]:
        await rules.request_check(SCAN)
        return {"total": 1}

    rules.context.scanner = SimpleNamespace(start=start)
    error = (await rules.attempt({"rule": "git", "flow_id": "f"}))["tries"]["git"]["error"]
    assert error and ("no answer" in error or "502" in error)


@pytest.mark.asyncio
async def test_a_match_without_its_control_is_not_reported() -> None:
    rules, _ = make(GIT.replace("'^ref: refs/'", "ref"), lambda path, _h: (None, [], b"") if "/th" in path else (200, [], b"ref"))
    assert await rules.request_check(SCAN) == []


@pytest.mark.asyncio
async def test_a_stopped_rule_does_not_block_the_next_one() -> None:
    import asyncio

    async def start(*_a: Any, **_k: Any) -> dict[str, Any]:
        return {"total": 5}

    hang = asyncio.Event()
    rules, _ = make(GIT + SECOND, lambda *_: (404, [], b""))
    rules.context.scanner = SimpleNamespace(start=start)

    async def send(*_: Any) -> Any:
        await hang.wait()

    rules.send = send
    rules.context.flows.get("f")["request_headers"] = []  # no login to try first
    await rules.attempt({"rule": "git", "flow_id": "f"})
    task = asyncio.create_task(rules.request_check(SCAN))
    await asyncio.sleep(0)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert "stopped" in rules.progress({"flow_id": "f"})["tries"]["git"]["error"]
    await rules.attempt({"rule": "other", "flow_id": "f"})


@pytest.mark.asyncio
async def test_a_trial_whose_scan_never_began_does_not_block_the_next() -> None:
    rules, _ = make(GIT, lambda *_: (404, [], b""))

    async def start(*_a: Any, **_k: Any) -> dict[str, Any]:
        return {"total": 1}

    rules.context.scanner = SimpleNamespace(start=start)
    await rules.attempt({"rule": "git", "flow_id": "f"})
    with pytest.raises(rules_module.RulesError, match="still running"):
        await rules.attempt({"rule": "git", "flow_id": "f"})
    rules.tries[("git", "f")]["queued"] -= 60
    assert "before it began" in rules.progress({"flow_id": "f"})["tries"]["git"]["error"]
    assert (await rules.attempt({"rule": "git", "flow_id": "f"}))["tries"]["git"]["error"] is None

"""Script review: analysis functions, the passive check and actions in the real host."""

from __future__ import annotations

import gzip
import importlib
import json
import random
import string
import sys
import time
import types
from typing import Any

import pytest

from conftest import ROOT

PLUGIN_ID = "sevesiz.thornhook"


def _load(name: str):
    """A module of the backend without its package, which needs the Lanius SDK."""
    if "th_backend" not in sys.modules:
        package = types.ModuleType("th_backend")
        package.__path__ = [str(ROOT / "plugin" / "backend")]
        sys.modules["th_backend"] = package
    return importlib.import_module(f"th_backend.{name}")


sa = _load("scripts_analysis")
sl = _load("scripts_libraries")
regex_guard = _load("regex_guard")
DATABASE = json.loads((ROOT / "plugin" / "resources" / "js_libraries.json").read_text(encoding="utf-8"))

AWS = "AKIA" + "IOSFODNN7EXAMPLQ"
GOOGLE = "AIza" + "SyD-9tSrke72PouQMnMX-a7eZSW0jkFMBWY"
STRIPE = "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc"
SCRIPT = f"""
/*! jQuery v1.12.4 | (c) jQuery Foundation | jquery.org/license */
var config = {{ apiKey: "{GOOGLE}", aws: "{AWS}", stripe: '{STRIPE}' }};
var client_secret = "Zq81mN0pX4yTk2Lw9Vb7";
var password = "changeme_please";
fetch("/api/v2/users/" + id); axios.post('/api/v2/orders', body);
var cdn = "https://cdn.example.test/assets/app.css"; var logo = "/static/logo.png";
el.innerHTML = location.hash.slice(1); document.write(x); eval(code);
window.addEventListener("message", function (e) {{ render(e.data); }});
window.addEventListener('message', function (e) {{ if (e.origin !== "https://a.test") return; go(e.data); }});
//# sourceMappingURL=app.min.js.map
"""


# --- analysis ------------------------------------------------------------------

def test_secrets_are_found_masked_and_classified() -> None:
    found = {s["kind"]: s for s in sa.find_secrets(SCRIPT)[0]}
    assert {"AWS access key ID", "Google API key", "Stripe secret key"} <= set(found)
    assert found["Stripe secret key"]["severity"] == "high"
    assert found["Google API key"]["severity"] == "low"
    assert STRIPE not in json.dumps(found)  # never echoed in full
    assert found["Hard-coded client_secret"]["confidence"] == "tentative"
    assert not any("password" in kind for kind in found)  # "changeme..." is a placeholder


def test_endpoints_skip_assets() -> None:
    endpoints = sa.find_endpoints(SCRIPT, sa.Hidden(SCRIPT))
    assert "/api/v2/users/" in endpoints and "/api/v2/orders" in endpoints
    assert "/static/logo.png" not in endpoints
    assert "https://cdn.example.test/assets/app.css" not in endpoints


def test_sinks_sources_and_message_listeners() -> None:
    dom = sa.find_sinks(SCRIPT, sa.Hidden(SCRIPT))
    assert {"innerHTML assignment", "document.write", "eval"} <= set(dom["sinks"])
    assert dom["sources"]["location.hash"] == 1
    assert [item["checks_origin"] for item in dom["message_listeners"]] == [False, True]


def _ids(name: str, version: str) -> set[str]:
    return {a["id"] for a in sl.advisories([{"name": name, "version": version}], DATABASE)}


def test_libraries_and_advisories() -> None:
    libraries = sl.find_libraries(SCRIPT, DATABASE)
    assert libraries == [{"name": "jquery", "version": "1.12.4"}]
    ids = {a["id"] for a in sl.advisories(libraries, DATABASE)}
    assert {"CVE-2015-9251", "CVE-2019-11358", "CVE-2020-11022", "CVE-2020-11023", "EOL"} <= ids
    assert "CVE-2012-6708" not in ids  # fixed in 1.9.0
    assert sl.advisories([{"name": "jquery", "version": "3.7.1"}], DATABASE) == []
    assert _ids("bootstrap", "4.1.0") >= {"CVE-2019-8331"}
    assert "CVE-2019-8331" not in _ids("bootstrap", "3.4.1")
    assert _ids("no such library", "1.0.0") == set()


@pytest.mark.parametrize("text, name, version", [
    ("/*!\r\n * Vue.js v2.6.14\r\n", "vue", "2.6.14"),
    ("/*! DataTables 1.10.20\n", "jquery.datatables", "1.10.20"),
    ("/** @license React v16.4.1\n * react-dom.production.min.js", "react-dom", "16.4.1"),
    ("/* axios v0.21.0 | (c) 2020 by Matt Zabriskie */", "axios", "0.21.0"),
    ('tinyMCEPreInit={};majorVersion:"4",minorVersion:"9.2",releaseDate:"2019"', "tinyMCE", "4.9.2"),
    ('dojo.version={major:1,minor:14,patch:3,flag:""', "dojo", "1.14.3"),
    ("/*! @license DOMPurify 2.0.8 | (c) Cure53", "dompurify", "2.0.8"),
    ("/** @license lodash */var VERSION='4.17.4';", "lodash", "4.17.4"),
    ("/*! jQuery UI - v1.12.1 - 2016-09-14\n", "jquery-ui", "1.12.1"),
])
def test_libraries_told_from_their_text(text: str, name: str, version: str) -> None:
    found = sl.find_libraries(f"var before;\n{text}\nvar after;", DATABASE)
    assert {"name": name, "version": version} in found
    assert sl.advisories(found, DATABASE)


def test_libraries_told_from_an_address() -> None:
    def found(address: str) -> list[tuple[str, str]]:
        return [(item["name"], item["version"]) for item in sl.find_libraries("", DATABASE, [address])]

    assert found("https://cdn.test/ajax/libs/jquery/1.12.4/jquery.min.js?x=1") == [("jquery", "1.12.4")]
    assert found("https://app.test/js/jquery-1.7.min.js") == [("jquery", "1.7")]
    assert found("https://app.test/js/jquery-3.5.1.slim.min.js") == [("jquery", "3.5.1")]
    assert found("https://cdn.test/npm/mathjax@2.7.1/MathJax.js") == [("mathjax", "2.7.1")]
    # The newest 3.x, whichever that is.
    assert found("https://cdn.test/npm/mathjax@3/es5/tex-mml-chtml.js") == []
    assert found("https://cdn.test/npm/mathjax@2.7/MathJax.js") == []
    # Another library, a content hash, and a version that belongs to the query.
    assert found("https://app.test/textangular-1.2.3.js") == []
    assert found("https://app.test/svelte-890f984e77ad.js") == []
    assert found("https://app.test/app.js?v=/1.12.4/jquery.js") == []


def test_script_addresses_of_a_page() -> None:
    page = """<script src="/a.js"></script><SCRIPT async src='//cdn.test/b.js?x=1&amp;y=2'></SCRIPT><script src=c.js></script>
        <script data-src="no.js">var s = 1;</script><script src="data:text/javascript,1"></script><script src="/a.js"></script>"""
    assert sl.script_addresses(page, "https://app.test/shop/") == [
        "https://app.test/a.js", "https://cdn.test/b.js?x=1&y=2", "https://app.test/shop/c.js"]


def test_versions_compare_with_their_prereleases() -> None:
    order = ["1.8.3-beta", "1.8.3", "1.8.4", "1.9", "1.10.0", "2.0.0-rc.1", "2.0.0-rc.2", "2.0.0"]
    for low, high in zip(order, order[1:]):
        assert sl.at_least(high, low) and not sl.at_least(low, high)
    assert sl.at_least("1.9", "1.9.0") and sl.at_least("1.9.0", "1.9")


def test_the_version_that_fixes_everything() -> None:
    assert sl.fixed_in(sl.advisories([{"name": "jquery", "version": "1.12.4"}], DATABASE)) == "3.5.0"
    assert sl.fixed_in(sl.advisories([{"name": "angularjs", "version": "1.8.3"}], DATABASE)) is None


def test_the_library_list_is_sound() -> None:
    libraries = DATABASE["libraries"]
    assert len(libraries) > 60
    resources = ROOT / "plugin" / "resources"
    assert "Apache License" in (resources / "retire-js-LICENSE.txt").read_text(encoding="utf-8")
    assert "Erlend Oftedal" in (resources / "retire-js-NOTICE.txt").read_text(encoding="utf-8")
    for name, entry in libraries.items():
        for anchor, before, after, pattern, *_ in entry["content"]:
            assert len(anchor) >= 4 and before + after <= 20_000, name
            assert regex_guard.problem(pattern) is None, name
        for pattern in entry["address"] + entry["file"]:
            assert regex_guard.problem(pattern) is None, name
        for advisory in entry["advisories"]:
            assert advisory["severity"] in sl.SEVERITIES and advisory["id"] and advisory["summary"], name
            assert not sl.at_least(advisory.get("from", "0"), advisory["below"]), name


def test_a_script_made_of_anchors_is_fast() -> None:
    """The text a pattern starts from, over and over, with what follows left almost right."""
    started = time.process_time()
    for entry in DATABASE["libraries"].values():
        for item in entry["content"]:
            for filling in ("a", '="1.2.3",'):
                sl._in_text((item[0] + filling) * (100_000 // len(item[0])), item)
    assert time.process_time() - started < 10


def test_source_map_reference_and_summary() -> None:
    assert sa.source_map_reference(SCRIPT) == "app.min.js.map"
    assert sa.source_map_reference("x", [("SourceMap", "/m.map")]) == "/m.map"
    mapped = json.dumps({
        "version": 3, "mappings": "AAAA", "sources": ["webpack:///src/api.ts", "webpack:///node_modules/x/i.js"],
        "sourcesContent": [f"// TODO remove\nconst key = '{STRIPE}';\nfetch('/internal/admin/reset');", "x"],
    })
    summary = sa.source_map(mapped)
    assert summary["has_contents"] and summary["sources"] == 2
    assert summary["sample_sources"] == ["webpack:///src/api.ts"]
    assert summary["secrets"][0]["kind"] == "Stripe secret key"
    assert "/internal/admin/reset" in summary["endpoints"]
    assert sa.source_map('{"version": 3}') is None and sa.source_map("not json") is None


def test_inline_scripts_in_pages() -> None:
    page = {"response_headers": [["Content-Type", "text/html"]],
            "response_body": f"<html><script>var k='{AWS}';</script><p>hi</p><script src=a.js></script></html>"}
    assert sa.content_kind(page) == "html"
    assert sa.scripts_in(page) == [f"var k='{AWS}';"]


def test_a_large_bundle_is_fast() -> None:
    rng = random.Random(7)
    words = ["function", "var", "return", "this", "null", "e", "t", "n", "r", "o", "i"]
    chunks = []
    size = 0
    while size < 1024 * 1024:
        token = rng.choice(words) + "".join(rng.choices(string.ascii_letters, k=rng.randint(0, 6)))
        piece = rng.choice([token + "(", '"' + token + '"', "/" + token + "/g", token + ".innerHTML=", "'/api/" + token + "'", ";"])
        chunks.append(piece)
        size += len(piece)
    bundle = "".join(chunks)
    taken = []
    while not taken or (min(taken) >= 3.0 and len(taken) < 3):  # again when the computer was busy with something else
        started = time.process_time()
        result = sa.analyze_text(bundle, DATABASE)
        taken.append(time.process_time() - started)
    assert min(taken) < 3.0
    assert result["endpoints"]


# --- the module in the real host ----------------------------------------------------

def _passive(host) -> Any:
    item = host.registry._items["passive_scanners"][f"{PLUGIN_ID}.scripts-review"]
    return item.handler


def test_passive_check_reports_and_keeps_a_summary(host) -> None:
    host.enable(PLUGIN_ID)
    check = _passive(host)
    issues = check({
        "url": "https://app.test/static/app.js", "scheme": "https", "host": "app.test", "port": 443,
        "path": "/static/app.js", "response_headers": [["Content-Type", "application/javascript"]],
        "response_body": SCRIPT,
    })
    titles = {issue.title for issue in issues}
    assert "Stripe secret key in client-side code" in titles
    library = next(issue for issue in issues if issue.title.startswith("jquery 1.12.4 has "))
    assert library.severity == "medium" and "CVE-2020-11022" in library.detail and "3.5.0 or later" in library.remediation
    assert sum("jquery" in title for title in titles) == 1  # one issue, not one for each advisory
    assert "postMessage handler without an origin check" in titles
    assert all(STRIPE not in json.dumps(issue.evidence) + issue.detail for issue in issues)
    # Not a script or page: ignored.
    assert check({"host": "app.test", "path": "/a.png", "response_headers": [["Content-Type", "image/png"]], "response_body": "x"}) == []

    check({
        "url": "https://app.test/static/app.js.map", "host": "app.test", "path": "/static/app.js.map",
        "response_headers": [["Content-Type", "application/json"]],
        "response_body": json.dumps({"version": 3, "mappings": "A", "sources": ["src/a.ts"], "sourcesContent": ["fetch('/v1/secret-admin')"]}),
    })
    registry = host.registry

    async def invoke(action: str, **payload: Any) -> Any:
        return await registry.invoke_action(f"{PLUGIN_ID}.{action}", {"location": "plugin", **payload})

    import asyncio

    hosts = asyncio.run(invoke("scripts-hosts"))["hosts"]
    assert hosts == [{"host": "app.test", "scripts": 1, "endpoints": hosts[0]["endpoints"], "secrets": hosts[0]["secrets"],
                      "advisories": hosts[0]["advisories"], "maps": 1, "flows": hosts[0]["flows"], "unchecked_listeners": 1}]
    detail = asyncio.run(invoke("scripts-host", host="app.test"))
    assert hosts[0]["advisories"] == len(detail["advisories"]) >= 5
    assert "/api/v2/orders" in detail["endpoints"] and "/v1/secret-admin" in detail["endpoints"]
    assert detail["libraries"] == {"jquery": "1.12.4"}
    assert detail["scripts"]["https://app.test/static/app.js"]["source_map"] == "app.min.js.map"
    assert STRIPE not in json.dumps(detail)
    # Seeing the same script again changes nothing.
    check({"url": "https://app.test/static/app.js", "host": "app.test", "path": "/static/app.js",
           "response_headers": [["Content-Type", "application/javascript"]], "response_body": SCRIPT})
    assert asyncio.run(invoke("scripts-host", host="app.test")) == detail
    assert asyncio.run(invoke("scripts-forget"))["cleared"] == 1
    assert asyncio.run(invoke("scripts-hosts"))["hosts"] == []


def test_a_page_names_the_libraries_it_loads(host) -> None:
    host.enable(PLUGIN_ID)
    page = {"url": "https://app.test/", "scheme": "https", "host": "app.test", "port": 443, "path": "/",
            "response_headers": [["Content-Type", "text/html"]],
            "response_body": '<script src="https://cdn.test/ajax/libs/lodash.js/4.17.4/lodash.min.js"></script>'
                             '<script src="/js/jquery-3.4.1.min.js"></script><script src="/js/jquery-1.12.4.min.js"></script>'}
    issues = {issue.evidence["library"] + " " + issue.evidence["version"]: issue for issue in _passive(host)(page)}
    assert set(issues) == {"lodash 4.17.4", "jquery 3.4.1", "jquery 1.12.4"}
    assert issues["lodash 4.17.4"].evidence["script"] == "https://cdn.test/ajax/libs/lodash.js/4.17.4/lodash.min.js"
    assert "which https://app.test/ loads" in issues["lodash 4.17.4"].detail

    import asyncio

    detail = asyncio.run(host.registry.invoke_action(f"{PLUGIN_ID}.scripts-host", {"location": "plugin", "host": "app.test"}))
    assert detail["libraries"] == {"jquery": "3.4.1, 1.12.4", "lodash": "4.17.4"}
    assert {a["version"] for a in detail["advisories"] if a["library"] == "jquery"} == {"3.4.1", "1.12.4"}
    # A page that loads nothing known leaves nothing behind.
    assert _passive(host)({**page, "host": "b.test", "url": "https://b.test/", "response_body": "<script src=/app.js></script>"}) == []
    assert len(asyncio.run(host.registry.invoke_action(f"{PLUGIN_ID}.scripts-hosts", {"location": "plugin"}))["hosts"]) == 1


@pytest.mark.asyncio
async def test_analyze_flow_reads_the_whole_compressed_body(host) -> None:
    from app.db.store import FlowRecord

    padding = "/* " + "x" * (2 * 1024 * 1024) + " */\n"  # past the passive check's 1 MiB
    body = (padding + SCRIPT).encode()
    host.store.upsert(FlowRecord(
        id="js-1", method="GET", scheme="https", host="app.test", port=443, path="/big.js",
        started_at=1.0, status_code=200,
        response_headers=[("Content-Type", "application/javascript"), ("Content-Encoding", "gzip")],
        response_body=gzip.compress(body),
    ))
    host.enable(PLUGIN_ID)
    result = await host.registry.invoke_action(f"{PLUGIN_ID}.scripts-analyze-flow", {"location": "plugin", "flow_id": "js-1"})
    assert result["kind"] == "script" and result["bytes"] == len(body)
    assert {s["kind"] for s in result["secrets"]} >= {"Stripe secret key"}
    assert result["source_map"] == "app.min.js.map"
    opened = await host.registry.invoke_action(f"{PLUGIN_ID}.scripts-open", {"location": "history", "flow_id": "js-1"})
    assert opened["ui"]["context"]["module"] == "scripts"


def test_mcp_tools_are_registered(host) -> None:
    host.enable(PLUGIN_ID)
    names = {tool["id"] for tool in host.registry.list()["mcp_tools"]}
    assert {f"{PLUGIN_ID}.scripts_hosts", f"{PLUGIN_ID}.scripts_host", f"{PLUGIN_ID}.scripts_analyze"} <= names


@pytest.mark.parametrize(("text", "found"), [
    ("oauth=!0;testingUsername=`qa@shop.test`;testingPassword=`IamUsedForQa`;x=1", True),
    ('{"user": "deploy", "password": "hunter22x"}', True),
    ("const username='admin'; const password='s3cretpw';", True),
    ('{email:"Email",password:"Password"}', False),
    ('{username:"Benutzername",password:"Kennwort"}', False),
    ('{email:"you@example.com",password:"your-secret1"}', False),
    ("username:`qa@shop.test`,password:`${env.PASS1}`", False),
])
def test_a_password_next_to_its_user_name(text: str, found: bool) -> None:
    result = [s for s in sa.find_secrets(text)[0] if s["kind"] == "Hard-coded login"]
    assert bool(result) is found
    assert not any("IamUsedForQa" in json.dumps(s) or "hunter22x" in json.dumps(s) for s in result)


def test_endpoints_written_with_their_method() -> None:
    text = '{me:"GET /api/v2/me",end:"DELETE /api/v2/sessions/:id",say:"GET lost",p:"/plain"}'
    found = sa.find_endpoints(text, sa.Hidden(text))
    assert found == ["GET /api/v2/me", "DELETE /api/v2/sessions/:id", "/plain"]


def test_endpoints_nobody_called_come_first(host) -> None:
    from types import SimpleNamespace

    from app.db.store import FlowRecord

    host.enable(PLUGIN_ID)
    tool = next(i for k, i in host.registry._items["mcp_tools"].items() if k.endswith("scripts_host"))
    _passive(host)({"url": "https://app.test/a.js", "scheme": "https", "host": "app.test", "port": 443, "path": "/a.js",
                    "response_headers": [["Content-Type", "application/javascript"]],
                    "response_body": 'a={x:"GET /api/jobs/:id",y:"DELETE /api/jobs/:id",z:"/api/people",w:"/api/admin/${id}",v:"https://app.test/api/people?a=1"}'})
    for number, path in enumerate(("/api/jobs/12", "/api/people")):
        host.store.upsert(FlowRecord(id=str(number), method="GET", scheme="https", host="app.test", port=443, path=path, started_at=1.0, status_code=200))
    out = tool.handler.callback(host="app.test")
    assert out["never_requested"] == ["DELETE /api/jobs/:id", "/api/admin/${id}"]
    assert len(out["endpoints"]) == 5


def _script(host_name: str, port: int, path: str, body: str, **more: Any) -> dict[str, Any]:
    return {"url": f"http://{host_name}:{port}{path}", "scheme": "http", "host": host_name, "port": port, "path": path,
            "response_headers": [["Content-Type", "application/javascript"]], "response_body": body, **more}


def _tool(host, name: str) -> Any:
    return next(i for k, i in host.registry._items["mcp_tools"].items() if k.endswith(name)).handler.callback


def test_a_host_may_be_given_with_its_port_or_as_an_address(host) -> None:
    host.enable(PLUGIN_ID)
    check, tool = _passive(host), _tool(host, "scripts_host")
    check(_script("app.test", 8080, "/a.js", 'fetch("/api/one")'))
    for text in ("app.test:8080", "APP.test", "http://app.test:8080", "http://app.test:8080/jobs?x=1#y", "app.test/"):
        assert tool(host=text)["host"] == "app.test:8080", text
    check(_script("app.test", 9090, "/a.js", 'fetch("/api/two")'))
    check(_script("other.test", 443, "/a.js", 'fetch("/api/three")'))
    assert tool(host="app.test:8080")["never_requested"] == ["/api/one"]  # another application on the same machine
    assert tool(host="app.test:9090")["never_requested"] == ["/api/two"]
    assert tool(host="https://other.test:443/")["host"] == "other.test"
    for text, listed in (("app.test", "app.test:8080, app.test:9090"), ("nowhere", "app.test:8080, app.test:9090, other.test"), ("other.test:8443", "other.test")):
        with pytest.raises(Exception, match=f"no scripts captured for that host; there are some for {listed}$"):
            tool(host=text)


def test_the_end_of_a_large_script_is_read_too(host) -> None:
    from app.db.store import FlowRecord

    host.enable(PLUGIN_ID)
    check, tool = _passive(host), _tool(host, "scripts_host")
    body = 'fetch("/api/start");/*' + "x" * 1_200_000 + '*/fetch("/api/end");' + f"var k='{STRIPE}';"

    def store(flow_id: str, path: str, text: str) -> None:
        host.store.upsert(FlowRecord(id=flow_id, method="GET", scheme="http", host="app.test", port=80, path=path, started_at=1.0, status_code=200,
                                     response_headers=[("Content-Type", "application/javascript")], response_body=text.encode()))

    # In the history already: read in full at once, with its issues.
    store("big", "/big.js", body)
    assert "Stripe secret key in client-side code" in {i.title for i in check(_script("app.test", 80, "/big.js", body[:1024 * 1024], flow_id="big"))}
    assert "/api/end" in tool(host="app.test")["endpoints"]
    # Not there yet: said so, and read when the summary is opened.
    late = body.replace("/api/end", "/api/late")
    check(_script("app.test", 80, "/late.js", late[:1024 * 1024], flow_id="late"))
    first = tool(host="app.test")
    assert list(first["not_read_in_full"].values()) == ["late"] and "/api/late" not in first["endpoints"]
    store("late", "/late.js", late)
    second = tool(host="app.test")
    assert "/api/late" in second["endpoints"] and "not_read_in_full" not in second


def test_a_large_script_is_read_once_its_answer_is_stored(host) -> None:
    """Lanius stores an exchange when the request leaves, and fills in the answer later."""
    import threading

    from app.db.store import FlowRecord

    host.enable(PLUGIN_ID)
    check, tool = _passive(host), _tool(host, "scripts_host")
    body = "/*" + "x" * 1_200_000 + '*/fetch("/api/end");'

    def store(flow_id: str, **answer: Any) -> None:
        host.store.upsert(FlowRecord(id=flow_id, method="GET", scheme="http", host="app.test", port=80, path=f"/{flow_id}.js", started_at=1.0, **answer))

    answer = {"status_code": 200, "response_headers": [("Content-Type", "application/javascript")], "response_body": body.encode()}
    store("soon")
    timer = threading.Timer(0.3, lambda: store("soon", **answer))
    timer.start()
    check(_script("app.test", 80, "/soon.js", body[:1024 * 1024], flow_id="soon"))
    timer.join()
    assert "/api/end" in tool(host="app.test")["endpoints"]
    store("never")
    check(_script("app.test", 80, "/never.js", body[:1024 * 1024], flow_id="never"))
    assert list(tool(host="app.test")["not_read_in_full"].values()) == ["never"]


def test_long_addresses_do_not_outgrow_the_summary_and_issues_are_kept(host) -> None:
    host.enable(PLUGIN_ID)
    check, tool = _passive(host), _tool(host, "scripts_host")
    for n in range(300):
        path = f"/p.js?n={n}&q=" + "x" * 3000
        issues = check(_script("app.test", 80, path, f"el.innerHTML = location.hash; eval(x{n}); var k='{STRIPE}';"
                               "window.addEventListener('message', function (e) { render(e.data); });"))
        assert "Stripe secret key in client-side code" in {i.title for i in issues}
    assert len(tool(host="app.test")["scripts"]) == 300


def test_issues_are_reported_when_the_summary_cannot_be_saved(host, monkeypatch) -> None:
    from lanius_sdk import PluginApiError

    host.enable(PLUGIN_ID)
    check = _passive(host)
    scripts = check.__self__

    def full(*_a: Any, **_k: Any) -> None:
        raise PluginApiError("storage value exceeds 1 MiB")

    scripts.context = type("C", (), {"storage": type("S", (), {"get": staticmethod(lambda _k, d=None, **_: d), "set": full, "batch": full})(),
                                     "log": scripts.context.log, "flows": scripts.context.flows, "resources": scripts.context.resources})()
    assert "Stripe secret key in client-side code" in {i.title for i in check(_script("app.test", 80, "/a.js", f"var k='{STRIPE}';"))}


def test_a_large_script_is_waited_for_until_it_is_in_the_history(host) -> None:
    import threading

    from app.db.store import FlowRecord

    host.enable(PLUGIN_ID)
    body = "/*" + "x" * 1_200_000 + f"*/var k='{STRIPE}';"
    record = FlowRecord(id="soon", method="GET", scheme="http", host="app.test", port=80, path="/soon.js", started_at=1.0, status_code=200,
                        response_headers=[("Content-Type", "application/javascript")], response_body=body.encode())
    timer = threading.Timer(0.2, host.store.upsert, [record])
    timer.start()
    issues = _passive(host)(_script("app.test", 80, "/soon.js", body[:1024 * 1024], flow_id="soon"))
    timer.join()
    assert "Stripe secret key in client-side code" in {i.title for i in issues}


def _page(body: str) -> dict[str, Any]:
    return {"response_headers": [["Content-Type", "text/html"]], "response_body": body}


def test_a_page_of_unclosed_scripts_is_read_quickly() -> None:
    started = time.perf_counter()
    assert sa.scripts_in(_page("<script>" * 120_000)) == []
    assert time.perf_counter() - started < 1
    assert sa.scripts_in(_page("<script src=a.js></script><p>text</p><script>one()</script >\n<SCRIPT type=module>two()</SCRIPT><script>open")) == ["one()", "two()"]


def test_a_secret_is_masked_wherever_it_is_shown() -> None:
    key, password, body = "AIza" + "Sy9" * 11 + "Qr", "hunter2Correct", "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ"
    text = (f"var k='{key}',l={{email:'a@b.test',password:'{password}'}};el.innerHTML=draw('{key}','{password}');"
            f"window.addEventListener('message',function(e){{post('{STRIPE}','{password}',e)}});"
            f"fetch('/api/maps?key={key}&v=3');fetch('https://x.test/cb?session_token=abcdef0123456789&next=/home');"
            f"var p='-----BEGIN PRIVATE KEY-----\\n{body}';el.outerHTML=p;")
    result = sa.analyze_text(text, {})
    shown = json.dumps(result)
    for secret in (key, password, STRIPE, "abcdef0123456789", body[10:40]):
        assert secret not in shown, secret
    assert "/api/maps?key=AIzaSy...y9Qr&v=3" in result["endpoints"] and any(e.endswith("&next=/home") for e in result["endpoints"])
    assert "password:'hunter...rect'};el.innerHTML=draw('AIzaSy...y9Qr','" in result["dom"]["sinks"]["innerHTML assignment"]["examples"][0]
    # A snippet that begins or ends inside a secret does not show the piece either.
    for gap in range(0, 130, 7):
        text = f"var a='{STRIPE}';" + "x" * gap + "el.innerHTML=y;" + "z" * gap + f"var b='{STRIPE}';"
        example = sa.analyze_text(text, {})["dom"]["sinks"]["innerHTML assignment"]["examples"][0]
        assert STRIPE[8:16] not in example and STRIPE[-12:-4] not in example, gap
    source = json.dumps({"version": 3, "mappings": "", "sources": ["a"], "sourcesContent": [f"fetch('/api/m?key={key}')"]})
    assert key not in json.dumps(sa.source_map(source))


@pytest.mark.parametrize(("script", "listeners"), [
    ("window.addEventListener('message',e=>{run(e.data)})", [False]),
    ("onmessage=e=>{run(e.data)}", [False]),
    ("window.addEventListener('message',e=>{if(e.origin!==o)return;run(e.data)})", [True]),
    ("function receive(e){if(e.origin!==origin||e.source!==win)return;run(e.data)}%swindow.addEventListener('message',receive)" % (";a()" * 300), [True]),
    ("const receive=e=>{run(e.data)};window.addEventListener('message',receive)", [False]),
    ("importScripts('/a.js');self.onmessage=({data})=>self.postMessage(run(data))", []),
    ("const w=new Worker('/a.js');w.onmessage=({data})=>run(data);w.addEventListener('message',run)", []),
    ("worker.onmessage=({data})=>run(data)", []),
])
def test_which_message_listeners_count(script: str, listeners: list[bool]) -> None:
    found = sa.find_sinks(script, sa.Hidden(script))["message_listeners"]
    assert [item["checks_origin"] for item in found] == listeners


def test_pieces_of_minified_code_are_no_endpoints() -> None:
    script = """a='/y,Gu=/[A-Za-z*][!#$%&';b="/api/v1/items";c="/shop/[id]/[...rest]";d="/x/[^/]+";e="/a;v=1,2/b";f="/find?q=[a"; """
    assert sa.find_endpoints(script, sa.Hidden(script)) == ["/api/v1/items", "/shop/[id]/[...rest]", "/a;v=1,2/b", "/find?q=[a"]

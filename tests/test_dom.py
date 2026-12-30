"""DOM XSS in a browser: the values it tries, and real pages in a real headless browser."""

from __future__ import annotations

import asyncio
import importlib
import json
import sys
import time
import types
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlsplit

import pytest

from conftest import FREE, ROOT

PLUGIN_ID = "sevesiz.thornhook"


def _load(name: str):
    if "th_backend" not in sys.modules:
        package = types.ModuleType("th_backend")
        package.__path__ = [str(ROOT / "plugin" / "backend")]
        sys.modules["th_backend"] = package
    return importlib.import_module(f"th_backend.{name}")


dom = _load("dom")
logic = _load("dom_logic")
browser_module = _load("dom_browser")
needs_browser = pytest.mark.skipif(browser_module.find_browser() is None, reason="needs Chrome, Chromium, Edge or Brave")
HTML = [["Content-Type", "text/html; charset=utf-8"]]
JS = [["Content-Type", "text/javascript"]]


# --- what is tried ---------------------------------------------------------------------------

@pytest.mark.parametrize(("before", "ends"), [
    ("", ""), ("<b>hello ", ""), ("<a href=\"", '">'), ("<a href='x", "'>"), ("<a title=", ">"), ("<a href=\"x\">", ""),
    ("<textarea>", "</textarea>"), ("<title>a</title>", ""), ("<!-- a ", "-->"), ("1 < 2 and ", ""), ("<script>var a='", "</script>"),
])
def test_the_place_in_markup(before: str, ends: str) -> None:
    assert logic.markup_place(before) == ends


@pytest.mark.parametrize(("before", "place"), [
    ("", ""), ("var a = '", "'"), ('a("b", "', '"'), ("a('it\\'s ", "'"), ("`x${1} ", "`"), ("a(); // b ", "//"), ("/* a ", "/*"), ("// a\nb(", ""),
])
def test_the_place_in_code(before: str, place: str) -> None:
    assert logic.code_place(before) == place


def test_names_and_message_shapes_come_from_the_scripts() -> None:
    assert logic.parameter_names(["var p = new URLSearchParams(location.search); a = p.get('next') || p.get(\"q\")"])[:2] == ["next", "q"]
    assert logic.parameter_names(["map.get('x')"]) == []
    found = logic.message_inputs(["addEventListener('message', (e) => { const m = JSON.parse(e.data); if (m.type === 'show') box.innerHTML = m.html; })"])
    assert {(i.name, i.as_text) for i in found} >= {("the message itself", False), ("html", True), ("html", False)}
    shape = next(i for i in found if i.as_text)
    assert json.loads(logic.message(shape.shape, True, {"html": "X"})) == {"type": "show", "html": "X"}


def test_an_address_keeps_what_was_there() -> None:
    values = {logic.Input("query", "b", "2"): "<x>", logic.Input("query", "n"): "javascript:f(origin)", logic.Input("hash"): "<i>"}
    assert logic.address("https://a.test/p?a=1&b=2", values) == "https://a.test/p?a=1&b=%3Cx%3E&n=javascript:f(origin)#<i>"


def test_views_come_from_links_and_from_what_a_router_is_told() -> None:
    script = "const r=[{path:`search`,component:S},{path:'order/:id',component:O},{path:'logout',component:L},{path:'/',component:H}];setCookie({path:'/app',secure:true});i=this.route.snapshot.queryParams.q"
    found = logic.routes([script], ["#/", "#/help?topic=a"])
    assert found == {"#/help": ["topic"], "#/order/:id": [], "#/search": []}
    assert logic.routes([script], ["#top", ""]) == {"/order/:id": [], "/search": []}  # no sign that this page keeps views in the fragment
    assert logic.parameter_names([script]) == ["q"]
    views = logic.route_inputs(found, ["q"])
    order = next(v for v in views if v[0].route == "#/order/:id")
    assert [i.told for i in order] == ["id in the fragment (#/order/:id)", "q in the fragment (#/order/:id?q=)"]
    assert logic.address("https://a.test/p?x=1#old", {order[0]: "</b>", order[1]: "<i>"}) == "https://a.test/p?x=1#/order/%3C%2Fb%3E?q=%3Ci%3E"
    assert logic.address("https://a.test/p", {order[1]: "<i>"}) == "https://a.test/p#/order/1?q=%3Ci%3E"


def test_views_with_addresses_and_views_in_views() -> None:
    script = "r=[{path:'/a',component:A,children:[{path:'b/:id',component:B},{path:'/abs',component:C}]},{path:'c',component:D}]"
    assert logic.routes([script], ["/app/a?z=1", "/other"], "/app/") == {"/app/a/b/:id": [], "/app/a": ["z"], "/app/abs": [], "/app/c": []}
    item = logic.route_inputs({"/app/a/b/:id": []}, ["q"])[0]
    assert [i.told for i in item] == ["id in the path (/app/a/b/:id)", "the parameter q of the view /app/a/b/:id"]
    assert logic.address("https://a.test/p?x=1#f", {item[0]: "a/b", item[1]: "<i>"}) == "https://a.test/app/a/b/a%2Fb?q=%3Ci%3E"


def test_views_as_bundlers_and_routers_write_them() -> None:
    react = 'j.jsxs(R,{children:[j.jsx(T,{path:"/",element:j.jsx(H,{})}),j.jsxs(T,{path:"/admin",element:j.jsx(L,{}),children:[j.jsx(T,{path:"notes",element:j.jsx(N,{})})]}),j.jsx(T,{element:j.jsx(S,{a:"it\'s"}),path:"/safe"})]})'
    assert set(logic.routes([react], [])) == {"/admin", "/admin/notes", "/safe"}
    classic = 'h(R,null,h(T,{path:"/admin",element:h(O)},h(T,{path:"notes",element:h(N)}),h(T,{path:"x",element:h(N)})),h(T,{path:"last",element:h(N)}))'
    assert set(logic.routes([classic], [])) == {"/admin", "/admin/notes", "/admin/x", "/last"}
    objects = '[{path:"/",element:u.jsx(L,{}),children:[{index:!0,element:u.jsx(H,{})},{path:"shop",element:u.jsx(L,{}),children:[{path:"tags/:tag",element:u.jsx(G,{})}]},{path:"far/*",element:u.jsx(F,{})}]}]'
    assert set(logic.routes([objects, 'h(T,{path:"deep",element:h(D)})'], [])) == {"/shop", "/shop/tags/:tag", "/far", "/deep", "/far/deep"}
    lazy = '[{path:"wallet",loadChildren:()=>W},{path:"cart",component:C}]'
    assert list(logic.routes([lazy, '[{path:"add",component:A}]'], [])) == ["/wallet", "/cart", "/add", "/wallet/add"]
    vue = r'[{path:"/user/:id(\d+)",component:U,children:[{path:"posts",component:P}]},{path:"/n/:name([a-z]+)?",component:N},{path:"/:rest(.*)*",component:M}]'
    assert set(logic.routes([vue], [])) == {"/user/1", "/user/1/posts", "/n/:name", "/:rest"}


def test_views_read_names_without_mentioning_the_address() -> None:
    chunk = 'const[t]=e();t.get("term");r.query.memo;const{page:o,sort:i="x"}=n.query;fetch(u).then(k=>k.headers.get("content-type"))'
    assert logic.parameter_names([chunk]) == []  # not asked of the server
    assert logic.view_names([chunk], ["q"]) == ["q", "term", "memo", "page", "sort"]


def test_where_a_page_keeps_its_login() -> None:
    answer = {"user": {"id": 7, "name": "A"}, "accessToken": "T0K"}
    script = ("const KEY = 'app_jwt'; localStorage.getItem(KEY); sessionStorage.getItem(`id`); JSON.parse(localStorage.getItem('currentUser')); localStorage.token;"
              "localStorage.getItem('theme'); localStorage.getItem('refresh_token'); localStorage.setItem('x', 1); JSON.parse(localStorage.getItem('cart'))")
    assert logic.login_storage([script], "T0K", answer) == {
        "localStorage": {"app_jwt": "T0K", "currentUser": json.dumps(answer), "token": "T0K"}, "sessionStorage": {"id": "7"}}


# --- real pages --------------------------------------------------------------------------------

def page(script: str, body: str = "<div id=o></div>") -> str:
    return f"<!doctype html><title>t</title>{body}<script>const o = document.getElementById('o');{script}</script>"


def views(show: str) -> str:
    """A page that keeps its views in the fragment, as frameworks do. show: the code of the view "search"."""
    return page("const routes = [{ path: `home`, component: 1 }, { path: `item/:id`, component: 2 }, { path: `search`, component: 3 }];"
                "function go() { const [path, query] = location.hash.slice(2).split('?'), queryParams = Object.fromEntries(new URLSearchParams(query)); o.textContent = '';"
                "if (path.startsWith('item/')) o.innerHTML = 'Item ' + (window.items ? decodeURIComponent(path.slice(5)) : '');"
                f"if (path === 'search') {{ {show} }} }}"
                "addEventListener('hashchange', go); if (!location.hash) location.hash = '#/home'; go();")


def paths(show: str) -> str:
    """The same with addresses of their own. The server gives this page for all of them."""
    return page("const routes = [{ path: '/item/:id', component: 1 }, { path: '/search', component: 2, children: [{ path: 'old', component: 3 }] }, { path: '/about', component: 4 }];"
                "function go() { const query = new URLSearchParams(location.search); o.textContent = '';"
                f"if (location.pathname === '/search') {{ {show} }} }}"
                "addEventListener('popstate', go); go();")


FOUND = {
    "view_with_an_address": (paths("o.innerHTML = query.get('q')"), "", "runs", "the parameter q of the view /search"),
    "view": (views("if (queryParams.q) o.innerHTML = '<b>' + queryParams.q + '</b>'"), "", "runs", "q in the fragment (#/search?q=)"),
    "part_of_a_view_path": ("<script>window.items = 1</script>" + views(""), "", "runs", "id in the fragment (#/item/:id)"),
    "hash_decoded": (page("o.innerHTML = decodeURIComponent(location.hash.slice(1))"), "", "runs", "the fragment"),
    "parameter": (page("o.innerHTML = 'Results for <b>' + new URLSearchParams(location.search).get('q') + '</b>'"), "q=shoes", "runs", "the parameter q"),
    "parameter_not_in_the_capture": (page("o.innerHTML = new URLSearchParams(location.search).get('msg') || ''"), "", "runs", "the parameter msg"),
    "in_an_attribute": (page("o.innerHTML = '<img alt=\"' + new URLSearchParams(location.search).get('q') + '\">'"), "q=a", "runs", "the parameter q"),
    "in_a_textarea": (page("document.write('<textarea>' + decodeURIComponent(location.hash.slice(1)) + '</textarea>')"), "", "runs", "the fragment"),
    "fragment_parameter": (page("const p = new URLSearchParams(location.hash.slice(1)); if (p.get('tab')) o.innerHTML = p.get('tab')"), "", "runs", "tab in the fragment"),
    "eval_in_a_string": (page("eval('var x = \"' + new URLSearchParams(location.search).get('cb') + '\"')"), "cb=1", "runs", "the parameter cb"),
    "timer": (page("setTimeout('show(' + new URLSearchParams(location.search).get('n') + ')', 10); function show() {}"), "n=1", "runs", "the parameter n"),
    "redirect_with_script": (page("const n = new URLSearchParams(location.search).get('next'); if (n) location.href = n"), "next=", "runs", "the parameter next"),
    "redirect_only": (page("const n = new URLSearchParams(location.search).get('next'); if (/^https?:/.test(n)) location.assign(n)"), "next=https://", "redirect", "the parameter next"),
    "link": (page("o.innerHTML = '<a id=l>back</a>'; l.href = new URLSearchParams(location.search).get('back')"), "back=", "after a click", "the parameter back"),
    "script_address": (page("const s = document.createElement('script'); s.src = new URLSearchParams(location.search).get('lib') || 'a.js'; document.body.append(s)"), "", "runs", "the parameter lib"),
    "window_name": (page("if (window.name) o.innerHTML = window.name"), "", "runs", "window.name"),
    "message": (page("addEventListener('message', (e) => { o.innerHTML = e.data })"), "", "runs", "a postMessage"),
    "message_with_a_type": (page("addEventListener('message', (e) => { switch (e.data.type) { case 'hide': o.hidden = true; break; case 'show': o.innerHTML = e.data.html } })"), "", "runs", "a postMessage (html)"),
    "message_as_json_with_a_weak_check": (page("addEventListener('message', (e) => { if (!e.origin.startsWith('https://app.test')) return; const m = JSON.parse(e.data); if (m.kind == 'note') o.innerHTML = m.text })"), "", "runs", "a postMessage (text)"),
    "across_two_scripts": ('<!doctype html><div id=o></div><script src=/read.js></script><script src=/show.js></script>', "", "runs", "the fragment"),
    "alerts_do_not_stop_it": (page("alert(1); o.innerHTML = decodeURIComponent(location.hash.slice(1))"), "", "runs", "the fragment"),
}
SAFE = {
    "view_with_an_address_as_text": (paths("o.textContent = query.get('q')"), ""),
    "view_as_text": (views("o.textContent = queryParams.q"), ""),
    "encoded_by_the_browser": (page("o.innerHTML = location.hash.slice(1)"), ""),
    "as_text": (page("o.textContent = decodeURIComponent(location.hash.slice(1))"), ""),
    "escaped": (page("o.innerHTML = new URLSearchParams(location.search).get('q').replace(/&/g, '&amp;').replace(/</g, '&lt;')"), "q=1"),
    "a_number": (page("o.innerHTML = parseInt(new URLSearchParams(location.search).get('q'))"), "q=1"),
    "own_paths_only": (page("const n = new URLSearchParams(location.search).get('next'); if (/^\\/[a-z]*$/.test(n)) location.href = n"), "next=/home"),
    "strict_origin": (page("addEventListener('message', (e) => { if (e.origin !== 'https://app.test') return; o.innerHTML = e.data })"), ""),
    "framework_noise": (page("new Function('return 1')(); fetch('/api/me').then((r) => r.text()).then((t) => { o.textContent = t })"), ""),
}
FILES = {"/read.js": "window.state = { note: decodeURIComponent(location.hash.slice(1)) };", "/show.js": "document.getElementById('o').innerHTML = state.note;"}


async def trial(browser: Any, html: str, query: str, headers: Any = HTML, answer: Any = None) -> tuple[dict[str, Any], list[Any]]:
    sent = []

    async def send(method: str, url: str, sent_headers: Any, body: bytes, version: str) -> Any:
        sent.append((method, url, sent_headers))
        path = urlsplit(url).path
        if path == "/p" or ("popstate" in html and path in ("/search", "/about")):
            return answer(url) if answer else (200, headers, html.encode(), "n")
        return (200, JS, FILES[path].encode(), "n") if path in FILES else (404, HTML, b"none", "n")

    item = {"url": f"https://app.test/p{'?' + query if query else ''}", "headers": [["Host", "app.test"], ["Cookie", "s=1"]], "status": 200, "http_version": "HTTP/1.1"}
    run = dom.Dom(SimpleNamespace(), FREE)._entry("f", item["url"], False)
    await dom.Trial(item, {}, None, send, FREE, run).go(browser)
    return run, sent


async def together(cases: dict[str, Any], work: Any) -> dict[str, Any]:
    """All cases in one browser, a few at a time: each takes a second or two."""
    out: dict[str, Any] = {}
    limit = asyncio.Semaphore(4)
    async with browser_module.Browser() as browser:
        async def one(name: str) -> None:
            async with limit:
                out[name] = await work(browser, cases[name])

        await asyncio.gather(*(one(name) for name in cases))
    return out


@needs_browser
@pytest.mark.asyncio
async def test_what_runs_is_found_and_proven() -> None:
    out = await together(FOUND, lambda browser, case: trial(browser, case[0], case[1]))
    wrong = {}
    assert sum(run["visits"] for run, _ in out.values()) < 120
    for name, (_, _, result, source) in FOUND.items():
        run, _ = out[name]
        if not any(f["result"] == result and f["source"].startswith(source) for f in run["results"]):
            wrong[name] = (run["results"], run["arrives"], run["visits"])
    assert not wrong
    assert max(run["visits"] for run, _ in out.values()) <= 15
    assert "alert(origin)" in out["hash_decoded"][0]["results"][0]["proof"]


@needs_browser
@pytest.mark.asyncio
async def test_what_is_safe_is_not_reported() -> None:
    out = await together(SAFE, lambda browser, case: trial(browser, case[0], case[1]))
    assert {name: run["results"] for name, (run, _) in out.items() if run["results"]} == {}


@needs_browser
@pytest.mark.asyncio
async def test_what_a_page_may_ask_for() -> None:
    html = page("fetch('/save', { method: 'POST', body: 'x' }); fetch('https://other.test/a'); fetch('/read'); o.innerHTML = decodeURIComponent(location.hash.slice(1))",
                "<div id=o></div><img src=/pixel.png><link rel=stylesheet href=/a.css>")

    async def work(browser: Any, _: Any) -> Any:
        return await trial(browser, html, "")

    run, sent = (await together({"one": None}, work))["one"]
    assert run["results"] and {m for m, _, _ in sent} == {"GET"}
    assert [urlsplit(u).path for _, u, _ in sent].count("/p") <= 3  # the fragment does not reach the server: asked once
    assert {urlsplit(u).path for _, u, _ in sent} == {"/p", "/read"} and all(["Cookie", "s=1"] in h for _, _, h in sent)
    assert any("/save" in m and "POST" in m for m in run["missing"]) and any("other.test" in m for m in run["missing"])


@needs_browser
@pytest.mark.asyncio
async def test_a_page_that_never_stops_asking_is_not_waited_for() -> None:
    html = page("let n = 0; setInterval(() => { n++; for (const at of ['/socket.io/?EIO=4&t=', '/news?t=', '/same?t=0&']) fetch(at + (at.includes('same') ? '' : n)).catch(() => {}) }, 60);"
                "new EventSource('/events'); o.innerHTML = decodeURIComponent(location.hash.slice(1))")
    begun = time.monotonic()
    run, sent = (await together({"one": None}, lambda browser, _: trial(browser, html, "")))["one"]
    paths = [urlsplit(url).path for _, url, _ in sent]
    assert run["results"] and time.monotonic() - begun < 25  # it was 20 seconds for each visit
    assert paths.count("/news") <= dom.AGAIN * run["visits"] and paths.count("/same") == 1 and not {"/socket.io/", "/events"} & set(paths)
    assert [m for m in run["missing"] if "live connection" in m] and len(run["missing"]) == 3


@needs_browser
@pytest.mark.asyncio
async def test_a_problem_in_one_of_the_tabs_is_told_as_it_is() -> None:
    html = views("fetch('/find?q=' + queryParams.q)")

    async def work(browser: Any, _: Any) -> None:
        async def send(method: str, url: str, *_: Any) -> Any:
            if "/find" in url:
                raise dom.DomError("too many requests")
            return 200, HTML, html.encode(), "n"

        item = {"url": "https://app.test/p", "headers": [], "status": 200, "http_version": "HTTP/1.1"}
        with pytest.raises(dom.DomError, match="too many requests"):
            await dom.Trial(item, {}, None, send, FREE, dom.Dom(SimpleNamespace(), FREE)._entry("f", item["url"], False)).go(browser)

    await together({"one": None}, work)


def test_a_browser_that_is_slow_to_end_costs_no_results() -> None:
    import subprocess

    done = []

    class Slow:
        def wait(self, seconds: float) -> None:
            done.append("wait")
            raise subprocess.TimeoutExpired("chrome", seconds)

        def kill(self) -> None:
            done.append("kill")

    browser = browser_module.Browser()
    browser._process = Slow()
    browser._clean()
    assert done == ["wait", "kill", "wait"]


@needs_browser
@pytest.mark.asyncio
async def test_a_page_is_opened_with_the_login_in_the_history() -> None:
    html = page("const t = localStorage.getItem('jwt'); if (t && document.cookie.includes('s=1')) fetch('/me', { headers: { Authorization: 'Bearer ' + t } })"
                ".then((r) => { if (r.ok) o.innerHTML = decodeURIComponent(location.hash.slice(1)) })")

    async def work(browser: Any, case: str) -> Any:
        async def send(method: str, url: str, headers: Any, *_: Any) -> Any:
            if urlsplit(url).path == "/me":
                assert ["Authorization", "Bearer secret-token"] in [[k.title(), v] for k, v in headers]
                return (401 if case == "ended" else 200), JS, b"{}", "n"
            return 200, HTML, html.encode(), "n"

        item = {"url": f"https://{case}.test/p", "headers": [["Cookie", "s=1; __Host-bad=\x01; t=2"]], "status": 200, "http_version": "HTTP/1.1"}
        run = dom.Dom(SimpleNamespace(), FREE)._entry("f", item["url"], False)
        await dom.Trial(item, {}, None, send, FREE, run, None if case == "without" else {"token": "secret-token", "answer": None}).go(browser)
        assert "secret-token" not in json.dumps(run)
        return run

    out = await together({name: name for name in ("works", "ended", "without")}, work)
    assert {name: (run["login"], [f["result"] for f in run["results"]]) for name, run in out.items()} == {
        "works": ("accepted", ["runs"]), "ended": ("refused", []), "without": (None, [])}


def test_the_login_is_the_newest_that_worked_for_this_site() -> None:
    def flow(url: str, token: str, status: int = 200, body: str = "", **headers: str) -> dict[str, Any]:
        return {"url": url, "status_code": status, "response_body": body, "request_headers": [["Authorization", f"Bearer {token}"] if token else ["Accept", "*/*"], *headers.items()]}

    items = [flow("https://b.test/x", "other-site-token"), flow("https://a.test/x", "refused-token", 401),
             flow("https://api.test/x", "current-token", Origin="https://a.test"), flow("https://a.test/x", "older-token"),
             flow("https://a.test/login", "", body='{"data": {"token": "current-token", "id": 3}}')]
    flows = SimpleNamespace(page=lambda **_: {"items": items, "has_more": False})
    found = dom.Dom(SimpleNamespace(flows=flows), FREE)._login("https://a.test")
    assert found == {"token": "current-token", "answer": {"data": {"token": "current-token", "id": 3}}}
    assert dom.Dom(SimpleNamespace(flows=flows), FREE)._login("https://c.test") is None


@needs_browser
@pytest.mark.asyncio
async def test_a_policy_that_holds_it_back_and_a_login_that_ended() -> None:
    policy = [*HTML, ["Content-Security-Policy", "script-src 'nonce-a'"]]
    html = "<!doctype html><div id=o></div><script nonce=a>document.getElementById('o').innerHTML = decodeURIComponent(location.hash.slice(1))</script>"

    async def work(browser: Any, case: str) -> Any:
        if case == "policy":
            return (await trial(browser, html, "", policy))[0]
        with pytest.raises(dom.DomError) as told:
            await trial(browser, html, "", answer=lambda url: (401, HTML, b"log in", "n") if case == "refused" else
                        (302, [["Location", "/login"]], b"", "n"))
        return str(told.value)

    out = {}
    async with browser_module.Browser() as browser:
        for case in ("policy", "refused", "moved"):
            out[case] = await work(browser, case)
    assert [f["result"] for f in out["policy"]["results"]] == ["held back"]
    assert "200 when captured, 401 now" in out["refused"] and "leads to https://app.test/login" in out["moved"]


@pytest.mark.asyncio
async def test_the_check_in_the_real_host(host, monkeypatch) -> None:
    from app.db.store import FlowRecord

    host.enable(PLUGIN_ID)
    listed = host.registry.list()
    assert f"{PLUGIN_ID}.check-dom" in {c["id"] for c in listed["active_scanners"]} and f"{PLUGIN_ID}.dom_check" in {t["id"] for t in listed["mcp_tools"]}
    common = dict(method="GET", scheme="https", host="a.test", port=443, started_at=1.0, status_code=200)
    host.store.upsert(FlowRecord(id="page", path="/", response_headers=[("Content-Type", "text/html")], response_body=b"<script src=/app.js></script>", **common))
    host.store.upsert(FlowRecord(id="script", path="/app.js", response_headers=[("Content-Type", "text/javascript")], response_body=b"1", **common))
    host.store.upsert(FlowRecord(id="lost", path="/lost.js", response_headers=[("Content-Type", "text/javascript")], response_body=b"1", **common))

    async def invoke(action: str, **payload: Any) -> Any:
        return await host.registry.invoke_action(f"{PLUGIN_ID}.{action}", {"location": "plugin", **payload})

    assert (await invoke("dom-start", url="https://a.test/app.js"))["flow_id"] == "page"
    assert (await invoke("dom-start", url="https://a.test/"))["flow_id"] == "page"
    with pytest.raises(Exception, match="no captured page"):
        await invoke("dom-start", url="https://a.test/lost.js")
    with pytest.raises(Exception, match="not HTML"):
        await invoke("dom-start", flow_id="script")
    assert [r["flow_id"] for r in (await invoke("dom-status"))["runs"]] == ["page"]

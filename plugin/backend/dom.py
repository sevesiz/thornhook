"""DOM XSS in a browser: open a captured page and see whether script of an attacker runs.

The script review reads code and says what may be reachable. This opens the page in a
headless browser, puts a mark into everything an attacker sets (parameters, fragment,
window.name, referrer, messages), watches where the marks arrive, and then tries values
that would run there. What ran is proven, with an address or a line to repeat it.

The browser has no way to the network (dom_browser). What the page asks for is answered
from the history when it was captured, and otherwise only GET requests to the page's own
site are sent, through the shared pacer and Replay like everything else here. Requests
that could change data, and other sites, are refused and listed.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import re
import secrets
import time
from collections import Counter, OrderedDict
from typing import Any, Mapping, Sequence
from urllib.parse import parse_qsl, urldefrag, urljoin, urlsplit

from lanius_sdk import ActiveScanContext, PluginApiError, PluginContext, ScanIssue

from .common_pace import BY_AGENT, Pacer, Throttled, agent_limits, agent_room, shared_pacer
from .common_replay import CREDENTIALS, REFUSED, replay_send, stored_request
from .common_text import text_of
from .dom_browser import Browser, BrowserProblem, Page
from .dom_logic import Input, address, message, login_storage, message_inputs, parameter_names, proofs, route_inputs, routes, shown_proof, starts_there, view_names
from .spec import ModuleSpec

CHECK = "check-dom"
MAX_RUNS = 50
MAX_VISITS = 40  # times one page is opened
MAX_SENT = 60  # requests for one page
MAX_SECONDS = 150.0
LOAD_WITHIN = 20.0
VIEW_WITHIN = 4.0  # s for one view of a page that has several
VIEWS_WITHIN = 60.0
VIEW_TABS = 3
VIEWS_SENT = 40  # of MAX_SENT, while looking through the views
AGAIN = 5  # times the same path is asked for before it counts as polling
QUIET = 0.5  # s without activity: the page has done what it does by itself
PAGES = 20  # of 100 requests, newest first
BEGIN_WITHIN = 10.0
MCP_WAIT = 22.0
_SCHEME = re.compile(r"(?i)^(?:bearer|token|jwt)\s+(\S{8,})$")
AGENT_ROOM = 15  # requests a page usually takes at most

_INLINE = re.compile(r"(?is)<script\b([^>]*)>(.*?)</script\s*>")
_HTML = re.compile(r"text/html|application/xhtml")
_CHANNEL = re.compile(r"(?i)/(?:socket\.io|engine\.io|sockjs(?:-node)?|signalr)/|[?&]EIO=\d|[?&]transport=(?:long)?polling\b")
_STALE = frozenset(("if-none-match", "if-modified-since", "range", "content-length", "content-type", "host", "connection", "te"))
_WHOLE_ADDRESS = 3  # marks of more inputs than this in one value: it is the address itself
_ORDER = {"script": 0, "code": 1, "markup": 2, "address": 3}

# Watches the ways from a text to markup, script or an address. Runs before the page's own scripts.
_WATCH = """(() => {
const send = window[%(report)s], mark = %(mark)s, name = %(name)s;
try { delete window[%(report)s]; } catch {}
const tell = (kind, sink, value) => {
  try {
    const text = String(value), at = text.indexOf(mark);
    if (at >= 0) send(JSON.stringify({ kind, sink, value: text.slice(Math.max(0, at - 20000), at + 5000) }));
  } catch {}
};
const setter = (type, property, kind, sink) => {
  const proto = window[type] && window[type].prototype, d = proto && Object.getOwnPropertyDescriptor(proto, property);
  if (!d || !d.set) return;
  Object.defineProperty(proto, property, { ...d, set(value) { tell(kind, sink || property, value); return d.set.call(this, value); } });
};
const method = (type, property, kind, pick) => {
  const proto = window[type] && window[type].prototype, real = proto && proto[property];
  if (typeof real !== 'function') return;
  proto[property] = function (...args) { try { pick(args, (value, k, s) => tell(k || kind, s || property, value), this); } catch {} return real.apply(this, args); };
};
for (const [type, property] of [['Element', 'innerHTML'], ['Element', 'outerHTML'], ['ShadowRoot', 'innerHTML'], ['HTMLIFrameElement', 'srcdoc']]) setter(type, property, 'markup');
for (const property of ['text', 'textContent', 'innerText']) setter('HTMLScriptElement', property, 'code', 'script.' + property);
setter('HTMLScriptElement', 'src', 'script', 'script.src');
for (const [type, property] of [['HTMLIFrameElement', 'src'], ['HTMLAnchorElement', 'href'], ['HTMLAreaElement', 'href'], ['HTMLFormElement', 'action'],
  ['HTMLButtonElement', 'formAction'], ['HTMLInputElement', 'formAction'], ['HTMLObjectElement', 'data'], ['HTMLEmbedElement', 'src']])
  setter(type, property, 'address', type.replace(/^HTML|Element$/g, '').toLowerCase().replace(/^anchor$/, 'a') + '.' + property);
method('Element', 'insertAdjacentHTML', 'markup', (a, t) => t(a[1]));
method('Document', 'write', 'markup', (a, t) => t(a.join(''), null, 'document.write'));
method('Document', 'writeln', 'markup', (a, t) => t(a.join(''), null, 'document.writeln'));
method('Range', 'createContextualFragment', 'markup', (a, t) => t(a[0]));
method('Element', 'setAttribute', 'address', (a, t, on) => {
  const n = String(a[0]).toLowerCase(), tag = on.tagName.toLowerCase();
  if (n.startsWith('on')) t(a[1], 'code', n);
  else if (n === 'srcdoc') t(a[1], 'markup', n);
  else if (n === 'src' && tag === 'script') t(a[1], 'script', 'script.src');
  else if (['href', 'action', 'formaction', 'data'].includes(n) || (n === 'src' && (tag === 'iframe' || tag === 'embed'))) t(a[1], 'address', tag + '.' + n);
});
for (const timer of ['setTimeout', 'setInterval']) {
  const real = window[timer];
  window[timer] = function (code, ...rest) { if (typeof code === 'string') tell('code', timer, code); return real.call(this, code, ...rest); };
}
window.open = (value) => { tell('address', 'window.open', value); return null; };
document.addEventListener('securitypolicyviolation', (e) => send(JSON.stringify({ csp: e.effectiveDirective })), true);
if (name !== null && window.top === window) window.name = name;
})();
//# sourceURL=thornhook:watch"""

# What the page keeps of a login. Runs before its own scripts; what it has set itself stays.
_STORE = """(() => {
if (location.origin !== %s) return;
for (const [store, values] of Object.entries(%s)) for (const [key, value] of Object.entries(values))
  try { if (window[store].getItem(key) === null) window[store].setItem(key, value); } catch {}
})();
//# sourceURL=thornhook:store"""

_VIEWS = """JSON.stringify({ base: document.querySelector('base[href]') ? new URL(document.baseURI).pathname : '/',
  links: [location.hash, ...[...document.querySelectorAll('a[href*="#"], a[href^="/"]')].slice(0, 300).map((a) => a.getAttribute('href'))] })
//# sourceURL=thornhook:views"""

# As the "back" button does it: routers follow, and nothing is loaded.
_GO = """(() => { history.pushState(null, '', %s); dispatchEvent(new PopStateEvent('popstate', { state: null })); })()
//# sourceURL=thornhook:go"""

_CLICK = """(() => {
let count = 0;
for (const e of document.querySelectorAll('a[href], area[href], form[action], [formaction]')) {
  const to = e.getAttribute('formaction') || e.getAttribute('href') || e.getAttribute('action') || '';
  if (!/^\\s*javascript:/i.test(to) || !to.includes(%s) || count++ > 5) continue;
  try { e.tagName === 'FORM' ? HTMLFormElement.prototype.submit.call(e) : (e.removeAttribute('target'), e.click()); } catch {}
}
return count;
})()
//# sourceURL=thornhook:click"""


class DomError(PluginApiError):
    pass


def _origin(url: str) -> str:
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    port = parts.port
    usual = {"http": 80, "https": 443}.get(parts.scheme)
    return f"{parts.scheme}://{f'[{host}]' if ':' in host else host}{'' if port in (None, usual) else f':{port}'}"


def _is_html(headers: Any) -> bool:
    return any(str(k).lower() == "content-type" and _HTML.search(str(v).lower()) for k, v in headers or [])


class Visit:
    """What happened while the page was open once."""

    def __init__(self) -> None:
        self.hits: list[dict[str, str]] = []
        self.ran: list[str] = []
        self.clicked = False
        self.went: list[str] = []  # addresses the page itself moved to, with a mark in them
        self.csp: set[str] = set()
        self.status: int | None = None
        self.landed = ""
        self.document = ""
        self.loaded = asyncio.Event()
        self.last = time.monotonic()
        self.busy = 0
        self.unread = False
        self.asked: Counter[str] = Counter()
        self.sent: Counter[str] = Counter()
        self.links: list[str] = []
        self.base = "/"


class Trial:
    """One captured page, opened as often as it takes."""

    def __init__(self, item: Mapping[str, Any], known: Mapping[str, str], fetch: Any, send: Any, pacer: Pacer, run: dict[str, Any],
                 login: Mapping[str, Any] | None = None) -> None:
        self.login = login
        self.store: dict[str, dict[str, str]] = {}
        self.item, self.known, self.fetch, self.send, self.pacer, self.run = item, known, fetch, send, pacer, run
        self.page_url = urldefrag(item["url"])[0]
        self.origin = _origin(self.page_url)
        self.mark = f"thk{secrets.token_hex(4)}"
        self.answers: dict[str, tuple[int, list[list[str]], bytes]] = {}
        self.scripts: OrderedDict[str, str] = OrderedDict()
        self.end = time.monotonic() + MAX_SECONDS
        self.problem: Exception | None = None
        self.room = MAX_SENT
        self.looked = 0

    # -- answering the page -----------------------------------------------------------------------

    def _headers(self, asked: Mapping[str, str], document: bool, referrer: str) -> list[list[str]]:
        captured = [[str(k), str(v)] for k, v in self.item["headers"] if not str(k).startswith(":") and str(k).lower() not in _STALE]
        if document:
            headers = [h for h in captured if not (referrer and h[0].lower() == "referer")]
            return [*headers, *([["Referer", referrer]] if referrer else [])]
        headers = [[k, v] for k, v in asked.items() if k.lower() not in ("user-agent", *_STALE)]
        have = {h[0].lower() for h in headers}
        return [*headers, *(h for h in captured if h[0].lower() in ("user-agent", *CREDENTIALS) and h[0].lower() not in have)]

    async def _live(self, url: str, headers: list[list[str]]) -> tuple[int, list[list[str]], bytes] | None:
        if self.run["requests"] >= self.room:
            self._missing(url, f"more than {self.room} requests")
            return None
        self.run["requests"] += 1
        status, answered, body, _ = await self.pacer.send(lambda: self.send("GET", url, headers, b"", self.item["http_version"]))
        if self.store and self.run["login"] != "accepted" and status is not None and any(h[0].lower() == "authorization" for h in headers):
            self.run["login"] = "refused" if status == 401 else "accepted"
        return None if status is None else (status, answered, body)

    def _missing(self, url: str, why: str) -> None:
        text = f"{url[:300]} ({why})"
        if text not in self.run["missing"] and len(self.run["missing"]) < 30:
            self.run["missing"].append(text)

    async def _answer(self, visit: Visit, page: Page, event: dict[str, Any], main: str, referrer: str) -> None:
        request, kind = event["request"], event.get("resourceType")
        url, key = urldefrag(request["url"])[0], event["requestId"]
        document = kind == "Document" and event.get("frameId") == main
        answer = None
        if urlsplit(url).hostname == f"{self.mark}.invalid":
            if document:
                visit.went.append(url)
            if kind == "Script":
                answer = (200, [["Content-Type", "text/javascript"], ["Access-Control-Allow-Origin", "*"]], f"{self.mark}(origin)".encode())
        elif document and visit.status is not None and self.mark in url:
            visit.went.append(url)  # the page moves on with what it was given; the first page is what counts
        elif kind in ("Image", "Font", "Media", "Ping", "Prefetch", "Manifest", "CSPViolationReport", "Other"):
            pass
        elif kind == "EventSource" or _CHANNEL.search(url) or "text/event-stream" in str(request.get("headers")):
            self._missing(url.partition("?")[0], "a live connection, not opened")
        elif request["method"] != "GET":
            self._missing(url, f"{request['method']} is not sent")
        elif url in self.answers:
            answer = self.answers[url]
        elif not document and url in self.known:
            answer = await asyncio.to_thread(self.fetch, self.known[url])
            self.answers[url] = answer
        elif _origin(url) == self.origin and kind in ("XHR", "Fetch") and self.mark not in url and visit.sent[url.partition("?")[0]] >= AGAIN:
            self._missing(url.partition("?")[0], "asked for again and again")
        elif _origin(url) == self.origin and kind != "Stylesheet":
            visit.sent[url.partition("?")[0]] += 1
            answer = await self._live(url, self._headers(request.get("headers") or {}, document, referrer))
            if answer is not None and not (document and referrer):
                self.answers[url] = answer
        elif kind != "Stylesheet":
            self._missing(url, "another site, not captured")
        if answer is None:
            await page.refuse(key)
            return
        status, headers, body = answer
        if document:
            if visit.status is None or 300 <= visit.status < 400:  # not where a script of the page went on to
                visit.status, visit.landed = status, url
            visit.document = text_of(body, headers)
            self.scripts[url] = "\n;\n".join(m.group(2) for m in _INLINE.finditer(visit.document))
        elif kind == "Script":
            self.scripts[url] = text_of(body, headers)
        await page.fulfill(key, status, headers, body)

    # -- one visit ---------------------------------------------------------------------------------

    async def visit(self, browser: Browser, values: Mapping[Input, str], *, prove: bool = False, then: Sequence[Mapping[Input, str]] = ()) -> Visit:
        """Open the page with these values; then: go on to these views of it without loading it again."""
        self.run["visits"] += 1
        visit = Visit()
        url = address(self.page_url, values)
        name = next((v for i, v in values.items() if i.source == "window.name"), None)
        referrer = next((f"https://{self.mark}.invalid/?{v}" for i, v in values.items() if i.source == "referrer"), "")
        report = f"r{secrets.token_hex(6)}"
        tasks: set[asyncio.Task[None]] = set()
        holder: list[Page] = []

        def later(work: Any, counts: bool = True) -> None:
            async def guarded() -> None:
                visit.busy += 1
                try:
                    await work
                except (Throttled, PluginApiError, OSError) as exc:
                    if not isinstance(exc, BrowserProblem):
                        self.problem = self.problem or exc
                finally:
                    visit.busy -= 1
                    if counts:
                        visit.last = time.monotonic()

            task = asyncio.create_task(guarded())
            tasks.add(task)
            task.add_done_callback(tasks.discard)

        async def read_code(script: str) -> None:
            try:
                source = str((await holder[0].call("Debugger.getScriptSource", {"scriptId": script})).get("scriptSource") or "")
            except BrowserProblem:  # it ran and was thrown away before it could be read
                visit.unread = True
                return
            if (at := source.find(self.mark)) >= 0:
                visit.hits.append({"kind": "code", "sink": "eval or Function", "value": source[max(0, at - 20000):at + 5000]})

        def on_event(method: str, event: dict[str, Any]) -> None:
            if method == "Fetch.requestPaused":
                # A page that polls is never still: what it asks for over and over does not count.
                asked = urldefrag(event["request"]["url"])[0]
                visit.asked[asked.partition("?")[0]] += 1
                counts = not _CHANNEL.search(asked) and visit.asked[asked.partition("?")[0]] <= AGAIN
                if counts:
                    visit.last = time.monotonic()
                later(self._respond(visit, holder[0], event, main, referrer), counts)
                return
            if method.startswith(("Page.", "Debugger.")) or method == "Runtime.bindingCalled":
                visit.last = time.monotonic()
            if method == "Page.loadEventFired":
                visit.loaded.set()
            elif method == "Page.javascriptDialogOpening":
                later(holder[0].call("Page.handleJavaScriptDialog", {"accept": False}))
            elif method in ("Debugger.scriptParsed", "Debugger.scriptFailedToParse") and not event.get("url") and not prove and event.get("length", 0) < 2_000_000:
                later(read_code(event["scriptId"]))
            elif method == "Runtime.bindingCalled":
                if event["name"] == self.mark:
                    visit.ran.append(str(event.get("payload")))
                elif event["name"] == report:
                    told = json.loads(event["payload"])
                    if "csp" in told:
                        visit.csp.add(str(told["csp"]))
                    elif len(visit.hits) < 500:
                        visit.hits.append(told)

        page = await browser.page(on_event)
        holder.append(page)
        main = page.target
        try:
            await asyncio.gather(
                page.call("Page.enable"), page.call("Runtime.enable"), page.call("Fetch.enable", {"patterns": [{"urlPattern": "*"}]}),
                page.call("Network.enable"), page.call("Network.setBypassServiceWorker", {"bypass": True}),
                page.call("Runtime.addBinding", {"name": report}), page.call("Debugger.enable"), page.call("Debugger.setSkipAllPauses", {"skip": True}))
            if prove:
                await page.call("Runtime.addBinding", {"name": self.mark})
            await page.call("Page.addScriptToEvaluateOnNewDocument", {
                "source": _WATCH % {"report": json.dumps(report), "mark": json.dumps(self.mark), "name": json.dumps(name)}})
            if self.store:
                await page.call("Page.addScriptToEvaluateOnNewDocument", {"source": _STORE % (json.dumps(self.origin), json.dumps(self.store))})
            for cookie in self._cookies():
                with contextlib.suppress(BrowserProblem):  # one the browser does not accept
                    await page.call("Network.setCookie", cookie)
            opened = asyncio.create_task(page.call("Page.navigate", {
                "url": url, **({"referrer": referrer, "referrerPolicy": "unsafeUrl"} if referrer else {})}))
            await self._settle(visit, opened)
            if any(i.source == "message" for i in values):
                await self._post(page, values)
                await self._settle(visit)
            if not values:
                with contextlib.suppress(BrowserProblem, ValueError):
                    told = await page.call("Runtime.evaluate", {"expression": _VIEWS, "returnByValue": True})
                    views = json.loads((told.get("result") or {}).get("value") or "{}")
                    visit.links, visit.base = [str(link) for link in views.get("links") or []], str(views.get("base") or "/")
            end = time.monotonic() + VIEWS_WITHIN
            for view in then:
                if time.monotonic() > min(end, self.end):
                    self.run["cut"] = True
                    break
                self.looked += 1
                self.run["step"] = f"looking through the views of the page ({self.looked} of {self.run['views']})"
                visit.asked.clear()
                visit.loaded.clear()
                visit.last = time.monotonic()
                url = address(self.page_url, view)
                if urlsplit(url).fragment:
                    going = page.call("Page.navigate", {"url": url})
                else:
                    going = page.call("Runtime.evaluate", {"expression": _GO % json.dumps(url)})
                await self._settle(visit, asyncio.create_task(going), VIEW_WITHIN)
            if prove and self.origin not in visit.ran:
                clicked = await page.call("Runtime.evaluate", {"expression": _CLICK % json.dumps(self.mark), "returnByValue": True})
                if (clicked.get("result") or {}).get("value"):
                    await asyncio.sleep(0.3)
                    visit.clicked = self.origin in visit.ran
        finally:
            for task in list(tasks):
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            await page.close()
        if self.problem is not None:
            raise self.problem
        return visit

    def _cookies(self) -> list[dict[str, str]]:
        """The cookies of the captured request, for scripts that read them."""
        pairs = [p.strip().partition("=") for k, v in self.item["headers"] if str(k).lower() == "cookie" for p in str(v).split(";")]
        return [{"name": name, "value": value, "url": self.page_url} for name, _, value in pairs if name]

    async def _respond(self, visit: Visit, page: Page, event: dict[str, Any], main: str, referrer: str) -> None:
        try:
            await self._answer(visit, page, event, main, referrer)
        except BaseException:
            await asyncio.shield(page.refuse(event["requestId"]))
            raise

    async def _settle(self, visit: Visit, opened: asyncio.Task[Any] | None = None, within: float = LOAD_WITHIN) -> None:
        end = min(self.end, time.monotonic() + within)

        def there() -> bool:
            if opened is None or visit.loaded.is_set() or visit.went:
                return True
            # Without a loader it only went to another fragment: nothing is loaded.
            return opened.done() and (opened.exception() is not None or not opened.result().get("loaderId"))

        try:
            # A page that moves on before it has loaded, and is kept from it, never says that it has.
            while time.monotonic() < end and self.problem is None and (
                    visit.busy or time.monotonic() - visit.last < QUIET or not there()):
                await asyncio.sleep(0.05)
        finally:
            if opened is not None:
                if not opened.done():
                    opened.cancel()
                await asyncio.gather(opened, return_exceptions=True)

    async def _post(self, page: Page, values: Mapping[Input, str]) -> None:
        messages: dict[tuple[str, bool], tuple[Any, bool, dict[str, str]]] = {}
        for item, value in values.items():
            if item.source == "message":
                messages.setdefault((json.dumps(item.shape), item.as_text), (item.shape, item.as_text, {}))[2][item.name] = value
        # A name that begins with the site's own, which an attacker can have: passes a check for the start only.
        origin = f"https://{urlsplit(self.page_url).hostname}.{self.mark}.invalid"
        lines = "".join(
            f"dispatchEvent(new MessageEvent('message', {{ data: {json.dumps(message(*m))}, origin: {json.dumps(origin)}, source: window }}));\n"
            for m in messages.values())
        await page.call("Runtime.evaluate", {"expression": lines + "//# sourceURL=thornhook:message"})

    # -- the whole trial ---------------------------------------------------------------------------

    async def go(self, browser: Browser) -> None:
        run = self.run
        run["step"] = "opening the page"
        plain = await self.visit(browser, {})
        self._usable(plain)
        if self.login:
            store = login_storage(list(self.scripts.values()), self.login["token"], self.login["answer"])
            if any(store.values()):
                self.store = store
                run["login"], run["step"] = "used", "opening the page with the login"
                self.answers = {url: answer for url, answer in self.answers.items() if url in self.scripts}  # not what it was told without one
                plain = await self.visit(browser, {})
        inputs = self._inputs()
        run["step"] = f"looking where {len(inputs)} inputs arrive"
        marked = {item: f"{item.base}{self.mark}{number}z" for number, item in enumerate(inputs)}
        first = await self.visit(browser, marked)
        if first.status != plain.status:  # the server minds parameters it does not know
            marked = {i: v for i, v in marked.items() if i.source != "query" or i.base}
            first = await self.visit(browser, marked)
        for _ in range(3):
            if not first.unread:
                break
            again = await self.visit(browser, marked)
            first.hits += again.hits
            first.unread = again.unread
        found = self._arrived(first, inputs)
        scripts = list(self.scripts.values())
        views = route_inputs(routes(scripts, [*plain.links, run["fragment"]], plain.base), view_names(scripts, parameter_names(scripts)))
        run["views"] = len(views)
        if views:
            inputs = [item for view in views for item in view]
            numbers = {item: number for number, item in enumerate(inputs)}
            self.room = VIEWS_SENT
            marks = [{item: f"{self.mark}{numbers[item]}z" for item in view} for view in views]
            try:
                async with asyncio.TaskGroup() as tabs:
                    seen = [tabs.create_task(self.visit(browser, {}, then=marks[n::VIEW_TABS])) for n in range(min(VIEW_TABS, len(marks)))]
            except BaseExceptionGroup as several:
                raise several.exceptions[0] from None
            self.room = MAX_SENT
            for tab in seen:
                found += self._arrived(tab.result(), inputs)
            # An address nobody declared often shows the first view: name the plain, short one.
            found.sort(key=lambda f: (_ORDER.get(f[1], 9), ":" in f[0].route, len(f[0].route)))
        run["arrives"] = [{"source": i.told, "sink": sink} for i, _, sink, _ in found][:30]
        proven: set[tuple[str, ...]] = set()
        for number, (item, kind, sink, before) in enumerate(found, 1):
            same = (item.name, sink, before[-60:]) if item.route else ("",)  # one part of the page, shown in several views
            if (item.source, item.name, item.route) in proven or same in proven:
                continue
            run["step"] = f"trying what arrives ({number} of {len(found)})"
            if await self._prove(browser, item, kind, sink, before):
                proven.add((item.source, item.name, item.route))
                if item.route:
                    proven.add(same)
        text = "\n".join(self.scripts.values())
        if not views and not any(p[0] == "hash" for p in proven) and re.search(r"\blocation\b|document\.URL", text):
            # Old jQuery takes a fragment with markup for markup, but one with a plain word for an id.
            await self._prove(browser, Input("hash"), "markup", "a selector", "", blind=True)

    def _usable(self, visit: Visit) -> None:
        before = self.item["status"]
        if visit.status is None:
            raise DomError("the page could not be opened: no answer from the server")
        if visit.status in REFUSED and before not in REFUSED:
            raise DomError(f"the login of the captured request does not work any more: {before} when captured, {visit.status} now")
        if urldefrag(visit.landed)[0] != self.page_url and before and before < 300:
            raise DomError(f"the page now leads to {visit.landed[:200]}: the login of the captured request may have ended")

    def _inputs(self) -> list[Input]:
        scripts = [s for s in self.scripts.values() if s.strip()]
        present = dict(parse_qsl(urlsplit(self.page_url).query, keep_blank_values=True))
        names = [n for n in parameter_names(scripts) if n not in present]
        text = "\n".join(scripts)
        out = [Input("query", name, value) for name, value in present.items()]
        out += [Input("query", name) for name in names]
        out.append(Input("hash"))
        if re.search(r"\bhash\b|\bhref\b|\bURL\b", text):
            out += [Input("hash", name) for name in [*present, *names]]
        if re.search(r"\bname\b", text):
            out.append(Input("window.name"))
        if "referrer" in text:
            out.append(Input("referrer"))
        return out + message_inputs(scripts)

    def _arrived(self, visit: Visit, inputs: Sequence[Input]) -> list[tuple[Input, str, str, str]]:
        """(input, kind, sink, what stands before it), what matters most first."""
        out: dict[tuple[str, ...], tuple[Input, str, str, str]] = {}
        base = visit.landed or self.page_url
        hits = visit.hits + [{"kind": "address", "sink": "location", "value": url} for url in visit.went]
        for hit in hits:
            value, places = hit["value"], {}
            for match in re.finditer(rf"{self.mark}(\d+)z", hit["value"]):
                if int(match.group(1)) < len(inputs):
                    places.setdefault(int(match.group(1)), match.start())
            if len(places) > _WHOLE_ADDRESS:  # the address as a whole: one parameter and the fragment stand for all
                kept: dict[str, int] = {}
                for number in places:
                    kept.setdefault(inputs[number].source, number)
                places = {number: places[number] for number in kept.values()}
            for number, at in places.items():
                item, before = inputs[number], value[:at]
                if hit["kind"] in ("address", "script") and not starts_there(value, before, item.base, base):
                    continue
                out.setdefault((item.source, item.name, item.route, hit["kind"]), (item, hit["kind"], hit["sink"], before))
        return sorted(out.values(), key=lambda f: _ORDER.get(f[1], 9))

    async def _prove(self, browser: Browser, item: Input, kind: str, sink: str, before: str, blind: bool = False) -> bool:
        held = False
        for proof in proofs(kind, before, self.mark)[:1 if blind else 5]:
            if self.run["visits"] >= MAX_VISITS or time.monotonic() > self.end:
                self.run["cut"] = True
                return False
            value = proof if kind in ("address", "script") else item.base + proof
            visit = await self.visit(browser, {item: value}, prove=True)
            if self.origin in visit.ran:
                self._found("after a click" if visit.clicked else "runs", item, sink, value, reflected=proof in visit.document)
                return True
            if any(urlsplit(u).hostname == f"{self.mark}.invalid" for u in visit.went):
                self._found("redirect", item, sink, value)
                return True
            if kind in ("markup", "code", "script") and visit.csp and any(proof in h["value"] for h in visit.hits):
                held = True
                blocked = value
        if held:
            self._found("held back", item, sink, blocked)
        return held

    def _found(self, result: str, item: Input, sink: str, value: str, reflected: bool = False) -> None:
        self.run["results"].append({
            "result": result, "source": item.told, "name": item.name, "sink": "the answer of the server" if reflected else sink,
            "reflected": reflected, "proof": shown_proof(item, self.page_url, value, self.mark)})


_TOLD = {
    "runs": ("high", "certain", "Script of an attacker runs in this page. It was run in a browser."),
    "after a click": ("medium", "certain", "Script of an attacker runs in this page after a click on a link or button of it. It was run in a browser."),
    "redirect": ("medium", "certain", "The page sends the visitor to any address an attacker chooses. A javascript: address did not run."),
    "held back": ("low", "firm", "Markup or script of an attacker arrives intact, and only the Content-Security-Policy of the page keeps it from running."),
}


def issue(url: str, found: Mapping[str, Any]) -> ScanIssue:
    severity, confidence, about = _TOLD[found["result"]]
    what = "DOM-based open redirect" if found["result"] == "redirect" else "Cross-site scripting" if found["reflected"] else "DOM-based XSS"
    if found["result"] == "held back":
        what += " held back by the Content-Security-Policy"
    page = url.partition("?")[0]
    return ScanIssue(
        title=f"{what}: {found['source']} reaches {found['sink']}",
        severity=severity, confidence=confidence, parameter=found["name"] or None,
        detail=f"{about}\n\nPage: {url}\nFrom: {found['source']}\nTo: {found['sink']}\n\nTo repeat it:\n{found['proof']}",
        remediation="Compare the address with a list of allowed ones, or accept only paths of this site." if found["result"] == "redirect" else
                    "Write the value as text (textContent), or clean it with a maintained sanitizer such as DOMPurify first.",
        evidence={"url": url, "source": found["source"], "sink": found["sink"], "proof": found["proof"]},
        fingerprint=f"thornhook:dom:{page}|{found['source']}|{found['sink']}|{found['result'] == 'redirect'}"[:500])


class Dom:
    def __init__(self, context: PluginContext, pacer: Pacer, send: Any = None, browser: Any = Browser) -> None:
        self.context, self.pacer, self.browser = context, pacer, browser
        self.send = send or (lambda *args: replay_send(*args, source="replay"))
        self.runs: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self.one = asyncio.Semaphore(1)  # a browser takes a few hundred MB

    # -- the history -----------------------------------------------------------------------------

    def _pages(self, body: int = 0, pages: int = PAGES) -> Any:
        cursor, anchor = None, None
        for _ in range(pages):
            page = self.context.flows.page(limit=100, cursor=cursor, anchor=anchor, in_scope_only=False, body_limit=body)
            anchor, cursor = page.get("anchor", anchor), page.get("next_cursor")
            yield from page.get("items", [])
            if not page.get("has_more") or not cursor:
                return

    def _known(self) -> dict[str, str]:
        """Captured GET answers by address, the newest of each."""
        out: dict[str, str] = {}
        for item in self._pages():
            if item.get("method") == "GET" and item.get("status_code") == 200:
                out.setdefault(urldefrag(str(item.get("url")))[0], str(item.get("flow_id")))
        return out

    def _login(self, origin: str) -> dict[str, Any] | None:
        """The newest token that this page sent to its server, and the JSON it came in."""
        token = ""
        for item in self._pages():
            sent = {str(k).lower(): str(v) for k, v in item.get("request_headers") or []}
            if item.get("status_code") in REFUSED or origin not in (_origin(str(item.get("url"))), sent.get("origin"), _origin(sent.get("referer") or "http://-")):
                continue
            if (m := _SCHEME.match(sent.get("authorization", ""))) or (m := re.match(r"(\S{8,})$", sent.get("x-auth-token", ""))):
                token = m.group(1)
                break
        if not token:
            return None
        answer = None
        for item in self._pages(65536, 5):
            body = str(item.get("response_body") or "")
            if token in body and body.lstrip()[:1] == "{":
                with contextlib.suppress(ValueError):
                    answer = json.loads(body)
                    break
        return {"token": token, "answer": answer}

    def _captured(self, flow_id: str) -> tuple[int, list[list[str]], bytes]:
        flow = self.context.flows.get(flow_id, in_scope_only=False)
        return int(flow.get("status_code") or 200), list(flow.get("response_headers") or []), stored_request(flow, flow_id)["response"]

    def _page_of(self, url: str) -> str:
        """The newest captured page at this address, or that loads the script at it."""
        pages: dict[str, str] = {}
        referrers: dict[str, None] = {}
        for item in self._pages():
            if item.get("method") != "GET" or not item.get("status_code") or item["status_code"] >= 300:
                continue
            at = urldefrag(str(item.get("url")))[0]
            if _is_html(item.get("response_headers")):
                if at == url:
                    return str(item.get("flow_id"))
                pages.setdefault(at, str(item.get("flow_id")))
            elif at == url:
                referrers.update({str(v): None for k, v in item.get("request_headers") or [] if str(k).lower() == "referer"})
        for referrer in referrers:
            if referrer in pages:
                return pages[referrer]
        for item in self._pages(65536, 5):
            if item.get("method") == "GET" and item.get("status_code") == 200 and _is_html(item.get("response_headers")):
                at = str(item.get("url"))
                if any(urljoin(at, s) == url for s in re.findall(r"""(?i)<script\b[^>]*?\bsrc\s*=\s*["']?([^"'\s>]+)""", str(item.get("response_body") or ""))):
                    return str(item.get("flow_id"))
        raise DomError("no captured page was found that loads this script: open one through the proxy first")

    # -- the check -------------------------------------------------------------------------------

    def _stored(self, flow_id: Any) -> dict[str, Any]:
        if not isinstance(flow_id, str) or not flow_id:
            raise DomError("select a captured page first")
        try:
            flow = self.context.flows.get(flow_id, in_scope_only=False)
        except PluginApiError as exc:
            raise DomError(str(exc)) from exc
        item = stored_request(flow, flow_id)
        if item["method"] != "GET":
            raise DomError(f"only pages opened with GET can be tried, this was {item['method']}")
        if not _is_html(flow.get("response_headers")):
            raise DomError("this is not a page: the answer is not HTML")
        return item

    async def check(self, scan: ActiveScanContext) -> list[ScanIssue]:
        flow_id = str(scan.request.get("flow_id") or "")
        run = self.runs.get(flow_id)
        if run is None or run["over"]:  # started from Lanius's own scanner
            run = self._entry(flow_id, str(scan.request.get("url") or ""), False)
        run["begun"] = True
        BY_AGENT.set(run["agent"])  # the scan job is a task of its own
        try:
            item = await asyncio.to_thread(self._stored, flow_id)
            run["step"] = "waiting for another page"
            async with self.one:
                run["step"] = "starting the browser"
                known = await asyncio.to_thread(self._known)
                login = await asyncio.to_thread(self._login, _origin(item["url"]))
                async with self.browser() as browser:
                    await Trial(item, known, self._captured, self.send, self.pacer, run, login).go(browser)
        except asyncio.CancelledError:
            run["error"] = "the scan was stopped"
            raise
        except (Throttled, PluginApiError, OSError) as exc:
            # Not the check's fault: raising would make Lanius suspend it after a few.
            run["error"] = str(exc) or "not tested: no answer in time"
            self.context.log.warning("%s stopped: %s", CHECK, exc)
        except Exception as exc:
            run["error"] = str(exc) or type(exc).__name__
            raise
        finally:
            run["over"] = True
            run["step"] = ""
        return [issue(run["url"], found) for found in run["results"]]

    def _entry(self, flow_id: str, url: str, agent: bool) -> dict[str, Any]:
        run = {"flow_id": flow_id, "url": url, "at": time.time(), "queued": time.monotonic(), "begun": False, "over": False, "agent": agent, "step": "waiting",
               "visits": 0, "requests": 0, "arrives": [], "results": [], "missing": [], "views": 0, "login": None, "fragment": "", "cut": False, "error": None}
        self.runs.pop(flow_id, None)
        self.runs[flow_id] = run
        while len(self.runs) > MAX_RUNS:
            self.runs.popitem(last=False)
        return run

    # -- actions -----------------------------------------------------------------------------------

    async def begin(self, event: Mapping[str, Any]) -> dict[str, Any]:
        """Try one captured page: flow_id, or url of a page or of a script that a page loads."""
        flow_id = event.get("flow_id")
        url, fragment = urldefrag(str(event.get("url") or ""))
        if not flow_id and url:
            flow_id = await asyncio.to_thread(self._page_of, url)
        item = await asyncio.to_thread(self._stored, flow_id)
        before = self.runs.get(flow_id)
        if before is None or self._settle(before)["over"]:
            run = self._entry(flow_id, item["url"], BY_AGENT.get())
            run["fragment"] = f"#{fragment}" if fragment else ""
            try:
                await self.context.scanner.start(CHECK, flow_id, concurrency=1, requests_per_second=await self.pacer.rate())
                run["queued"] = time.monotonic()
            except Exception as exc:  # out of scope, scanner off
                run.update(error=str(exc) or type(exc).__name__, over=True, step="")
        return {"flow_id": flow_id, **self.status({})}

    @staticmethod
    def _settle(run: dict[str, Any]) -> dict[str, Any]:
        """End a run whose scan job was stopped before it reached the check: nothing else would."""
        if not run["begun"] and not run["over"] and time.monotonic() - run["queued"] > BEGIN_WITHIN:
            run.update(error="the scan was stopped before it began", over=True, step="")
        return run

    def status(self, _event: Mapping[str, Any]) -> dict[str, Any]:
        return {"runs": [{k: v for k, v in self._settle(run).items() if k not in ("queued", "begun", "agent", "told")} for run in reversed(self.runs.values())]}

    async def by_agent(self, flow_id: str) -> dict[str, Any]:
        BY_AGENT.set(True)
        agent_limits((await asyncio.to_thread(self._stored, flow_id))["url"])
        agent_room(AGENT_ROOM, "One page takes about that many.")
        before = self.runs.get(flow_id)
        if before is None or before.get("told"):  # not one that ended after the last call
            await self.begin({"flow_id": flow_id})
        end = time.monotonic() + MCP_WAIT
        while time.monotonic() < end and not self.runs[flow_id]["over"]:
            await asyncio.sleep(0.2)
        self.runs[flow_id]["told"] = self.runs[flow_id]["over"]
        return next(r for r in self.status({})["runs"] if r["flow_id"] == flow_id)


def start(context: PluginContext) -> list[Any]:
    dom = Dom(context, shared_pacer(context))
    context.scanner.register_active(
        CHECK, "Thornhook: DOM-based XSS in a browser", dom.check, request_level=True,
        description="Opens the page in a headless browser and tries whether what an attacker sets in its address, window name or messages runs as script. Needs Chrome, Chromium, Edge or Brave.")
    context.actions.register("dom-start", "DOM XSS: try a page in a browser", dom.begin, locations=("plugin",))
    context.actions.register("dom-status", "DOM XSS: pages tried", dom.status, locations=("plugin",))

    async def dom_check(flow_id: str) -> dict[str, Any]:
        """flow_id: a captured page (GET, HTML). Call again to go on waiting when "over" is false."""
        return await dom.by_agent(flow_id)

    context.mcp.register_tool("dom_check", dom_check, description=(
        "Prove DOM-based XSS: opens a captured page in a headless browser, finds where its parameters, fragment, window name, referrer and messages arrive, and tries values that run script there. "
        "results holds what ran, with a proof to repeat it. Use it on pages for which scripts_host lists flows."), read_only=False)
    return []


SPEC = ModuleSpec(
    id="dom",
    title="DOM XSS in a browser",
    summary="Opens a page in a headless browser and proves whether what an attacker controls runs as script.",
    start=start,
)

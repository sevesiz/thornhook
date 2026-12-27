"""Extra active scanner checks (see checks_logic.py for what they send).

CORS trust, host header override, 401/403 bypass, path traversal and
response header injection; injection.py adds SQL injection, cross-site
scripting and template injection. Open redirects are left to the official
Dynamic Audit plugin.

They are ordinary Lanius active checks: they run only when a scan is started,
from the Issues tab or from the Thornhook tab. Those that fill insertion
points send through the scan job. The others need more than the job's sender
allows (a changed path, or a header together with a cache buster), so they
resend through the engine themselves, GET and HEAD only; Lanius's scope
guard sees those too. Every request of every check also waits for the
project's Thornhook rate (common_pace.py).
"""

from __future__ import annotations

import asyncio
import math
import secrets
import time
from collections import OrderedDict
from typing import Any, Awaitable, Callable, Mapping
from urllib.parse import parse_qsl, urlsplit

from lanius_sdk import ActiveScanContext, PluginApiError, PluginContext, ScanIssue

from .checks_logic import (
    CANARY_DOMAIN,
    HOST_HEADERS,
    IP_HEADERS,
    TRAVERSAL_PAYLOADS,
    URL_HEADERS,
    bypass_paths,
    cacheable,
    cors_origins,
    cors_trusts,
    file_leak,
    has_header,
    host_reflection,
    host_value,
    opened,
    replace_header,
    split_payloads,
    takes_a_file,
    with_path,
)
from .common_flows import unknown
from .common_pace import BY_AGENT, Pacer, Throttled, agent_limits, agent_room, shared_pacer
from .common_replay import GATEWAY, REFUSED, ended_login, replay_send, stored_request, unanswered, with_cache_buster
from .injection import SQL_REQUESTS, SSTI_REQUESTS, XSS_REQUESTS, Injection
from .injection_logic import takes_a_value
from .spec import ModuleSpec

READ_METHODS = ("GET", "HEAD")
POINT_KINDS = ("query", "form", "json", "path")
MAX_RUNS = 250
MAX_AT_ONCE = 40  # requests one MCP call may scan
MCP_WAIT = 20.0  # an MCP call has 30 s
MCP_GRACE = 5.0  # for a login probe under way when the time is up

Response = tuple[Any, list[list[str]], bytes, Any]


class ChecksError(PluginApiError):
    pass


class LoginEnded(ChecksError):
    pass


TURNED_AWAY = 5  # requests in a row


def usable(before: int | None, answers: list[Any], worst: int = GATEWAY) -> None:
    """Refuse to call something clean when no probe reached the application or got past the login."""
    if answers and all(a in REFUSED for a in answers) and before not in REFUSED:
        raise LoginEnded(f"every probe was refused ({answers[0]}): the server refuses these requests, or the login of the captured request does not work any more")
    if answers and all(a is not None and 300 <= a < 400 for a in answers) and before and before < 300:
        raise LoginEnded(f"every probe was redirected ({answers[0]}): the login of the captured request may have ended")
    reason = unanswered(answers, before, worst)
    if reason:
        raise ChecksError(reason)
    if before and before < 300:
        turned_away = 0
        for answer in reversed(answers):
            if answer not in REFUSED and not 300 <= answer < 400:
                break
            turned_away += 1
        if turned_away >= TURNED_AWAY:
            raise ChecksError(f"not fully tested: the last {turned_away} of {len(answers)} requests were refused or redirected ({answers[-1]}). "
                              "The login may have ended on the way, or a filter stopped them")


BEGIN_WITHIN = 10.0  # seconds; the engine starts a scan job at once


def settle(run: dict[str, Any]) -> dict[str, Any]:
    """End a run whose scan job was stopped before it reached the check: nothing else would."""
    if not run.get("begun") and not run.get("over") and time.monotonic() - run.get("queued", math.inf) > BEGIN_WITHIN:
        run.update(error="the scan was stopped before it began", over=True)
    return run


def running(run: Mapping[str, Any]) -> bool:
    """Whether results can still come in; an error on one input does not end a run."""
    return not run.get("over") and run["done"] < run["total"]


def requests_needed(item: Mapping[str, Any], checks: list[str]) -> dict[str, int]:
    """The most each check sends for a captured GET request, without repeats for a busy server."""
    parts = urlsplit(item["url"])
    segments = [s for s in parts.path.split("/") if s]
    values = parse_qsl(parts.query, keep_blank_values=True)
    points = [*values, *((str(i), s) for i, s in enumerate(segments, 1))]
    tried = len(values) + sum(takes_a_value("path", str(i), s, len(segments)) for i, s in enumerate(segments, 1))
    most = {
        "check-cors": len(cors_origins(parts.hostname or "")),
        "check-host": len(HOST_HEADERS),
        "check-bypass": 3 + len(URL_HEADERS) + len(IP_HEADERS) + len(bypass_paths(parts.path or "/")) if item["status"] in (401, 403) else 0,
        "check-traversal": len(TRAVERSAL_PAYLOADS) * sum(takes_a_file(name, value) for name, value in points),
        "check-header-injection": len(split_payloads("", "X")) * len(points),
        "check-sql": SQL_REQUESTS * tried,
        "check-xss": XSS_REQUESTS * tried,
        "check-ssti": SSTI_REQUESTS * tried,
    }
    return {check: most[check] for check in checks}


class Checks:
    def __init__(self, context: PluginContext, pacer: Pacer, send: Any = None) -> None:
        self.context = context
        # Sent as Replay, so a session handling rule keeps the probes logged in.
        self.send = send or (lambda *args: replay_send(*args, source="replay"))
        self.pacer = pacer
        self.runs: OrderedDict[tuple[str, str], dict[str, Any]] = OrderedDict()

    # -- plumbing ----------------------------------------------------------------------

    def _request(self, scan: ActiveScanContext) -> dict[str, Any] | None:
        """The stored request to vary, or None when resending it could change data."""
        flow_id = str(scan.request.get("flow_id") or "")
        try:
            item = stored_request(self.context.flows.get(flow_id, in_scope_only=False), flow_id)
        except PluginApiError as exc:
            raise ChecksError(str(exc)) from exc
        return item if item["method"] in READ_METHODS else None

    async def _probe(self, item: Mapping[str, Any], *, url: str | None = None, headers: list[list[str]] | None = None) -> Response:
        return await self.pacer.send(lambda: self.send(
            item["method"], with_cache_buster(url or item["url"], secrets.token_hex(4)),
            headers if headers is not None else item["headers"], item["body"], item["http_version"],
        ))

    def tracked(self, check_id: str, handler: Callable[[ActiveScanContext], Awaitable[list[ScanIssue]]]) -> Any:
        """The handler, reporting its progress to the Thornhook tab."""

        async def run(scan: ActiveScanContext) -> list[ScanIssue]:
            entry = self.runs.get((check_id, str(scan.request.get("flow_id") or "")))
            if entry is not None:
                entry["begun"] = True
            BY_AGENT.set(bool(entry and entry.get("agent")))  # the scan job is a task of its own
            try:
                issues = await handler(scan)
            except asyncio.CancelledError:
                if entry is not None:
                    entry.update(error="the scan was stopped", over=True)
                raise
            except (Throttled, PluginApiError, OSError) as exc:  # OSError: also a timeout
                # Not the check's fault: raising would make Lanius suspend it after a few.
                if entry is not None:
                    entry["error"] = str(exc) or "not tested: no answer in time"
                self.context.log.warning("%s stopped: %s", check_id, exc)
                return []
            except Exception as exc:
                if entry is not None:
                    entry["error"] = str(exc) or type(exc).__name__
                raise
            finally:
                if entry is not None:
                    entry["done"] += 1
            if entry is not None:
                entry["issues"] += [issue.title for issue in issues]
            return issues

        return run

    # -- request-level checks -------------------------------------------------------------

    async def cors(self, scan: ActiveScanContext) -> list[ScanIssue]:
        item = self._request(scan)
        if item is None:
            return []
        trusted = []
        answers = []
        for origin, who in cors_origins(urlsplit(item["url"]).hostname or ""):
            status, headers, _, _ = await self._probe(item, headers=replace_header(item["headers"], "Origin", origin))
            answers.append(status)
            if cors_trusts(origin, headers):
                trusted.append((origin, who))
                if origin == f"https://{CANARY_DOMAIN}":
                    break  # any origin is trusted: the narrower ones add nothing
        if not trusted:
            usable(item["status"], answers, 500)
            return []
        return [ScanIssue(
            title="CORS lets other sites read responses with the user's credentials",
            severity="high", confidence="firm",
            detail=(f"{item['url']} answers Access-Control-Allow-Origin with the requested origin and allows credentials. "
                    f"Trusted: {'; '.join(f'{who} ({origin})' for origin, who in trusted)}. A page there can read this "
                    "response as the visiting user, as far as the session cookie's SameSite attribute lets it be sent."),
            remediation="Compare Origin with a fixed list of full origins, and do not allow null.",
            evidence={"url": item["url"], "origins": [origin for origin, _ in trusted]},
            fingerprint=f"thornhook:cors:{urlsplit(item['url'])._replace(query='').geturl()}",
        )]

    async def host_override(self, scan: ActiveScanContext) -> list[ScanIssue]:
        item = self._request(scan)
        if item is None:
            return []
        answers = []
        for name in HOST_HEADERS:
            canary = f"th{secrets.token_hex(4)}.{CANARY_DOMAIN}"
            status, headers, body, _ = await self._probe(
                item, headers=replace_header(item["headers"], name, host_value(name, canary)))
            answers.append(status)
            where = host_reflection(canary, headers, body)
            if where is None:
                continue
            shared = cacheable(headers)
            return [ScanIssue(
                title="Links are built from a client-supplied host" + (" on a cacheable page" if shared else ""),
                severity="high" if shared else "medium", confidence="firm",
                detail=(f"A made-up host sent in {name} came back in {where} of {item['url']} (status {status}). "
                        + ("The answer looks cacheable: if the header is not part of the cache key, one request can change "
                           "the page for other visitors. This was not tried; each probe used its own cache key. " if shared else "")
                        + "Check password reset and other emailed links, which often use the same value."),
                remediation="Build absolute URLs from a configured host name and ignore forwarded host headers from clients.",
                evidence={"url": item["url"], "header": name, "reflected_in": where, "cacheable": shared},
                fingerprint=f"thornhook:host:{urlsplit(item['url'])._replace(query='').geturl()}",
            )]
        usable(item["status"], answers, 500)
        return []

    async def access_bypass(self, scan: ActiveScanContext) -> list[ScanIssue]:
        item = self._request(scan)
        if item is None or item["status"] not in (401, 403):
            return []
        status, _, refused, _ = await self._probe(item)
        usable(item["status"], [status], 500)
        if status not in (401, 403):
            return []  # not refused any more: nothing to get around
        parts = urlsplit(item["url"])
        path = parts.path or "/"

        def found(how: str, status: int, sent: Mapping[str, Any]) -> list[ScanIssue]:
            return [ScanIssue(
                title="Access restriction can be bypassed", severity="high", confidence="firm",
                detail=(f"{item['method']} {item['url']} is refused, but {how} answers {status} with a different page. "
                        "The rule in front and the application read the request differently. Compare the two answers in history."),
                remediation="Enforce access in the application itself, on the path it finally resolves, and drop override headers from clients.",
                evidence={"url": item["url"], "refused_status": item["status"], "status": status, **sent},
                fingerprint=f"thornhook:bypass:{parts._replace(query='').geturl()}",
            )]

        # What the site answers for a page that does not exist, and for its
        # front page: getting either of those is not getting in.
        missing_path = f"{path.rstrip('/').rpartition('/')[0]}/th{secrets.token_hex(6)}"
        no_page, _, missing, _ = await self._probe(item, url=with_path(item["url"], missing_path))
        front_url = with_path(item["url"], "/")
        no_front, _, front, _ = await self._probe(item, url=front_url)
        if no_page is None or no_front is None:
            raise ChecksError("not tested: no answer for the pages the others are compared with")
        answers = []
        for name in URL_HEADERS:
            status, _, body, _ = await self._probe(item, url=front_url, headers=replace_header(item["headers"], name, path))
            answers.append(status)
            if opened(status, body, refused, (missing, front)):
                return found(f"asking for / with {name}: {path}", status, {"header": name})
        for name in IP_HEADERS:
            status, _, body, _ = await self._probe(item, headers=replace_header(item["headers"], name, "127.0.0.1"))
            answers.append(status)
            if opened(status, body, refused, (missing, front)):
                return found(f"the same request with {name}: 127.0.0.1", status, {"header": name})
        for variant in bypass_paths(path):
            status, _, body, _ = await self._probe(item, url=with_path(item["url"], variant))
            answers.append(status)
            if opened(status, body, refused, (missing, front)):
                return found(f"the path {variant}", status, {"path": variant})
        usable(item["status"], answers)
        return []

    # -- insertion point checks, sent by the scan job ------------------------------------------

    async def traversal(self, scan: ActiveScanContext) -> list[ScanIssue]:
        point = scan.insertion_point
        if point.kind not in POINT_KINDS or not takes_a_file(point.name, point.base_value):
            return []
        before = str(scan.request.get("response_body") or "")
        answers: list[Any] = []
        for payload in TRAVERSAL_PAYLOADS:
            response = await self.pacer.send(lambda: scan.send(payload))
            answers.append(response.get("status_code"))
            leaked = file_leak(str(response.get("response_body") or ""), before)
            if leaked:
                return [ScanIssue(
                    title="Path traversal reads files on the server", severity="high", confidence="certain",
                    detail=f"Setting the {point.kind} value {point.name} to {payload} returned the contents of {leaked}.",
                    remediation="Map the value to a fixed list of files, or resolve the path and check that it stays in the intended directory.",
                    parameter=point.name, evidence={"payload": payload, "file": leaked},
                )]
        usable(scan.request.get("status_code"), answers)
        return []

    async def header_injection(self, scan: ActiveScanContext) -> list[ScanIssue]:
        point = scan.insertion_point
        if point.kind not in POINT_KINDS:
            return []
        marker = f"X-Thornhook-{secrets.token_hex(4)}"
        answers: list[Any] = []
        for payload in split_payloads(point.base_value, marker):
            response = await self.pacer.send(lambda: scan.send(payload))
            answers.append(response.get("status_code"))
            if has_header(response.get("response_headers") or [], marker):
                return [ScanIssue(
                    title="Response header injection", severity="high", confidence="certain",
                    detail=(f"A line break in the {point.kind} value {point.name} added a header of our choice to the response. "
                            "An attacker's link can set cookies or replace the page."),
                    remediation="Reject or encode CR and LF before a value is written into a response header.",
                    parameter=point.name, evidence={"payload": payload.encode("unicode_escape").decode()},
                )]
        usable(scan.request.get("status_code"), answers)
        return []

    # -- actions ---------------------------------------------------------------------------------

    def open(self, event: Mapping[str, Any]) -> dict[str, Any]:
        return {"ui": {"view": "main", "mode": "tab", "context": {
            "module": "checks", "flow_id": self._flow_id(event), "opened": time.time(),
        }}}

    @staticmethod
    def _flow_id(event: Mapping[str, Any]) -> str:
        flow_id = event.get("flow_id")
        if not isinstance(flow_id, str) or not flow_id:
            raise ChecksError("select a captured request first")
        return flow_id

    def describe(self, event: Mapping[str, Any]) -> dict[str, Any]:
        flow_id = self._flow_id(event)
        try:
            item = stored_request(self.context.flows.get(flow_id, in_scope_only=False), flow_id)
        except PluginApiError as exc:
            raise ChecksError(str(exc)) from exc
        return {
            "method": item["method"], "url": item["url"], "status": item["status"],
            "reads_only": item["method"] in READ_METHODS,
            "checks": [{"id": c[0], "title": c[1], "about": c[2], "request_level": c[3]} for c in CATALOGUE],
        }

    async def begin(self, event: Mapping[str, Any]) -> dict[str, Any]:
        flow_id = self._flow_id(event)
        about = self.describe(event)
        known = {c[0]: c for c in CATALOGUE}
        wanted = [c for c in event.get("checks") or [] if c in known]
        if not wanted:
            raise ChecksError("pick at least one check")
        if not about["reads_only"] and not event.get("allow_unsafe"):
            raise ChecksError(f"{about['method']} can change data: confirm that it may be sent many times")
        item = stored_request(self.context.flows.get(flow_id, in_scope_only=False), flow_id)
        problem = await ended_login(item, lambda: self._probe(item))
        if problem:
            raise LoginEnded(problem)
        for check_id in wanted:
            key = (check_id, flow_id)
            before = self.runs.get(key)
            if before is not None and running(settle(before)):
                continue
            # Listed before the job starts: it can finish before start() returns.
            entry = {"check": check_id, "title": known[check_id][1], "flow_id": flow_id, "url": about["url"],
                     "at": time.time(), "done": 0, "total": 1, "issues": [], "error": None, "agent": BY_AGENT.get()}
            self.runs.pop(key, None)
            self.runs[key] = entry
            try:
                job = await self.context.scanner.start(
                    check_id, flow_id, concurrency=2, requests_per_second=await self.pacer.rate())
                entry["total"] = int(job.get("total") or 1)
                entry["queued"] = time.monotonic()
            except asyncio.CancelledError:  # the caller did not wait for it
                entry["queued"] = time.monotonic()
                raise
            except Exception as exc:  # no insertion points, out of scope, scanner off
                entry.update(error=str(exc) or type(exc).__name__, over=True)
        while len(self.runs) > MAX_RUNS:
            self.runs.popitem(last=False)
        return self.status({})

    async def sweep(self, flow_ids: list[str], checks: list[str]) -> dict[str, Any]:
        """Several requests at once, answered when done or after a while, without the noise."""
        known = [c[0] for c in CATALOGUE]
        if not flow_ids or len(flow_ids) > MAX_AT_ONCE:
            raise ChecksError(f"give 1 to {MAX_AT_ONCE} flow_ids")
        checks = [c if c in known else f"check-{c.replace('_', '-')}" for c in checks]
        if any(c not in known for c in checks):
            raise ChecksError(f"checks are {', '.join(known)}; leave the list empty for all")
        skipped: dict[str, str] = {}
        BY_AGENT.set(True)
        wanted = checks or known
        needed = dict.fromkeys(wanted, 0)
        each: dict[str, int] = {}  # with the one request that tries the captured login first
        missing = []
        for flow_id in dict.fromkeys(flow_ids):
            try:
                item = stored_request(self.context.flows.get(flow_id, in_scope_only=False), flow_id)
            except PluginApiError as exc:
                if "not found" in str(exc):
                    missing.append(flow_id)
                else:
                    skipped[flow_id] = str(exc)
                continue
            if item["method"] not in READ_METHODS:
                skipped[flow_id] = f"{item['method']} can change data, so agents do not scan it; the person can, from the Thornhook tab"
                continue
            each[flow_id] = 1
            for check, count in requests_needed(item, wanted).items():
                needed[check] += count
                each[flow_id] += count
        if missing:
            skipped.update(await asyncio.to_thread(unknown, self.context.flows, missing))
        total = sum(each.values())
        agent_room(total, f"By check: {', '.join(f'{c} {n}' for c, n in needed.items() if n)}. "
                          f"By flow_id: {', '.join(f'{f} {n}' for f, n in each.items())}. Leave some out, or give fewer checks_to_run.")
        busy = ""
        end = time.monotonic() + MCP_WAIT
        for flow_id in each:
            if not busy and time.monotonic() > end:
                busy = "no time left in this call; scan it with another one"
            if busy:
                skipped[flow_id] = busy
                continue
            try:
                agent_limits(str(self.describe({"flow_id": flow_id})["url"]))
                await asyncio.wait_for(self.begin({"flow_id": flow_id, "checks": checks or known}), end + MCP_GRACE - time.monotonic())
            except TimeoutError:
                skipped[flow_id] = "no answer in time to the request that tries its login; scan it again later"
            except PluginApiError as exc:
                skipped[flow_id] = str(exc)
            except Throttled as exc:  # what was started is still reported
                skipped[flow_id] = busy = str(exc)
        return {**await self.outcome(max(0.0, end - time.monotonic()), set(flow_ids)), "not_scanned": skipped, "requests_up_to": total}

    async def outcome(self, wait: float, flow_ids: set[str] | None = None) -> dict[str, Any]:
        def runs() -> list[dict[str, Any]]:
            return [settle(r) for r in self.runs.values() if flow_ids is None or r["flow_id"] in flow_ids]

        end = time.monotonic() + wait
        while time.monotonic() < end and any(running(r) for r in runs()):
            await asyncio.sleep(0.2)
        clean = [r for r in runs() if not r["error"] and r["done"] >= r["total"] and not r["issues"]]
        return {
            "found": [{k: r[k] for k in ("check", "url", "flow_id", "issues")} for r in runs() if r["issues"]],
            "still_running": sum(running(r) for r in runs()),
            "nothing_found": len(clean),
            "errors": [{"check": r["check"], "url": r["url"], "error": r["error"]} for r in runs()
                       if r["error"] and "insertion point" not in r["error"].lower()],
        }

    def status(self, _event: Mapping[str, Any]) -> dict[str, Any]:
        return {"runs": [dict(settle(run)) for run in reversed(self.runs.values())]}


# id, title, about, request level
CATALOGUE: tuple[tuple[str, str, str, bool], ...] = (
    ("check-cors", "CORS trust", "Does another site get to read this response with the user's cookies? 4 requests.", True),
    ("check-host", "Host header override", "Do links on the page follow X-Forwarded-Host and similar headers? 5 requests, each with its own cache key.", True),
    ("check-bypass", "401/403 bypass", "Only for a refused request: other spellings of the path and proxy override headers. Up to 22 requests.", True),
    ("check-traversal", "Path traversal", "Inputs that look like a file name: tries to read /etc/passwd or win.ini. Up to 6 requests per input.", False),
    ("check-header-injection", "Response header injection", "Line breaks in every input. 3 requests per input.", False),
    ("check-sql", "SQL injection", "A quote, then conditions that are always true or always false. They only narrow a query and never change data by themselves. Mostly 3 to 9 requests per input, up to 17.", False),
    ("check-xss", "Cross-site scripting", "Where does the value land in the page, and would a script run there? 1 request per input, up to 7 when it comes back.", False),
    ("check-ssti", "Template injection", "A multiplication in the syntax of common template engines. 1 request per input, up to 8 when the server fails or calculates.", False),
)


def start(context: PluginContext) -> list[Any]:
    checks = Checks(context, shared_pacer(context))
    injection = Injection(checks.pacer, usable)
    handlers = {
        "check-sql": injection.sql, "check-xss": injection.xss, "check-ssti": injection.ssti,
        "check-cors": checks.cors, "check-host": checks.host_override, "check-bypass": checks.access_bypass,
        "check-traversal": checks.traversal, "check-header-injection": checks.header_injection,
    }
    for check_id, title, about, request_level in CATALOGUE:
        context.scanner.register_active(
            check_id, f"Thornhook: {title}", checks.tracked(check_id, handlers[check_id]),
            description=about, request_level=request_level,
        )
    actions = context.actions
    actions.register("checks-open", "Scan with Thornhook checks", checks.open, locations=("history", "flow", "request"))
    actions.register("checks-describe", "Checks: request", checks.describe, locations=("plugin",))
    actions.register("checks-start", "Checks: start", checks.begin, locations=("plugin",))
    actions.register("checks-status", "Checks: progress", checks.status, locations=("plugin",))

    async def checks_start(flow_ids: list[str], checks_to_run: list[str] | None = None) -> dict[str, Any]:
        return await checks.sweep(flow_ids, checks_to_run or [])

    async def checks_status() -> dict[str, Any]:
        """Findings and progress of all Thornhook scans so far."""
        return await checks.outcome(5.0)

    context.mcp.register_tool("checks_start", checks_start, description=(
        f"Scan up to {MAX_AT_ONCE} captured GET requests in one call and get the findings: CORS trust, host header override, 401/403 bypass, "
        "path traversal, response header injection, SQL injection, cross-site scripting, template injection. Give one flow_id for each endpoint that takes input, answers with user data or was refused. "
        "Leave checks_to_run out for all; that takes about 10 requests for each flow_id, 12 more for each query value and 3 to 12 for each path segment, and the budget must have room for up to 35 for each. A request whose login has ended is reported, not scanned."))
    context.mcp.register_tool("checks_status", checks_status, description="Progress of Thornhook scanner checks.", read_only=True)
    return []


SPEC = ModuleSpec(
    id="checks",
    title="Scanner checks",
    summary="CORS trust, host header override, 401/403 bypass, path traversal, header, SQL and template injection, cross-site scripting.",
    start=start,
)

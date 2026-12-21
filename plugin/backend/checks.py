"""Extra active scanner checks (see checks_logic.py for what they send).

CORS trust, host header override, 401/403 bypass, path traversal and
response header injection. SQL errors, reflection, template injection and
open redirects are left to the official Dynamic Audit plugin.

They are ordinary Lanius active checks: they run only when a scan is started,
from the Issues tab or from the Thornhook tab. The two that fill insertion
points send through the scan job. The others need more than the job's sender
allows (a changed path, or a header together with a cache buster), so they
resend through the engine themselves, GET and HEAD only; Lanius's scope
guard sees those too. Every request of every check also waits for the
project's Thornhook rate (common_pace.py).
"""

from __future__ import annotations

import secrets
import time
from collections import OrderedDict
from typing import Any, Awaitable, Callable, Mapping
from urllib.parse import urlsplit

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
from .common_pace import Pacer, Throttled, shared_pacer
from .common_replay import replay_send, stored_request, with_cache_buster
from .spec import ModuleSpec

READ_METHODS = ("GET", "HEAD")
POINT_KINDS = ("query", "form", "json", "path")
MAX_RUNS = 50

Response = tuple[Any, list[list[str]], bytes, Any]


class ChecksError(PluginApiError):
    pass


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
            try:
                issues = await handler(scan)
            except Throttled as exc:
                # Not the check's fault: raising would make Lanius suspend it after a few.
                if entry is not None:
                    entry["error"] = str(exc)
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
        for origin, who in cors_origins(urlsplit(item["url"]).hostname or ""):
            _, headers, _, _ = await self._probe(item, headers=replace_header(item["headers"], "Origin", origin))
            if cors_trusts(origin, headers):
                trusted.append((origin, who))
                if origin == f"https://{CANARY_DOMAIN}":
                    break  # any origin is trusted: the narrower ones add nothing
        if not trusted:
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
        for name in HOST_HEADERS:
            canary = f"th{secrets.token_hex(4)}.{CANARY_DOMAIN}"
            status, headers, body, _ = await self._probe(
                item, headers=replace_header(item["headers"], name, host_value(name, canary)))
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
        return []

    async def access_bypass(self, scan: ActiveScanContext) -> list[ScanIssue]:
        item = self._request(scan)
        if item is None or item["status"] not in (401, 403):
            return []
        status, _, refused, _ = await self._probe(item)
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
        _, _, missing, _ = await self._probe(item, url=with_path(item["url"], missing_path))
        front_url = with_path(item["url"], "/")
        _, _, front, _ = await self._probe(item, url=front_url)
        for name in URL_HEADERS:
            status, _, body, _ = await self._probe(item, url=front_url, headers=replace_header(item["headers"], name, path))
            if opened(status, body, refused, (missing, front)):
                return found(f"asking for / with {name}: {path}", status, {"header": name})
        for name in IP_HEADERS:
            status, _, body, _ = await self._probe(item, headers=replace_header(item["headers"], name, "127.0.0.1"))
            if opened(status, body, refused, (missing, front)):
                return found(f"the same request with {name}: 127.0.0.1", status, {"header": name})
        for variant in bypass_paths(path):
            status, _, body, _ = await self._probe(item, url=with_path(item["url"], variant))
            if opened(status, body, refused, (missing, front)):
                return found(f"the path {variant}", status, {"path": variant})
        return []

    # -- insertion point checks, sent by the scan job ------------------------------------------

    async def traversal(self, scan: ActiveScanContext) -> list[ScanIssue]:
        point = scan.insertion_point
        if point.kind not in POINT_KINDS or not takes_a_file(point.name, point.base_value):
            return []
        before = str(scan.request.get("response_body") or "")
        for payload in TRAVERSAL_PAYLOADS:
            response = await self.pacer.send(lambda: scan.send(payload))
            leaked = file_leak(str(response.get("response_body") or ""), before)
            if leaked:
                return [ScanIssue(
                    title="Path traversal reads files on the server", severity="high", confidence="certain",
                    detail=f"Setting the {point.kind} value {point.name} to {payload} returned the contents of {leaked}.",
                    remediation="Map the value to a fixed list of files, or resolve the path and check that it stays in the intended directory.",
                    parameter=point.name, evidence={"payload": payload, "file": leaked},
                )]
        return []

    async def header_injection(self, scan: ActiveScanContext) -> list[ScanIssue]:
        point = scan.insertion_point
        if point.kind not in POINT_KINDS:
            return []
        marker = f"X-Thornhook-{secrets.token_hex(4)}"
        for payload in split_payloads(point.base_value, marker):
            response = await self.pacer.send(lambda: scan.send(payload))
            if has_header(response.get("response_headers") or [], marker):
                return [ScanIssue(
                    title="Response header injection", severity="high", confidence="certain",
                    detail=(f"A line break in the {point.kind} value {point.name} added a header of our choice to the response. "
                            "An attacker's link can set cookies or replace the page."),
                    remediation="Reject or encode CR and LF before a value is written into a response header.",
                    parameter=point.name, evidence={"payload": payload.encode("unicode_escape").decode()},
                )]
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
        for check_id in wanted:
            key = (check_id, flow_id)
            running = self.runs.get(key)
            if running is not None and running["error"] is None and running["done"] < running["total"]:
                continue
            # Listed before the job starts: it can finish before start() returns.
            entry = {"check": check_id, "title": known[check_id][1], "flow_id": flow_id, "url": about["url"],
                     "at": time.time(), "done": 0, "total": 1, "issues": [], "error": None}
            self.runs.pop(key, None)
            self.runs[key] = entry
            try:
                job = await self.context.scanner.start(
                    check_id, flow_id, concurrency=2, requests_per_second=await self.pacer.rate())
                entry["total"] = int(job.get("total") or 1)
            except Exception as exc:  # no insertion points, out of scope, scanner off
                entry["error"] = str(exc) or type(exc).__name__
        while len(self.runs) > MAX_RUNS:
            self.runs.popitem(last=False)
        return self.status({})

    def status(self, _event: Mapping[str, Any]) -> dict[str, Any]:
        return {"runs": [dict(run) for run in reversed(self.runs.values())]}


# id, title, about, request level
CATALOGUE: tuple[tuple[str, str, str, bool], ...] = (
    ("check-cors", "CORS trust", "Does another site get to read this response with the user's cookies? 4 requests.", True),
    ("check-host", "Host header override", "Do links on the page follow X-Forwarded-Host and similar headers? 5 requests, each with its own cache key.", True),
    ("check-bypass", "401/403 bypass", "Only for a refused request: other spellings of the path and proxy override headers. Up to 22 requests.", True),
    ("check-traversal", "Path traversal", "Inputs that look like a file name: tries to read /etc/passwd or win.ini. Up to 6 requests per input.", False),
    ("check-header-injection", "Response header injection", "Line breaks in every input. 3 requests per input.", False),
)


def start(context: PluginContext) -> list[Any]:
    checks = Checks(context, shared_pacer(context))
    handlers = {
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

    async def checks_start(flow_id: str, checks_to_run: list[str]) -> dict[str, Any]:
        """Scan one captured GET or HEAD request. Checks: check-cors, check-host, check-bypass, check-traversal, check-header-injection."""
        return await checks.begin({"flow_id": flow_id, "checks": checks_to_run})

    def checks_status() -> dict[str, Any]:
        """Progress and findings of recent Thornhook scans, newest first."""
        return checks.status({})

    context.mcp.register_tool("checks_start", checks_start, description="Run Thornhook scanner checks on a captured request.")
    context.mcp.register_tool("checks_status", checks_status, description="Progress of Thornhook scanner checks.", read_only=True)
    return []


SPEC = ModuleSpec(
    id="checks",
    title="Scanner checks",
    summary="CORS trust, host header override, 401/403 bypass, path traversal and response header injection.",
    start=start,
)

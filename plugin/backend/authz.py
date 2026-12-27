"""Authorization testing (the Autorize idea, for Lanius).

While it runs, every authenticated request to the listed hosts that comes
through the proxy is sent again once per profile (another user's session,
no credentials, ...), and each response is compared with the original:
"bypassed" when it matches, "enforced" when access is refused, "unclear"
otherwise. Results stay in the project. A request can also be tested from
HTTP history, and a result reported as an Issue, which tests it again as a
request-level active check.

Requests are resent the way Lanius Replay sends them (mitmproxy's
ReplayHandler), so they pass through every addon, including Lanius's scope
guard, and appear in HTTP history. By default only GET, HEAD and OPTIONS are
resent: replaying a POST as another user can change data.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import threading
import time
from typing import Any, Awaitable, Callable, Mapping
from urllib.parse import urlsplit

from lanius_sdk import ActiveScanContext, PluginApiError, PluginContext, ScanIssue

from .authz_compare import (
    ANONYMOUS,
    ProfileError,
    SAFE_METHODS,
    apply_profile,
    should_test,
    validate_profile,
    verdict,
)
from .common_access import compare_access, login_of, requests_needed
from .common_flows import unknown
from .common_pace import BY_AGENT, Pacer, agent_limits, agent_room, shared_pacer
from .common_replay import decompressed, location_of, replay_send as common_send, stored_request
from .regex_guard import problem
from .spec import ModuleSpec

CONFIG_KEY = "authz.config"
RESULTS_KEY = "authz.results"
MAX_RESULTS = 500
MAX_RESULTS_SIZE = 900_000  # one stored value may have 1 MiB
MAX_PROFILES = 10
MAX_DETECTOR = 500
QUEUE_SIZE = 200
WORKERS = 2
REPORT_CHECK = "authz-report"
MARK = "thornhook.authz"
MAX_COMPARED = 40
MCP_SECONDS = 22.0  # an MCP call has 30 s

# (method, url, headers, body, http_version) -> (status, headers, body, flow id)
Sender = Callable[[str, str, list[list[str]], bytes, str], Awaitable[tuple[int | None, list[list[str]], bytes, str | None]]]


class AuthzError(PluginApiError):
    pass


class _Stopped(Exception):
    """The person stopped the testing this request was captured for."""


def _default_config() -> dict[str, Any]:
    return {"running": False, "hosts": [], "unsafe_methods": False, "detector": "", "anonymous": True, "profiles": []}


async def replay_send(method: str, url: str, headers: list[list[str]], body: bytes, http_version: str) -> tuple[int | None, list[list[str]], bytes, str | None]:
    """Resend through the engine, marked so this module's own hook skips it."""
    return await common_send(method, url, headers, body, http_version, source="thornhook-authz", marks={MARK: True})


class Authz:
    def __init__(self, context: PluginContext, pacer: Pacer, send: Sender = replay_send) -> None:
        self.context = context
        self.pacer = pacer
        self.send = send
        self.queue: asyncio.Queue[dict[str, Any]] | None = None
        self.workers: list[Any] = []
        self.seen: set[str] = set()
        self.round = 0  # goes up with every stop: what was captured before it is not sent any more
        self.stats = {"queued": 0, "tested": 0, "dropped": 0, "skipped": 0}
        # Read on every proxied response, so kept in memory, not re-read from the project.
        self._config: dict[str, Any] | None = None
        # Workers record from threads; without this two results can overwrite each other.
        self._results_lock = threading.Lock()

    # -- configuration ---------------------------------------------------------

    def config(self) -> dict[str, Any]:
        if self._config is None:
            self._config = {**_default_config(), **self.context.storage.get(CONFIG_KEY, {})}
            try:
                self._detector(self._config["detector"])
            except AuthzError as exc:  # saved by another version
                self.context.log.warning("the saved enforcement pattern is not used: %s", exc)
                self._config["detector"] = ""
        return self._config

    def profiles(self, config: Mapping[str, Any] | None = None) -> list[dict[str, Any]]:
        config = config or self.config()
        return ([ANONYMOUS] if config.get("anonymous", True) else []) + list(config.get("profiles") or [])

    @staticmethod
    def _detector(pattern: str) -> str:
        if len(pattern) > MAX_DETECTOR:
            raise AuthzError(f"the enforcement pattern is longer than {MAX_DETECTOR} characters")
        try:
            re.compile(pattern)
        except re.error as exc:
            raise AuthzError(f"invalid enforcement pattern: {exc}") from exc
        reason = problem(pattern)
        if reason:
            raise AuthzError(f"enforcement pattern: {reason}")
        return pattern

    def save_config(self, event: Mapping[str, Any]) -> dict[str, Any]:
        config = dict(self.config())
        if "hosts" in event:
            hosts = [str(h).strip().lower().lstrip(".") for h in event.get("hosts") or [] if str(h).strip()]
            if any(not re.match(r"^[a-z0-9.-]{1,253}$|^\[[0-9a-f:]+\]$", h) for h in hosts):
                raise AuthzError("hosts are names like app.example.com (subdomains included)")
            config["hosts"] = hosts[:50]
        if "unsafe_methods" in event:
            config["unsafe_methods"] = bool(event["unsafe_methods"])
        if "anonymous" in event:
            config["anonymous"] = bool(event["anonymous"])
        if "detector" in event:
            config["detector"] = self._detector(str(event.get("detector") or ""))
        if "profiles" in event:
            try:
                profiles = [validate_profile(_unmask(p, config["profiles"])) for p in event.get("profiles") or []]
            except ProfileError as exc:
                raise AuthzError(str(exc)) from exc
            if len({p["id"] for p in profiles}) != len(profiles):
                raise AuthzError("profile ids must be unique")
            config["profiles"] = profiles[:MAX_PROFILES]
        if "running" in event:
            running = bool(event["running"])
            if running and not config["hosts"]:
                raise AuthzError("list the hosts to test before starting")
            if running and not self.profiles(config):
                raise AuthzError("add a profile before starting")
            config["running"] = running
        self.context.storage.set(CONFIG_KEY, config)
        if self.config()["running"] and not config["running"]:
            self.round += 1
        self._config = config
        return self.state({})

    def state(self, _event: Mapping[str, Any]) -> dict[str, Any]:
        config = self.config()
        return {
            **config,
            # Credentials are shown masked; the editor sends them back only when changed.
            "profiles": [{**p, "set": [[k, _mask(v)] for k, v in p["set"]]} for p in config["profiles"]],
            "stats": {**self.stats, "waiting": self.queue.qsize() if self.queue else 0},
        }

    def profile_values(self, event: Mapping[str, Any]) -> dict[str, Any]:
        """One profile with its header values, for editing."""
        profile_id = event.get("id")
        for profile in self.config()["profiles"]:
            if profile["id"] == profile_id:
                return profile
        raise AuthzError("no such profile")

    # -- capture -> queue ---------------------------------------------------------

    def response(self, flow: Any) -> None:
        """mitmproxy hook: queue an authenticated, captured request for testing."""
        if flow.metadata.get(MARK) or flow.is_replay or flow.response is None:
            return
        config = self.config()
        if not config["running"]:
            return
        request = flow.request
        headers = [[k, v] for k, v in request.headers.items(multi=True)]
        reason = should_test(request.method, request.host, request.path, headers, config)
        if reason is None and not 200 <= flow.response.status_code < 400:
            reason = "original was not successful"
        if reason is not None:
            self.stats["skipped"] += 1
            return
        self.enqueue({
            "flow_id": flow.id, "method": request.method, "url": request.pretty_url, "headers": headers,
            "body": request.raw_content or b"", "http_version": request.http_version,
            "status": flow.response.status_code, "response": decompressed(flow.response.raw_content or b"", flow.response.headers.items(multi=True)), "round": self.round,
            "location": flow.response.headers.get("location", ""),
        })

    def _key(self, item: Mapping[str, Any]) -> str:
        """The same request under the same settings; new credentials are worth another test."""
        config = self.config()
        asked = json.dumps([item["method"], item["url"], self.profiles(config), config["detector"]])
        return hashlib.sha256(asked.encode() + b"\0" + item["body"]).hexdigest()

    def enqueue(self, item: dict[str, Any], *, force: bool = False) -> bool:
        key = self._key(item)
        if key in self.seen and not force:
            return False
        if self.queue is None:
            self.queue = asyncio.Queue(QUEUE_SIZE)
            for _ in range(WORKERS):
                self.workers.append(self.context.tasks.create(self._worker()))
        try:
            self.queue.put_nowait({**item, "key": key})
        except asyncio.QueueFull:
            self.stats["dropped"] += 1
            return False
        self.seen.add(key)
        self.stats["queued"] += 1
        return True

    async def _worker(self) -> None:
        assert self.queue is not None
        while True:
            item = await self.queue.get()
            try:
                result = await self.test(item)
                if any(outcome["verdict"] == "error" for outcome in result["results"]):
                    self.seen.discard(item["key"])  # tried again when it comes by
                await asyncio.to_thread(self._record, result)
            except _Stopped:
                self.seen.discard(item["key"])
            except Exception:  # one bad request must not stop the worker
                self.context.log.warning("authorization test failed for %s", item.get("url"), exc_info=True)
            finally:
                self.queue.task_done()

    # -- testing --------------------------------------------------------------------

    async def test(self, item: Mapping[str, Any]) -> dict[str, Any]:
        config = self.config()
        outcomes = []

        async def send(headers: list[list[str]]) -> Any:
            # Looked at right before sending: the wait for its turn can be long.
            if item.get("round", self.round) != self.round:
                raise _Stopped
            return await self.send(item["method"], item["url"], headers, item["body"], item.get("http_version") or "HTTP/1.1")

        for profile in self.profiles(config):
            headers = apply_profile(item["headers"], profile)
            try:
                status, response_headers, body, flow_id = await self.pacer.send(lambda: send(headers))
                error = None
            except _Stopped:
                raise
            except Exception as exc:  # timeout, scope guard, connection, server too busy
                status, response_headers, body, flow_id, error = None, [], b"", None, str(exc) or type(exc).__name__
            result, score = verdict(item["status"], item["response"], status, body, location_of(response_headers), config["detector"],
                                    original_location=item.get("location", ""), method=item["method"])
            outcomes.append({
                "profile": profile["id"], "name": profile["name"], "status": status, "length": len(body),
                "similarity": round(score, 3), "verdict": result, "flow_id": flow_id, "error": error,
            })
        self.stats["tested"] += 1
        return {
            "flow_id": item["flow_id"], "method": item["method"], "url": item["url"], "status": item["status"],
            "length": len(item["response"]), "at": time.time(), "results": outcomes,
        }

    def _record(self, result: Mapping[str, Any]) -> None:
        with self._results_lock:
            results = self.context.storage.get(RESULTS_KEY, [])
            results.append(dict(result))
            kept, size = 0, 0
            for entry in reversed(results[-MAX_RESULTS:]):
                size += len(json.dumps(entry)) + 2
                if size > MAX_RESULTS_SIZE:
                    break
                kept += 1
            self.context.storage.set(RESULTS_KEY, results[len(results) - kept:])

    # -- actions ----------------------------------------------------------------------

    def results(self, event: Mapping[str, Any]) -> dict[str, Any]:
        wanted = event.get("verdict")
        items = self.context.storage.get(RESULTS_KEY, [])
        if wanted:
            items = [r for r in items if any(o["verdict"] == wanted for o in r["results"])]
        return {"results": list(reversed(items)), "stats": self.state({})["stats"]}

    def clear(self, _event: Mapping[str, Any]) -> dict[str, Any]:
        with self._results_lock:
            self.context.storage.set(RESULTS_KEY, [])
        self.seen.clear()
        return {"cleared": True}

    def _stored(self, flow_id: str) -> dict[str, Any]:
        try:
            flow = self.context.flows.get(flow_id, in_scope_only=False)
        except PluginApiError as exc:
            raise AuthzError(str(exc)) from exc
        return stored_request(flow, flow_id)

    async def compare(self, flow_ids: list[str], accounts: Mapping[str, str]) -> dict[str, Any]:
        """For agents: many captured requests, each with every account and without a login."""
        if not flow_ids or len(flow_ids) > MAX_COMPARED or len(accounts) > MAX_PROFILES:
            raise AuthzError(f"give 1 to {MAX_COMPARED} flow_ids and up to {MAX_PROFILES} accounts")
        BY_AGENT.set(True)
        stored: dict[str, Mapping[str, Any]] = {}
        missing, wrong = [], {}
        for flow_id in dict.fromkeys([*accounts.values(), *flow_ids]):
            try:
                stored[flow_id] = await asyncio.to_thread(self.context.flows.get, flow_id, in_scope_only=False)
            except PluginApiError as exc:
                if "not found" in str(exc):
                    missing.append(flow_id)
                else:
                    wrong[flow_id] = str(exc)
        if missing:
            wrong.update(await asyncio.to_thread(unknown, self.context.flows, missing))
        for name, flow_id in accounts.items():
            if flow_id in wrong:
                raise AuthzError(f"account {name}: {wrong[flow_id]}")
        logins = {}
        for name, flow_id in accounts.items():
            logins[name] = login_of(stored[flow_id])
            if not logins[name]:
                raise AuthzError(f"the request given for {name} carries no login")
        items = [await asyncio.to_thread(stored_request, stored[flow_id], flow_id) for flow_id in dict.fromkeys(flow_ids) if flow_id in stored]
        if not items:
            raise AuthzError("; ".join(list(wrong.values())[:5]))
        sites = {urlsplit(item["url"]).netloc for item in items} | {urlsplit(stored_request(stored[f], f)["url"]).netloc for f in accounts.values()}
        if len(sites) != 1:
            raise AuthzError("all requests and accounts must be of the same host: a login is not sent anywhere else")
        for item in items:
            agent_limits(item["url"])
        needed = requests_needed(items, logins)
        agent_room(needed, f"Give fewer flow_ids (each takes up to {len(logins) + 1}) or fewer accounts.")

        async def send(item: Mapping[str, Any], headers: list[list[str]], _account: str) -> tuple[Any, bytes, Any]:
            status, _, body, new_id = await self.pacer.send(lambda: self.send(item["method"], item["url"], headers, item["body"], item["http_version"]))
            return status, body, new_id

        out = await compare_access(items, logins, send, MCP_SECONDS)
        out["not_tested"].update(wrong)
        return {**out, "requests_up_to": needed}

    def _check_method(self, item: Mapping[str, Any]) -> None:
        if item["method"] not in SAFE_METHODS and not self.config()["unsafe_methods"]:
            raise AuthzError(f"{item['method']} can change data: allow other methods in the Authorization settings first")

    async def begin(self, event: Mapping[str, Any]) -> dict[str, Any]:
        return self.test_flow(event)  # async, so that the queue and its workers start on the engine's loop

    def test_flow(self, event: Mapping[str, Any]) -> dict[str, Any]:
        flow_id = event.get("flow_id")
        if not isinstance(flow_id, str) or not flow_id:
            raise AuthzError("select a captured request first")
        item = self._stored(flow_id)
        self._check_method(item)
        if not self.profiles():
            raise AuthzError("add a profile first")
        queued = self.enqueue(item, force=True)
        return {"queued": queued, "ui": {"view": "main", "mode": "tab", "context": {"module": "authz", "opened": time.time()}}}

    async def report(self, event: Mapping[str, Any]) -> dict[str, Any]:
        flow_id = event.get("flow_id")
        if not isinstance(flow_id, str) or not flow_id:
            raise AuthzError("no request given")
        return dict(await self.context.scanner.start(REPORT_CHECK, flow_id, concurrency=1, requests_per_second=await self.pacer.rate()))

    async def report_check(self, scan: ActiveScanContext) -> list[ScanIssue]:
        """Request-level active check: test again and report what is still open."""
        flow_id = str(scan.request.get("flow_id") or "")
        item = self._stored(flow_id)
        if item["method"] not in SAFE_METHODS and not self.config()["unsafe_methods"]:
            return []
        result = await self.test(item)
        await asyncio.to_thread(self._record, result)
        issues = []
        for outcome in result["results"]:
            if outcome["verdict"] != "bypassed":
                continue
            anonymous = outcome["profile"] == "anonymous"
            issues.append(ScanIssue(
                title="Access without credentials" if anonymous else f"Access as {outcome['name']}",
                severity="high" if anonymous else "medium",
                confidence="firm" if outcome["similarity"] == 1.0 else "tentative",
                detail=(f"{item['method']} {item['url']} answered {outcome['status']} with "
                        f"{outcome['similarity']:.0%} of the original response when sent "
                        + ("without credentials." if anonymous else f"with the {outcome['name']} profile's credentials.")
                        + " Check that this user should not see this data: public or shared resources also match."),
                remediation="Check authorization on the server for every request, against the session's own user.",
                parameter=outcome["profile"],
                evidence={"url": item["url"], "original_status": item["status"], "status": outcome["status"],
                          "similarity": outcome["similarity"], "replayed_flow": outcome["flow_id"]},
                fingerprint=f"thornhook:authz:{outcome['profile']}:{item['method']}:{item['url']}",
            ))
        return issues


def _mask(value: str) -> str:
    return value if len(value) <= 8 else value[:4] + "..." + value[-2:]


def _unmask(profile: Mapping[str, Any], stored: list[dict[str, Any]]) -> dict[str, Any]:
    """Keep a stored header value that comes back in its masked form unchanged."""
    before = next((p for p in stored if p["id"] == profile.get("id")), None)
    if before is None:
        return dict(profile)
    values = [(name.lower(), value) for name, value in before["set"]]
    headers = []
    for item in profile.get("set") or []:
        name, value = (list(item) + ["", ""])[:2]
        # Two headers can share a name: each stored one is used once.
        match = next((v for v in values if v[0] == str(name).lower() and value == _mask(v[1])), None)
        if match is not None:
            values.remove(match)
        headers.append([name, match[1] if match is not None else value])
    return {**profile, "set": headers}


class _Addon:
    def __init__(self, authz: Authz) -> None:
        self.authz = authz

    def response(self, flow: Any) -> None:
        self.authz.response(flow)


def start(context: PluginContext) -> list[Any]:
    authz = Authz(context, shared_pacer(context))
    actions = context.actions
    actions.register("authz-test", "Test authorization with Thornhook", authz.begin, locations=("history", "flow", "request"))
    actions.register("authz-state", "Authorization: settings", authz.state, locations=("plugin",))
    actions.register("authz-save", "Authorization: save settings", authz.save_config, locations=("plugin",))
    actions.register("authz-profile", "Authorization: profile values", authz.profile_values, locations=("plugin",))
    actions.register("authz-results", "Authorization: results", authz.results, locations=("plugin",))
    actions.register("authz-clear", "Authorization: clear results", authz.clear, locations=("plugin",))
    actions.register("authz-report", "Authorization: report as issue", authz.report, locations=("plugin",))
    context.scanner.register_active(
        REPORT_CHECK, "Thornhook authorization check", authz.report_check,
        description="Sends the selected request again with each Thornhook profile and reports access that is not refused.",
        request_level=True,
    )

    def authz_results(verdict: str = "") -> dict[str, Any]:
        """Authorization test results, newest first; verdict filters to bypassed, enforced, unclear or error."""
        return authz.results({"verdict": verdict})

    async def authz_test(flow_id: str) -> dict[str, Any]:
        """Queue one captured request to be sent again with each authorization profile."""
        result = await authz.begin({"flow_id": flow_id})
        return {"queued": result["queued"]}

    async def access_compare(flow_ids: list[str], accounts: dict[str, str] | None = None) -> dict[str, Any]:
        return await authz.compare(flow_ids, accounts or {})

    context.mcp.register_tool("access_compare", access_compare, description=(
        f"Who else gets these answers? Sends up to {MAX_COMPARED} captured GET requests again as each account and without a login, and returns only the exceptions. "
        "accounts: a name of your choice and a flow_id of a request made by, or a sign-in of, that user, such as {\"member\": \"...\", \"other company\": \"...\"}. "
        "The quickest way to find missing authorization: give every GET that carries an id or returns data of a user or company, and at least one account from another company."))
    context.mcp.register_tool("authz_results", authz_results, description="Authorization test results.", read_only=True)
    context.mcp.register_tool("authz_test", authz_test, description="Test one captured request with the profiles the person has set up. To compare accounts from captured traffic use access_compare.")
    return [_Addon(authz)]


SPEC = ModuleSpec(
    id="authz",
    title="Authorization",
    summary="Resend authenticated requests as other users or none and flag access that is not refused.",
    start=start,
)

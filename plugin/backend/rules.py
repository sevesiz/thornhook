"""Your own checks from a text file (see rules_logic.py for the format).

One text holds all rules, kept as the user wrote it, comments included, and
shared by all projects. Passive rules run in one passive check; request and
input rules in one active check each, so they also run in ordinary scans.
A single rule can be tried on a captured request.

A match alone is not a finding. The rule must not match the original
response as well, and a rule that asks for another path must not match a
page that does not exist: sites that answer everything alike would
otherwise trip every rule.
"""

from __future__ import annotations

import asyncio
import base64
import secrets
import time
from collections import OrderedDict
from typing import Any, Mapping
from urllib.parse import urlsplit

from lanius_sdk import ActiveScanContext, PluginApiError, PluginContext, ScanIssue

from .checks import settle
from .common_pace import BY_AGENT, Pacer, Throttled, agent_limits, shared_pacer
from .common_replay import decompressed, ended_login, replay_send, stored_request, unanswered, with_cache_buster
from .common_text import text_of
from .rules_logic import (
    METHODS,
    RuleError,
    fill,
    join_documents,
    location,
    matches,
    parse,
    parse_stored,
    split_documents,
)
from .spec import ModuleSpec

TEXT_KEY = "rules.text"
REQUEST_CHECK = "rules-request"
INPUT_CHECK = "rules-input"
MAX_TRIES = 30


class RulesError(PluginApiError):
    pass


class Rules:
    def __init__(self, context: PluginContext, pacer: Pacer, send: Any = None) -> None:
        self.context = context
        self.pacer = pacer
        self.send = send or (lambda *args: replay_send(*args, source="replay"))
        self._rules: list[dict[str, Any]] | None = None
        self.refused: list[str] = []  # saved rules this version does not accept, and why
        # (check, flow) -> the one rule to run there, set by Try
        self.only: dict[tuple[str, str], str] = {}
        self.tries: OrderedDict[tuple[str, str], dict[str, Any]] = OrderedDict()

    # -- the text ------------------------------------------------------------------------

    def text(self) -> str:
        return str(self.context.storage.get(TEXT_KEY, "", scope="user") or "")

    def rules(self) -> list[dict[str, Any]]:
        if self._rules is None:
            # Written by another version, a rule may be refused now; the others still work.
            self._rules, self.refused = parse_stored(self.text())
            if self.refused:
                self.context.log.warning("saved rules left out: %s", "; ".join(self.refused))
        return self._rules

    def view(self, _event: Mapping[str, Any]) -> dict[str, Any]:
        rules = self.rules()
        return {
            "text": self.text(), "refused": self.refused,
            "rules": [{k: rule[k] for k in ("id", "name", "type", "severity", "enabled")} for rule in rules],
        }

    def save(self, event: Mapping[str, Any]) -> dict[str, Any]:
        text = event.get("text")
        if not isinstance(text, str):
            raise RulesError("the rules are a text")
        try:
            rules = parse(text)
        except RuleError as exc:
            raise RulesError(str(exc)) from exc
        self.context.storage.set(TEXT_KEY, text, scope="user")
        self._rules, self.refused = rules, []
        return self.view({})

    def add(self, text: str) -> dict[str, Any]:
        """Add rules; one with a known id replaces it. The others keep their text and comments."""
        try:
            new = parse(text)
            ids = {rule["id"] for rule in new}
            if not new:
                raise RulesError("no rule in the text")
            kept = [part for part in split_documents(self.text()) if not {r["id"] for r in parse(part)} & ids]
        except RuleError as exc:
            raise RulesError(str(exc)) from exc
        return self.save({"text": join_documents([*kept, *split_documents(text)])})

    def examples(self, _event: Mapping[str, Any]) -> dict[str, Any]:
        return {"text": self.context.resources.read_text("example_rules.yaml")}

    # -- running -----------------------------------------------------------------------------

    @staticmethod
    def _issue(rule: Mapping[str, Any], url: str, shown: str, *, sent: str = "", parameter: str | None = None) -> ScanIssue:
        parts = urlsplit(url)
        return ScanIssue(
            title=rule["name"], severity=rule["severity"], confidence=rule["confidence"],
            detail=(rule["description"] or f"The rule {rule['id']} matched.") + (f" Sent: {sent}." if sent else ""),
            remediation=rule["remediation"] or None, parameter=parameter,
            evidence={"rule": rule["id"], "url": url, "matched": shown, **({"sent": sent} if sent else {})},
            fingerprint=f"thornhook:rule:{rule['id']}:{parts._replace(query='').geturl()}:{parameter or ''}",
        )

    def passive(self, snapshot: Mapping[str, Any]) -> list[ScanIssue]:
        url = str(snapshot.get("url") or "")
        values = location(str(snapshot.get("host") or ""), str(snapshot.get("path") or "/"))
        issues = []
        for rule in self.rules():
            if rule["type"] != "passive" or not rule["enabled"]:
                continue
            shown = matches(rule, snapshot.get("status_code"), snapshot.get("response_headers") or [],
                            str(snapshot.get("response_body") or ""), values)
            if shown is not None:
                issues.append(self._issue(rule, url, shown))
        return issues

    def _chosen(self, check: str, flow_id: str) -> list[dict[str, Any]]:
        kind = "request" if check == REQUEST_CHECK else "input"
        only = self.only.get((check, flow_id))
        return [r for r in self.rules() if r["type"] == kind and (r["id"] == only if only else r["enabled"])]

    async def _tracked(self, check: str, scan: ActiveScanContext, work: Any) -> list[ScanIssue]:
        flow_id = str(scan.request.get("flow_id") or "")
        entry = self.tries.get((self.only.get((check, flow_id), ""), flow_id))
        if entry is not None:
            entry["begun"] = True
        BY_AGENT.set(bool(entry and entry.get("agent")))  # the scan job is a task of its own
        issues: list[ScanIssue] = []
        try:
            await work(scan, self._chosen(check, flow_id), issues)
        except asyncio.CancelledError:
            if entry is not None:
                entry.update(error="the scan was stopped", over=True)
            raise
        except Exception as exc:
            if entry is not None:
                entry["error"] = str(exc) or ("not tested: no answer in time" if isinstance(exc, TimeoutError) else type(exc).__name__)
            if not issues and not isinstance(exc, (Throttled, PluginApiError, OSError)):
                raise
            # What was found before stays found.
            self.context.log.warning("rules stopped: %s", exc or type(exc).__name__)
        finally:
            if entry is not None:
                entry["done"] += 1
                if entry.get("over") or (entry["done"] >= entry["total"] and entry["started"]):
                    self.only.pop((check, flow_id), None)
        if entry is not None:
            entry["matched"] += [issue.evidence["matched"] for issue in issues]
        return issues

    async def request_check(self, scan: ActiveScanContext) -> list[ScanIssue]:
        return await self._tracked(REQUEST_CHECK, scan, self._request_rules)

    async def input_check(self, scan: ActiveScanContext) -> list[ScanIssue]:
        return await self._tracked(INPUT_CHECK, scan, self._input_rules)

    async def _request_rules(self, scan: ActiveScanContext, rules: list[dict[str, Any]], issues: list[ScanIssue]) -> None:
        """Adds to issues as it goes: a rule that fails later does not take them along."""
        if not rules:
            return
        flow_id = str(scan.request.get("flow_id") or "")
        flow = self._flow(flow_id)
        item = stored_request(flow, flow_id)
        original = (item["status"], flow.get("response_headers") or [], text_of(item["response"], flow.get("response_headers") or []))
        parts = urlsplit(item["url"])
        missing: dict[tuple[Any, ...], Any] = {}
        answers: list[Any] = []

        async def ask(method: str, path: str | None, headers: list[list[str]]) -> tuple[Any, Any, str, str]:
            url = item["url"] if path is None else f"{parts.scheme}://{parts.netloc}{path}"
            status, answered, body, _ = await self.pacer.send(lambda: self.send(
                method, with_cache_buster(url, secrets.token_hex(4)), headers, b"", item["http_version"]))
            answers.append(status)
            return status, answered, text_of(body, answered), url

        for rule in rules:
            for send in rule["send"]:
                method = send["method"] or item["method"]
                if method not in METHODS:
                    continue  # the original changes data; a rule can set method: GET to run here
                values = {**location(parts.hostname or "", parts.path), "random": secrets.token_hex(4)}
                path = fill(send["path"], values) if send["path"] is not None else None
                if path is not None and not path.startswith("/"):
                    path = f"/{path}"  # an empty {{dir}}: without the slash it would continue the host name
                names = {name.lower() for name, _ in send["headers"]} | {"content-length", "content-type"}
                headers = [h for h in item["headers"] if h[0].lower() not in names]
                headers += [[name, fill(value, values)] for name, value in send["headers"]]
                status, answered, body, url = await ask(method, path, headers)
                shown = matches(rule, status, answered, body, values)
                if shown is None or matches(rule, *original, values) is not None:
                    continue
                if path is not None:
                    folder = path.partition("?")[0].rpartition("/")[0]
                    key = (method, folder, str(send["headers"]))
                    if key not in missing:
                        missing[key] = await ask(method, f"{folder}/th{secrets.token_hex(6)}", headers)
                    if missing[key][0] is None or matches(rule, *missing[key][:3], values) is not None:
                        continue
                sent = f"{method} {path or parts.path or '/'}" + "".join(f", {n}: {fill(v, values)}" for n, v in send["headers"])
                issues.append(self._issue(rule, url, shown, sent=sent))
                break  # one finding per rule and request
        self._answered(answers, item["status"])

    def _answered(self, answers: list[Any], before: int | None) -> None:
        reason = unanswered(answers, before)
        if reason:
            raise RulesError(reason)

    async def _input_rules(self, scan: ActiveScanContext, rules: list[dict[str, Any]], issues: list[ScanIssue]) -> None:
        point = scan.insertion_point
        request = scan.request
        parts = urlsplit(str(request.get("url") or ""))
        answers: list[Any] = []
        for rule in rules:
            if point.kind not in rule["in"]:
                continue
            for template in rule["payloads"]:
                values = {**location(parts.hostname or "", parts.path), "random": secrets.token_hex(4), "value": point.base_value}
                payload = fill(template, values)
                answer = await self.pacer.send(lambda: scan.send(payload))
                answers.append(answer.get("status_code"))
                shown = matches(rule, answer.get("status_code"), answer.get("response_headers") or [],
                                str(answer.get("response_body") or ""), values)
                if shown is None or matches(rule, request.get("status_code"), request.get("response_headers") or [],
                                            str(request.get("response_body") or ""), values) is not None:
                    continue
                issues.append(self._issue(rule, str(request.get("url") or ""), shown,
                                          sent=f"{point.kind} {point.name} = {payload!r}", parameter=point.name))
                break
        self._answered(answers, request.get("status_code"))

    # -- trying one rule -----------------------------------------------------------------------

    def _flow(self, flow_id: Any) -> Mapping[str, Any]:
        if not isinstance(flow_id, str) or not flow_id:
            raise RulesError("select a captured request first")
        try:
            return self.context.flows.get(flow_id, in_scope_only=False)
        except PluginApiError as exc:
            raise RulesError(str(exc)) from exc

    def open(self, event: Mapping[str, Any]) -> dict[str, Any]:
        self._flow(event.get("flow_id"))
        return {"ui": {"view": "main", "mode": "tab", "context": {
            "module": "rules", "flow_id": event["flow_id"], "opened": time.time(),
        }}}

    def describe(self, event: Mapping[str, Any]) -> dict[str, Any]:
        item = stored_request(self._flow(event.get("flow_id")), event["flow_id"])
        return {"method": item["method"], "url": item["url"], "status": item["status"], "reads_only": item["method"] in METHODS}

    async def attempt(self, event: Mapping[str, Any]) -> dict[str, Any]:
        """Run one rule on one captured request, even if the rule is switched off."""
        flow_id = event.get("flow_id")
        flow = self._flow(flow_id)
        rule = next((r for r in self.rules() if r["id"] == event.get("rule")), None)
        if rule is None:
            raise RulesError("no such rule; save the rules first")
        entry: dict[str, Any] = {"rule": rule["id"], "flow_id": flow_id, "done": 0, "total": 1, "started": False, "matched": [], "error": None, "agent": BY_AGENT.get()}
        key = (rule["id"], str(flow_id))
        if rule["type"] == "passive":
            headers = flow.get("response_headers") or []
            body = text_of(decompressed(base64.b64decode(flow.get("response_body_base64") or ""), headers), headers)
            shown = matches(rule, flow.get("status_code"), headers, body, location(str(flow.get("host") or ""), str(flow.get("path") or "/")))
            entry.update(done=1, matched=[shown] if shown is not None else [])
            self.tries[key] = entry
            return self.progress({"flow_id": flow_id})
        if rule["type"] == "input" and str(flow.get("method") or "GET").upper() not in METHODS and not event.get("allow_unsafe"):
            if BY_AGENT.get():
                raise RulesError(f"{flow.get('method')} can change data, so agents do not try input rules on it; the person can, from the Thornhook tab")
            raise RulesError(f"{flow.get('method')} can change data: confirm that it may be sent many times")
        item = stored_request(flow, str(flow_id))
        problem = await ended_login(item, lambda: self.pacer.send(lambda: self.send(
            item["method"], with_cache_buster(item["url"], secrets.token_hex(4)), item["headers"], item["body"], item["http_version"])))
        if problem:
            raise RulesError(problem)
        check = REQUEST_CHECK if rule["type"] == "request" else INPUT_CHECK
        holder = self.tries.get((self.only.get((check, str(flow_id)), ""), str(flow_id)))
        if holder is not None and not settle(holder).get("over"):
            raise RulesError("another rule is still running on this request")
        self.tries.pop(key, None)
        self.tries[key] = entry
        self.only[(check, str(flow_id))] = rule["id"]
        try:
            job = await self.context.scanner.start(
                check, str(flow_id), concurrency=2, requests_per_second=await self.pacer.rate())
            entry["total"] = int(job.get("total") or 1)
            entry["queued"] = time.monotonic()
        except asyncio.CancelledError:  # the caller did not wait for it
            entry.update(started=True, queued=time.monotonic())
            raise
        except Exception as exc:
            entry.update(error=str(exc) or type(exc).__name__, over=True)
        entry["started"] = True
        if entry.get("over") or entry["done"] >= entry["total"]:  # it can finish before start() returns
            self.only.pop((check, str(flow_id)), None)
        while len(self.tries) > MAX_TRIES:
            self.tries.popitem(last=False)
        return self.progress({"flow_id": flow_id})

    def progress(self, event: Mapping[str, Any]) -> dict[str, Any]:
        return {"tries": {rule: dict(settle(entry)) for (rule, flow_id), entry in self.tries.items() if flow_id == event.get("flow_id")}}


def start(context: PluginContext) -> list[Any]:
    rules = Rules(context, shared_pacer(context))
    context.scanner.register_passive(
        "rules-passive", "Thornhook: your passive rules", rules.passive,
        description="Runs the passive rules written in the Thornhook tab.")
    context.scanner.register_active(
        REQUEST_CHECK, "Thornhook: your rules", rules.request_check,
        description="Runs the request rules written in the Thornhook tab.", request_level=True)
    context.scanner.register_active(
        INPUT_CHECK, "Thornhook: your input rules", rules.input_check,
        description="Runs the input rules written in the Thornhook tab.")
    actions = context.actions
    actions.register("rules-open", "Try Thornhook rules", rules.open, locations=("history", "flow", "request"))
    actions.register("rules-view", "Rules: saved text", rules.view, locations=("plugin",))
    actions.register("rules-save", "Rules: save", rules.save, locations=("plugin",))
    actions.register("rules-examples", "Rules: examples", rules.examples, locations=("plugin",))
    actions.register("rules-describe", "Rules: request", rules.describe, locations=("plugin",))
    actions.register("rules-try", "Rules: try one", rules.attempt, locations=("plugin",))
    actions.register("rules-progress", "Rules: progress", rules.progress, locations=("plugin",))

    def rules_get() -> dict[str, Any]:
        """The saved rules as text, and an example of each type that shows the format."""
        return {**rules.view({}), "examples": rules.examples({})["text"]}

    def rules_add(text: str) -> dict[str, Any]:
        """Add rules in the YAML format shown by rules_get. A rule with a known id replaces it."""
        return rules.add(text)

    async def rules_try(rule: str, flow_id: str) -> dict[str, Any]:
        """Run one saved rule on a captured GET request. Request and input rules send traffic; read the outcome with rules_progress."""
        agent_limits(str(rules.describe({"flow_id": flow_id})["url"]))
        BY_AGENT.set(True)
        return await rules.attempt({"rule": rule, "flow_id": flow_id})

    def rules_progress(flow_id: str) -> dict[str, Any]:
        """Outcome of the rules tried on a captured request."""
        return rules.progress({"flow_id": flow_id})

    context.mcp.register_tool("rules_get", rules_get, description="Read the user's Thornhook rules and the rule format.", read_only=True)
    context.mcp.register_tool("rules_add", rules_add, description="Add or replace Thornhook rules.")
    context.mcp.register_tool("rules_try", rules_try, description="Try one Thornhook rule on a captured request.")
    context.mcp.register_tool("rules_progress", rules_progress, description="Outcome of tried Thornhook rules.", read_only=True)
    return []


SPEC = ModuleSpec(
    id="rules",
    title="Rules",
    summary="Your own passive and active checks, written as short YAML texts.",
    start=start,
)

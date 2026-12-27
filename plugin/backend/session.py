"""Session handling: keep Replay, Fuzzer (and optionally proxied) requests logged in.

Rules (see session_rules.py) learn cookies and values from every response to
their hosts and write them into requests from their tools just before they
leave. When a response says the session is gone, the rule sends its login
request again (a captured request the user picked) and learns the new
session from the reply; the following requests use it.

The rule state (cookie jar, extracted values) is kept in memory for this
engine session; a login rebuilds it. The authorization module's requests
are left alone: they carry other users' credentials on purpose.
"""

from __future__ import annotations

import asyncio
import math
import time
from collections import deque
from typing import Any, Mapping

from lanius_sdk import PluginApiError, PluginContext

from .common_pace import Pacer, shared_pacer
from .common_replay import decompressed, replay_send, stored_request
from .session_rules import RuleError, apply, covers, expired, learn, validate_rule
from .spec import ModuleSpec

RULES_KEY = "session.rules"
MARK = "thornhook.session"
AUTHZ_MARK = "thornhook.authz"
LOGIN_GAP = 10.0  # at most one automatic login per rule in this many seconds
LONGEST_LOGIN_GAP = 600.0  # the gap doubles up to this while logins do not help
LOGIN_WAIT = 25.0  # s; a login asked for by a person or an agent must answer within 30
MAX_REFUSED_LOGINS = 3  # in a row; more could lock the account
MAX_WORKED = 500
MAX_RULES = 20


class SessionError(PluginApiError):
    pass


def _mask(value: str) -> str:
    return value if len(value) <= 8 else value[:4] + "..." + value[-2:]


class Session:
    def __init__(self, context: PluginContext, pacer: Pacer, send: Any = None) -> None:
        self.context = context
        self.pacer = pacer
        self.send = send or (lambda *args: replay_send(*args, source="thornhook-session", marks={MARK: True}))
        self._rules: list[dict[str, Any]] | None = None
        self.refused: set[str] = set()  # saved rules this version does not accept
        self.state: dict[str, dict[str, Any]] = {}
        self.events: deque[dict[str, Any]] = deque(maxlen=200)
        # tasks.create returns a Disposable, not a Task, so track running logins here.
        self.logging_in: set[str] = set()
        self.last_login: dict[str, float] = {}
        self.unhelpful: dict[str, int] = {}  # automatic logins since one was seen to work
        self.refusals: dict[str, int] = {}
        self.worked: dict[str, set[str]] = {}  # what was answered as logged in since the last login

    # -- rules ----------------------------------------------------------------------

    def rules(self) -> list[dict[str, Any]]:
        if self._rules is None:
            self._rules = [rule for raw in self.context.storage.get(RULES_KEY, []) if (rule := self._stored_rule(raw)) is not None]
        return self._rules

    def _stored_rule(self, raw: Any) -> dict[str, Any] | None:
        """A saved rule as it is, or switched off when this version refuses it."""
        try:
            return validate_rule(raw)
        except (RuleError, AttributeError, TypeError, ValueError) as exc:
            if not isinstance(raw, dict) or not isinstance(raw.get("id"), str):
                return None
            self.refused.add(raw["id"])
            self._event(raw["id"], f"switched off: {exc}")
            return {"login": None, **raw, "enabled": False}

    def save(self, event: Mapping[str, Any]) -> dict[str, Any]:
        try:
            rules = [validate_rule(rule) for rule in (event.get("rules") or [])[:MAX_RULES]]
        except RuleError as exc:
            raise SessionError(str(exc)) from exc
        if len({r["id"] for r in rules}) != len(rules):
            raise SessionError("rule ids must be unique")
        before = {r["id"]: r for r in self.rules()}
        self.context.storage.set(RULES_KEY, rules)
        self._rules = rules
        self.refused.clear()
        self._login_afresh()
        for rule in rules:
            self._forget_what_changed(before.get(rule["id"]), rule)
        for rule_id in list(self.state):
            if rule_id not in {r["id"] for r in rules}:
                self.state.pop(rule_id)
        self._event(None, f"saved {len(rules)} rule(s)")
        return self.view({})

    def _login_afresh(self, rule_id: str | None = None) -> None:
        """The person did something about it: automatic logins may try again at once."""
        for counts in (self.last_login, self.unhelpful, self.refusals, self.worked):
            counts.clear() if rule_id is None else counts.pop(rule_id, None)

    def _forget_what_changed(self, old: Mapping[str, Any] | None, new: Mapping[str, Any]) -> None:
        """A session belongs to the hosts it was learned from, a value to its pattern."""
        if old is None or old.get("hosts") != new["hosts"]:
            self.state.pop(new["id"], None)
            return
        values = self.state.get(new["id"], {}).get("values", {})
        for name in list(values):
            if [e for e in old.get("extract") or [] if e["name"] == name] != [e for e in new["extract"] if e["name"] == name]:
                values.pop(name)

    def view(self, _event: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "rules": self.rules(),
            "state": {
                rule_id: {
                    "jar": {k: _mask(v) for k, v in state.get("jar", {}).items()},
                    "values": {k: _mask(v) for k, v in state.get("values", {}).items()},
                }
                for rule_id, state in self.state.items()
            },
            "events": list(reversed(self.events)),
        }

    def _event(self, rule_id: str | None, message: str) -> None:
        self.events.append({"at": time.time(), "rule": rule_id, "message": message})

    # -- traffic ----------------------------------------------------------------------

    @staticmethod
    def tool(flow: Any) -> str | None:
        if flow.metadata.get(AUTHZ_MARK):
            return None
        if not flow.is_replay:
            return "proxy"
        return str(flow.metadata.get("lanius.source") or "replay")

    def request(self, flow: Any) -> None:
        tool = self.tool(flow)
        if tool is None or flow.metadata.get(MARK):
            return
        request = flow.request
        for rule in self.rules():
            if not covers(rule, request.host, tool, request.port):
                continue
            headers = [[k, v] for k, v in request.headers.items(multi=True)]
            body = request.get_content(strict=False) or b""
            url, new_headers, new_body, changed = apply(rule, self.state.get(rule["id"], {}), request.url, headers, body)
            if not changed:
                continue
            if url != request.url:
                # Only the query can change; setting the whole URL would also replace Host.
                after_scheme = url.split("://", 1)[1]
                request.path = after_scheme[after_scheme.index("/"):]
            if new_body != body:
                request.content = new_body
            request.headers.clear()
            for name, value in new_headers:
                request.headers.add(name, value)
            if new_body != body and new_body:
                request.headers["content-length"] = str(len(request.raw_content or b""))

    def response(self, flow: Any) -> None:
        tool = self.tool(flow)
        if tool is None or flow.response is None:
            return
        request, response = flow.request, flow.response
        headers = [[k, v] for k, v in response.headers.items(multi=True)]
        body = decompressed(response.raw_content or b"", headers)
        for rule in self.rules():
            if not covers(rule, request.host, port=request.port):
                continue
            state = self.state.setdefault(rule["id"], {})
            changed = learn(rule, state, headers, body)
            if changed and not flow.metadata.get(MARK):
                self._event(rule["id"], f"learned {', '.join(changed)} from {request.method} {request.path}")
            if tool in rule["tools"] and not flow.metadata.get(MARK) and rule["login"]:
                asked = f"{request.method} {request.path.partition('?')[0]}"
                if expired(rule, response.status_code, headers, body):
                    self._login_soon(rule, asked)
                elif len(worked := self.worked.setdefault(rule["id"], set())) < MAX_WORKED:
                    worked.add(asked)

    def _login_soon(self, rule: Mapping[str, Any], asked: str) -> None:
        rule_id = rule["id"]
        if rule_id in self.logging_in:
            return
        if asked in self.worked.get(rule_id, ()):  # it was answered since the last login, so that one helped
            self.unhelpful.pop(rule_id, None)
            self.refusals.pop(rule_id, None)
        if self.refusals.get(rule_id, 0) >= MAX_REFUSED_LOGINS:
            return
        gap = min(LONGEST_LOGIN_GAP, LOGIN_GAP * 2 ** min(20, max(0, self.unhelpful.get(rule_id, 0) - 1)))
        if time.monotonic() - self.last_login.get(rule_id, -math.inf) < gap:
            return
        self.last_login[rule_id] = time.monotonic()
        self.unhelpful[rule_id] = self.unhelpful.get(rule_id, 0) + 1
        self.worked.pop(rule_id, None)
        self.logging_in.add(rule_id)
        self._event(rule_id, "session expired: logging in again")
        self.context.tasks.create(self._automatic_login(rule_id))

    async def _automatic_login(self, rule_id: str) -> None:
        try:
            refused = (await self.login({"rule": rule_id, "wait": True}))["refused"]
            self.refusals[rule_id] = self.refusals.get(rule_id, 0) + 1 if refused else 0
            if self.refusals[rule_id] == MAX_REFUSED_LOGINS:
                self._event(rule_id, f"automatic login stopped after {MAX_REFUSED_LOGINS} refusals: check the login request, then log in by hand or save the rules")
        except SessionError:
            pass  # already recorded as an event
        finally:
            self.logging_in.discard(rule_id)

    async def login(self, event: Mapping[str, Any]) -> dict[str, Any]:
        rule = next((r for r in self.rules() if r["id"] == event.get("rule")), None)
        if rule is None:
            raise SessionError("no such rule")
        if rule["id"] in self.refused:
            raise SessionError("this rule is switched off because a part of it is not accepted; correct and save it first")
        if not rule["login"]:
            raise SessionError("pick a login request for this rule first")
        try:
            item = stored_request(self.context.flows.get(rule["login"], in_scope_only=False), rule["login"])
        except PluginApiError as exc:
            raise SessionError(f"login request: {exc}") from exc
        # The response hook sees this reply too and may learn from it first, so
        # what the login changed is the difference from before it was sent.
        if not event.get("wait") and self.pacer.paused_for() > 15:  # an action must answer within 30 s
            raise SessionError(f"sending is paused for another {self.pacer.paused_for():.0f} s: the server asked for less traffic")
        before = self._flat(rule["id"])
        try:
            sending = self.pacer.send(lambda: self.send(
                item["method"], item["url"], item["headers"], item["body"], item["http_version"]
            ))
            status, headers, body, flow_id = await asyncio.wait_for(sending, None if event.get("wait") else LOGIN_WAIT)
        except Exception as exc:
            why = str(exc) or ("no answer in time" if isinstance(exc, TimeoutError) else type(exc).__name__)
            self._event(rule["id"], f"login failed: {why}")
            raise SessionError(f"login failed: {why}") from exc
        now = next((r for r in self.rules() if r["id"] == rule["id"]), None)
        if now is None or now["hosts"] != rule["hosts"]:
            raise SessionError("the rule was changed while its login was under way; log in again")
        state = self.state.setdefault(rule["id"], {})
        learn(rule, state, headers, body)
        after = self._flat(rule["id"])
        changed = sorted(name for name in before.keys() | after.keys() if before.get(name) != after.get(name))
        self._event(rule["id"], f"login answered {status}; learned {', '.join(changed) or 'nothing new'}")
        refused = status is not None and ((400 <= status < 500 and status != 429) or expired(rule, status, headers, body))
        if not event.get("wait") and not refused:
            self._login_afresh(rule["id"])
        return {"status": status, "learned": changed, "flow_id": flow_id, "refused": refused}

    def _flat(self, rule_id: str) -> dict[str, str]:
        state = self.state.get(rule_id, {})
        return {
            **{f"cookie {k}": v for k, v in state.get("jar", {}).items()},
            **{f"value {k}": v for k, v in state.get("values", {}).items()},
        }

    def forget(self, event: Mapping[str, Any]) -> dict[str, Any]:
        rule_id = event.get("rule")
        self.state.pop(str(rule_id), None) if rule_id else self.state.clear()
        self._login_afresh(str(rule_id) if rule_id else None)
        self._event(str(rule_id) if rule_id else None, "forgot the learned session")
        return self.view({})

    def use_as_login(self, event: Mapping[str, Any]) -> dict[str, Any]:
        flow_id = event.get("flow_id")
        if not isinstance(flow_id, str) or not flow_id:
            raise SessionError("select a captured login request first")
        return {"ui": {"view": "main", "mode": "tab", "context": {
            "module": "session", "login_flow": flow_id, "opened": time.time(),
        }}}


class _Addon:
    def __init__(self, session: Session) -> None:
        self.session = session

    def request(self, flow: Any) -> None:
        self.session.request(flow)

    def response(self, flow: Any) -> None:
        self.session.response(flow)


def start(context: PluginContext) -> list[Any]:
    session = Session(context, shared_pacer(context))
    actions = context.actions
    actions.register("session-use-login", "Use as Thornhook login request", session.use_as_login,
                     locations=("history", "flow", "request"))
    actions.register("session-view", "Session: rules and state", session.view, locations=("plugin",))
    actions.register("session-save", "Session: save rules", session.save, locations=("plugin",))
    actions.register("session-login", "Session: log in now", session.login, locations=("plugin",))
    actions.register("session-forget", "Session: forget learned state", session.forget, locations=("plugin",))

    def session_state() -> dict[str, Any]:
        """Session handling rules, what each has learned (values masked) and recent events."""
        return session.view({})

    async def session_login(rule: str) -> dict[str, Any]:
        """Send a rule's login request now and learn the new session from the reply."""
        return await session.login({"rule": rule})

    context.mcp.register_tool("session_state", session_state, description="Session handling rules and state.", read_only=True)
    context.mcp.register_tool("session_login", session_login, description="Log a session rule in again.")
    return [_Addon(session)]


SPEC = ModuleSpec(
    id="session",
    title="Session handling",
    summary="Keep Replay and Fuzzer requests logged in: cookie jar, tokens from responses, automatic re-login.",
    start=start,
)

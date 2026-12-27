"""Session handling rules. Pure functions.

A rule covers some hosts and some tools (proxy, replay, fuzzer; Lanius's
scanner sends as replay). It learns from every response to those hosts and
changes requests from its tools before they leave:

    {"id": "app", "name": "App session", "enabled": true,
     "hosts": ["app.example.com"], "tools": ["replay", "fuzzer"],
     "jar": true,
     "extract": [{"name": "csrf", "pattern": "name=\\"csrf\\" value=\\"([^\\"]+)\\"", "from": "body"}],
     "set": [{"kind": "header", "name": "X-CSRF-Token", "value": "{{csrf}}"},
             {"kind": "form", "name": "csrf", "value": "{{csrf}}"}],
     "expired": {"status": [401], "pattern": "", "login_redirect": true},
     "login": "<flow id of a captured login request>"}

jar: keep the cookies the site sets and send the newest ones.
extract: remember the first group (or whole match) of a regex, by name.
set: put a value into a header (always), or into a query, form or top-level
JSON field that the request already has. {{name}} is replaced by an
extracted value; a setter whose values are not known yet is skipped.
expired: what a response looks like when the session is gone; the rule then
sends its login request and learns the new session from the reply.
"""

from __future__ import annotations

import json
import re
import time
from datetime import timezone
from email.utils import parsedate_to_datetime
from typing import Any, Mapping, Sequence
from urllib.parse import quote_plus, unquote_plus

from lanius_sdk import PluginApiError

from .regex_guard import problem

TOOLS = ("proxy", "replay", "fuzzer")
SETTER_KINDS = ("header", "query", "form", "json")
MAX_EXTRACTORS = 20
MAX_SETTERS = 20
_ID = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")
_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,60}$")
_HEADER = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,100}$")
_HOST = re.compile(r"^(?:[^\s:/?#@\[\]*]{1,253}|\[[0-9a-f:.]+\])(?::\d{1,5})?$|^[0-9a-f]*:[0-9a-f:.]*:[0-9a-f:.]*$")
_TEMPLATE = re.compile(r"\{\{([A-Za-z0-9_.-]{1,60})\}\}")


class RuleError(PluginApiError):
    pass


def _regex(pattern: str, what: str) -> str:
    try:
        re.compile(pattern)
    except re.error as exc:
        raise RuleError(f"{what}: invalid regular expression: {exc}") from exc
    reason = problem(pattern)
    if reason:
        raise RuleError(f"{what}: {reason}")
    return pattern


def _host(text: str) -> str:
    """A host name, with a port when only that port is meant. Takes a pasted address too."""
    host = re.sub(r"^[a-z][a-z0-9+.-]*://", "", text.strip().lower()).partition("/")[0]
    host = host.removeprefix("*").lstrip(".")
    if not _HOST.match(host):
        raise RuleError(f"not a host: {text.strip()[:100]!r}; write app.example.com or app.example.com:8443")
    return host


def validate_rule(raw: Mapping[str, Any]) -> dict[str, Any]:
    rule_id = raw.get("id")
    if not isinstance(rule_id, str) or not _ID.match(rule_id):
        raise RuleError("rule id: lowercase letters, digits, - or _")
    name = str(raw.get("name") or rule_id).strip()[:80]
    hosts = [_host(str(h)) for h in raw.get("hosts") or [] if str(h).strip()]
    if not hosts:
        raise RuleError("a rule needs at least one host")
    tools = [t for t in raw.get("tools") or [] if t in TOOLS]
    if not tools:
        raise RuleError(f"a rule needs at least one tool: {', '.join(TOOLS)}")
    extract = []
    for item in (raw.get("extract") or [])[:MAX_EXTRACTORS]:
        if not _NAME.match(str(item.get("name") or "")):
            raise RuleError("extracted value names: letters, digits, . _ -")
        extract.append({
            "name": item["name"],
            "pattern": _regex(str(item.get("pattern") or ""), f"extract {item['name']}"),
            "from": "headers" if item.get("from") == "headers" else "body",
        })
    setters = []
    for item in (raw.get("set") or [])[:MAX_SETTERS]:
        kind, field = item.get("kind"), str(item.get("name") or "")
        if kind not in SETTER_KINDS:
            raise RuleError(f"set kind must be one of {', '.join(SETTER_KINDS)}")
        if not field or (kind == "header" and not _HEADER.match(field)) or len(field) > 200:
            raise RuleError(f"invalid {kind} name: {field!r}")
        value = str(item.get("value") or "")
        if "\r" in value or "\n" in value:
            raise RuleError("set values are single lines")
        setters.append({"kind": kind, "name": field, "value": value})
    expired_raw = raw.get("expired") or {}
    statuses = [int(s) for s in expired_raw.get("status") or [] if str(s).isdigit() and 100 <= int(s) < 600]
    expired = {
        "status": statuses,
        "pattern": _regex(str(expired_raw.get("pattern") or ""), "expired pattern"),
        "login_redirect": bool(expired_raw.get("login_redirect", True)),
    }
    login = raw.get("login")
    return {
        "id": rule_id, "name": name, "enabled": bool(raw.get("enabled", True)), "hosts": hosts[:50],
        "tools": tools, "jar": bool(raw.get("jar", True)), "extract": extract, "set": setters,
        "expired": expired, "login": str(login) if isinstance(login, str) and login else None,
    }


def _matches(entry: str, host: str, port: int | None) -> bool:
    name, _, wanted = entry.rpartition(":") if re.search(r"(?:^[^:]*|\]):\d+$", entry) else (entry, "", "")
    if wanted and int(wanted) != port:
        return False
    name = name.strip("[]")
    return host == name or host.endswith("." + name)


def covers(rule: Mapping[str, Any], host: str, tool: str | None = None, port: int | None = None) -> bool:
    host = host.lower().strip("[]")
    if not rule["enabled"] or not any(_matches(h, host, port) for h in rule["hosts"]):
        return False
    return tool is None or tool in rule["tools"]


# --- learning from responses ---------------------------------------------------------

def _cookie(set_cookie: str) -> tuple[str, str, bool] | None:
    """(name, value, expired) from one Set-Cookie header."""
    pair, _, attributes = set_cookie.partition(";")
    if "=" not in pair:
        return None
    name, _, value = pair.partition("=")
    name, value = name.strip(), value.strip()
    if not name:
        return None
    expired = False
    for attribute in attributes.split(";"):
        key, _, setting = attribute.strip().partition("=")
        key = key.lower()
        if key == "max-age" and re.fullmatch(r"-[0-9]+|0+", setting.strip()):
            expired = True
        elif key == "expires":
            try:
                until = parsedate_to_datetime(setting.strip())
                if until.tzinfo is None:  # "-0000"; as local time, Windows cannot convert old dates
                    until = until.replace(tzinfo=timezone.utc)
                expired = expired or until.timestamp() < time.time()
            except (TypeError, ValueError, OverflowError):
                pass
    return name, value, expired


def learn(rule: Mapping[str, Any], state: dict[str, Any], headers: Sequence[Sequence[str]], body: bytes) -> list[str]:
    """Update the rule's jar and values from one response. Returns what changed."""
    changed = []
    jar = state.setdefault("jar", {})
    values = state.setdefault("values", {})
    if rule["jar"]:
        for name, value in headers:
            if str(name).lower() != "set-cookie":
                continue
            parsed = _cookie(str(value))
            if parsed is None:
                continue
            cookie, cookie_value, expired = parsed
            if expired:
                if jar.pop(cookie, None) is not None:
                    changed.append(f"cookie {cookie} removed")
            elif jar.get(cookie) != cookie_value:
                jar[cookie] = cookie_value
                changed.append(f"cookie {cookie}")
    if rule["extract"]:
        text_body = body[:2 * 1024 * 1024].decode("utf-8", "replace")
        text_headers = "\n".join(f"{k}: {v}" for k, v in headers)
        for item in rule["extract"]:
            match = re.search(item["pattern"], text_headers if item["from"] == "headers" else text_body)
            if match:
                value = match.group(1) if match.groups() else match.group(0)
                if values.get(item["name"]) != value:
                    values[item["name"]] = value
                    changed.append(f"value {item['name']}")
    return changed


def expired(rule: Mapping[str, Any], status: int, headers: Sequence[Sequence[str]], body: bytes) -> bool:
    check = rule["expired"]
    if status in check["status"]:
        return True
    if check["login_redirect"] and 300 <= status < 400:
        location = next((str(v) for k, v in headers if str(k).lower() == "location"), "")
        if re.search(r"(?i)log[_-]?in|sign[_-]?in|/auth\b|/sso\b", location):
            return True
    if check["pattern"]:
        return re.search(check["pattern"], body[:2 * 1024 * 1024].decode("utf-8", "replace")) is not None
    return False


# --- changing requests --------------------------------------------------------------

def render(template: str, values: Mapping[str, str]) -> str | None:
    """The template with {{name}} filled in, or None while a value is unknown."""
    missing = False

    def fill(match: re.Match[str]) -> str:
        nonlocal missing
        if match.group(1) not in values:
            missing = True
            return ""
        return values[match.group(1)]

    out = _TEMPLATE.sub(fill, template)
    return None if missing else out


def merge_cookies(header: str, jar: Mapping[str, str]) -> str:
    """The Cookie header with the jar's values replacing or added to its own."""
    pairs: list[list[str]] = []
    for part in header.split(";"):
        name, sep, value = part.strip().partition("=")
        if name:
            pairs.append([name, value if sep else ""])
    names = {name for name, _ in pairs}
    for pair in pairs:
        if pair[0] in jar:
            pair[1] = jar[pair[0]]
    pairs += [[name, value] for name, value in jar.items() if name not in names]
    return "; ".join(f"{name}={value}" for name, value in pairs)


def put_field(text: str, name: str, value: str) -> str | None:
    """A query or form with one field's value replaced and all else as written; None without that field."""
    parts, found = text.split("&"), False
    for index, part in enumerate(parts):
        written = part.partition("=")[0]
        if part and unquote_plus(written) == name:
            parts[index] = f"{written}={quote_plus(value)}"
            found = True
    return "&".join(parts) if found else None


_SPACE = re.compile(r"[ \t\r\n]*")


def put_member(body: bytes, name: str, value: str) -> bytes | None:
    """A JSON object with one top-level member's value replaced and all else as written; None without that member."""
    encoding = json.detect_encoding(body)
    try:
        text = body.decode(encoding, "surrogatepass")
        data = json.loads(text)
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, dict) or name not in data:
        return None

    def skip(at: int) -> int:
        return _SPACE.match(text, at).end()  # type: ignore[union-attr]

    read, new, out, copied = json.JSONDecoder().raw_decode, json.dumps(value), [], 0
    at = skip(0)
    while text[at] != "}":  # at the "{" or a ","; the text was parsed above, so its form is known
        key, at = read(text, skip(at + 1))
        start = skip(skip(at) + 1)
        _, at = read(text, start)
        if key == name:
            out += [text[copied:start], new]
            copied = at
        at = skip(at)
    return "".join([*out, text[copied:]]).encode(encoding, "surrogatepass")


def apply(
    rule: Mapping[str, Any], state: Mapping[str, Any], url: str, headers: list[list[str]], body: bytes,
) -> tuple[str, list[list[str]], bytes, list[str]]:
    """(url, headers, body, what changed) for a request leaving through this rule."""
    changed: list[str] = []
    jar = state.get("jar") or {}
    values = state.get("values") or {}
    headers = [list(h) for h in headers]
    if rule["jar"] and jar:
        current = "; ".join(v for k, v in headers if k.lower() == "cookie")
        merged = merge_cookies(current, jar)
        if merged != current:
            headers = [h for h in headers if h[0].lower() != "cookie"] + [["Cookie", merged]]
            changed.append("cookies")
    content_type = next((v.lower() for k, v in headers if k.lower() == "content-type"), "")
    for setter in rule["set"]:
        value = render(setter["value"], values)
        if value is None:
            continue
        kind, name = setter["kind"], setter["name"]
        if kind == "header":
            headers = [h for h in headers if h[0].lower() != name.lower()] + [[name, value]]
            changed.append(f"header {name}")
        elif kind == "query":
            before = url.partition("#")[0]
            address, _, query = before.partition("?")
            put = put_field(query, name, value)
            if put is not None:
                url = f"{address}?{put}" + url[len(before):]
                changed.append(f"query {name}")
        elif kind == "form" and "application/x-www-form-urlencoded" in content_type:
            put = put_field(body.decode("utf-8", "surrogateescape"), name, value)
            if put is not None:
                body = put.encode("utf-8", "surrogateescape")
                changed.append(f"form {name}")
        elif kind == "json" and "json" in content_type:
            member = put_member(body, name, value)
            if member is not None:
                body = member
                changed.append(f"json {name}")
    return url, headers, body, changed

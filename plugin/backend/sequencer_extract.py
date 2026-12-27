"""Find token values in a captured response.

A location says where a token sits, so the same token can be pulled out of
many responses:

    {"kind": "cookie", "name": "SESSIONID"}       a Set-Cookie value
    {"kind": "header", "name": "X-Request-Token"} a response header
    {"kind": "json", "name": "data.token"}        a JSON body field (dots, [n])
    {"kind": "form", "name": "csrf_token"}        a hidden input or meta tag
    {"kind": "regex", "name": "token=([^&]+)"}    first group, headers and body

``snapshot`` is the mapping Lanius returns for a flow: response headers as
name/value pairs and the decoded response body as text.
"""

from __future__ import annotations

import base64
import json
import re
from html.parser import HTMLParser
from typing import Any, Iterable, Mapping

from lanius_sdk import PluginApiError

from .common_replay import decompressed
from .common_text import text_of

KINDS = ("cookie", "header", "json", "form", "regex")
MIN_TOKEN_LENGTH = 8
# Cookies and headers are offered from a shorter length: a 6 digit session
# cookie is exactly what this module should catch.
MIN_COOKIE_LENGTH = 4
MAX_CANDIDATES = 50
_BORING_HEADERS = {
    "date", "content-length", "content-type", "server", "cache-control", "expires",
    "last-modified", "vary", "connection", "keep-alive", "transfer-encoding",
    "content-encoding", "accept-ranges", "age", "pragma", "set-cookie", "via",
    "alt-svc", "strict-transport-security", "content-security-policy",
    "x-content-type-options", "x-frame-options", "referrer-policy", "location",
    "access-control-allow-origin", "access-control-allow-credentials",
    "access-control-allow-headers", "access-control-allow-methods",
    "content-language", "permissions-policy", "report-to", "nel",
}
_FORM_NAMES = re.compile(r"csrf|xsrf|token|nonce|state|authenticity", re.I)


class LocationError(PluginApiError):
    pass


def _headers(snapshot: Mapping[str, Any]) -> list[tuple[str, str]]:
    return [(str(name), str(value)) for name, value in snapshot.get("response_headers") or []]


def _cookies(snapshot: Mapping[str, Any]) -> Iterable[tuple[str, str]]:
    for name, value in _headers(snapshot):
        if name.lower() != "set-cookie":
            continue
        pair = value.split(";", 1)[0]
        if "=" in pair:
            cookie, _, cookie_value = pair.partition("=")
            yield cookie.strip(), cookie_value.strip().strip('"')


MAX_DEPTH = 50  # no token is found deeper than this


def _json_leaves(value: Any, path: str = "", depth: int = 0) -> Iterable[tuple[str, Any]]:
    if depth > MAX_DEPTH:
        return
    if isinstance(value, dict):
        for key, item in value.items():
            yield from _json_leaves(item, f"{path}.{key}" if path else str(key), depth + 1)
    elif isinstance(value, list):
        for index, item in enumerate(value[:20]):
            yield from _json_leaves(item, f"{path}[{index}]", depth + 1)
    else:
        yield path, value


def _json_get(value: Any, path: str) -> Any:
    for part in re.findall(r"[^.\[\]]+|\[\d+\]", path):
        if part.startswith("["):
            index = int(part[1:-1])
            if not isinstance(value, list) or index >= len(value):
                return None
            value = value[index]
        else:
            if not isinstance(value, dict) or part not in value:
                return None
            value = value[part]
    return value


class _FormFields(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.fields: list[tuple[str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {key.lower(): value or "" for key, value in attrs}
        if tag == "input" and values.get("type", "").lower() == "hidden" and values.get("name"):
            self.fields.append((values["name"], values.get("value", "")))
        elif tag == "meta" and values.get("name") and "content" in values:
            self.fields.append((values["name"], values["content"]))


def _form_fields(body: str) -> list[tuple[str, str]]:
    parser = _FormFields()
    try:
        parser.feed(body)
    except Exception:  # malformed markup: keep what was found
        pass
    return parser.fields


def _parsed_json(body: str) -> Any:
    try:
        return json.loads(body)
    except (ValueError, RecursionError):
        return None


def candidates(snapshot: Mapping[str, Any]) -> list[dict[str, str]]:
    """Places in this response that look like they hold a token."""
    found: list[dict[str, str]] = []
    for name, value in _cookies(snapshot):
        if len(value) >= MIN_COOKIE_LENGTH:
            found.append({"kind": "cookie", "name": name, "sample": value})
    for name, value in _headers(snapshot):
        if name.lower() not in _BORING_HEADERS and len(value) >= MIN_TOKEN_LENGTH:
            found.append({"kind": "header", "name": name, "sample": value})
    body = str(snapshot.get("response_body") or "")
    parsed = _parsed_json(body) if body.lstrip()[:1] in ("{", "[") else None
    if parsed is not None:
        for path, value in _json_leaves(parsed):
            if isinstance(value, (str, int)) and not isinstance(value, bool) and len(str(value)) >= MIN_TOKEN_LENGTH:
                found.append({"kind": "json", "name": path, "sample": str(value)})
    elif "<" in body:
        for name, value in _form_fields(body):
            if _FORM_NAMES.search(name) and len(value) >= MIN_TOKEN_LENGTH:
                found.append({"kind": "form", "name": name, "sample": value})
    return found[:MAX_CANDIDATES]


def whole(flow: Mapping[str, Any]) -> dict[str, Any]:
    """A stored exchange (context.flows.get) with its body in full: its own
    response_body is a preview, short and still compressed."""
    headers = flow.get("response_headers") or []
    return {**flow, "response_body": text_of(decompressed(base64.b64decode(flow.get("response_body_base64") or ""), headers), headers)}


def validate(location: Mapping[str, Any]) -> dict[str, str]:
    kind = location.get("kind")
    name = location.get("name")
    if kind not in KINDS or not isinstance(name, str) or not name or len(name) > 500:
        raise LocationError(f"a location needs a kind ({', '.join(KINDS)}) and a name")
    if kind == "regex":
        try:
            re.compile(name)
        except re.error as exc:
            raise LocationError(f"invalid regular expression: {exc}") from exc
    return {"kind": kind, "name": name}


def extract(snapshot: Mapping[str, Any], location: Mapping[str, str]) -> str | None:
    kind, name = location["kind"], location["name"]
    if kind == "cookie":
        return next((value for cookie, value in _cookies(snapshot) if cookie == name), None)
    if kind == "header":
        return next((value for header, value in _headers(snapshot) if header.lower() == name.lower()), None)
    body = str(snapshot.get("response_body") or "")
    if kind == "json":
        value = _json_get(_parsed_json(body), name)
        return str(value) if isinstance(value, (str, int)) and not isinstance(value, bool) else None
    if kind == "form":
        return next((value for field, value in _form_fields(body) if field == name), None)
    text = "\n".join(f"{header}: {value}" for header, value in _headers(snapshot)) + "\n\n" + body
    match = re.search(name, text)
    if match is None:
        return None
    # With alternatives, "a=(.+)|b=(.+)", the group that took part.
    return next((group for group in match.groups() if group is not None), None) if match.groups() else match.group(0)


def needs_body(location: Mapping[str, str]) -> bool:
    return location["kind"] not in ("cookie", "header")

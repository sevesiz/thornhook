"""A small GraphQL endpoint for the tests and dev/run_live.py. Not a real engine:
it understands just the documents the GraphQL module writes and sends."""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import parse_qs, urlsplit


def _ref(text: str) -> dict[str, Any]:
    if text.endswith("!"):
        return {"kind": "NON_NULL", "name": None, "ofType": _ref(text[:-1])}
    if text.startswith("["):
        return {"kind": "LIST", "name": None, "ofType": _ref(text[1:-1])}
    return {"kind": "OBJECT", "name": text, "ofType": None}


def _field(name: str, type_: str, **args: str) -> dict[str, Any]:
    return {"name": name, "type": _ref(type_), "isDeprecated": False,
            "args": [{"name": a, "type": _ref(t), "defaultValue": None} for a, t in args.items()]}


def _named(kind: str, name: str, **parts: Any) -> dict[str, Any]:
    return {"kind": kind, "name": name, "fields": None, "inputFields": None, "enumValues": None, "possibleTypes": None, **parts}


SCHEMA = {"queryType": {"name": "Query"}, "mutationType": {"name": "Mutation"}, "types": [
    _named("OBJECT", "Query", fields=[_field("me", "User"), _field("user", "User", id="ID!", active="Boolean"),
                                      _field("search", "[Hit!]!", filter="Filter!"), _field("version", "String!")]),
    _named("OBJECT", "Mutation", fields=[_field("setRole", "User!", id="ID!", role="Role!"), _field("logout", "Boolean")]),
    _named("OBJECT", "User", fields=[_field("id", "ID!"), _field("name", "String"), _field("role", "Role"), _field("resetToken", "String"),
                                     _field("posts", "[Post!]!"), _field("avatar", "String", size="Int!")]),
    _named("OBJECT", "Post", fields=[_field("title", "String"), _field("author", "User")]),
    _named("UNION", "Hit", possibleTypes=[{"name": "User"}, {"name": "Post"}]),
    _named("ENUM", "Role", enumValues=[{"name": "USER"}, {"name": "ADMIN"}]),
    _named("INPUT_OBJECT", "Filter", inputFields=[{"name": "text", "type": _ref("String!"), "defaultValue": None},
                                                  {"name": "limit", "type": _ref("Int"), "defaultValue": "10"}]),
    *(_named("SCALAR", name) for name in ("ID", "String", "Boolean", "Int")), _named("OBJECT", "__Schema", fields=[_field("types", "String")]),
]}
USERS = {"1": {"id": "1", "name": "alice", "role": "ADMIN", "resetToken": "t-991", "posts": [{"title": "hello"}]}}


def execute(document: str, variables: dict[str, Any], *, introspection: str = "on", suggestions: bool = True, aliases: int = 1000) -> dict[str, Any]:
    text = document.strip()
    if "__schema" in text:
        if introspection == "off" or (introspection == "filtered" and re.search(r"__schema\{", text)):
            return {"errors": [{"message": "introspection is not allowed"}]}
        return {"data": {"__schema": SCHEMA if "types{" in text else {"queryType": {"name": "Query"}}}}
    if "__typenam}" in text:
        return {"errors": [{"message": 'Cannot query field "__typenam" on type "Query".' + (' Did you mean "__typename"?' if suggestions else "")}]}
    if re.match(r"mutation\s*\{\s*__typename", text):
        return {"data": {"__typename": "Mutation"}}
    names = re.findall(r"(\w+):__typename", text)
    if names:
        return {"data": {n: "Query" for n in names}} if len(names) <= aliases else {"errors": [{"message": "too many aliases"}]}
    if re.match(r"(?:query)?\s*\{\s*__typename\s*\}", text):
        return {"data": {"__typename": "Query"}}
    if "setRole" in text:
        return {"data": {"setRole": {**USERS["1"], "role": variables.get("role")}}}
    return {"data": {"me" if re.search(r"\bme\b", text) else "user": USERS.get(str(variables.get("id", "1")))}}


def answer(method: str, target: str, headers: dict[str, str], body: bytes, *, strict: bool = False, batching: bool = True, **settings: Any) -> tuple[int, bytes]:
    """(status, body). strict: JSON by POST only, and no foreign Origin."""
    kind = next((v for k, v in headers.items() if k.lower() == "content-type"), "").lower()
    if strict and (method != "POST" or "application/json" not in kind):
        return 400, b'{"errors": [{"message": "send application/json"}]}'
    if method == "GET":
        payload: Any = {"query": (parse_qs(urlsplit(target).query).get("query") or [""])[0]}
    elif "form-urlencoded" in kind:
        payload = {"query": (parse_qs(body.decode()).get("query") or [""])[0]}
    else:
        payload = json.loads(body)
    if isinstance(payload, list):
        result: Any = [execute(p["query"], p.get("variables") or {}, **settings) for p in payload] if batching else {"errors": [{"message": "no batches"}]}
    else:
        result = execute(payload["query"], payload.get("variables") or {}, **settings)
    return 200, json.dumps(result).encode()

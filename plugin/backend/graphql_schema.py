"""GraphQL schemas: reading introspection results and writing operations. Pure functions.

A schema is kept in a compact form, without descriptions:

    {"query": "Query", "mutation": "Mutation" or None, "types": {
        "User": {"kind": "OBJECT", "fields": {"posts": {"type": "[Post!]!", "args": {"first": {"type": "Int"}}}}},
        "Role": {"kind": "ENUM", "values": ["ADMIN"]},
        "NewUser": {"kind": "INPUT_OBJECT", "inputs": {"name": {"type": "String!"}}},
        "Node": {"kind": "INTERFACE", "fields": {...}, "possible": ["User"]}}}
"""

from __future__ import annotations

import json
import re
from typing import Any, Mapping
from urllib.parse import parse_qs

from lanius_sdk import PluginApiError

MAX_DEPTH = 5
MAX_FIELDS = 300
_LEAVES = ("SCALAR", "ENUM")
_SENSITIVE = re.compile(r"(?i)passw|secret|token|api_?key|private|internal|admin|role|permission|ssn|credit|card|iban|salary|debug|impersonat|otp|2fa|mfa")
# As the GraphQL specification reads them: \""" does not end a block string,
# and a carriage return alone ends a line.
_STRINGS = re.compile(r'"""(?:\\"""|[\s\S])*?"""|"(?:\\.|[^"\\\n\r])*"|#[^\n\r]*')
# Each character can be read in one way only, or a row of # takes forever.
_DOCUMENT = re.compile(r"(?:[\s,\ufeff]|#[^\n\r]*(?:[\n\r]|$))*(?:\{|query\b|mutation\b|subscription\b|fragment\b)")

_TYPE_REF = "kind name" + " ofType{kind name" * 7 + "}" * 7
INTROSPECTION = (
    "query IntrospectionQuery{__schema{queryType{name} mutationType{name} types{kind name "
    "fields(includeDeprecated:true){name args{name type{" + _TYPE_REF + "} defaultValue} type{" + _TYPE_REF + "} isDeprecated} "
    "inputFields{name type{" + _TYPE_REF + "} defaultValue} enumValues(includeDeprecated:true){name} possibleTypes{name}}}}"
)
# Filters often look for "__schema{" only; GraphQL ignores the line break.
INTROSPECTION_SPLIT = INTROSPECTION.replace("__schema{", "__schema\n{", 1)


class SchemaError(PluginApiError):
    pass


# --- recognizing requests --------------------------------------------------------------------

def is_graphql(method: str, path: str, query: str, body: bytes) -> bool:
    """Whether a request looks like GraphQL, by what it carries or by its path."""
    try:
        data = json.loads(body) if body else None
    except (ValueError, RecursionError):
        data = None
    first = data[0] if isinstance(data, list) and data else data
    if isinstance(first, dict) and isinstance(first.get("query"), str) and _DOCUMENT.match(first["query"]):
        return True
    extensions = first.get("extensions") if isinstance(first, dict) else None
    if isinstance(extensions, (dict, str)) and "persistedQuery" in extensions:
        return True
    if re.match(r"\s*(?:\{|query\b|mutation\b)", (parse_qs(query).get("query") or [""])[0]):
        return True
    return re.search(r"(?i)(?:^|/)(?:graphql|graphiql|gql)(?:$|/|\.php$)", path) is not None


def changes_data(document: str) -> bool:
    """Whether a document may hold a mutation. Errs on the side of yes."""
    return re.search(r"\bmutation\b", _STRINGS.sub(" ", document)) is not None


# --- reading ------------------------------------------------------------------------------------

def _type(ref: Any) -> str:
    if not isinstance(ref, Mapping):
        raise SchemaError("the schema is nested deeper than the introspection query asks for")
    if ref.get("kind") == "NON_NULL":
        return _type(ref.get("ofType")) + "!"
    if ref.get("kind") == "LIST":
        return f"[{_type(ref.get('ofType'))}]"
    return str(ref.get("name"))


def _inputs(items: Any) -> dict[str, Any]:
    out = {}
    for item in items or []:
        out[str(item["name"])] = {"type": _type(item["type"]), **({"default": True} if item.get("defaultValue") is not None else {})}
    return out


def read(data: Any) -> dict[str, Any]:
    """The compact schema from an introspection response, with or without its data wrapper."""
    for key in ("data", "__schema"):
        if isinstance(data, Mapping) and isinstance(data.get(key), Mapping):
            data = data[key]
    if not isinstance(data, Mapping) or not isinstance(data.get("types"), list):
        raise SchemaError("this is not an introspection result")
    types: dict[str, Any] = {}
    try:
        for raw in data["types"]:
            name, kind = str(raw["name"]), str(raw["kind"])
            if name.startswith("__"):
                continue
            entry: dict[str, Any] = {"kind": kind}
            if raw.get("fields"):
                entry["fields"] = {}
                for field in raw["fields"]:
                    made: dict[str, Any] = {"type": _type(field["type"])}
                    if field.get("args"):
                        made["args"] = _inputs(field["args"])
                    if field.get("isDeprecated"):
                        made["deprecated"] = True
                    entry["fields"][str(field["name"])] = made
            if raw.get("inputFields"):
                entry["inputs"] = _inputs(raw["inputFields"])
            if raw.get("enumValues"):
                entry["values"] = [str(v["name"]) for v in raw["enumValues"]]
            if raw.get("possibleTypes"):
                entry["possible"] = [str(p["name"]) for p in raw["possibleTypes"]]
            types[name] = entry
    except (KeyError, TypeError) as exc:
        raise SchemaError(f"the introspection result is incomplete: {exc}") from exc
    query = (data.get("queryType") or {}).get("name")
    if query not in types:
        raise SchemaError("the introspection result has no query type")
    mutation = (data.get("mutationType") or {}).get("name")
    return {"query": query, "mutation": mutation if mutation in types else None, "types": types}


# --- using it --------------------------------------------------------------------------------------

def base(type_name: str) -> str:
    return type_name.strip("[]!")


def _signature(name: str, field: Mapping[str, Any]) -> str:
    args = ", ".join(f"{a}: {spec['type']}" for a, spec in field.get("args", {}).items())
    return f"{name}{f'({args})' if args else ''}: {field['type']}"


def roots(schema: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Every query and mutation, with what stands out by name in it or in what it returns."""
    out = []
    for kind in ("query", "mutation"):
        for name, field in schema["types"].get(schema[kind] or "", {}).get("fields", {}).items():
            returned = schema["types"].get(base(field["type"]), {}).get("fields", {})
            notable = [n for n in [name, *field.get("args", {}), *returned] if _SENSITIVE.search(n)]
            out.append({"kind": kind, "name": name, "signature": _signature(name, field)[:300],
                        "deprecated": bool(field.get("deprecated")), "notable": list(dict.fromkeys(notable))[:8]})
    return out


def _sample(schema: Mapping[str, Any], type_name: str, depth: int = 0) -> Any:
    if type_name.rstrip("!").startswith("["):
        return [_sample(schema, type_name.rstrip("!")[1:-1], depth)]
    name = base(type_name)
    entry = schema["types"].get(name, {})
    if entry.get("values"):
        return entry["values"][0]
    if "inputs" in entry:
        if depth >= MAX_DEPTH:
            return {}
        needed = {k: v for k, v in entry["inputs"].items() if v["type"].endswith("!") and "default" not in v}
        return {k: _sample(schema, v["type"], depth + 1) for k, v in (needed or dict(list(entry["inputs"].items())[:5]) if depth == 0 else needed).items()}
    return {"Int": 1, "Float": 1.5, "Boolean": True, "ID": "1", "String": "test"}.get(name, "test")


def _needs_arguments(field: Mapping[str, Any]) -> bool:
    return any(a["type"].endswith("!") and "default" not in a for a in field.get("args", {}).values())


def operation(schema: Mapping[str, Any], kind: str, name: str, depth: int = 2) -> dict[str, Any]:
    """An operation for one root field: every argument a variable, every readable field selected."""
    if kind not in ("query", "mutation"):
        raise SchemaError("kind must be query or mutation")
    field = schema["types"].get(schema[kind] or "", {}).get("fields", {}).get(name)
    if field is None:
        raise SchemaError(f"no {kind} named {name}")
    depth = max(1, min(MAX_DEPTH, depth))
    left = MAX_FIELDS

    def select(type_name: str, level: int, path: tuple[str, ...]) -> list[str]:
        nonlocal left
        entry = schema["types"].get(type_name, {})
        pad = "  " * (len(path) + 1)
        lines: list[str] = []
        if entry.get("kind") in ("INTERFACE", "UNION"):
            lines.append(f"{pad}__typename")
        for child, spec in entry.get("fields", {}).items():
            target = base(spec["type"])
            if left <= 0 or _needs_arguments(spec):
                continue
            if schema["types"].get(target, {}).get("kind", "SCALAR") in _LEAVES:
                left -= 1
                lines.append(f"{pad}{child}")
            elif level > 1 and target not in path:
                inner = select(target, level - 1, (*path, target))
                if inner:
                    lines += [f"{pad}{child} {{", *inner, f"{pad}}}"]
        if entry.get("kind") == "UNION" and level > 1:
            # Fields of the same name must have the same type in every member: others get a name of their own.
            seen: dict[str, str] = {}
            for member in entry.get("possible", [])[:10]:
                inner = select(member, level - 1, (*path, member))
                fields = schema["types"].get(member, {}).get("fields", {})
                for i, line in enumerate(inner):
                    child = line[len(pad) + 2:].partition(" ")[0]
                    if child in fields and seen.setdefault(child, fields[child]["type"]) != fields[child]["type"]:
                        inner[i] = f"{pad}  {member}_{child}: {line[len(pad) + 2:]}"
                if inner:
                    lines += [f"{pad}... on {member} {{", *inner, f"{pad}}}"]
        return lines

    target = base(field["type"])
    args = field.get("args", {})
    head = f"{kind} {name[0].upper()}{name[1:]}"
    if args:
        head += "(" + ", ".join(
            # Left out of the variables, so it must not be required: the server then uses its default.
            f"${a}: {spec['type'].removesuffix('!') if 'default' in spec else spec['type']}" for a, spec in args.items()) + ")"
    call = name + ("(" + ", ".join(f"{a}: ${a}" for a in args) + ")" if args else "")
    if schema["types"].get(target, {}).get("kind", "SCALAR") in _LEAVES:
        text = f"{head} {{\n  {call}\n}}"
    else:
        inner = select(target, depth, (target,)) or ["    __typename"]
        text = "\n".join([f"{head} {{", f"  {call} {{", *inner, "  }", "}"])
    needed = {a: spec for a, spec in args.items() if spec["type"].endswith("!") and "default" not in spec}
    return {"query": text, "variables": {a: _sample(schema, spec["type"]) for a, spec in needed.items()},
            "optional": [f"{a}: {spec['type']}" for a, spec in args.items() if a not in needed]}

"""User-written checks: reading, validating and matching them. Pure functions.

    id: exposed-git
    name: Git repository exposed
    severity: medium            # info, low, medium, high, critical
    type: request               # passive, request or input
    send:
      - path: /.git/HEAD
    match:
      status: 200
      body: '^ref: refs/'

passive  looks at each captured response and sends nothing.
request  sends the request again, changed: path, method (GET, HEAD or
         OPTIONS) and headers. A path replaces the original path and query.
input    puts each payload into every input of the request; ``in`` narrows it
         to query, form, json or path.

match is what an answer must look like. Everything in it must hold; a list
of matches means any of them. Regular expressions are searched for:
  status: 200 or [200, 206]     header: {Server: 'nginx/1\\.'}
  body: 'regex' or a list (all) not_body: 'regex' or a list (none)
  missing_header: X or a list   content_type: 'html'

{{host}}, {{path}}, {{dir}} (path up to its last /), {{value}} (the input's
own value) and {{random}} (new for each request, the same in its match) are
filled in. Unknown keys are errors: a typo must not switch a rule off.
"""

from __future__ import annotations

import re
import warnings
from typing import Any, Iterable, Mapping, Sequence

from lanius_sdk import PluginApiError

from .regex_guard import problem

TYPES = ("passive", "request", "input")
SEVERITIES = ("info", "low", "medium", "high", "critical")
CONFIDENCES = ("tentative", "firm", "certain")
INPUTS = ("query", "form", "json", "path")
METHODS = ("GET", "HEAD", "OPTIONS")
VARIABLES = ("host", "path", "dir", "value", "random")
MAX_RULES = 200
MAX_TEXT = 512 * 1024
MAX_SENDS = 20
MAX_REGEX = 1000
BODY_LIMIT = 256 * 1024  # what a rule reads of a body: regexes hold up the engine while they run
EXCERPT = 60
_ID = re.compile(r"^[a-z0-9][a-z0-9_-]{0,59}$")
_HEADER = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,100}$")
_VARIABLE = re.compile(r"\{\{\s*([^{}]*?)\s*\}\}")
_COMMON = {"id", "name", "description", "remediation", "severity", "confidence", "type", "enabled", "match"}
_MATCH = {"status", "header", "missing_header", "body", "not_body", "content_type"}
_BLOCKED_HEADERS = {"content-length", "transfer-encoding", "connection", "upgrade"}


class RuleError(PluginApiError):
    pass


# --- reading ----------------------------------------------------------------------------

def split_documents(text: str) -> list[str]:
    parts = re.split(r"(?m)^---[ \t]*$", text.replace("\r\n", "\n"))
    # A part with nothing but comments is not a rule.
    return [p.strip("\n") for p in parts if re.sub(r"(?m)^\s*#.*$", "", p).strip()]


def join_documents(parts: Sequence[str]) -> str:
    return "\n---\n".join(parts) + "\n" if parts else ""


def parse(text: str) -> list[dict[str, Any]]:
    """Every rule in the text, validated. Errors name the rule."""
    from ruamel.yaml import YAML
    from ruamel.yaml.error import YAMLError

    if len(text) > MAX_TEXT:
        raise RuleError(f"the rules are longer than {MAX_TEXT // 1024} KiB")
    rules: list[dict[str, Any]] = []
    for number, part in enumerate(split_documents(text), 1):
        try:
            raw = YAML(typ="safe", pure=True).load(part)
        except (YAMLError, ValueError) as exc:
            mark = getattr(exc, "problem_mark", None)
            where = f" line {mark.line + 1}" if mark else ""
            raise RuleError(f"rule {number}{where}: {getattr(exc, 'problem', None) or exc}") from exc
        name = raw.get("id") if isinstance(raw, dict) else None
        try:
            rules.append(validate(raw))
        except RuleError as exc:
            raise RuleError(f"rule {number}{f' ({name})' if name else ''}: {exc}") from None
    ids = [rule["id"] for rule in rules]
    double = next((i for i in ids if ids.count(i) > 1), None)
    if double:
        raise RuleError(f"two rules have the id {double}")
    if len(rules) > MAX_RULES:
        raise RuleError(f"at most {MAX_RULES} rules")
    return rules


def parse_stored(text: str) -> tuple[list[dict[str, Any]], list[str]]:
    """The rules that can be used, and why the others cannot."""
    try:
        return parse(text), []
    except RuleError as exc:
        whole = str(exc)
    rules: list[dict[str, Any]] = []
    refused = []
    for number, part in enumerate(split_documents(text), 1):
        try:
            (rule,) = parse(part)
            if any(rule["id"] == other["id"] for other in rules):
                raise RuleError(f"rule 1 ({rule['id']}): another rule has this id")
            rules.append(rule)
        except RuleError as exc:
            refused.append(str(exc).replace("rule 1", f"rule {number}", 1))
    return rules[:MAX_RULES], refused or [whole]


# --- validation --------------------------------------------------------------------------

def _known(raw: Mapping[str, Any], allowed: set[str], where: str) -> None:
    extra = [str(k) for k in raw if k not in allowed]
    if extra:
        raise RuleError(f"unknown {where}: {', '.join(extra)} (known: {', '.join(sorted(allowed))})")


def _choice(raw: Mapping[str, Any], key: str, allowed: Sequence[str], default: str | None = None) -> str:
    value = raw.get(key, default)
    if value not in allowed:
        raise RuleError(f"{key} must be one of {', '.join(allowed)}")
    return str(value)


def _text(value: Any, what: str, limit: int = 2000, *, lines: bool = False) -> str:
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        raise RuleError(f"{what} must be text")
    out = str(value)
    if len(out) > limit:
        raise RuleError(f"{what} is longer than {limit} characters")
    if not lines and ("\r" in out or "\n" in out):
        raise RuleError(f"{what} must be a single line")
    return out


def _variables(template: str, what: str, *, inputs: bool) -> str:
    for name in _VARIABLE.findall(template):
        if name not in VARIABLES or (name == "value" and not inputs):
            raise RuleError(f"{what}: unknown variable {{{{{name}}}}}")
    return template


def _unbounded_inside_unbounded(tree: Any, inside: bool = False) -> bool:
    """(a+)+ and the like, which can take exponential time on a crafted page."""
    from re import _constants as c  # type: ignore[attr-defined]

    for op, value in tree:
        if op in (c.MAX_REPEAT, c.MIN_REPEAT):
            endless = value[1] == c.MAXREPEAT
            if (endless and inside) or _unbounded_inside_unbounded(value[2], inside or endless):
                return True
        elif op is c.BRANCH:
            if any(_unbounded_inside_unbounded(branch, inside) for branch in value[1]):
                return True
        elif op is c.SUBPATTERN:
            if _unbounded_inside_unbounded(value[-1], inside):
                return True
        elif op in (c.ASSERT, c.ASSERT_NOT):
            if _unbounded_inside_unbounded(value[1], inside):
                return True
    return False


def _regex(value: Any, what: str, *, inputs: bool) -> str:
    pattern = _variables(_text(value, what, MAX_REGEX), what, inputs=inputs)
    plain = _VARIABLE.sub("x", pattern)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            re.compile(plain)
            tree = re._parser.parse(plain)  # type: ignore[attr-defined]
    except (re.error, OverflowError, RecursionError) as exc:
        raise RuleError(f"{what}: invalid regular expression: {exc}") from exc
    if _unbounded_inside_unbounded(tree):
        raise RuleError(f"{what}: a repeat without an upper limit inside another one can hang; put something fixed between them and limit one, like (?:\\w{{1,50}},)*")
    reason = problem(plain)
    if reason:
        raise RuleError(f"{what}: {reason}")
    return pattern


def _list(value: Any) -> list[Any]:
    return list(value) if isinstance(value, list) else [value]


def _match(raw: Any, *, inputs: bool) -> dict[str, Any]:
    if not isinstance(raw, dict) or not raw:
        raise RuleError("match needs at least one condition")
    _known(raw, _MATCH, "match condition")
    out: dict[str, Any] = {}
    if "status" in raw:
        statuses = _list(raw["status"])
        if not statuses or any(isinstance(s, bool) or not isinstance(s, int) or not 100 <= s <= 599 for s in statuses):
            raise RuleError("status must be a number or a list of numbers, like 200")
        out["status"] = statuses
    for key in ("body", "not_body"):
        if key in raw:
            out[key] = [_regex(item, key, inputs=inputs) for item in _list(raw[key])]
    if "content_type" in raw:
        out["content_type"] = _regex(raw["content_type"], "content_type", inputs=inputs)
    if "header" in raw:
        if not isinstance(raw["header"], dict) or not raw["header"]:
            raise RuleError("header must be a mapping of header name to regular expression")
        out["header"] = {_text(k, "header name", 100): _regex(v, f"header {k}", inputs=inputs) for k, v in raw["header"].items()}
    if "missing_header" in raw:
        out["missing_header"] = [_text(h, "missing_header", 100) for h in _list(raw["missing_header"])]
    if any(not v for v in out.values()):
        raise RuleError("a match condition is empty")
    return out


def validate(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise RuleError("a rule is a mapping of keys, starting with id")
    kind = _choice(raw, "type", TYPES)
    extra = {"passive": set(), "request": {"send"}, "input": {"in", "payloads"}}[kind]
    _known(raw, _COMMON | extra, f"key for a {kind} rule")
    rule_id = raw.get("id")
    if not isinstance(rule_id, str) or not _ID.match(rule_id):
        raise RuleError("id: lowercase letters, digits, - or _")
    enabled = raw.get("enabled", True)
    if not isinstance(enabled, bool):
        raise RuleError("enabled must be true or false")
    if "match" not in raw:
        raise RuleError("match is missing")
    inputs = kind == "input"
    rule: dict[str, Any] = {
        "id": rule_id, "type": kind, "enabled": enabled,
        "name": _text(raw.get("name", rule_id), "name", 120),
        "description": _text(raw.get("description", ""), "description", lines=True).strip(),
        "remediation": _text(raw.get("remediation", ""), "remediation", lines=True).strip(),
        "severity": _choice(raw, "severity", SEVERITIES),
        "confidence": _choice(raw, "confidence", CONFIDENCES, "tentative"),
        "match": [_match(item, inputs=inputs) for item in _list(raw["match"])],
    }
    if not rule["match"]:
        raise RuleError("match is empty")
    if kind == "request":
        rule["send"] = [_send(item) for item in _list(raw.get("send"))]
        if len(rule["send"]) > MAX_SENDS:
            raise RuleError(f"at most {MAX_SENDS} requests per rule")
    if inputs:
        payloads = _list(raw.get("payloads"))
        if not payloads or payloads == [None] or len(payloads) > MAX_SENDS:
            raise RuleError(f"payloads must be a list of 1 to {MAX_SENDS} texts")
        rule["payloads"] = [_variables(_text(p, "payload", lines=True), "payload", inputs=True) for p in payloads]
        rule["in"] = [str(i) for i in _list(raw.get("in", list(INPUTS)))]
        if not rule["in"] or any(i not in INPUTS for i in rule["in"]):
            raise RuleError(f"in must be from {', '.join(INPUTS)}")
    return rule


def _send(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict) or not raw:
        raise RuleError("send must be a list of requests, each with path, method or headers")
    _known(raw, {"path", "method", "headers"}, "key in send")
    out: dict[str, Any] = {"path": None, "method": None, "headers": []}
    if "path" in raw:
        path = _variables(_text(raw["path"], "path"), "path", inputs=False)
        if not path.startswith(("/", "{{path}}", "{{dir}}")):
            raise RuleError("path must start with /, {{path}} or {{dir}}")
        if re.search(r"[\s#]", _VARIABLE.sub("", path)):
            raise RuleError("path must not contain spaces or #; write them as %20 and %23")
        out["path"] = path
    if "method" in raw:
        out["method"] = _choice(raw, "method", METHODS)
    headers = raw.get("headers") or {}
    if not isinstance(headers, dict):
        raise RuleError("headers must be a mapping of name to value")
    for name, value in headers.items():
        if not _HEADER.match(str(name)) or str(name).lower() in _BLOCKED_HEADERS:
            raise RuleError(f"header {name!r} cannot be set")
        out["headers"].append([str(name), _variables(_text(value, f"header {name}"), f"header {name}", inputs=False)])
    return out


# --- using a rule ---------------------------------------------------------------------------

def fill(template: str, values: Mapping[str, str], *, regex: bool = False) -> str:
    return _VARIABLE.sub(lambda m: re.escape(values[m.group(1)]) if regex else values[m.group(1)], template)


def location(host: str, path: str) -> dict[str, str]:
    return {"host": host, "path": path or "/", "dir": (path or "/").rpartition("/")[0], "value": "", "random": ""}


def _one(match: Mapping[str, Any], status: int, headers: list[tuple[str, str]], body: str, values: Mapping[str, str]) -> str | None:
    if "status" in match and status not in match["status"]:
        return None
    named = {name.lower(): value for name, value in headers}
    if any(name.lower() in named for name in match.get("missing_header", ())):
        return None
    if "content_type" in match and not re.search(fill(match["content_type"], values, regex=True), named.get("content-type", ""), re.I):
        return None
    shown = f"status {status}"
    for name, pattern in match.get("header", {}).items():
        found = next((v for k, v in headers if k.lower() == name.lower() and re.search(fill(pattern, values, regex=True), v)), None)
        if found is None:
            return None
        shown = f"{name}: {found[:200]}"
    for pattern in match.get("body", ()):
        hit = re.search(fill(pattern, values, regex=True), body)
        if hit is None:
            return None
        shown = re.sub(r"\s+", " ", body[max(0, hit.start() - EXCERPT):min(hit.end(), hit.start() + 200) + EXCERPT])
    if any(re.search(fill(pattern, values, regex=True), body) for pattern in match.get("not_body", ())):
        return None
    return shown


def matches(
    rule: Mapping[str, Any], status: Any, headers: Iterable[Sequence[str]], body: str, values: Mapping[str, str],
) -> str | None:
    """What matched, for the finding, or None."""
    pairs = [(str(k), str(v)) for k, v in headers or []]
    for match in rule["match"]:
        shown = _one(match, int(status or 0), pairs, body[:BODY_LIMIT], values)
        if shown is not None:
            return shown
    return None

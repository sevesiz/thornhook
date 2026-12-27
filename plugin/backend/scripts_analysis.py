"""What a captured script gives away: secrets, endpoints, sinks, libraries.

Pure functions over text, no I/O. Patterns use bounded quantifiers so a
large minified bundle cannot make them backtrack for long.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections import Counter
from typing import Any, Iterable, Mapping, Sequence

SNIPPET = 48
MAX_FINDINGS = 200
MAX_ENDPOINTS = 3000
_SCRIPT_START = re.compile(r"<script\b[^>]{0,500}>", re.I)
_SCRIPT_END = re.compile(r"</script\s{0,50}>", re.I)
_SOURCE_MAP_COMMENT = re.compile(r"[#@]\s?sourceMappingURL\s?=\s?([^\s'\"*]{1,2000})")

# name, severity, confidence, pattern, note
SECRET_PATTERNS: tuple[tuple[str, str, str, re.Pattern[str], str], ...] = (
    ("Private key", "high", "firm",
     re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----"), ""),
    ("AWS access key ID", "high", "firm", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
     "An access key ID alone is not a credential, but its secret is usually nearby."),
    ("GitHub token", "high", "firm",
     re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b"), ""),
    ("Stripe secret key", "high", "firm", re.compile(r"\b[rs]k_live_[0-9a-zA-Z]{20,99}\b"), ""),
    ("Slack token", "high", "firm", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,100}\b"), ""),
    ("Slack webhook", "medium", "firm",
     re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]{6,12}/B[A-Z0-9]{6,12}/[A-Za-z0-9]{20,40}"), ""),
    ("SendGrid API key", "high", "firm", re.compile(r"\bSG\.[\w-]{22}\.[\w-]{43}\b"), ""),
    ("Google API key", "low", "firm", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
     "Often meant to be public (Maps, Firebase). Check which APIs and referrers it is restricted to."),
    ("JSON Web Token", "info", "firm",
     re.compile(r"\beyJ[A-Za-z0-9_-]{10,500}\.eyJ[A-Za-z0-9_-]{10,2000}\.[A-Za-z0-9_-]{10,500}"),
     "A token embedded in a script is shared by everyone who loads it."),
)
_GENERIC_SECRET = re.compile(
    r"""(?i)["']?\b(api[_-]?key|api[_-]?secret|client[_-]?secret|secret[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|password|passwd)\b["']?\s{0,3}[:=]\s{0,3}["']([^"'\s]{12,128})["']"""
)
# A password alone is mostly a label or a field name; next to its user name it is a login.
_LOGIN_PAIR = re.compile(
    r"""(?i)\b\w{0,30}(?:user(?:_?name)?|e_?mail|login)["']?\s{0,3}[:=]\s{0,3}(["'`])([^"'`\s]{3,100})\1\s{0,3}[,;]"""
    r"""\s{0,9}(?:(?:var|let|const|this\.)\s{0,3})?["']?\w{0,30}(?:password|passwd|pwd)["']?\s{0,3}[:=]\s{0,3}(["'`])([^"'`\s]{6,100})\3""")
_KEY_BODY = re.compile(r"[A-Za-z0-9+/=\\\s]{16,8000}")  # what follows the first line of a private key, "\n" written out or not
_QUERY_SECRET = re.compile(r"""(?i)[?&][\w.-]{0,40}(?:key|token|secret|passw(?:or)?d|signature|sig)=([^&#\s"'`{}$<>]{8,})""")
MAX_MASKED = 1000
_PLACEHOLDER = re.compile(r"(?i)^(?:x+|\*+|your|example|changeme|placeholder|undefined|null|true|false|test|sample|<|\$\{|\{\{|%s)")

_ENDPOINT = re.compile(
    r"""(?<![\w$\\])["'`]((?:(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s{1,3})?(?:(?:https?:)?//[^\s"'`<>\\]{3,300}|/[A-Za-z0-9_\-.~%:@!$&()*+,;=/?#{}\[\]]{1,300}))["'`]"""
)
_NOT_ENDPOINT = re.compile(r"^/(?:/|\*|\s)|[<>]|^/[^A-Za-z0-9_{]|^/$")
_ASSET = re.compile(r"\.(?:png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|otf|css|map|mp4|webm|mp3)(?:[?#]|$)", re.I)

SINKS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("innerHTML assignment", re.compile(r"\.innerHTML\s{0,3}\+?=(?!=)")),
    ("outerHTML assignment", re.compile(r"\.outerHTML\s{0,3}\+?=(?!=)")),
    ("insertAdjacentHTML", re.compile(r"\binsertAdjacentHTML\s{0,3}\(")),
    ("document.write", re.compile(r"\bdocument\.write(?:ln)?\s{0,3}\(")),
    ("eval", re.compile(r"(?<![\w$.])eval\s{0,3}\(")),
    ("Function constructor", re.compile(r"\bnew\s{1,3}Function\s{0,3}\(")),
    ("string timer", re.compile(r"\bset(?:Timeout|Interval)\s{0,3}\(\s{0,3}[\"'`]")),
    ("dangerouslySetInnerHTML", re.compile(r"\bdangerouslySetInnerHTML\b")),
    ("location assignment", re.compile(r"\b(?:window\.|document\.)?location(?:\.href)?\s{0,3}=(?!=)")),
)
SOURCES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("location.hash", re.compile(r"\blocation\.hash\b")),
    ("location.search", re.compile(r"\blocation\.search\b")),
    ("document.referrer", re.compile(r"\bdocument\.referrer\b")),
    ("window.name", re.compile(r"\bwindow\.name\b")),
    ("document.cookie", re.compile(r"\bdocument\.cookie\b")),
)
_MESSAGE_LISTENER = re.compile(r"""addEventListener\s{0,3}\(\s{0,3}["']message["']|\bonmessage\s{0,3}=(?!=)""")

# name, patterns whose first group is the version
LIBRARIES: tuple[tuple[str, tuple[re.Pattern[str], ...]], ...] = (
    ("jquery", (re.compile(r"jQuery (?:JavaScript Library )?v(\d+\.\d+\.\d+)"),
                re.compile(r"""\bjquery\s{0,3}[:=]\s{0,3}["'](\d+\.\d+\.\d+)["']"""))),
    ("jquery-ui", (re.compile(r"jQuery UI - v(\d+\.\d+\.\d+)"),)),
    ("angularjs", (re.compile(r"AngularJS v(1\.\d+\.\d+)"),)),
    ("bootstrap", (re.compile(r"Bootstrap v(\d+\.\d+\.\d+)"),)),
    ("moment", (re.compile(r"//! version : (\d+\.\d+\.\d+)[\s\S]{0,200}?momentjs\.com"),
                re.compile(r"""moment\.version\s{0,3}=\s{0,3}["'](\d+\.\d+\.\d+)["']"""))),
    ("handlebars", (re.compile(r"[Hh]andlebars v(\d+\.\d+\.\d+)"),)),
    ("dompurify", (re.compile(r"DOMPurify (\d+\.\d+\.\d+)"),)),
    ("vue", (re.compile(r"Vue\.js v(\d+\.\d+\.\d+)"),)),
)
_LODASH_VERSION = re.compile(r"""\bVERSION\s{0,3}=\s{0,3}["'](4\.\d+\.\d+)["']""")


def mask(value: str) -> str:
    if len(value) <= 12:
        return value[:2] + "..." + value[-2:]
    return value[:6] + "..." + value[-4:]


class Hidden:
    """A text whose secrets are blanked in every part of it that is shown."""

    def __init__(self, text: str, secrets: Iterable[str] = ()) -> None:
        self.text = text
        # Longest first, so a value inside another is masked as part of the longer one.
        self.secrets = sorted(secrets, key=len, reverse=True)
        self.margin = len(self.secrets[0]) if self.secrets else 0

    def part(self, start: int, end: int) -> str:
        left = max(0, start - self.margin)  # a secret may begin before the part, or go on after it
        around = self.text[left:end + self.margin]
        for value in self.secrets:
            if value in around:
                head, tail = (2, 2) if len(value) <= 12 else (6, 4)
                around = around.replace(value, value[:head] + "\0" * (len(value) - head - tail) + value[-tail:])
        return re.sub("\0+", "...", around[start - left:end - left])

    def snippet(self, start: int, end: int) -> str:
        return re.sub(r"\s+", " ", self.part(max(0, start - SNIPPET), end + SNIPPET))


def entropy(value: str) -> float:
    counts = Counter(value)
    return -sum(c / len(value) * math.log2(c / len(value)) for c in counts.values())


def scripts_in(snapshot: Mapping[str, Any]) -> list[str]:
    """The script text in a response: the body of a script, or inline scripts of a page."""
    body = str(snapshot.get("response_body") or "")
    if not body:
        return []
    kind = content_kind(snapshot)
    if kind == "script":
        return [body]
    if kind == "html":
        found, at = [], 0
        while (start := _SCRIPT_START.search(body, at)) and (end := _SCRIPT_END.search(body, start.end())):
            if body[start.end():end.start()].strip():
                found.append(body[start.end():end.start()])
            at = end.end()
        return found
    return []


def content_kind(snapshot: Mapping[str, Any]) -> str | None:
    content_type = next(
        (str(v).lower() for k, v in snapshot.get("response_headers") or [] if str(k).lower() == "content-type"), ""
    )
    path = str(snapshot.get("path") or "").split("?", 1)[0].lower()
    if path.endswith(".map"):
        return "source_map"
    if "javascript" in content_type or "ecmascript" in content_type or path.endswith((".js", ".mjs", ".cjs")):
        return "script"
    if "html" in content_type:
        return "html"
    return None


def find_secrets(text: str) -> tuple[list[dict[str, Any]], Hidden]:
    """Credentials in the text, and the text with them hidden: what else is shown of
    it has to come from that. Values are masked everywhere, snippets included;
    the fingerprint is a hash, so nothing returned holds a secret in full."""
    found: list[tuple[dict[str, Any], int, int]] = []
    raw: dict[str, None] = {}

    def add(kind: str, severity: str, confidence: str, note: str, value: str, start: int, end: int) -> None:
        raw.setdefault(value, None)
        if len(found) >= MAX_FINDINGS:
            return  # still masked
        found.append(({
            "kind": kind, "severity": severity, "confidence": confidence, "value": mask(value),
            "fingerprint": hashlib.sha256(f"{kind}:{value}".encode()).hexdigest()[:32], "note": note,
        }, start, end))

    for name, severity, confidence, pattern, note in SECRET_PATTERNS:
        for match in pattern.finditer(text):
            if match.group(0) not in raw and len(raw) < MAX_MASKED:
                add(name, severity, confidence, note, match.group(0), match.start(), match.end())
            if name == "Private key" and (key := _KEY_BODY.match(text, match.end())):
                raw.setdefault(key.group(0), None)
    for match in _GENERIC_SECRET.finditer(text):
        value = match.group(2)
        if len(raw) >= MAX_MASKED:
            break
        if value in raw or _PLACEHOLDER.match(value) or entropy(value) < 3.5:
            continue
        add(f"Hard-coded {match.group(1)}", "medium", "tentative",
            "Matched by name and randomness; confirm it is a real credential.", value, match.start(), match.end())
    for match in _LOGIN_PAIR.finditer(text):
        user, value = match.group(2), match.group(4)
        if len(raw) >= MAX_MASKED:
            break
        # Labels and translations: email:"Email",password:"Password".
        real = re.fullmatch(r"[^@]+@[^@]+\.[a-z]{2,}", user, re.I) or (re.search(r"\d", value) and re.search(r"[A-Za-z]", value))
        if value in raw or not real or _PLACEHOLDER.match(value) or re.search(r"(?i)passw|\$\{", value):
            continue
        add("Hard-coded login", "medium", "tentative", f"A password next to the user name {user}. Check that the login works and what it may do.",
            value, match.start(4), match.end(4))
    for match in _QUERY_SECRET.finditer(text):  # no finding of its own, but not shown either
        if len(raw) < MAX_MASKED and re.search(r"\d", match.group(1)) and not _PLACEHOLDER.match(match.group(1)):
            raw.setdefault(match.group(1), None)
    hidden = Hidden(text, raw)
    for finding, start, end in found:
        finding["snippet"] = hidden.snippet(start, end)
    return [finding for finding, _, _ in found], hidden


def find_endpoints(text: str, hidden: Hidden) -> list[str]:
    """hidden: as find_secrets returned it."""
    found: dict[str, None] = {}
    for match in _ENDPOINT.finditer(text):
        # A route table writes "GET /api/users/:id": the method is worth keeping.
        method, _, value = match.group(1).rpartition(" ")
        method = method.strip()
        if _NOT_ENDPOINT.search(value) or _ASSET.search(value):
            continue
        if value.startswith("//") and "." not in value[2:].split("/", 1)[0]:
            continue
        value = hidden.part(match.end(1) - len(value), match.end(1))
        found.setdefault(f"{method} {value}" if method else value, None)
        if len(found) >= MAX_ENDPOINTS:
            break
    return list(found)


def find_sinks(text: str, hidden: Hidden) -> dict[str, Any]:
    sinks = {}
    for name, pattern in SINKS:
        matches = list(pattern.finditer(text))
        if matches:
            sinks[name] = {"count": len(matches), "examples": [hidden.snippet(m.start(), m.end()) for m in matches[:3]]}
    sources = {name: len(pattern.findall(text)) for name, pattern in SOURCES}
    listeners = []
    starts = [match for match in _MESSAGE_LISTENER.finditer(text)]
    for index, match in enumerate(starts):
        # Look at the handler only: up to 600 characters, and not into the next listener.
        stop = starts[index + 1].start() if index + 1 < len(starts) else len(text)
        handler = text[match.end():min(match.end() + 600, stop)]
        listeners.append({
            "checks_origin": bool(re.search(r"\borigin\b", handler)),
            "snippet": hidden.snippet(match.start(), match.end()),
        })
    return {
        "sinks": sinks,
        "sources": {name: count for name, count in sources.items() if count},
        "message_listeners": listeners[:20],
    }


def find_libraries(text: str) -> list[dict[str, str]]:
    found: dict[str, str] = {}
    for name, patterns in LIBRARIES:
        for pattern in patterns:
            match = pattern.search(text)
            if match:
                found.setdefault(name, match.group(1))
                break
    if "lodash" in text.lower():
        match = _LODASH_VERSION.search(text)
        if match:
            found.setdefault("lodash", match.group(1))
    return [{"name": name, "version": version} for name, version in found.items()]


def _version(value: str) -> tuple[int, ...]:
    return tuple(int(part) for part in re.findall(r"\d+", value)[:3])


def advisories(libraries: Iterable[Mapping[str, str]], database: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Known problems for the libraries found, from the bundled list."""
    out = []
    for library in libraries:
        for entry in database.get(library["name"], []):
            version = _version(library["version"])
            low = _version(entry.get("from", "0.0.0"))
            if low <= version < _version(entry["below"]):
                out.append({**entry, "library": library["name"], "version": library["version"]})
    return out


def source_map_reference(text: str, headers: Sequence[Sequence[str]] = ()) -> str | None:
    for name, value in headers:
        if str(name).lower() in ("sourcemap", "x-sourcemap"):
            return str(value)
    tail = text[-4000:]
    match = _SOURCE_MAP_COMMENT.search(tail)
    return match.group(1) if match else None


def source_map(text: str) -> dict[str, Any] | None:
    """Summary of a captured source map, or None if this is not one."""
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, dict) or data.get("version") != 3 or "mappings" not in data:
        return None
    sources = [str(s) for s in data.get("sources") or []]
    contents = [c for c in data.get("sourcesContent") or [] if isinstance(c, str)]
    joined = "\n".join(contents)
    secrets, hidden = find_secrets(joined)
    return {
        "sources": len(sources),
        "sample_sources": [s for s in sources if "node_modules" not in s][:30],
        "has_contents": bool(contents),
        "content_bytes": len(joined),
        "secrets": secrets,
        "endpoints": find_endpoints(joined, hidden)[:500],
    }


def analyze_text(text: str, database: Mapping[str, Any]) -> dict[str, Any]:
    libraries = find_libraries(text)
    secrets, hidden = find_secrets(text)
    return {
        "bytes": len(text),
        "secrets": secrets,
        "endpoints": find_endpoints(text, hidden),
        "dom": find_sinks(text, hidden),
        "libraries": libraries,
        "advisories": advisories(libraries, database),
        "source_map": source_map_reference(text),
    }

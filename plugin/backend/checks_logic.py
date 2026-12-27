"""What the extra scanner checks send and how they judge the answer. Pure functions."""

from __future__ import annotations

import ipaddress
import re
from typing import Iterable, Sequence
from urllib.parse import urlsplit, urlunsplit

from .common_text import COMPARE_LIMIT, similarity

CANARY_DOMAIN = "thornhook.example"  # .example never resolves (RFC 2606)
SAME_PAGE = 0.9
HOST_HEADERS = ("X-Forwarded-Host", "X-Host", "X-Forwarded-Server", "X-Original-Host", "Forwarded")
IP_HEADERS = ("X-Forwarded-For", "X-Real-IP", "X-Client-IP", "X-Originating-IP", "X-Custom-IP-Authorization")
URL_HEADERS = ("X-Original-URL", "X-Rewrite-URL")

_FILE_NAME = re.compile(
    r"(?i)(?:^|[_-])(?:file|filename|path|page|template|tpl|doc|document|dir|folder|include|inc|download|img|image|view|layout|lang|theme|load|read|src)(?:$|[_-])"
)
_FILE_VALUE = re.compile(r"[/\\]|\.[A-Za-z0-9]{1,5}$")
TRAVERSAL_PAYLOADS = (
    "../../../../../../../../etc/passwd",
    "/etc/passwd",
    "....//....//....//....//....//....//....//....//etc/passwd",
    "..%2f..%2f..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd",
    "..\\..\\..\\..\\..\\..\\..\\..\\windows\\win.ini",
    "../../../../../../../../windows/win.ini",
)
_FILE_SIGNATURES = (
    ("/etc/passwd", re.compile(r"root:[^:\r\n]{0,200}:0:0:")),
    ("win.ini", re.compile(r"(?i)\[fonts\][\s\S]{0,200}\[extensions\]")),
)


def header(headers: Iterable[Sequence[str]], name: str) -> str:
    return next((str(v) for k, v in headers if str(k).lower() == name.lower()), "")


def replace_header(headers: Iterable[Sequence[str]], name: str, value: str) -> list[list[str]]:
    return [[str(k), str(v)] for k, v in headers if str(k).lower() != name.lower()] + [[name, value]]


# --- CORS -----------------------------------------------------------------------------

def cors_origins(host: str) -> list[tuple[str, str]]:
    """(origin to send, what trusting it means)"""
    origins = [(f"https://{CANARY_DOMAIN}", "any website"), ("null", "sandboxed frames and local files of any website")]
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        if host:
            origins += [
                (f"https://{host}.{CANARY_DOMAIN}", "any domain that starts with this host's name"),
                (f"https://thornhook{host}", "any domain that ends with this host's name"),
            ]
    return origins


def cors_trusts(origin: str, headers: Iterable[Sequence[str]]) -> bool:
    """Trusted with credentials: without them a page reads only what anyone can."""
    headers = list(headers)
    return (
        header(headers, "access-control-allow-origin").strip() == origin
        and header(headers, "access-control-allow-credentials").strip().lower() == "true"
    )


# --- host override ----------------------------------------------------------------------

def host_value(name: str, canary: str) -> str:
    return f"host={canary}" if name == "Forwarded" else canary


def host_reflection(canary: str, headers: Iterable[Sequence[str]], body: bytes) -> str | None:
    headers = list(headers)
    if canary in header(headers, "location"):
        return "the Location header"
    if canary.encode() in body:
        return "the page"
    return None


def cacheable(headers: Iterable[Sequence[str]]) -> bool:
    headers = list(headers)
    control = header(headers, "cache-control").lower()
    if "no-store" in control or "private" in control or "no-cache" in control:
        return False
    if any(header(headers, name) for name in ("age", "x-cache", "cf-cache-status", "x-cache-hits")):
        return True
    return "public" in control or re.search(r"(?:s-maxage|max-age)=[1-9]", control) is not None


# --- 401/403 bypass -----------------------------------------------------------------------

def bypass_paths(path: str) -> list[str]:
    """Other spellings of a path that a front end and the application may read differently."""
    base = path.rstrip("/") or "/"
    if base == "/":
        return []
    head, _, last = base.rpartition("/")
    variants = [
        f"{base}/", f"{base}/.", f"/{base}", f"{head}/./{last}", f"{head}/%2e/{last}",
        f"{base}%20", f"{base}%09", f"{base};/", f"{base}..;/", f"{base}.json",
        f"{head}/{last.swapcase()}", f"{head}/%{ord(last[0]):02x}{last[1:]}",
    ]
    return [v for v in dict.fromkeys(variants) if v != path]


def with_path(url: str, path: str) -> str:
    parts = urlsplit(url)
    query = f"?{parts.query}" if parts.query else ""
    return f"{parts.scheme}://{parts.netloc}{path}{query}"


def login_form(body: bytes) -> bool:
    """A page that asks to log in, and is not one seen by somebody who has."""
    text = body[:COMPARE_LIMIT].decode("utf-8", "replace")
    return (len(re.findall(r"""(?i)<input\b[^>]{0,500}\btype\s{0,3}=\s{0,3}["']?password""", text)) == 1
            and re.search(r"(?i)log[\s_-]?in|log[\s_-]?on|sign[\s_-]?in|\ub85c\uadf8\uc778", text) is not None
            and re.search(r"(?i)log[\s_-]?out|sign[\s_-]?out|\ub85c\uadf8\uc544\uc6c3", text) is None)


def opened(status: int | None, body: bytes, refused: bytes, catch_all: Sequence[bytes]) -> bool:
    """A 2xx answer that is neither the refusal nor what the site answers for anything."""
    if status is None or not 200 <= status < 300 or not body.strip() or login_form(body):
        return False
    return all(similarity(body, other) < SAME_PAGE for other in (refused, *catch_all) if other)


# --- path traversal and header injection ------------------------------------------------------

def takes_a_file(name: str, value: str) -> bool:
    return bool(_FILE_NAME.search(name) or _FILE_VALUE.search(value))


def file_leak(body: str, before: str) -> str | None:
    for name, pattern in _FILE_SIGNATURES:
        if pattern.search(body) and not pattern.search(before):
            return name
    return None


def split_payloads(value: str, marker: str) -> list[str]:
    line = f"{marker}: injected"
    # The last one becomes CR LF when a server keeps only the low byte of each character.
    return [f"{value}\r\n{line}", f"{value}\n{line}", f"{value}\u560d\u560a{line}"]


def has_header(headers: Iterable[Sequence[str]], name: str) -> bool:
    return any(str(k).strip().lower() == name.lower() for k, _ in headers)

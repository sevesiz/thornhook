"""Authorization testing: profiles, filters and the verdict. Pure functions.

A profile says how a request looks when another user (or nobody) sends it:
headers to set, replacing the original's, and headers to drop.

    {"id": "user-b", "name": "User B",
     "set": [["Cookie", "session=..."], ["Authorization", "Bearer ..."]],
     "remove": ["X-Api-Key"]}

The built-in "anonymous" profile drops every credential header.
"""

from __future__ import annotations

import re
from typing import Any, Iterable, Mapping, Sequence

from lanius_sdk import PluginApiError

from .common_replay import GATEWAY
from .common_text import COMPARE_LIMIT, similarity

CREDENTIAL_HEADERS = ("cookie", "authorization", "proxy-authorization", "x-api-key", "x-auth-token", "x-csrf-token", "x-xsrf-token")
SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
# A login of its own replaces these; an API key can belong to the application, so it stays.
LOGIN_HEADERS = {"cookie", "authorization", "x-auth-token"}
ANONYMOUS = {"id": "anonymous", "name": "No credentials", "set": [], "remove": list(CREDENTIAL_HEADERS)}
STATIC = re.compile(r"\.(?:css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|otf|mp4|webm|mp3|pdf|txt)$", re.I)
SIMILAR = 0.9
_LOGIN_PAGE = re.compile(r"(?i)log[_-]?in|sign[_-]?in|(?<![a-z])(?:o?auth[0-9]?|authenticat(?:e|ion)|authorize|sso)(?![a-z])")
_PROFILE_ID = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")
_HEADER_NAME = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,100}$")


class ProfileError(PluginApiError):
    pass


def validate_profile(raw: Mapping[str, Any]) -> dict[str, Any]:
    profile_id = raw.get("id")
    name = raw.get("name")
    if not isinstance(profile_id, str) or not _PROFILE_ID.match(profile_id) or profile_id == "anonymous":
        raise ProfileError("profile id: lowercase letters, digits, - or _, and not 'anonymous'")
    if not isinstance(name, str) or not name.strip() or len(name) > 80:
        raise ProfileError("profile name is required (at most 80 characters)")
    headers = []
    for item in raw.get("set") or []:
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            raise ProfileError("each header to set is [name, value]")
        header, value = str(item[0]).strip(), str(item[1])
        if not _HEADER_NAME.match(header) or "\r" in value or "\n" in value or len(value) > 16384:
            raise ProfileError(f"invalid header: {header!r}")
        headers.append([header, value])
    removed = []
    for header in raw.get("remove") or []:
        header = str(header).strip()
        if not _HEADER_NAME.match(header):
            raise ProfileError(f"invalid header name to remove: {header!r}")
        removed.append(header)
    if not headers and not removed:
        raise ProfileError("a profile must set or remove at least one header")
    return {"id": profile_id, "name": name.strip(), "set": headers, "remove": removed}


def apply_profile(headers: Sequence[Sequence[str]], profile: Mapping[str, Any]) -> list[list[str]]:
    """The request headers as this profile would send them."""
    replaced = {name.lower() for name, _ in profile["set"]}
    dropped = {name.lower() for name in profile["remove"]} | replaced
    if replaced & LOGIN_HEADERS:
        dropped |= LOGIN_HEADERS  # or the request would still carry the original user
    out = [[str(name), str(value)] for name, value in headers if str(name).lower() not in dropped]
    out += [[name, value] for name, value in profile["set"]]
    return out


def has_credentials(headers: Iterable[Sequence[str]]) -> bool:
    return any(str(name).lower() in ("cookie", "authorization", "x-api-key", "x-auth-token") for name, _ in headers)


def should_test(method: str, host: str, path: str, headers: Iterable[Sequence[str]], config: Mapping[str, Any]) -> str | None:
    """Why a captured request is skipped, or None to test it."""
    hosts = [h.lower().lstrip(".") for h in config.get("hosts") or []]
    host = host.lower()
    if not hosts or not any(host == h or host.endswith("." + h) for h in hosts):
        return "host not in the list"
    if method.upper() not in SAFE_METHODS and not config.get("unsafe_methods"):
        return "method can change state"
    if STATIC.search(path.split("?", 1)[0]):
        return "static file"
    if not has_credentials(headers):
        return "sent without credentials"
    return None


def verdict(
    original_status: int, original_body: bytes, status: int | None, body: bytes,
    location: str = "", detector: str = "", *, original_location: str = "", method: str = "GET",
) -> tuple[str, float]:
    """("bypassed" | "enforced" | "unclear" | "error", similarity) for one profile."""
    if status is None:
        return "error", 0.0
    score = similarity(original_body, body)
    text = body[:COMPARE_LIMIT].decode("utf-8", "replace")
    if detector:
        try:
            if re.search(detector, text):
                return "enforced", score
        except re.error:
            pass
    if status in (401, 403, 407):
        return "enforced", score
    if 300 <= status < 400 and _LOGIN_PAGE.search(location):
        return "enforced", score
    if status >= GATEWAY:
        return "unclear", score  # from something in front of the application
    if 200 <= original_status < 300 and status >= 400:
        return "enforced", score
    if status == original_status and location != original_location:
        return "unclear", score
    if not original_body and not body and not location:
        # Nothing to compare. A change that was accepted is still a change.
        return "bypassed" if status == original_status and status < 300 and method not in SAFE_METHODS else "unclear", score
    if status == original_status and score >= SIMILAR:
        return "bypassed", score
    return "unclear", score

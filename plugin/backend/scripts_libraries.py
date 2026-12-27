"""Which JavaScript libraries a script or page uses, and what is known about them.

Pure functions, no I/O. The list (resources/js_libraries.json) is made from the
retire.js repository by tools/libraries.py. A content pattern comes with a text
that has to be there and how far a match reaches around it: only that part of a
script is searched, and only so much of it, so the time a script can take is
limited whatever it contains.
"""

from __future__ import annotations

import html
import re
from functools import lru_cache
from typing import Any, Iterable, Mapping
from urllib.parse import urljoin

MAX_SEARCHED = 200_000  # characters per pattern
MAX_VERSIONS = 5  # of one library in one script
MAX_ADDRESSES = 200
SEVERITIES = ("critical", "high", "medium", "low", "info")
_SCRIPT_ADDRESS = re.compile(r"""<script\b[^>]{0,500}?\ssrc\s{0,3}=\s{0,3}["']?([^"'\s>]{1,2000})""", re.I)
_LODASH_VERSION = re.compile(r"""\bVERSION\s{0,3}=\s{0,3}["'](4\.\d+\.\d+)["']""")
_VERSION = re.compile(r"\d{1,5}(?:\.\d{1,8})+(?:[.+_-]?[0-9a-z]{1,20}){0,6}")
# jquery-3.5.1.slim.min.js is 3.5.1.
_BUILD = re.compile(r"(?:[.-](?:min|slim|pack|packed|prod|production|dev|development|debug|bundle|all|umd|esm|global|full|core))+$")
_compile = lru_cache(maxsize=None)(re.compile)


def script_addresses(page: str, url: str) -> list[str]:
    """Where a page loads its scripts from."""
    found: dict[str, None] = {}
    for match in _SCRIPT_ADDRESS.finditer(page):
        try:
            address = urljoin(url, html.unescape(match.group(1)))
        except ValueError:
            continue
        if address.startswith(("http://", "https://")):
            found.setdefault(address, None)
        if len(found) >= MAX_ADDRESSES:
            break
    return list(found)


def _clean(version: str, parts: int = 2) -> str | None:
    version = _BUILD.sub("", version).rstrip("._-")
    return version if _VERSION.fullmatch(version) and len(re.match(r"[\d.]*", version).group(0).strip(".").split(".")) >= parts else None  # type: ignore[union-attr]


def _in_text(text: str, item: list[Any]) -> list[str]:
    anchor, before, after, pattern = item[:4]
    found: list[str] = []
    at = text.find(anchor)
    left = max(20, min(2000, MAX_SEARCHED // (before + after + 1)))
    while at >= 0 and left:
        end = at + len(anchor) + after
        # A pattern that begins with its anchor needs a single try.
        match = _compile(pattern).search(text, max(0, at - before), end) if before else _compile(pattern).match(text, at, end)
        if match:
            version = match.group(1)
            if len(item) > 4:  # the version is put together: "$1.$2"
                version = re.sub(r"\$(\d)", lambda m: match.group(int(m.group(1))), item[4])
            found.append(version)
        at = text.find(anchor, max(at + 1, match.end() if match else 0))
        left -= 1
    return found


def find_libraries(text: str, database: Mapping[str, Any], addresses: Iterable[str] = ()) -> list[dict[str, str]]:
    """Name and version of each library; address: the one that gave it away, when the text did not."""
    if "\r" in text:
        text = text.replace("\r\n", "\n")
    paths = [(address, re.split(r"[?#]", address, maxsplit=1)[0]) for address in addresses]
    out: list[dict[str, str]] = []
    for name, known in database.get("libraries", {}).items():
        found: dict[str, str] = {}
        for item in known["content"]:
            for version in _in_text(text, item):
                if version := _clean(version):
                    found.setdefault(version, "")
        for address, path in paths:
            # "@3" or "/3.1/" is whatever is newest there; a file name says what it is.
            matches = [(_compile(p).search(path), 3) for p in known["address"]]
            matches += [(_compile(p).search(path.rpartition("/")[2]), 2) for p in known["file"]]
            for match, parts in matches:
                if match and (version := _clean(match.group(1), parts)):
                    found.setdefault(version, address)
        if name == "lodash" and not found and "lodash" in text.lower() and (match := _LODASH_VERSION.search(text)):
            found[match.group(1)] = ""
        for version, address in list(found.items())[:MAX_VERSIONS]:
            out.append({"name": name, "version": version, **({"address": address} if address else {})})
    return out


def _parts(version: str) -> list[tuple[int, int, str]]:
    """Parts that compare as retire.js does: 1.8.3-1 and 1.8.3-beta come before 1.8.3."""
    pieces = re.split(r"([.\-+])", version)
    out = []
    for index in range(0, len(pieces), 2):
        piece = pieces[index]
        if re.fullmatch(r"[0-9]+", piece):
            out.append((0 if index and pieces[index - 1] == "-" else 2, int(piece), ""))
        else:
            out.append((1, 0, piece))
    return out


def at_least(version: str, other: str) -> bool:
    left, right = _parts(version), _parts(other)
    size = max(len(left), len(right))
    zero = [(2, 0, "")]
    return left + zero * (size - len(left)) >= right + zero * (size - len(right))


def advisories(libraries: Iterable[Mapping[str, str]], database: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Known problems of the libraries found, the worst of each first."""
    out = []
    for library in libraries:
        version = library["version"]
        seen: dict[str, dict[str, Any]] = {}
        for entry in database.get("libraries", {}).get(library["name"], {}).get("advisories", []):
            if at_least(version, entry["below"]) or not at_least(version, entry.get("from", "0")) or version in entry.get("except", ()):
                continue
            before = seen.get(entry["id"])  # one problem that was fixed in steps
            if before is None or at_least(entry["below"], before["below"]):
                seen[entry["id"]] = {**entry, "library": library["name"], "version": version}
        out += sorted(seen.values(), key=lambda e: SEVERITIES.index(e["severity"]))
    return out


def fixed_in(problems: Iterable[Mapping[str, Any]]) -> str | None:
    """The first version without any of these problems, if there is one."""
    best = None
    for problem in problems:
        if problem.get("unfixed"):
            return None
        if best is None or not at_least(best, problem["below"]):
            best = problem["below"]
    return best

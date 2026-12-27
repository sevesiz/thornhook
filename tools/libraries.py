"""Build plugin/resources/js_libraries.json from the retire.js repository.

    python tools/libraries.py jsrepository.json --commit <sha>

jsrepository.json is https://github.com/RetireJS/retire.js, repository/jsrepository.json
(Apache License 2.0). What changes on the way:

- Only what can be told from text or an address is kept: no file hashes, and
  nothing that has to run the script.
- Every repeat gets an upper limit, so that no script can keep a pattern busy.
- Each pattern is stored with a text that has to be there (the anchor) and how
  far the match reaches around it. The plugin looks for the anchor first and
  tries the pattern only near it, which is what makes some 200 of them affordable.
- Of an advisory the range, severity, identifiers and a short summary are kept.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "plugin" / "backend"))  # the package itself needs the Lanius SDK

import regex_guard  # noqa: E402
import scripts_libraries  # noqa: E402

TARGET = ROOT / "plugin" / "resources" / "js_libraries.json"
VERSION = r"[0-9][0-9.a-z_\-]{1,40}"
SUMMARY = 180
MAX_REACH = 20_000

# An example, a list of addresses to skip, and parts that are reported with their library.
SKIPPED = {"retire-example", "dont check", "jquery-ui-autocomplete", "react-is", "scheduler"}
# Names used since the first release.
NAMES = {"moment.js": "moment", "DOMPurify": "dompurify"}
# Found by Thornhook before it used the retire.js list.
MORE_CONTENT = {
    "jquery": [r"""\bjquery\s{0,3}[:=]\s{0,3}["'](§§version§§)["']"""],
    "bootstrap": [r"Bootstrap v(§§version§§)"],
    "moment": [r"""moment\.version\s{0,3}=\s{0,3}["'](§§version§§)["']"""],
    "handlebars": [r"[Hh]andlebars v(§§version§§)"],
    "dompurify": [r"DOMPurify (§§version§§)"],
    "vue": [r"Vue\.js v(§§version§§)"],
}
MORE_ADVISORIES = {
    "vue": [{"from": "2.0.0", "below": "3.0.0", "id": "EOL", "severity": "low", "summary": "Vue 2 reached end of life on 31 December 2023"}],
}
LODASH = "(?:Lo-Dash|lodash|Lodash)"
# Patterns whose repeats can read the same text in two ways, and the same thing said once.
REWRITTEN = [
    ("(?:\r|\n|.)+", r"[\s\S]{1,2000}"),
    ("(?:.|\r|\n)+", r"[\s\S]{1,2000}"),
    ("(\r|\n)", r"[\r\n]"),
    (r"(?<=[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2})", ""),  # the version is checked afterwards
]


def bounded(pattern: str) -> str:
    """The pattern with an upper limit on every repeat."""
    for old, new in REWRITTEN:
        pattern = pattern.replace(old, new)
    out: list[str] = []
    atom = ""
    at = 0
    while at < len(pattern):
        char = pattern[at]
        if char == "\\":
            atom = pattern[at:at + 2]
            at += 2
        elif char == "[":
            end = at + 1 + (pattern[at + 1] == "^")
            end += pattern[end] == "]"
            while pattern[end] != "]":
                end += 2 if pattern[end] == "\\" else 1
            atom = pattern[at:end + 1]
            at = end + 1
        elif char in "*+" and atom:
            blank = atom in (r"\s", "[\\s]", " ", "[ ]", "\n", "[\\s*]", "[\\s*!]", "[\n *]", "[ *]")
            most = 40 if blank or atom == ")" else 60 if atom in (r"\w", "[a-zA-Z_]", "[0-9]") else 400
            out.append("{%d,%d}" % (char == "+", most))
            atom = ""
            at += 1
            continue
        else:
            atom = char
            at += 1
        out.append(atom)
    return "".join(out).replace("§§version§§", VERSION)


def anchor(pattern: str) -> tuple[str, int, int]:
    """The longest text every match contains, and how far a match reaches before and after it."""
    from re import _constants as c, _parser  # type: ignore[attr-defined]

    tree = _parser.parse(pattern)
    items = list(tree)
    best, start, run, first = "", 0, "", 0
    for index, (op, value) in enumerate([*items, (None, None)]):
        if op is c.LITERAL:
            first = index if not run else first
            run += chr(value)
        else:
            if len(run) > len(best):
                best, start = run, first
            run = ""

    def reach(part: list[Any]) -> int:
        sub = _parser.SubPattern(tree.state, part)
        return min(int(sub.getwidth()[1]), 10**9)

    return best, reach(items[:start]), reach(items[start + len(best):])


def content(pattern: str, form: str | None = None) -> list[Any]:
    pattern = bounded(pattern)
    re.compile(pattern)
    if why := regex_guard.problem(pattern):
        raise ValueError(why)
    text, before, after = anchor(pattern)
    if len(text) < 4:
        raise ValueError(f"no usable anchor ({text!r})")
    if before + after > MAX_REACH:
        raise ValueError(f"reaches {before} before and {after} after its anchor")
    return [text, before, after, pattern, *([form] if form else [])]


def address(pattern: str, *, whole: bool) -> str:
    """A pattern for a script's address, or (whole) for its file name alone."""
    pattern = bounded(pattern.lstrip("/") if whole else pattern).replace("(.min)", r"(\.min)")
    pattern = f"^{pattern}$" if whole else pattern
    re.compile(pattern)
    if why := regex_guard.problem(pattern):
        raise ValueError(why)
    return pattern


def advisory(raw: dict[str, Any]) -> dict[str, Any]:
    names = raw["identifiers"]
    summary = " ".join(str(names.get("summary") or "").split()).rstrip(".")
    if len(summary) > SUMMARY:
        summary = summary[:SUMMARY].rsplit(" ", 1)[0].rstrip(".,;:") + "..."
    out: dict[str, Any] = {"from": raw["atOrAbove"]} if raw.get("atOrAbove") not in (None, "0") else {}
    if "CWE-1104" in raw["cwe"] or "end-of-life" in summary.lower():
        identifier = "EOL"
    elif names.get("CVE"):
        identifier = ", ".join(names["CVE"])
    elif names.get("githubID"):
        identifier = names["githubID"]
    else:
        out["link"] = (raw.get("info") or [""])[0]
        identifier = f"retire-{names['retid']}" if "retid" in names else next(
            (f"{kind} {', '.join(names[kind]) if isinstance(names[kind], list) else names[kind]}"
             for kind in ("issue", "bug", "PR", "release", "osvdb") if kind in names), "advisory")
    below = raw["below"]
    if below.startswith("999.") or below == "1.999":  # AngularJS: what came after 1.x is another library
        out["unfixed"] = True
    elif ".999" in below:
        below = f"{int(below.partition('.')[0]) + 1}.0.0"
    if raw.get("excludes"):
        out["except"] = raw["excludes"]
    return {**out, "below": below, "id": identifier, "severity": raw["severity"], "summary": summary or "No summary"}


def build(source: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    libraries: dict[str, Any] = {}
    problems: list[str] = []

    def keep(name: str, made: list[Any], make: Any, pattern: str, *args: Any, **more: Any) -> None:
        try:
            item = make(pattern, *args, **more)
        except (ValueError, re.error) as exc:
            problems.append(f"{name}: {exc}: {pattern!r}")
        else:
            if item not in made:
                made.append(item)

    for original, entry in source.items():
        if original in SKIPPED:
            continue
        name = NAMES.get(original, original)
        found = entry["extractors"]
        texts: list[Any] = []
        for pattern in found.get("filecontent", []) + MORE_CONTENT.get(name, []):
            # Without a text that is always there, there is no anchor.
            for spelling in ("Lo-Dash", "[lL]odash") if LODASH in pattern else ("",):
                keep(name, texts, content, pattern.replace(LODASH, spelling) if spelling else pattern)
        for pattern in found.get("filecontentreplace", []):
            pattern, form = re.fullmatch(r"/(.*[^\\])/([^/]+)/", pattern, re.S).groups()  # type: ignore[union-attr]
            keep(name, texts, content, pattern, form)
        addresses: list[str] = []
        for pattern in found.get("uri", []):
            keep(name, addresses, address, pattern, whole=False)
        files: list[str] = []
        for pattern in found.get("filename", []):
            keep(name, files, address, pattern, whole=True)
        if not (texts or addresses or files):
            problems.append(f"{name}: nothing to recognise it by")
            continue
        known = [advisory(item) for item in entry["vulnerabilities"]] + MORE_ADVISORIES.get(name, [])
        for item in [k for k in known if scripts_libraries.at_least(k.get("from", "0"), k["below"])]:
            problems.append(f"{name}: no version is in the range of {item['id']}: {item.get('from')} to {item['below']}")
            known.remove(item)
        libraries[name] = {"content": texts, "address": addresses, "file": files, "advisories": known}
    return libraries, problems


def lines(value: Any, depth: int = 0) -> str:
    """JSON with one pattern or advisory per line, so that updates can be read in a diff."""
    if depth < 3 and isinstance(value, dict) and value:
        inner = ",\n".join(f"{' ' * (depth + 1)}{json.dumps(k)}: {lines(v, depth + 1)}" for k, v in value.items())
        return "{\n" + inner + "\n" + " " * depth + "}"
    if isinstance(value, list) and value and depth == 3:
        return "[\n" + ",\n".join(" " * 4 + json.dumps(v, ensure_ascii=False) for v in value) + "\n" + " " * 3 + "]"
    return json.dumps(value, ensure_ascii=False)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("source", type=Path)
    parser.add_argument("--commit", required=True, help="the retire.js commit the file is from")
    options = parser.parse_args()
    libraries, problems = build(json.loads(options.source.read_text(encoding="utf-8")))
    for problem in problems:
        print("left out:", problem)
    TARGET.write_text(lines({
        "_note": "Generated by tools/libraries.py from repository/jsrepository.json of retire.js "
                 f"(https://github.com/RetireJS/retire.js, commit {options.commit}), Apache License 2.0: see retire-js-LICENSE.txt and retire-js-NOTICE.txt. "
                 "Changed: selected, shortened, repeats limited, and a few entries added.",
        "libraries": libraries,
    }) + "\n", encoding="utf-8", newline="\n")
    print(len(libraries), "libraries,", sum(len(e["advisories"]) for e in libraries.values()), "advisories,",
          sum(len(e["content"]) for e in libraries.values()), "content patterns,",
          sum(len(e["address"]) + len(e["file"]) for e in libraries.values()), "address patterns,", TARGET.stat().st_size, "bytes")


if __name__ == "__main__":
    main()

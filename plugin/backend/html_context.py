"""Where a value lands in an HTML page, and whether it would run there. Pure functions."""

from __future__ import annotations

import html
import re
from dataclasses import dataclass, field
from typing import Iterable, Iterator, Sequence

# Their content is text up to the matching end tag. noscript counts: a browser that runs scripts reads it so.
RAW = ("script", "style", "textarea", "title", "noscript", "iframe", "xmp", "noembed", "noframes")
_END_TAG = {name: re.compile(rf"</{name}(?=[\s/>])", re.I) for name in RAW}
_MARKUP = re.compile(r"<(?=[A-Za-z!?/])")
_NAME = re.compile(r"[^\s/>]*")
_GAP = re.compile(r"[\s/]*")
_ATTRIBUTE = re.compile(r"""=?[^\s/>=]*""")
_EQUALS = re.compile(r"\s*=\s*")
_UNQUOTED = re.compile(r"[^\s>]*")
# Addresses that run a javascript: value when followed or loaded.
_RUNS_ADDRESS = {("a", "href"), ("area", "href"), ("iframe", "src"), ("frame", "src"), ("form", "action"),
                 ("button", "formaction"), ("input", "formaction"), ("object", "data"), ("embed", "src")}


@dataclass(slots=True)
class Attribute:
    name: str
    quote: str
    value: str


@dataclass(slots=True)
class Piece:
    """kind is tag, text, comment or the name of a raw element; text is its content."""

    kind: str
    text: str = ""
    name: str = ""
    attributes: list[Attribute] = field(default_factory=list)


def pieces(page: str) -> Iterator[Piece]:
    """The page as a browser splits it, near enough to tell markup from text."""
    at, size = 0, len(page)
    while at < size:
        markup = _MARKUP.search(page, at)
        if markup is None:
            yield Piece("text", page[at:])
            return
        start = markup.start()
        after = page[start + 1:start + 3]
        closing = after[:1] == "/"
        if start > at:
            yield Piece("text", page[at:start])
        if page.startswith("<!--", start):
            end = page.find("-->", start + 4)
            yield Piece("comment", page[start + 4:end if end >= 0 else size])
            at = end + 3 if end >= 0 else size
            continue
        if not (after[closing:closing + 1].isascii() and after[closing:closing + 1].isalpha()):
            end = page.find(">", start)
            yield Piece("comment", page[start + 2:end if end >= 0 else size])
            at = end + 1 if end >= 0 else size
            continue
        tag, at = _tag(page, start + 1 + closing)
        if tag is None:  # cut off: a browser drops it
            return
        if closing:
            continue
        yield tag
        if tag.name in _END_TAG:
            end = _END_TAG[tag.name].search(page, at)
            stop = end.start() if end else size
            yield Piece(tag.name, page[at:stop], tag.name, tag.attributes)
            at = stop


def _tag(page: str, at: int) -> tuple[Piece | None, int]:
    found = _NAME.match(page, at)
    tag, at, size = Piece("tag", name=found[0].lower()), found.end(), len(page)
    while True:
        at = _GAP.match(page, at).end()
        if at >= size:
            return None, size
        if page[at] == ">":
            return tag, at + 1
        name = _ATTRIBUTE.match(page, at)
        at = name.end()
        equals = _EQUALS.match(page, at)
        quote = value = ""
        if equals:
            at = equals.end()
            if page[at:at + 1] in ('"', "'"):
                quote = page[at]
                end = page.find(quote, at + 1)
                if end < 0:
                    return None, size
                value, at = page[at + 1:end], end + 1
            else:
                bare = _UNQUOTED.match(page, at)
                value, at = bare[0], bare.end()
        tag.attributes.append(Attribute(name[0].lower(), quote, value))


# --- JavaScript ---------------------------------------------------------------------------

_JS = re.compile(
    r"//[^\n]*|/\*[\s\S]*?(?:\*/|$)|'(?:\\[\s\S]|[^'\\\n])*'?|\"(?:\\[\s\S]|[^\"\\\n])*\"?|`(?:\\[\s\S]|[^`\\])*`?|/"
)
_JS_REGEX = re.compile(r"/(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\[\n])+/")


def js_states(script: str, needle: str) -> list[str]:
    """For each place of the needle: code, comment, or the quote of the string it is in."""
    states: list[str] = []
    at = 0
    while True:
        found = _JS.search(script, at)
        end = found.start() if found else len(script)
        states += ["code"] * script.count(needle, at, end)
        if not found:
            return states
        text = found[0]
        if text == "/":
            before = script[:end][-40:].rstrip()[-1:]
            pattern = _JS_REGEX.match(script, end) if before in ("", *"(,=:[!&|?{};+") else None
            if pattern:
                states += ["regex"] * pattern[0].count(needle)
            at = pattern.end() if pattern else end + 1
            continue
        if text[0] == "`":
            for place in re.finditer(re.escape(needle), text):
                head = text[:place.start()]
                states.append("code" if head.rfind("${") > head.rfind("}") else "`")
        else:
            states += ["comment" if text[0] == "/" else text[0]] * text.count(needle)
        at = found.end()


def _executable(attributes: Iterable[Attribute]) -> bool:
    kind = next((a.value.strip().lower() for a in attributes if a.name == "type"), "")
    return kind in ("", "module") or "javascript" in kind or "ecmascript" in kind


# --- reflections --------------------------------------------------------------------------

def attempts(page: str, marker: str, run: str) -> list[tuple[str, str]]:
    """(place, value to send) for every place the marker came back in; run is what would be executed."""
    element = f"<svg onload={run}>"
    out: list[tuple[str, str]] = []
    for piece in pieces(page):
        if piece.kind == "tag":
            for a in piece.attributes:
                if marker in a.name:
                    out.append((f"the <{piece.name}> tag", f"x onfocus={run} x"))
                if marker not in a.value:
                    continue
                place = f"the {a.name} attribute of <{piece.name}>"
                if a.name.startswith("on"):
                    out += [(place, value) for value in _from_script(html.unescape(a.value), marker, run)]
                if (piece.name, a.name) in _RUNS_ADDRESS and a.value.strip().startswith(marker):
                    out.append((place, f"javascript:{run}"))
                out.append((place, f"x{a.quote}>{element}"))
                out.append((place, f"x{a.quote} onfocus={run} x={a.quote}"))
        elif marker not in piece.text:
            continue
        elif piece.kind == "text":
            out.append(("the text of the page", element))
        elif piece.kind == "comment":
            out.append(("a comment", f"-->{element}"))
        else:
            place = f"a <{piece.kind}> element"
            if piece.kind == "script" and _executable(piece.attributes):
                out += [(place, value) for value in _from_script(piece.text, marker, run)]
            out.append((place, f"</{piece.kind}>{element}"))
    seen: dict[str, str] = {}
    for place, value in out:
        seen.setdefault(value, place)
    return [(place, value) for value, place in seen.items()]


def _from_script(script: str, marker: str, run: str) -> list[str]:
    values = []
    for state in dict.fromkeys(js_states(script, marker)):
        if state in ("'", '"'):
            values += [f"{state}-{run}-{state}", f"\\{state}-{run}//"]
        elif state == "`":
            values.append("${" + run + "}")
        elif state == "code":
            values.append(f"{run}(1)")  # a name alone may be all that is let through
    return values


def runs(page: str, sent: str, run: str) -> str | None:
    """How the page would execute what was sent, or None."""
    # What has to stand in code, when the value was meant to end up in a script.
    wanted = next((w for w in (f"-{run}", f"{run}(1)") if w in sent), run if "${" in sent else "")
    for piece in pieces(page):
        if wanted and piece.kind == "script" and _executable(piece.attributes) and "code" in js_states(piece.text, wanted):
            return "it became part of a script"
        if piece.kind != "tag":
            continue
        for a in piece.attributes:
            if run not in a.value:
                continue
            value = html.unescape(a.value)
            if f"{a.name}={run}" in sent:  # a handler of our own; <input> has no load event
                if value == run and (a.name != "onload" or piece.name == "svg"):
                    return f"it became the {a.name} handler of <{piece.name}>"
            elif wanted and a.name.startswith("on") and "code" in js_states(value, wanted):
                return f"it became part of the {a.name} handler of <{piece.name}>"
            if (piece.name, a.name) in _RUNS_ADDRESS and value.strip().lower().startswith(f"javascript:{run}".lower()):
                return f"it became a javascript: address in the {a.name} attribute of <{piece.name}>"
    return None


def inline_blocked(headers: Iterable[Sequence[str]]) -> bool:
    """Whether a Content-Security-Policy keeps inline scripts and handlers from running."""
    for name, value in headers:
        if str(name).lower() != "content-security-policy":
            continue
        for policy in str(value).split(","):
            rules = {p[0].lower(): [s.lower() for s in p[1:]] for d in policy.split(";") if (p := d.split())}
            sources = rules.get("script-src", rules.get("default-src"))
            if sources is None:
                continue
            strict = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-", "'strict-dynamic'")) for s in sources)
            if "'unsafe-inline'" not in sources or strict:
                return True
    return False

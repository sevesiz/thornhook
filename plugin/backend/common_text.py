"""Comparing response bodies. Shared helper, not a module."""

from __future__ import annotations

import codecs
import re
from functools import lru_cache
from typing import Iterable, Sequence

COMPARE_LIMIT = 512 * 1024
# Words, single digits (id 7 is not id 8), and letters outside ASCII one by one or together.
_TOKEN = re.compile(r"[A-Za-z0-9_]{2,40}|[0-9]|[^\W\x00-\x7F]{1,40}")


_CHARSET = re.compile(r"""(?i)\bcharset\s{0,5}=\s{0,5}["']?([\w.:+-]{1,40})""")
_META = re.compile(rb"""(?i)<meta[^>]{1,300}?charset\s{0,5}=\s{0,5}["']?\s{0,5}([\w.:+-]{1,40})""")
_MARKS = ((codecs.BOM_UTF8, "utf-8-sig"), (codecs.BOM_UTF16_LE, "utf-16"), (codecs.BOM_UTF16_BE, "utf-16"))


def text_of(body: bytes, headers: Iterable[Sequence[str]] = ()) -> str:
    """A decompressed body as text, in the encoding it is in: a mark at its start, the
    Content-Type, a meta tag, or UTF-8. Never fails; what cannot be read is replaced."""
    for mark, name in _MARKS:
        if body.startswith(mark):
            return body.decode(name, "replace")
    declared = _CHARSET.search(next((str(v) for k, v in headers or () if str(k).lower() == "content-type"), ""))
    meta = None if declared else _META.search(body[:2048])
    name = declared.group(1) if declared else meta.group(1).decode("ascii", "replace") if meta else "utf-8"
    try:
        name = codecs.lookup(name).name
        if name != "utf-8" and not (meta and name.startswith("utf-16")):  # a tag that can be read is not UTF-16
            return body.decode(name, "replace")
    except (LookupError, ValueError):  # unknown, or a codec that does not make text
        pass
    try:
        return body.decode("utf-8")
    except UnicodeDecodeError:
        text = body.decode("utf-8", "replace")
        broken = text.count("\ufffd")
        if broken > sum(char > "\x7f" for char in text) - broken:  # not just a character that was cut
            try:  # old Korean pages often name no encoding, or the wrong one
                korean = body.decode("cp949")
                if len(re.findall(r"[\uac00-\ud7a3]", korean)) >= 2:
                    return korean
            except UnicodeDecodeError:
                pass
        return text


@lru_cache(maxsize=4)  # one answer is compared with those of several accounts
def _words(body: bytes) -> frozenset[str]:
    return frozenset(_TOKEN.findall(body.decode("utf-8", "replace")))


def similarity(a: bytes, b: bytes) -> float:
    """How alike two bodies are, 0 to 1: identical bytes, else shared words."""
    if a == b:
        return 1.0
    if not a or not b:
        return 0.0
    left, right = _words(a[:COMPARE_LIMIT]), _words(b[:COMPARE_LIMIT])
    if not left and not right:
        return min(len(a), len(b)) / max(len(a), len(b))
    return len(left & right) / len(left | right)

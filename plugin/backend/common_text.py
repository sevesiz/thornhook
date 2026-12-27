"""Comparing response bodies. Shared helper, not a module."""

from __future__ import annotations

import re

COMPARE_LIMIT = 512 * 1024
# Words, single digits (id 7 is not id 8), and letters outside ASCII one by one or together.
_TOKEN = re.compile(r"[A-Za-z0-9_]{2,40}|[0-9]|[^\W\x00-\x7F]{1,40}")


def similarity(a: bytes, b: bytes) -> float:
    """How alike two bodies are, 0 to 1: identical bytes, else shared words."""
    if a == b:
        return 1.0
    if not a or not b:
        return 0.0
    left = set(_TOKEN.findall(a[:COMPARE_LIMIT].decode("utf-8", "replace")))
    right = set(_TOKEN.findall(b[:COMPARE_LIMIT].decode("utf-8", "replace")))
    if not left and not right:
        return min(len(a), len(b)) / max(len(a), len(b))
    return len(left & right) / len(left | right)

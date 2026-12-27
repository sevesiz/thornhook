"""Finds regular expressions that can hang. Shared helper, not a module.

Python cannot stop a regex that is running, and the whole engine waits for it.
One that can read the same text in two ways inside a repeat, like (a+)+ or
(a|aa)+, doubles its work with every character of a text that does not match.
That is what this finds: it lists the characters a pattern can read and which
may follow which, and looks for two different routes that part inside a loop
and meet again on the same text.

Not found: patterns that are only slow on very long texts, such as \\w+@ on
one long word (the square of its length).
"""

from __future__ import annotations

import re
import warnings
from typing import Any

LOOP_FROM = 8  # x{1,50} counts as a loop; up to this many copies are written out
EXACT = 64
MAX_PARTS = 1500
MAX_STEPS = 300_000
_SAMPLES = [chr(i) for i in range(128)] + ["\x85", "\xa0", "é", "É", "가", "中", "٣", "\u2003", "€"]


class _TooComplex(Exception):
    pass


def problem(pattern: str) -> str | None:
    """Why a pattern (that compiles) must not be used, or None."""
    from re import _parser  # type: ignore[attr-defined]

    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        tree = _parser.parse(pattern)
    try:
        if _Paths(tree, pattern).ambiguous():
            return "it can hang: inside a repeat it can read the same text in more than one way, like (a+)+ or (a|aa)+. Put something fixed between the repeats"
    except (_TooComplex, RecursionError):
        return "it is too complex to tell whether it can hang"
    return None


Ends = dict[int, int]  # part -> in how many ways (2: more than one)


class _Paths:
    def __init__(self, tree: Any, pattern: str) -> None:
        from re import _constants as c  # type: ignore[attr-defined]

        self.c = c
        self.samples = list(dict.fromkeys([*_SAMPLES, *pattern, *pattern.swapcase(), *self._ends(tree)]))
        flags = tree.state.flags | self._flags(tree)
        self.ignore_case, self.dot_all = bool(flags & re.I), bool(flags & re.S)
        self.reads: list[int] = []  # for each part, which samples it can read, as bits
        self.after: list[Ends] = []
        self.steps = 0
        self._sequence(tree)

    def _ends(self, tree: Any) -> list[str]:
        """Characters written as escapes (\\u1234), which the pattern's own text does not show."""
        found: list[str] = []
        for op, value in tree:
            if op in (self.c.LITERAL, self.c.NOT_LITERAL):
                found.append(chr(value))
            elif op is self.c.IN:
                for kind, item in value:
                    if kind is self.c.LITERAL:
                        found.append(chr(item))
                    elif kind is self.c.RANGE:
                        found += [chr(item[0]), chr(item[1])]
            for child in self._children(op, value):
                found += self._ends(child)
        return found

    def _flags(self, tree: Any) -> int:
        flags = 0
        for op, value in tree:
            if op is self.c.SUBPATTERN:
                flags |= value[1]
            for child in self._children(op, value):
                flags |= self._flags(child)
        return flags

    def _children(self, op: Any, value: Any) -> list[Any]:
        c = self.c
        if op in (c.MAX_REPEAT, c.MIN_REPEAT, c.POSSESSIVE_REPEAT):
            return [value[2]]
        if op is c.SUBPATTERN:
            return [value[3]]
        if op is c.ATOMIC_GROUP:
            return [value]
        if op is c.BRANCH:
            return list(value[1])
        if op in (c.ASSERT, c.ASSERT_NOT):
            return [value[1]]
        if op is c.GROUPREF_EXISTS:
            return [item for item in value[1:] if item is not None]
        return []

    # -- what a part can read ----------------------------------------------------------

    def _in(self, items: Any, char: str) -> bool:
        c = self.c
        negated = False
        found = False
        for kind, value in items:
            if kind is c.NEGATE:
                negated = True
            elif kind is c.LITERAL:
                found = found or ord(char) == value
            elif kind is c.RANGE:
                found = found or value[0] <= ord(char) <= value[1]
            elif kind is c.CATEGORY:
                name = str(value)
                hit = char.isdecimal() if "DIGIT" in name else char.isspace() if "SPACE" in name else char.isalnum() or char == "_"
                found = found or hit != ("NOT" in name)
        return found != negated

    def _bits(self, op: Any, value: Any) -> int:
        c = self.c
        if op is c.ANY:
            return sum(1 << i for i, char in enumerate(self.samples) if self.dot_all or char != "\n")
        items = {c.LITERAL: [(c.LITERAL, value)], c.NOT_LITERAL: [(c.NEGATE, None), (c.LITERAL, value)]}.get(op, value)
        bits = 0
        for i, char in enumerate(self.samples):
            forms = {char, char.lower(), char.upper()} if self.ignore_case else {char}
            if any(len(form) == 1 and self._in(items, form) for form in forms):
                bits |= 1 << i
        return bits

    # -- which part may follow which -------------------------------------------------------

    def _part(self, bits: int) -> tuple[int, Ends, Ends]:
        if len(self.reads) >= MAX_PARTS:
            raise _TooComplex
        self.reads.append(bits)
        self.after.append({})
        at = len(self.reads) - 1
        return 0, {at: 1}, {at: 1}

    def _step(self) -> None:
        self.steps += 1
        if self.steps > MAX_STEPS:
            raise _TooComplex

    def _link(self, last: Ends, first: Ends) -> None:
        for a, ways in last.items():
            for b, more in first.items():
                self._step()
                self.after[a][b] = min(2, self.after[a].get(b, 0) + ways * more)

    @staticmethod
    def _add(one: Ends, two: Ends, times: int) -> Ends:
        if not times:
            return one
        out = dict(one)
        for key, ways in two.items():
            out[key] = min(2, out.get(key, 0) + ways * times)
        return out

    def _join(self, one: tuple[int, Ends, Ends], two: tuple[int, Ends, Ends]) -> tuple[int, Ends, Ends]:
        self._link(one[2], two[1])
        return min(2, one[0] * two[0]), self._add(one[1], two[1], one[0]), self._add(two[2], one[2], two[0])

    def _sequence(self, tree: Any) -> tuple[int, Ends, Ends]:
        """(ways to read nothing, parts it can start with, parts it can end with)"""
        out: tuple[int, Ends, Ends] = (1, {}, {})
        for op, value in tree:
            out = self._join(out, self._node(op, value))
        return out

    def _either(self, options: list[tuple[int, Ends, Ends]]) -> tuple[int, Ends, Ends]:
        empty, first, last = 0, {}, {}
        for option in options:
            empty = min(2, empty + option[0])
            first, last = self._add(first, option[1], 1), self._add(last, option[2], 1)
        return empty, first, last

    def _node(self, op: Any, value: Any) -> tuple[int, Ends, Ends]:
        c = self.c
        if op in (c.LITERAL, c.NOT_LITERAL, c.ANY, c.IN):
            return self._part(self._bits(op, value))
        if op is c.GROUPREF:
            return self._part((1 << len(self.samples)) - 1)
        if op in (c.MAX_REPEAT, c.MIN_REPEAT):
            return self._repeat(value[0], value[1], value[2])
        if op is c.SUBPATTERN:
            return self._sequence(value[3])
        if op is c.BRANCH:
            return self._either([self._sequence(branch) for branch in value[1]])
        if op is c.GROUPREF_EXISTS:
            return self._either([self._sequence(value[1]), self._sequence(value[2] or [])])
        if op in (c.ATOMIC_GROUP, c.POSSESSIVE_REPEAT):
            # Never gives back what it read: for what is around it, one step.
            inner, start = value if op is c.ATOMIC_GROUP else value[2], len(self.reads)
            empty, _, _ = self._sequence(inner) if op is c.ATOMIC_GROUP else self._repeat(*value)
            bits = 0
            for read in self.reads[start:]:
                bits |= read
            part = self._part(bits)
            return min(1, empty), part[1], part[2]
        if op in (c.ASSERT, c.ASSERT_NOT):
            self._sequence(value[1])
        return 1, {}, {}  # ^, $, \b and lookaround read nothing

    def _repeat(self, least: int, most: Any, inner: Any) -> tuple[int, Ends, Ends]:
        endless = most is self.c.MAXREPEAT or most == self.c.MAXREPEAT
        if most == 0:
            return 1, {}, {}
        copies = EXACT if least == most and self._fixed(inner) else LOOP_FROM
        if most != 1 and (endless or most > copies or self._loops(inner)):
            empty, first, last = self._sequence(inner)
            self._link(last, first)
            if empty:  # (b?)* can end with a round that reads nothing, or without it
                return 2, first, {part: 2 for part in last}
            return (1 if least == 0 else 0), first, last
        # x{2,4} is xx(x(x)?)?
        out: tuple[int, Ends, Ends] = (1, {}, {})
        for number in range(int(most), 0, -1):
            out = self._join_before(inner, out)
            if number > least:
                out = min(2, out[0] + 1), out[1], out[2]
        return out

    def _join_before(self, inner: Any, rest: tuple[int, Ends, Ends]) -> tuple[int, Ends, Ends]:
        return self._join(self._sequence(inner), rest)

    def _loops(self, tree: Any) -> bool:
        for op, value in tree:
            if op in (self.c.MAX_REPEAT, self.c.MIN_REPEAT) and value[1] > LOOP_FROM and not (value[0] == value[1] <= EXACT):
                return True
            if any(self._loops(child) for child in self._children(op, value)):
                return True
        return False

    def _fixed(self, tree: Any) -> bool:
        return all(op in (self.c.LITERAL, self.c.NOT_LITERAL, self.c.ANY, self.c.IN) for op, _ in tree)

    # -- two routes for one text ---------------------------------------------------------------

    def ambiguous(self) -> bool:
        for group in self._circles():
            seen: set[tuple[int, int]] = set()
            waiting: list[tuple[int, int]] = []
            for a in group:
                following = [b for b in self.after[a] if b in group]
                if any(self.after[a][b] > 1 for b in following):
                    return True
                for i, b in enumerate(following):
                    for other in following[i + 1:]:
                        self._step()
                        if self.reads[b] & self.reads[other]:
                            waiting.append((min(b, other), max(b, other)))
            while waiting:
                pair = waiting.pop()
                if pair in seen:
                    continue
                seen.add(pair)
                for b in self.after[pair[0]]:
                    for other in self.after[pair[1]]:
                        self._step()
                        if b in group and other in group and self.reads[b] & self.reads[other]:
                            if b == other:
                                return True
                            waiting.append((min(b, other), max(b, other)))
        return False

    def _circles(self) -> list[set[int]]:
        """Groups of parts that can all follow one another again and again."""
        order: list[int] = []
        done: set[int] = set()
        for root in range(len(self.reads)):
            stack = [(root, iter(self.after[root]))] if root not in done else []
            done.add(root)
            while stack:
                at, rest = stack[-1]
                following = next((b for b in rest if b not in done), None)
                if following is None:
                    order.append(at)
                    stack.pop()
                else:
                    done.add(following)
                    stack.append((following, iter(self.after[following])))
        before: list[list[int]] = [[] for _ in self.reads]
        for a, following in enumerate(self.after):
            for b in following:
                before[b].append(a)
        out, taken = [], set()
        for root in reversed(order):
            if root in taken:
                continue
            group, stack_ = set(), [root]
            while stack_:
                at = stack_.pop()
                if at not in taken:
                    taken.add(at)
                    group.add(at)
                    stack_ += before[at]
            if len(group) > 1 or root in self.after[root]:
                out.append(group)
        return out

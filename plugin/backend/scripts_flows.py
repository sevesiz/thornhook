"""Whether what an attacker controls in a page's address or in a message reaches code
that turns it into markup, script or an address: DOM-based cross-site scripting.

The script is parsed (js_syntax) and its statements are followed once, with values
that know where they came from. Functions are entered with what they are called
with; the ones nobody calls (event handlers, exports) are read at the end. Pure
functions, no I/O, nothing is executed. A limit on processor time holds for
every script, and what was found until then is kept.

What it does not see: values handed over between separate script files, through
the server, cookies, or a bundler's module exports; and message listeners on
something that is not known to be the window, which are mostly sockets and workers.
"""

from __future__ import annotations

import re
import time
from typing import Any, Callable, Iterable, Sequence

from .js_syntax import Node, SyntaxProblem, parse

MAX_FLOWS = 50
MAX_DEPTH = 12  # calls inside calls
MAX_CONTEXTS = 6  # ways in which one function is entered
MAX_TAINTS = 6  # origins kept for one value
MAX_SIZE = 5_000_000  # characters
SECONDS = 4.0

# What the text needs for a flow to be possible at all; most scripts are done here.
_MAY_START = re.compile(r"\blocation\b|\bdocument\.(?:URL|documentURI|baseURI|referrer)\b|\breferrer\b|\bwindow\.name\b|\bonmessage\b|[\"']message[\"']")
_MAY_END = re.compile(
    r"innerHTML|outerHTML|srcdoc|insertAdjacentHTML|\.write(?:ln)?\b|createContextualFragment|\beval\b|\bFunction\b|setTimeout|setInterval"
    r"|\blocation\b|\bopen\s?\(|\.(?:html|append|prepend|after|before|replaceWith|parseHTML|globalEval|getScript)\s?\(|\$\(|jQuery|setAttribute|__html|\.href|\.src\b|[tT]rust")

# name: (what it is called, starts with something the attacker chooses, arrives without URL encoding)
SOURCES = {
    "location.hash": ("location.hash", False, False),
    "location.search": ("location.search", False, False),
    "location.href": ("location.href", False, False),
    "document.URL": ("document.URL", False, False),
    "document.documentURI": ("document.documentURI", False, False),
    "document.baseURI": ("document.baseURI", False, False),
    "document.referrer": ("document.referrer", False, False),
    "name": ("window.name", True, True),
}
MESSAGE = "a postMessage"
_WINDOW = frozenset(("window", "self", "globalThis", "top", "parent", "frames", "document.defaultView", "document.parentWindow"))

_USUAL = {"$": "$", "jQuery": "$", "window": "window", "document": "document"}  # what a parameter of this name is given

_HTML_PROPERTIES = frozenset(("innerHTML", "outerHTML", "srcdoc"))
_JQUERY_HTML = frozenset(("html", "append", "prepend", "after", "before", "replaceWith", "wrap", "wrapAll", "wrapInner", "add"))
_JQUERY_GETS = frozenset(("val", "text", "html", "attr", "data", "prop", "css", "width", "height", "offset", "position", "index", "length", "is", "hasClass", "serialize"))
_TRUSTED = frozenset(("trustAsHtml", "bypassSecurityTrustHtml", "bypassSecurityTrustScript", "bypassSecurityTrustUrl", "bypassSecurityTrustResourceUrl"))
_DECODES = frozenset(("decodeURIComponent", "decodeURI", "unescape", "atob"))
_ENCODES = frozenset(("encodeURIComponent", "encodeURI", "escape", "btoa"))
_NUMBERS = frozenset(("parseInt", "parseFloat", "Number", "Boolean", "isNaN", "Date"))
# Methods whose result still holds the text they were called on, or a part of it.
_CUTS = frozenset(("substr", "substring", "slice", "match", "matchAll", "exec", "pop", "shift", "at", "splice"))
_KEEPS = frozenset((
    "trim", "trimStart", "trimEnd", "toLowerCase", "toUpperCase", "toString", "toLocaleLowerCase", "valueOf", "normalize", "concat", "padEnd",
    "padStart", "repeat", "join", "reverse", "sort", "flat", "values", "entries", "next", "toJSON", "json", "keys"))
_EACH = frozenset(("forEach", "map", "filter", "find", "flatMap", "some", "every", "reduce", "reduceRight", "findLast", "then"))
_SAFE_READS = frozenset((
    "length", "innerHTML", "outerHTML", "size", "origin", "host", "hostname", "port", "protocol", "source", "index", "type", "lastIndex"))
_SANITIZES = re.compile(r"(?i)(?:^|[^n])escape|saniti[sz]|purif|encode(?!d)|strip_?tags|html_?entit|(?:html|xss)_?(?:clean|filter|safe)|(?:clean|safe)_?html")
_READS_ADDRESS = re.compile(r"(?i)param|query|qs\b|decode|parse|hash|unserial|deserial")
_WHOLE_CHECK = re.compile(r"^(?:test|includes|startsWith|has|hasOwnProperty|indexOf|match|exec|some|every)$")


class _Stop(Exception):
    pass


class Source:
    __slots__ = ("name", "at", "checked", "notes")

    def __init__(self, name: str, at: int) -> None:
        self.name, self.at, self.checked = name, at, False
        self.notes: set[str] = set()


class Taint:
    """One origin of a value.

    start: the attacker chooses how the value begins; decoded: < and quotes arrive as they
    are; markup: they still do after escaping; guess: a step was assumed, not seen."""

    __slots__ = ("source", "start", "decoded", "markup", "guess", "steps", "split")

    def __init__(self, source: Source, start: bool, decoded: bool, markup: bool = True, guess: bool = False,
                 steps: tuple[int, ...] = (), split: str | None = None) -> None:
        self.source, self.start, self.decoded, self.markup, self.guess, self.steps, self.split = source, start, decoded, markup, guess, steps, split

    def but(self, **changes: Any) -> "Taint":
        return Taint(**{**{name: getattr(self, name) for name in self.__slots__}, **changes})

    def key(self) -> tuple[Any, ...]:
        return (id(self.source), self.start, self.decoded, self.markup, self.guess)


class Thing:
    """An object or array whose properties are followed."""

    __slots__ = ("known", "other", "whole")

    def __init__(self) -> None:
        self.known: dict[str, Value] = {}
        self.other = NOTHING
        self.whole = False  # what is known replaces what the value itself is made of

    def all(self) -> "Value":
        out = self.other
        for value in list(self.known.values())[:200]:
            if value.taints:
                out = join(out, value)
        return out


class Function:
    __slots__ = ("node", "scope", "this", "contexts", "result", "running", "read", "instance", "name")

    def __init__(self, node: Node, scope: "Scope", this: Thing | None) -> None:
        self.node, self.scope, self.this = node, scope, this
        self.contexts: set[Any] = set()
        self.result = NOTHING
        self.running = self.read = False
        self.instance: Thing | None = None
        self.name = node[2]


class Value:
    """path: what it is among the page's own objects, such as "location"; text: a constant;
    begins: the constant a joined text starts with."""

    __slots__ = ("taints", "functions", "thing", "path", "text", "begins")

    def __init__(self, taints: tuple[Taint, ...] = (), functions: tuple[Function, ...] = (), thing: Thing | None = None,
                 path: str = "", text: str | None = None, begins: str = "") -> None:
        self.taints, self.functions, self.thing, self.path, self.text, self.begins = taints, functions, thing, path, text, begins


NOTHING = Value()


def _merge(first: tuple[Taint, ...], second: tuple[Taint, ...]) -> tuple[Taint, ...]:
    if not second or first is second:
        return first
    if not first:
        return second
    seen = {taint.key() for taint in first}
    return (first + tuple(taint for taint in second if taint.key() not in seen))[:MAX_TAINTS]


def join(first: Value, second: Value) -> Value:
    if first is second or second is NOTHING:
        return first
    if first is NOTHING:
        return second
    functions = first.functions
    if second.functions and second.functions != functions:
        functions = tuple(dict.fromkeys(functions + second.functions))[:4]
    return Value(_merge(first.taints, second.taints), functions, first.thing or second.thing, first.path or second.path,
                 first.text if first.text == second.text else None, first.begins or second.begins)


def _only(taints: Iterable[Taint]) -> Value:
    taints = tuple(taints)
    return Value(taints) if taints else NOTHING


class Scope:
    __slots__ = ("names", "above", "function", "level")

    def __init__(self, above: "Scope | None", level: int, function: bool = True) -> None:
        self.names: dict[str, Value] = {}
        self.above, self.level = above, level
        self.function: Scope = self if function or above is None else above.function


class Reader:
    def __init__(self, seconds: float) -> None:
        self.top = Scope(None, 0)
        self.functions: list[Function] = []
        self.made: dict[tuple[int, int], Function] = {}
        self.sources: dict[tuple[int, str], Source] = {}
        self.flows: dict[tuple[Any, ...], dict[str, Any]] = {}
        self.stores = Thing()  # localStorage and sessionStorage
        self.level = 0  # how many conditions the current statement is under
        self.depth = 0
        self.testing = False
        self.results: list[Value] = []
        self.this: list[Thing | None] = [None]
        self.new_taint = False
        self.ticks = 0
        self.base = 0  # where the script being read starts in the whole text
        self.deadline = time.thread_time() + seconds
        self.complete = True

    # -- running ------------------------------------------------------------------

    def run(self, scripts: Sequence[tuple[int, list[Node]]]) -> None:
        try:
            for _, statements in scripts:
                try:
                    self.block(statements, self.top)
                except RecursionError:
                    self.complete = False
            for _ in range(2):  # the second time with what the first one put into shared variables
                self.new_taint = False
                index = 0
                while index < len(self.functions):
                    function = self.functions[index]
                    index += 1
                    if not function.read:
                        self.enter(function, [], None)
                if not self.new_taint:
                    break
                for function in self.functions:
                    function.read = False
                    function.contexts.clear()
        except _Stop:
            self.complete = False

    def block(self, statements: list[Node], scope: Scope) -> None:
        for node in statements:  # functions exist before the first statement runs
            if node[0] == "var" and node[2] == "function":
                function = node[3][0][1]
                scope.names[function[2] or ""] = self.function(function, scope)
        for node in statements:
            self.statement(node, scope)

    def inner(self, statements: list[Node], scope: Scope) -> None:
        if any(node[0] == "var" and node[2] != "var" for node in statements):
            scope = Scope(scope, self.level, function=False)
        self.block(statements, scope)

    def statement(self, node: Node, scope: Scope) -> None:
        self.ticks += 1
        if not self.ticks & 255 and time.thread_time() > self.deadline:
            raise _Stop
        kind = node[0]
        if kind == "expr":
            self.value(node[2], scope)
        elif kind == "var":
            if node[2] == "function":
                return
            home = scope.function if node[2] == "var" else scope
            for target, first in node[3]:
                if node[2] == "class":
                    value = self.value(first, scope)
                    if first[2]:
                        home.names[first[2]] = value
                elif first is not None:
                    self.bind(target, self.value(first, scope), home, scope)
                elif target[0] != "id":
                    self.bind(target, NOTHING, home, scope)
                else:
                    home.names.setdefault(target[2], NOTHING)
        elif kind == "ret":
            if node[2] is not None:
                value = self.value(node[2], scope)
                if self.results:
                    self.results[-1] = join(self.results[-1], value)
        elif kind == "if":
            self.test(node[2], scope)
            self.level += 1
            try:
                self.statement(node[3], scope)
                if node[4]:
                    self.statement(node[4], scope)
            finally:
                self.level -= 1
        elif kind == "chain":
            self.level += 1
            try:
                for _, test, body in node[2]:
                    self.test(test, scope)
                    self.statement(body, scope)
                if node[3]:
                    self.statement(node[3], scope)
            finally:
                self.level -= 1
        elif kind == "block":
            self.inner(node[2], scope)
        elif kind in ("loop", "group"):
            self.level += 1
            try:
                self.inner(node[2], scope)
            finally:
                self.level -= 1
        elif kind == "each":
            self._each(node, scope)
        elif kind == "import":
            for name in node[2]:
                scope.names[name] = NOTHING
        else:
            self.value(node, scope)

    def _each(self, node: Node, scope: Scope) -> None:
        _, _, target, of, value, body = node
        subject = self.value(value, scope)
        item = self.item(subject) if of is not None else _only(subject.taints if subject.path != "location" else ())
        self.level += 1
        try:
            scope = Scope(scope, self.level, function=False)
            if target[0] == "var":
                self.bind(target[3][0][0], item, scope.function if target[2] == "var" else scope, scope)
            else:
                self.assign(target, item, scope)
            self.statement(body, scope)
        finally:
            self.level -= 1

    def test(self, node: Node, scope: Scope) -> Value:
        before, self.testing = self.testing, True
        try:
            return self.value(node, scope)
        finally:
            self.testing = before

    def item(self, value: Value) -> Value:
        """One of the elements of a value."""
        out = _only(taint.but(start=True, split=None) for taint in value.taints)
        return join(out, value.thing.all()) if value.thing else out

    # -- names --------------------------------------------------------------------

    def bind(self, target: Node, value: Value, home: Scope, scope: Scope) -> None:
        """A declaration: home gets the names, scope is where defaults are read."""
        kind = target[0]
        if kind == "id":
            value = self.step(value, target[1])
            old = home.names.get(target[2])
            if old is not None and home.level != self.level:
                value = join(value, old)
            home.names[target[2]] = value
            if value.functions and not value.functions[0].name:
                value.functions[0].name = target[2]
        elif kind == "assign":
            self.bind(target[3], join(value, self.value(target[4], scope)), home, scope)
        elif kind == "spread":
            self.bind(target[2], value, home, scope)
        elif kind == "arr":
            for index, item in enumerate(target[2]):
                if item[0] != "lit":
                    self.bind(item, self.member(value, str(index), item[1]), home, scope)
        elif kind == "obj":
            for key, item in target[2]:
                if key is None:
                    self.bind(item, value, home, scope)
                elif isinstance(key, str):
                    self.bind(item, self.member(value, key, item[1]), home, scope)
                else:
                    self.value(key, scope)
                    self.bind(item, self.item(value), home, scope)
        else:
            self.assign(target, value, scope)

    def step(self, value: Value, at: int) -> Value:
        if not value.taints:
            return value
        taints = tuple(t if len(t.steps) >= 8 or t.steps and t.steps[-1] == at else t.but(steps=t.steps + (at,)) for t in value.taints)
        return Value(taints, value.functions, value.thing, value.path, value.text, value.begins)

    def find(self, name: str, scope: Scope | None) -> Scope | None:
        while scope is not None:
            if name in scope.names:
                return scope
            scope = scope.above
        return None

    def assign(self, target: Node, value: Value, scope: Scope) -> None:
        kind = target[0]
        if kind == "id":
            name = target[2]
            home = self.find(name, scope)
            if home is None:
                if name == "location":
                    self.address("location assignment", value, target[1])
                    return
                if name == "onmessage":
                    self.listener(value, target[1])
                home = self.top
            value = self.step(value, target[1])
            old = home.names.get(name)
            if old is not None and (home.level != self.level or home.function is not scope.function):
                if value.taints and not old.taints:
                    self.new_taint = True
                value = join(value, old)
            home.names[name] = value
        elif kind == "mem":
            owner = self.value(target[2], scope)
            key = target[3]
            if key is None:
                key = self.value(target[4], scope).text
            self.store(owner, key, value, target, scope)
        elif kind in ("arr", "obj", "assign", "spread"):
            items = target[2] if kind == "arr" else [i for _, i in target[2]] if kind == "obj" else [target[3] if kind == "assign" else target[2]]
            for item in items:
                if item[0] != "lit":
                    self.assign(item, self.item(value) if kind != "assign" else value, scope)

    def store(self, owner: Value, key: str | None, value: Value, target: Node, scope: Scope) -> None:
        at = target[1]
        if key in _HTML_PROPERTIES:
            self.markup(f"{key} assignment", value, at)
            return
        path = f"{owner.path}.{key}" if owner.path else ""
        if key == "location" and (owner.path in _WINDOW or owner.path == "document") or path == "location.href":
            self.address("location assignment", value, at)
            return
        if key == "onmessage" and owner.path in _WINDOW:
            self.listener(value, at)
        elif key == "href" and owner.path != "location":
            self.address("link address (href)", value, at)
        elif owner.path == "<script>" and key == "src":
            self.address("script address (src)", value, at)
        elif owner.path == "<script>" and key in ("text", "textContent", "innerText"):
            self.code(f"script {key}", value, at)
        elif owner.path in ("<iframe>", "<embed>", "<frame>") and key == "src":
            self.address("frame address (src)", value, at)
        elif key and re.match(r"on[a-z]+$", key) and value.taints and not value.functions and value.path == "":
            pass  # a text is not turned into a handler here
        if owner.path in _WINDOW and key:
            old = self.top.names.get(key)
            self.top.names[key] = join(value, old) if old is not None and self.level else self.step(value, at)
            return
        if owner.path == "document" or owner.path.startswith("location"):
            return
        thing = owner.thing
        if thing is None and owner.functions and key == "prototype":
            for function in owner.functions:
                if value.thing:
                    function.instance = value.thing
            return
        if thing is None:
            thing = Thing()
            named = target[2]
            if named[0] == "id" and (home := self.find(named[2], scope)):
                home.names[named[2]] = Value(owner.taints, owner.functions, thing, owner.path, owner.text, owner.begins)
            elif not (named[0] == "this" or value.taints and named[0] == "mem" and self._keep(named, thing, scope)):
                return
        for function in value.functions:
            if function.this is None and not function.node[5]:
                function.this = thing
            function.name = function.name or key
        value = self.step(value, at)
        old = thing.other if key is None else thing.known.get(key, NOTHING)
        if value.taints and not old.taints:
            self.new_taint = True
        value = join(value, old)
        if key is None:
            thing.other = value
        elif key in thing.known or len(thing.known) < 2000:
            thing.known[key] = value

    def _keep(self, target: Node, thing: Thing, scope: Scope) -> bool:
        """a.b.c = x, where a.b was not known to be an object."""
        owner = self.value(target[2], scope)
        if owner.thing is None or target[3] is None:
            return False
        old = owner.thing.known.get(target[3], NOTHING)
        owner.thing.known[target[3]] = Value(old.taints, old.functions, thing, old.path, old.text, old.begins)
        return True

    # -- values -------------------------------------------------------------------

    def value(self, node: Node, scope: Scope) -> Value:
        return _VALUES[node[0]](self, node, scope)

    def _nothing(self, node: Node, scope: Scope) -> Value:
        return NOTHING

    def _constant(self, node: Node, scope: Scope) -> Value:
        text = node[2]
        return NOTHING if text is None else Value(text=text, begins=text)

    def _regex(self, node: Node, scope: Scope) -> Value:
        return Value(path="/" + node[3], text=node[2])

    def _name(self, node: Node, scope: Scope) -> Value:
        name = node[2]
        home = self.find(name, scope)
        if home is not None:
            return home.names[name]
        return self.path("window" if name in _WINDOW else name, node[1])

    def path(self, path: str, at: int) -> Value:
        known = SOURCES.get(path)
        if known is None:
            return Value(path=path)
        name, start, decoded = known
        if path == "name":  # a plain "name" is mostly a variable of another script
            return Value(path=path)
        return Value((Taint(self.source(name, at), start, decoded),), path=path)

    def source(self, name: str, at: int) -> Source:
        key = (at, name)
        if key not in self.sources:
            self.sources[key] = Source(name, at)
        return self.sources[key]

    def text(self, value: Value, at: int) -> Value:
        """A value used as text: location alone is its address."""
        if value.path == "location" and not value.taints:
            return self.path("location.href", at)
        return value

    def _this(self, node: Node, scope: Scope) -> Value:
        thing = self.this[-1]
        return Value(thing=thing) if thing is not None else NOTHING if self.depth else Value(path="window")

    def _template(self, node: Node, scope: Scope) -> Value:
        parts = []
        for index, text in enumerate(node[2]):
            if text or not index:
                parts.append(Value(text=text, begins=text))
            if index < len(node[3]):
                parts.append(self.text(self.value(node[3][index], scope), node[1]))
        return self.joined(parts)

    def joined(self, parts: list[Value]) -> Value:
        taints: tuple[Taint, ...] = ()
        whole: str | None = ""
        first = True
        begins = ""
        for part in parts:
            if part.taints:
                taints = _merge(taints, part.taints if first else tuple(t.but(start=False, split=None) for t in part.taints))
            if whole is not None:
                begins = (whole + part.begins)[:200]
                whole = None if part.text is None or len(whole) > 2000 else whole + part.text
            if part.text != "":
                first = False
        return Value(taints, text=whole, begins=begins) if taints or whole is not None or begins else NOTHING

    def _array(self, node: Node, scope: Scope) -> Value:
        thing = Thing()
        for index, item in enumerate(node[2]):
            value = self.value(item, scope)
            if item[0] == "spread":
                thing.other = join(thing.other, self.item(value))
            elif value is not NOTHING and index < 2000:
                thing.known[str(index)] = value
        return Value(thing=thing)

    def _object(self, node: Node, scope: Scope) -> Value:
        thing = Thing()
        for key, item in node[2]:
            value = self.value(item, scope)
            if key is None:
                if value.thing:
                    thing.known.update(value.thing.known)
                    thing.other = join(thing.other, value.thing.other)
                thing.other = join(thing.other, _only(value.taints))
                continue
            if not isinstance(key, str):
                key = self.value(key, scope).text
            if key is None:
                thing.other = join(thing.other, value)
                continue
            if key == "__html":
                self.markup("dangerouslySetInnerHTML", value, item[1])
            for function in value.functions:
                if function.this is None and not function.node[5]:
                    function.this = thing
                function.name = function.name or key
            if value is not NOTHING:
                thing.known[key] = value
        return Value(thing=thing)

    def function(self, node: Node, scope: Scope) -> Value:
        key = (node[1], id(scope))
        found = self.made.get(key)
        if found is None:
            found = self.made[key] = Function(node, scope, self.this[-1] if node[5] else None)
            self.functions.append(found)
        return Value(functions=(found,))

    def _function(self, node: Node, scope: Scope) -> Value:
        if node[2]:  # its own name is known inside it
            scope = Scope(scope, self.level, function=False)
            value = scope.names[node[2]] = self.function(node, scope)
            return value
        return self.function(node, scope)

    def _class(self, node: Node, scope: Scope) -> Value:
        if node[3]:
            self.value(node[3], scope)
        maker = self.function(("fn", node[1], node[2], [], [], False), scope)
        thing = maker.functions[0].instance = Thing()
        self.this.append(thing)
        try:
            for key, item in node[4]:
                value = self.value(item, scope)
                for function in value.functions:
                    function.this = thing
                    function.name = function.name or (key if isinstance(key, str) else None)
                if isinstance(key, str):
                    thing.known[key] = value
                    if key == "constructor":
                        value.functions[0].instance = thing
                        maker = Value(functions=value.functions)
        finally:
            self.this.pop()
        return maker

    def _unary(self, node: Node, scope: Scope) -> Value:
        self.value(node[3], scope)
        return NOTHING

    def _binary(self, node: Node, scope: Scope) -> Value:
        values = [self.value(item, scope) for item in node[3]]
        if node[2] == "+":
            return self.joined([self.text(value, node[1]) for value in values])
        if self.testing and node[2] in ("==", "===", "!=", "!=="):
            for value, other in (values, values[::-1]):
                if other.text and len(other.text) > 1 and not other.taints:
                    self.check(value)
        return NOTHING

    def check(self, value: Value) -> None:
        for taint in value.taints:
            taint.source.checked = True

    def _logic(self, node: Node, scope: Scope) -> Value:
        operator, items = node[2], node[3]
        out = NOTHING
        self.level += 1
        try:
            for index, item in enumerate(items):
                last = index == len(items) - 1
                value = self.value(item, scope) if last or operator != "&&" else self.test(item, scope)
                out = value if operator == "&&" else join(out, value)
        finally:
            self.level -= 1
        return out

    def _choice(self, node: Node, scope: Scope) -> Value:
        items = node[2]
        out = NOTHING
        self.level += 1
        try:
            for index, item in enumerate(items):
                if index % 2 == 0 and index < len(items) - 1:
                    self.test(item, scope)
                else:
                    out = join(out, self.value(item, scope))
        finally:
            self.level -= 1
        return out

    def _assignment(self, node: Node, scope: Scope) -> Value:
        _, at, operator, target, item = node
        value = self.value(item, scope)
        if operator == "+=":
            if target[0] != "mem" or target[3] not in _HTML_PROPERTIES:
                value = self.joined([self.value(target, scope), self.text(value, at)])
        elif operator in ("||=", "??=", "&&="):
            value = join(self.value(target, scope), value)
        elif operator != "=":
            return NOTHING
        self.assign(target, value, scope)
        return value

    def _sequence(self, node: Node, scope: Scope) -> Value:
        out = NOTHING
        for item in node[2]:
            out = self.value(item, scope)
        return out

    def _spread(self, node: Node, scope: Scope) -> Value:
        return self.value(node[2], scope)

    def member(self, value: Value, key: str | None, at: int) -> Value:
        """value.key; key is None when it is not known."""
        path = value.path
        if path and not path.startswith(("/", "<", "$()")):
            if path in _WINDOW or path == "window":
                if key is None:
                    return NOTHING
                if key in self.top.names:
                    return self.top.names[key]
                if key == "name":
                    name, start, decoded = SOURCES["name"]
                    return Value((Taint(self.source(name, at), start, decoded),))
                return self.path("window" if key in _WINDOW else key, at)
            if key is None:
                return NOTHING
            if path == "document" and key == "location":
                return Value(path="location")
            if path == "document" and key == "defaultView":
                return Value(path="window")
            if path == "(message)":
                if key == "data":
                    return Value((Taint(self.source(MESSAGE, value.taints[0].source.at if value.taints else at), True, True),))
                if key == "origin":
                    self.source(MESSAGE, value.taints[0].source.at if value.taints else at).notes.add("origin")
                return NOTHING
            if value.taints and path in SOURCES and key != "length":
                return self._part(value, key)
            if path.count(".") < 4 and (path in ("location", "document", "JSON", "Object", "localStorage", "sessionStorage", "$", "jQuery")
                                        or path.startswith("document.") or len(path) < 40):
                found = self.path(f"{path}.{key}", at)
                return join(found, value.thing.known.get(key, NOTHING)) if value.thing else found
            return NOTHING
        out = NOTHING
        if value.functions and key == "prototype":
            function = value.functions[0]
            if function.instance is None:
                function.instance = Thing()
            return Value(thing=function.instance)
        if value.thing is not None:
            if key is None:
                out = value.thing.all()
            else:
                out = join(value.thing.known.get(key, NOTHING), value.thing.other)
        if value.taints and not (value.thing is not None and value.thing.whole and key in value.thing.known):
            out = join(out, self._part(value, key))
        return out

    def _part(self, value: Value, key: str | None) -> Value:
        if key in _SAFE_READS:
            return NOTHING
        out = []
        for taint in value.taints:
            if taint.split is not None and key == "0":
                # location.href.split("#")[0] is the page's own address.
                if taint.split in ("#", "?") and taint.source.name not in ("window.name", MESSAGE):
                    continue
                out.append(taint.but(split=None))
            elif taint.split is not None and key is not None and not key.isdigit():
                continue
            else:
                out.append(taint.but(start=True, split=None))
        return _only(out)

    def _chain(self, node: Node, scope: Scope) -> Value:
        """a.b(c).d: from the inside out, however long it is."""
        parts = []
        while node[0] in ("mem", "call"):
            parts.append(node)
            node = node[2]
        value = self.value(node, scope)
        owner, name = NOTHING, node[2] if node[0] == "id" else None
        named = node
        for part in reversed(parts):
            if part[0] == "mem":
                owner, name = value, part[3]
                if name is None:
                    key = self.value(part[4], scope)
                    name = key.text
                value = self.member(owner, name, part[1])
                named = part[2]
            else:
                arguments = [self.value(item, scope) for item in part[3]]
                value = self.call(value, owner, name, arguments, part[3], part[1], named)
                owner, name = NOTHING, None
                named = part
        return value

    # -- calls ----------------------------------------------------------------------

    def enter(self, function: Function, arguments: list[Value], this: Thing | None) -> Value:
        """Read a function's body with these arguments."""
        if function.running or self.depth >= MAX_DEPTH:
            return function.result
        key: tuple[Any, ...] = ()
        for argument in arguments:
            if argument.taints or argument.functions or argument.path or argument.thing:
                key = tuple((tuple(t.key() for t in a.taints), tuple(map(id, a.functions)), a.path, id(a.thing) if a.thing and a.thing.all().taints else 0) for a in arguments)
                break
        if function.read and (key in function.contexts or len(function.contexts) >= MAX_CONTEXTS):
            return function.result
        function.contexts.add(key)
        function.running = function.read = True
        _, _, _, parameters, body, arrow = function.node
        level, self.level = self.level, 0
        testing, self.testing = self.testing, False
        scope = Scope(function.scope, 0)
        self.depth += 1
        self.results.append(NOTHING)
        self.this.append(function.this if function.this is not None else this)
        try:
            for index, parameter in enumerate(parameters):
                if parameter[0] == "spread":
                    rest = NOTHING
                    for argument in arguments[index:]:
                        rest = join(rest, argument)
                    thing = Thing()
                    thing.other = rest
                    self.bind(parameter[2], Value(thing=thing), scope, scope)
                    break
                argument = arguments[index] if index < len(arguments) else NOTHING
                if argument is NOTHING and parameter[0] == "id" and parameter[2] in _USUAL:
                    argument = Value(path=_USUAL[parameter[2]])
                self.bind(parameter, argument, scope, scope)
            if not arrow and arguments:
                thing = Thing()
                thing.known = {str(index): argument for index, argument in enumerate(arguments)}
                scope.names["arguments"] = Value(thing=thing)
            self.block(body, scope)
        except RecursionError:
            self.complete = False
        finally:
            self.this.pop()
            result = self.results.pop()
            self.depth -= 1
            self.level, self.testing = level, testing
            function.running = False
            function.result = join(function.result, result)
        return result

    def _new(self, node: Node, scope: Scope) -> Value:
        maker = self.value(node[2], scope)
        arguments = [self.value(item, scope) for item in node[3]]
        if maker.functions:
            function = maker.functions[0]
            if function.instance is None:
                function.instance = Thing()
            self.enter(function, arguments, function.instance)
            return Value(thing=function.instance)
        first = self.text(arguments[0], node[1]) if arguments else NOTHING
        if maker.path == "Function":
            for argument in arguments:
                self.code("Function constructor", argument, node[1])
        elif maker.path == "RegExp":
            return Value(path="/" + ((arguments[1].text or "") if len(arguments) > 1 else ""), text=arguments[0].text if arguments else None)
        elif maker.path == "URLSearchParams":
            return _only(t.but(start=True, decoded=True, split=None) for t in first.taints)
        elif maker.path == "URL":
            thing = Thing()
            thing.known["searchParams"] = _only(t.but(start=True, decoded=True) for t in first.taints)
            for key in ("hash", "search"):
                thing.known[key] = _only(t.but(start=False, decoded=False) for t in first.taints)
            for key in ("href", "toString", "toJSON"):  # begins as the address it was made of
                thing.known[key] = _only(t.but(decoded=False) for t in first.taints)
            thing.known["pathname"] = thing.known["hash"]
            thing.whole = True
            return Value(first.taints, thing=thing)
        elif maker.path in ("String", "Array", "Map", "Set"):
            return first
        return NOTHING

    def call(self, function: Value, owner: Value, name: str | None, arguments: list[Value], nodes: list[Node], at: int, named: Node) -> Value:
        path = function.path
        first = arguments[0] if arguments else NOTHING
        if owner.functions and name in ("call", "apply", "bind"):
            if name == "bind":
                return owner
            if name == "apply":
                spread = arguments[1] if len(arguments) > 1 else NOTHING
                given = [self.member(spread, str(i), at) for i in range(6)] if spread.thing or spread.taints else []
            else:
                given = arguments[1:]
            return self.call(Value(functions=owner.functions), NOTHING, None, given, nodes, at, named)
        if function.functions:
            out = NOTHING
            for one in function.functions:
                out = join(out, self.enter(one, arguments, owner.thing))
            if out.taints and _SANITIZES.search(name or function.functions[0].name or ""):
                return self.escaped(out)
            return out
        if path and (found := self._page_call(path, arguments, at)) is not None:
            return found
        if name is None:
            return NOTHING
        found = self._sink_call(owner, name, arguments, at, named)
        if found is not None:
            return found
        if _SANITIZES.search(name):
            return self.escaped(first)
        if owner.taints and owner.path not in ("location",):
            return self._text_call(owner, name, arguments, nodes, at)
        if owner.thing is not None:
            return self._thing_call(owner, name, arguments)
        if owner.text is not None and not owner.path:  # "".concat(x), "%s".replace("%s", x)
            if name in ("concat", "replace", "replaceAll", "join"):
                return self.joined([Value(begins=owner.begins), *arguments])
            return NOTHING
        if owner.path.startswith("/") and name in ("exec", "test"):
            if name == "exec":
                return _only(t.but(start=True, split=None) for t in first.taints)
            if self.testing and len(owner.text or "") > 2:
                self.check(first)
            return NOTHING
        if name in ("indexOf", "includes", "has", "hasOwnProperty") and self.testing:
            self.check(first)  # a list of what is allowed
            return NOTHING
        if first.taints and _READS_ADDRESS.search(name):
            return _only(t.but(start=True, decoded=True, guess=True, split=None) for t in first.taints)
        return NOTHING

    def escaped(self, value: Value) -> Value:
        return _only(t.but(markup=False, start=False, split=None) for t in value.taints)

    def _page_call(self, path: str, arguments: list[Value], at: int) -> Value | None:
        """A function of the browser, or of jQuery itself."""
        first = self.text(arguments[0], at) if arguments else NOTHING
        if path in ("$", "jQuery"):
            self.jquery(first, at)
            for argument in arguments:
                for one in argument.functions:
                    self.enter(one, [Value(path="$")], None)
            return Value(path="$()")
        if path in ("eval", "execScript", "$.globalEval", "jQuery.globalEval"):
            self.code(path, first, at)
        elif path in ("setTimeout", "setInterval", "setImmediate"):
            if first.functions:
                self.enter(first.functions[0], arguments[2:], None)
            else:
                self.code(path, first, at)
        elif path == "Function":
            for argument in arguments:
                self.code("Function constructor", argument, at)
        elif path in ("document.write", "document.writeln"):
            for argument in arguments:
                self.markup(path, self.text(argument, at), at)
        elif path in ("location.assign", "location.replace"):
            self.address(path, first, at)
        elif path == "open":
            self.address("window.open", first, at)
        elif path in ("$.getScript", "jQuery.getScript", "importScripts", "import"):
            self.address("script address", first, at)
        elif path in ("$.parseHTML", "jQuery.parseHTML"):
            self.markup("$.parseHTML", first, at)
        elif path in _DECODES:
            return _only(t.but(decoded=True) for t in first.taints)
        elif path in _ENCODES:
            return self.escaped(first)
        elif path in _NUMBERS or path.startswith("Math."):
            return NOTHING
        elif path in ("String", "JSON.stringify", "Object", "Array.from", "structuredClone", "Promise.resolve", "Array", "String.raw"):
            return first
        elif path in ("JSON.parse", "$.parseJSON", "Object.fromEntries", "Object.values", "Object.entries", "Object.keys", "$.trim", "jQuery.trim"):
            return join(_only(t.but(start=True, split=None) for t in first.taints), Value(thing=first.thing) if first.thing else NOTHING)
        elif path in ("Object.assign", "$.extend", "jQuery.extend"):
            out = Thing()
            for argument in arguments:
                if argument.thing:
                    out.known.update(argument.thing.known)
                    out.other = join(out.other, argument.thing.other)
                out.other = join(out.other, _only(argument.taints))
            if first.thing:
                first.thing.known.update(out.known)
                first.thing.other = join(first.thing.other, out.other)
            return Value(first.taints, first.functions, first.thing or out, first.path)
        elif path == "RegExp":
            return Value(path="/", text=first.text)
        elif path == "document.createElement":
            return Value(path=f"<{(first.text or '').lower()}>")
        elif path in ("addEventListener", "document.addEventListener", "attachEvent"):
            if first.text in ("message", "onmessage") and len(arguments) > 1:
                self.listener(arguments[1], at)
        elif path in ("localStorage.setItem", "sessionStorage.setItem"):
            if len(arguments) > 1 and arguments[1].taints:
                if first.text is None:
                    return NOTHING
                self.new_taint = self.new_taint or first.text not in self.stores.known
                self.stores.known[first.text] = join(self.step(arguments[1], at), self.stores.known.get(first.text, NOTHING))
        elif path in ("localStorage.getItem", "sessionStorage.getItem"):
            return self.stores.known.get(first.text or "", NOTHING)
        elif "." not in path and first.taints:
            if _SANITIZES.search(path):
                return self.escaped(first)
            if _READS_ADDRESS.search(path):
                return _only(t.but(start=True, decoded=True, guess=True, split=None) for t in first.taints)
        else:
            return None
        return NOTHING

    def _sink_call(self, owner: Value, name: str, arguments: list[Value], at: int, named: Node) -> Value | None:
        """Calls known by their name alone, whatever they are called on."""
        first = arguments[0] if arguments else NOTHING
        jquery = owner.path.startswith("$()") or named[0] == "id" and named[2].startswith("$")
        if name == "insertAdjacentHTML" and len(arguments) > 1:
            self.markup(name, self.text(arguments[1], at), at)
        elif name in ("createContextualFragment", "setHTMLUnsafe") or name in _TRUSTED:
            self.markup(name, self.text(first, at), at)
            return first
        elif name in ("setAttribute", "attr", "prop") and len(arguments) > 1 and (name == "setAttribute" or jquery):
            key = (first.text or "").lower()
            if key.startswith("on"):
                self.code(f"{name}({key})", arguments[1], at)
            elif key in ("srcdoc", "innerhtml"):
                self.markup(f"{name}({key})", arguments[1], at)
            elif key in ("href", "action", "formaction", "xlink:href") or key == "src" and owner.path in ("<script>", "<iframe>"):
                self.address(f"{name}({key})", arguments[1], at)
        elif name == "html" and len(arguments) == 1 and not first.functions or jquery and name in _JQUERY_HTML:
            for argument in arguments:
                self.markup(f"jQuery .{name}()", self.text(argument, at), at)
        elif name in ("appendTo", "prependTo") and jquery:
            pass
        elif not jquery:
            return None
        if owner.path.startswith("$()") or jquery:
            for argument in arguments:
                for one in argument.functions:
                    self.enter(one, [], None)
            return NOTHING if name in _JQUERY_GETS and len(arguments) < (2 if name in ("attr", "data", "prop", "css") else 1) else Value(path="$()")
        return NOTHING

    def _text_call(self, owner: Value, name: str, arguments: list[Value], nodes: list[Node], at: int) -> Value:
        """A method of a text, list or object that came from the attacker."""
        first = arguments[0] if arguments else NOTHING
        taints = owner.taints
        if name in _KEEPS:
            if name == "concat":
                return self.joined([owner, *arguments])
            return _only(taints)
        if name == "split":
            return _only(t.but(split=first.text or "") for t in taints)
        if name in ("replace", "replaceAll"):
            pattern = first.text or ""
            every = name == "replaceAll" or "g" in first.path
            if every and ("<" in pattern or first.path and re.fullmatch(r"\[\^[^\]<]*\][+*]?|\\W[+*]?", pattern)):
                return self.escaped(owner)  # &lt; for every <, or only a list of characters left
            cut = pattern[:1] in ("#", "?", "^", ".") or pattern.startswith(("\\?", "\\#", "[#", "[?", "/")) or ".*" in pattern
            out = _only(t.but(start=t.start or cut, split=None) for t in taints)
            if len(arguments) > 1:
                for one in arguments[1].functions:
                    part = _only(t.but(start=True, split=None) for t in taints)
                    out = join(out, self.enter(one, [part] * max(1, len(one.node[3])), None))
                out = join(out, _only(t.but(start=False) for t in arguments[1].taints))
            return out
        if name in _CUTS:
            zero = name in ("slice", "substring", "substr") and first.text == "0"
            return _only(t.but(start=t.start or not zero, split=None) for t in taints)
        if name in ("get", "getAll"):
            return _only(t.but(start=True, split=None) for t in taints)
        if name == "charAt":
            return NOTHING
        if name in _EACH:
            item = self.item(owner)
            out = NOTHING
            for one in first.functions:
                given = [arguments[1] if len(arguments) > 1 else NOTHING, item] if name.startswith("reduce") else [item]
                out = join(out, self.enter(one, given, None))
            if name.startswith("reduce"):
                return join(out, arguments[1]) if len(arguments) > 1 else out
            return out if name in ("map", "flatMap", "then") else item if name == "find" else _only(taints) if name == "filter" else NOTHING
        if self.testing and _WHOLE_CHECK.match(name) and len(first.text or "xx") > 1:
            self.check(owner)
        return NOTHING

    def _thing_call(self, owner: Value, name: str, arguments: list[Value]) -> Value:
        thing = owner.thing
        assert thing is not None
        if name in ("push", "unshift", "set", "add", "append", "splice"):
            for argument in arguments:
                if argument.taints or argument.functions or argument.thing:
                    if argument.taints and not thing.other.taints:
                        self.new_taint = True
                    thing.other = join(thing.other, argument)
            return NOTHING
        if name in ("join", "toString"):
            return _only(t.but(start=False, split=None) for t in thing.all().taints)
        if name in _EACH:
            item, out = thing.all(), NOTHING
            for argument in arguments[:1]:
                for one in argument.functions:
                    out = join(out, self.enter(one, [NOTHING, item] if name.startswith("reduce") else [item], None))
            return out if name in ("map", "flatMap", "reduce", "then") else item if name == "find" else owner if name == "filter" else NOTHING
        if name in ("includes", "indexOf", "has", "hasOwnProperty") and self.testing and arguments:
            self.check(arguments[0])
        if name in ("get", "pop", "shift", "at"):
            return thing.all()
        return owner if name in ("concat", "slice", "reverse", "sort", "flat", "values", "entries") else NOTHING

    def listener(self, value: Value, at: int) -> None:
        for function in value.functions:
            source = self.source(MESSAGE, at)
            self.enter(function, [Value((Taint(source, True, True),), path="(message)")], None)

    # -- where it ends -----------------------------------------------------------------

    def markup(self, sink: str, value: Value, at: int) -> None:
        for taint in self.text(value, at).taints:
            if taint.markup:
                self.report("markup", sink, taint, at)

    def code(self, sink: str, value: Value, at: int) -> None:
        for taint in value.taints:
            if taint.markup:  # an escaped text between quotes stays there
                self.report("script", sink, taint, at)

    def address(self, sink: str, value: Value, at: int) -> None:
        for taint in value.taints:
            if taint.start:
                self.report("address", sink, taint, at)

    def jquery(self, value: Value, at: int) -> None:
        """$(text) makes elements when the text begins with <."""
        for taint in value.taints:
            if not taint.markup:
                continue
            if value.begins.lstrip().startswith("<") or taint.start and taint.decoded:
                self.report("markup", "$()", taint, at)
            elif taint.source.name == "location.hash" and not taint.start and not value.begins:
                self.report("selector", "$()", taint, at)

    def report(self, kind: str, sink: str, taint: Taint, at: int) -> None:
        key = (sink, at, taint.source.name, taint.source.at)
        rank = (taint.guess, not taint.decoded)
        old = self.flows.get(key)
        if old is None and len(self.flows) >= MAX_FLOWS or old is not None and old["rank"] <= rank:
            return
        self.flows[key] = {"kind": kind, "sink": sink, "at": at, "source": taint.source, "decoded": taint.decoded,
                           "guess": taint.guess, "steps": taint.steps, "rank": rank}


_VALUES: dict[str, Callable[[Reader, Node, Scope], Value]] = {
    "id": Reader._name, "lit": Reader._constant, "regex": Reader._regex, "tpl": Reader._template, "arr": Reader._array,
    "obj": Reader._object, "fn": Reader._function, "class": Reader._class, "mem": Reader._chain, "call": Reader._chain,
    "new": Reader._new, "un": Reader._unary, "bin": Reader._binary, "log": Reader._logic, "cond": Reader._choice,
    "assign": Reader._assignment, "seq": Reader._sequence, "spread": Reader._spread, "this": Reader._this,
}


def _rate(flow: dict[str, Any]) -> tuple[str, str, list[str]]:
    """Severity, confidence and what to keep in mind."""
    source, kind = flow["source"], flow["kind"]
    notes = []
    severity, confidence = "high", "firm"
    if kind == "selector":
        return "low", "tentative", ["Only jQuery before 1.9 makes elements from a text that begins with #."]
    if kind == "address":
        severity = "high" if "script" in flow["sink"] else "low" if "href" in flow["sink"] else "medium"
        notes.append("The attacker chooses the whole address: a script of theirs is loaded." if severity == "high" else
                     "The attacker chooses the whole address: javascript: runs script, and any other address is an open redirect."
                     + (" Needs a click." if severity == "low" else ""))
    elif kind == "markup" and not flow["decoded"]:
        severity, confidence = "low", "tentative"
        notes.append("No decoding was seen on the way, and browsers percent-encode < and > in addresses.")
    if flow["guess"]:
        confidence = "tentative"
        notes.append("One step goes through a function that is not in this script, and is assumed to return the value.")
    if source.checked:
        confidence = "tentative"
        notes.append("The value is compared or tested somewhere: see whether that stops an attack.")
    if source.name == MESSAGE:
        if "origin" in source.notes:
            confidence = "tentative"
            notes.append("The handler reads event.origin: see whether the check is strict.")
        else:
            notes.append("The handler does not read event.origin, so any page can send the message.")
    return severity, confidence, notes


ORDER = {"high": 0, "medium": 1, "low": 2}


def find_flows(scripts: Sequence[str], seconds: float = SECONDS) -> dict[str, Any]:
    """Flows in the scripts of one page, which share their global variables.

    Positions count from the start of the scripts joined by JOINT."""
    text = JOINT.join(scripts)
    if not (_MAY_START.search(text) and _MAY_END.search(text)):
        return {"flows": [], "complete": True}
    if len(text) > MAX_SIZE:
        return {"flows": [], "complete": False}
    deadline = time.thread_time() + seconds
    parsed, at, complete = [], 0, True
    for script in scripts:
        if script.strip():
            try:
                parsed.append((at, parse(text, at, at + len(script))))
            except (SyntaxProblem, RecursionError):
                # JSON, templates and the like are in <script> elements too.
                complete = complete and (bool(re.match(r"\s*[{\[<]", script)) or not _MAY_START.search(script))
        at += len(script) + len(JOINT)
        if time.thread_time() > deadline:
            complete = False
            break
    reader = Reader(max(1.0, deadline - time.thread_time()))
    reader.run(parsed)
    flows = []
    for flow in reader.flows.values():
        severity, confidence, notes = _rate(flow)
        flows.append({"source": flow["source"].name, "source_at": flow["source"].at, "sink": flow["sink"], "sink_at": flow["at"],
                      "steps": list(flow["steps"]), "kind": flow["kind"], "severity": severity, "confidence": confidence, "notes": notes})
    flows.sort(key=lambda f: (ORDER[f["severity"]], f["confidence"] != "firm", f["sink_at"]))
    return {"flows": flows, "complete": complete and reader.complete}


JOINT = "\n;\n"

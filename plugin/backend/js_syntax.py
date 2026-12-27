"""A small JavaScript parser, for following values through a script.

It reads what browsers run (ES2023, no JSX or TypeScript) and is lenient: it is
not there to find mistakes. Nodes are tuples: a type, the position in the text,
then what belongs to the type.

    id name | lit value | regex source | tpl texts values | arr items
    obj [(key, value)] | fn name params body | class name parent [(key, value)]
    mem object name computed | call callee args | new callee args
    un op value | bin op values | log op values | cond test yes no
    assign op target value | seq values | spread value | this

    var kind [(target, value)] | expr value | ret value | if test yes no
    loop parts | each target value body | block statements
    group parts | import names

A key is a string, a node when it is computed, or None for a spread. Long
chains of a+b+c and of a||b are one node, so their length costs no recursion.
"""

from __future__ import annotations

import re
from typing import Any

Node = tuple[Any, ...]

_SPACE = re.compile(r"(?:\s|//[^\n\r\u2028\u2029]*|/\*[\s\S]*?\*/|<!--[^\n\r]*|\ufeff)*")
_TOKEN = re.compile(
    r"""(?P<id>(?:[^\W\d]|[$#\\@])(?:[\w$\u200c\u200d]|\\u\{?[0-9a-fA-F]+\}?)*)
    |(?P<num>(?:0[xXbBoO][\da-fA-F_]+|(?:\d[\d_]*\.?[\d_]*|\.\d[\d_]*)(?:[eE][+-]?\d+)?)n?)
    |(?P<str>"[^"\\\n]*(?:\\[\s\S][^"\\\n]*)*"|'[^'\\\n]*(?:\\[\s\S][^'\\\n]*)*')
    |(?P<p>>>>=|\.\.\.|===|!==|\*\*=|<<=|>>=|>>>|&&=|\|\|=|\?\?=|=>|==|!=|<=|>=|&&|\|\||\?\?|\?\.(?!\d)|\+\+|--|\+=|-=|\*=|/=|%=|&=|\|=|\^=|<<|>>|\*\*|[{}()\[\];,<>+\-*/%&|^!~?:=.`])""",
    re.X,
)
_REGEX = re.compile(r"/((?:[^\\/\[\n\r]|\\[^\n\r]|\[(?:[^\]\\\n\r]|\\[^\n\r])*\])+)/([A-Za-z]*)")
_TEMPLATE = re.compile(r"[^`\\$]*(?:(?:\\[\s\S]|\$(?!\{))[^`\\$]*)*(`|\$\{)")
_ARROW = re.compile(r"\s*=>")
_ESCAPE = re.compile(r"\\(?:u\{([0-9a-fA-F]{1,6})\}|u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|(\r\n|[\s\S]))")
_SIMPLE = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", "v": "\v", "0": "\0", "\n": "", "\r": "", "\r\n": ""}
_BINARY = {
    "??": 1, "||": 2, "&&": 3, "|": 4, "^": 5, "&": 6, "==": 7, "!=": 7, "===": 7, "!==": 7,
    "<": 8, ">": 8, "<=": 8, ">=": 8, "in": 8, "instanceof": 8, "<<": 9, ">>": 9, ">>>": 9,
    "+": 10, "-": 10, "*": 11, "/": 11, "%": 11, "**": 12,
}
_ASSIGN = frozenset(("=", "+=", "-=", "*=", "/=", "%=", "**=", "<<=", ">>=", ">>>=", "&=", "|=", "^=", "&&=", "||=", "??="))
_UNARY = frozenset(("!", "~", "+", "-", "++", "--", "typeof", "void", "delete"))
_ENDS = frozenset((")", "]", "}", ",", ";", ":", "", "=>", "in", "of", ".", "?.", "?", "=", "==", "===", "!=", "!==", "&&", "||", "*", "<", ">"))
_NOT_NAMES = frozenset((
    "break", "case", "catch", "continue", "default", "do", "else", "finally", "for", "if", "in", "instanceof",
    "return", "switch", "throw", "try", "var", "const", "while", "with", "export", "extends"))


class SyntaxProblem(ValueError):
    pass


def _character(match: re.Match[str]) -> str:
    code = match.group(1) or match.group(2) or match.group(3)
    if code:
        return chr(min(int(code, 16), 0x10FFFF))
    return _SIMPLE.get(match.group(4), match.group(4))


def _unescape(text: str) -> str:
    return _ESCAPE.sub(_character, text) if "\\" in text else text


class Parser:
    def __init__(self, text: str, start: int = 0, end: int | None = None) -> None:
        self.text = text
        self.stop = len(text) if end is None else end
        self.end = start  # of the current token
        self.at = start
        self.kind = self.value = ""
        self.newline = False
        self.no_in = False
        self.arrow: Node | None = None  # an arrow function that is not in parentheses takes no call or operator
        if text.startswith("#!", start):
            self.end = text.find("\n", start) % (len(text) + 1)
        self.next()

    # -- tokens ------------------------------------------------------------------

    def next(self) -> None:
        before = self.end
        at = _SPACE.match(self.text, before, self.stop).end()  # type: ignore[union-attr]
        self.newline = at > before and ("\n" in self.text[before:at] or "\r" in self.text[before:at])
        self.at = at
        match = _TOKEN.match(self.text, at, self.stop)
        if match is None:
            if at < self.stop:
                raise SyntaxProblem(f"unexpected {self.text[at]!r} at {at}")
            self.kind = self.value = ""
            self.end = at
            return
        self.kind = match.lastgroup or ""
        self.value = match.group()
        self.end = match.end()

    def fail(self) -> SyntaxProblem:
        return SyntaxProblem(f"unexpected {self.value[:30] or 'end'!r} at {self.at}")

    def take(self, value: str) -> None:
        if self.value != value or self.kind == "str":
            raise self.fail()
        self.next()

    def skip(self, value: str) -> bool:
        if self.value == value:
            self.next()
            return True
        return False

    def name(self) -> str:
        if self.kind != "id":
            raise self.fail()
        value = self.value
        self.next()
        return value

    def finish(self) -> None:
        """The end of a statement; a missing semicolon is fine."""
        if self.value == ";":
            self.next()

    # -- statements ----------------------------------------------------------------

    def program(self) -> list[Node]:
        out = []
        while self.kind:
            out.append(self.statement())
        return out

    def block(self) -> list[Node]:
        self.take("{")
        out = []
        while self.value != "}":
            if not self.kind:
                raise self.fail()
            out.append(self.statement())
        self.next()
        return out

    def statement(self) -> Node:
        at, value = self.at, self.value
        if self.kind == "p":
            if value == "{":
                return ("block", at, self.block())
            if value == ";":
                self.next()
                return ("block", at, [])
        elif self.kind == "id":
            read = _STATEMENTS.get(value)
            if read is not None:
                node = read(self, at)
                if node is not None:
                    return node
            elif re.compile(r"\s*:").match(self.text, self.end):  # a label
                self.next()
                self.next()
                return self.statement()
        node = self.expression()
        self.finish()
        return ("expr", at, node)

    def _variables(self, at: int) -> Node | None:
        kind = self.value
        if kind == "let" and not re.compile(r"\s*(?:[\w$\[{\\]|/\*)").match(self.text, self.end):
            return None
        node = self.declarations()
        self.finish()
        return node

    def declarations(self) -> Node:
        at, kind = self.at, self.value
        self.next()
        out = []
        while True:
            target = self.primary()
            value = None
            if self.skip("="):
                value = self.assignment()
            out.append((target, value))
            if not self.skip(","):
                return ("var", at, kind, out)

    def _function(self, at: int) -> Node:
        return ("var", at, "function", [(None, self.function())])

    def _async(self, at: int) -> Node | None:
        if re.compile(r"[ \t]+function\b").match(self.text, self.end):
            self.next()
            return self._function(at)
        return None

    def _class(self, at: int) -> Node:
        return ("var", at, "class", [(None, self.class_())])

    def _return(self, at: int) -> Node:
        self.next()
        value = None
        if self.value not in (";", "}", "") and not self.newline or self.kind == "str" and not self.newline:
            value = self.expression()
        self.finish()
        return ("ret", at, value)

    def _throw(self, at: int) -> Node:
        self.next()
        value = self.expression()
        self.finish()
        return ("expr", at, value)

    def _jump(self, at: int) -> Node:
        self.next()
        if self.kind == "id" and not self.newline and self.value not in ("case", "default"):
            self.next()
        self.finish()
        return ("block", at, [])

    def condition(self) -> Node:
        self.take("(")
        value = self.expression()
        self.take(")")
        return value

    def _if(self, at: int) -> Node:
        tests = []
        last = None
        while True:  # else if, else if ... without recursion
            here = self.at
            self.next()
            test = self.condition()
            tests.append((here, test, self.statement()))
            if self.value != "else":
                break
            self.next()
            if self.value != "if":
                last = self.statement()
                break
        if len(tests) == 1:
            return ("if", at, tests[0][1], tests[0][2], last)
        return ("chain", at, tests, last)

    def _for(self, at: int) -> Node:
        self.next()
        self.skip("await")
        self.take("(")
        first: Node | None = None
        if self.value != ";":
            self.no_in = True
            if self.value in ("var", "const", "let"):
                first = self.declarations()
            else:
                first = self.expression()
            self.no_in = False
        if self.value in ("in", "of"):
            keys = self.value == "in"
            self.next()
            value = self.expression()
            self.take(")")
            return ("each", at, first, None if keys else value, value, self.statement())
        self.take(";")
        parts = [first] if first else []
        if self.value != ";":
            parts.append(self.expression())
        self.take(";")
        update = None if self.value == ")" else self.expression()
        self.take(")")
        parts.append(self.statement())
        if update:
            parts.append(update)
        return ("loop", at, parts)

    def _while(self, at: int) -> Node:
        self.next()
        test = self.condition()
        return ("loop", at, [test, self.statement()])

    def _do(self, at: int) -> Node:
        self.next()
        body = self.statement()
        self.take("while")
        test = self.condition()
        self.finish()
        return ("loop", at, [body, test])

    def _switch(self, at: int) -> Node:
        self.next()
        parts = [self.condition()]
        self.take("{")
        while not self.skip("}"):
            if self.skip("default"):
                self.take(":")
            elif self.skip("case"):
                parts.append(self.expression())
                self.take(":")
            else:
                parts.append(self.statement())
        return ("loop", at, parts)

    def _try(self, at: int) -> Node:
        self.next()
        parts: list[Node] = [("block", self.at, self.block())]
        if self.skip("catch"):
            if self.skip("("):
                parts.append(("var", self.at, "let", [(self.primary(), None)]))
                self.take(")")
            parts.append(("block", self.at, self.block()))
        if self.skip("finally"):
            parts.append(("block", self.at, self.block()))
        return ("group", at, parts)

    def _with(self, at: int) -> Node:
        self.next()
        return ("group", at, [self.condition(), self.statement()])

    def _import(self, at: int) -> Node | None:
        if re.compile(r"\s*[.(]").match(self.text, self.end):
            return None
        names = []
        self.next()
        while self.kind != "str" or self.text[self.end:self.end + 4].strip().startswith("as"):  # { "a name" as b }
            if not self.kind:
                raise self.fail()
            if self.kind == "id" and self.value not in ("as", "from"):
                names.append(self.value)
            self.next()
        self.next()
        if self.value == "with" and not self.newline:
            self.next()
            self.primary()
        self.finish()
        return ("import", at, names)

    def _export(self, at: int) -> Node:
        self.next()
        if self.skip("default"):
            if self.value in ("function", "class", "async"):
                return self.statement()
            value = self.assignment()
            self.finish()
            return ("expr", at, value)
        if self.value in ("{", "*"):
            if self.value == "{":
                while self.value != "}" or self.kind == "str":
                    if not self.kind:
                        raise self.fail()
                    self.next()
            self.next()
            while self.value in ("as", "from") and self.kind == "id":
                self.next()
                self.next()
            self.finish()
            return ("block", at, [])
        return self.statement()

    # -- expressions ------------------------------------------------------------------

    def expression(self) -> Node:
        node = self.assignment()
        if self.value == "," and self.kind == "p":
            items = [node]
            while self.value == "," and self.kind == "p":
                self.next()
                items.append(self.assignment())
            return ("seq", node[1], items)
        return node

    def assignment(self) -> Node:
        at = self.at
        if self.kind == "id" and self.value not in _NOT_NAMES and self.text[self.end:self.end + 1] in ("=", " ", "\n") and _ARROW.match(self.text, self.end):
            return self.arrow_function(at, [("id", at, self.name())])
        node = self.binary(1)
        if node is self.arrow:
            return node
        if self.kind == "p":
            if self.value == "?":
                choices = [node]  # a ? b : c ? d : e, without recursion
                no_in, self.no_in = self.no_in, False
                while True:
                    self.next()
                    self.no_in = False
                    choices.append(self.assignment())
                    self.take(":")
                    self.no_in = no_in
                    if self.kind == "id" and _ARROW.match(self.text, self.end):
                        choices.append(self.assignment())
                        break
                    node = self.binary(1)
                    if self.value == "?" and self.kind == "p" and node is not self.arrow:
                        choices.append(node)
                        continue
                    if self.value in _ASSIGN and self.kind == "p" and node is not self.arrow:
                        node = self._assign(node)
                    choices.append(node)
                    break
                return ("cond", at, choices)
            if self.value in _ASSIGN:
                return self._assign(node)
        return node

    def _assign(self, target: Node) -> Node:
        operator = self.value
        self.next()
        return ("assign", target[1], operator, target, self.assignment())

    def binary(self, least: int) -> Node:
        left = self.unary()
        if left is self.arrow:
            return left
        while self.kind != "str":
            operator = self.value
            rank = _BINARY.get(operator)
            if rank is None or rank < least or operator == "in" and self.no_in:
                return left
            self.next()
            right = self.binary(rank + 1)
            kind = "log" if rank < 4 else "bin"
            if left[0] == kind and left[2] == operator and (operator == "+" or rank < 4):
                left[3].append(right)
            else:
                left = (kind, left[1], operator, [left, right])
        return left

    def unary(self) -> Node:
        at, value = self.at, self.value
        if self.kind == "p" or self.kind == "id":
            if value in _UNARY:
                self.next()
                return ("un", at, value, self.unary())
            if value in ("await", "yield") and self.kind == "id":
                self.next()
                if value == "yield":
                    if self.value == "*":
                        self.next()
                    if self.kind != "str" and self.value in _ENDS or self.newline:
                        return ("lit", at, None)
                    return self.assignment()
                if self.kind != "str" and self.value in _ENDS:
                    return ("id", at, value)
                return self.unary()
        node = self.postfix(self.primary())
        if self.value in ("++", "--") and not self.newline and self.kind == "p":
            self.next()
            return ("un", at, "++", node)
        return node

    def arguments(self) -> list[Node]:
        self.take("(")
        no_in, self.no_in = self.no_in, False
        out = []
        while self.value != ")" or self.kind == "str":
            out.append(self.item())
            if not self.skip(","):
                break
        self.take(")")
        self.no_in = no_in
        return out

    def item(self) -> Node:
        if self.value == "..." and self.kind == "p":
            at = self.at
            self.next()
            return ("spread", at, self.assignment())
        return self.assignment()

    def postfix(self, node: Node, calls: bool = True) -> Node:
        if node is self.arrow:
            return node
        while self.kind == "p":
            value, at = self.value, self.at
            if value == "." or value == "?.":
                self.next()
                if value == "?." and self.value == "(":
                    node = ("call", at, node, self.arguments())
                elif value == "?." and self.value == "[":
                    continue
                else:
                    node = ("mem", self.at, node, self.name(), None)
            elif value == "[":
                self.next()
                no_in, self.no_in = self.no_in, False
                key = self.expression()
                self.no_in = no_in
                self.take("]")
                node = ("mem", at, node, key[2] if key[0] == "lit" and isinstance(key[2], str) else None, key)
            elif value == "(" and calls:
                node = ("call", at, node, self.arguments())
            elif value == "`":
                node = ("call", at, node, [self.template()])
            else:
                break
        return node

    def template(self) -> Node:
        at = self.at
        texts, values = [], []
        end = self.end
        no_in, self.no_in = self.no_in, False
        while True:
            match = _TEMPLATE.match(self.text, end, self.stop)
            if match is None:
                raise self.fail()
            texts.append(_unescape(self.text[end:match.start(1)]))
            self.end = match.end()
            self.next()
            if match.group(1) == "`":
                self.no_in = no_in
                return ("tpl", at, texts, values)
            values.append(self.expression())
            if self.value != "}":
                raise self.fail()
            end = self.end

    def primary(self) -> Node:
        kind, value, at = self.kind, self.value, self.at
        if kind == "id":
            read = _WORDS.get(value)
            if read is not None:
                node = read(self, at)
                if node is not None:
                    return node
            if value in _NOT_NAMES:
                raise self.fail()
            self.next()
            return ("id", at, _unescape(value))
        if kind == "str":
            self.next()
            return ("lit", at, _unescape(value[1:-1]))
        if kind == "num":
            self.next()
            return ("lit", at, value)
        if value == "(":
            return self._parentheses(at)
        if value == "[":
            self.next()
            no_in, self.no_in = self.no_in, False
            items: list[Node] = []
            while self.value != "]" or self.kind == "str":
                if self.value == "," and self.kind == "p":
                    self.next()
                    items.append(("lit", at, None))
                    continue
                items.append(self.item())
                if not self.skip(","):
                    break
            self.take("]")
            self.no_in = no_in
            return ("arr", at, items)
        if value == "{":
            return self._object(at)
        if value == "`":
            return self.template()
        if value == "/" or value == "/=":
            match = _REGEX.match(self.text, at, self.stop)
            if match is None:
                raise self.fail()
            self.end = match.end()
            self.next()
            return ("regex", at, match.group(1), match.group(2))
        raise self.fail()

    def _parentheses(self, at: int) -> Node:
        self.next()
        no_in, self.no_in = self.no_in, False
        items = []
        while self.value != ")" or self.kind == "str":
            items.append(self.item())
            if not self.skip(","):
                break
        self.take(")")
        self.no_in = no_in
        if self.value == "=>":
            return self.arrow_function(at, items)
        if not items:
            raise self.fail()
        self.arrow = None
        return items[0] if len(items) == 1 else ("seq", at, items)

    def arrow_function(self, at: int, parameters: list[Node]) -> Node:
        self.take("=>")
        if self.value == "{" and self.kind == "p":
            body = self.body()
        else:
            here = self.at
            body = [("ret", here, self.assignment())]
        self.arrow = ("fn", at, None, parameters, body, True)
        return self.arrow

    def body(self) -> list[Node]:
        no_in, self.no_in = self.no_in, False
        out = self.block()
        self.no_in = no_in
        return out

    def function(self) -> Node:
        at = self.at
        self.take("function")
        self.skip("*")
        name = self.name() if self.kind == "id" else None
        return ("fn", at, name, self.arguments(), self.body(), False)

    def _function_word(self, at: int) -> Node:
        return self.function()

    def _async_word(self, at: int) -> Node | None:
        if re.compile(r"[ \t]+function\b").match(self.text, self.end):
            self.next()
            return self.function()
        if re.compile(r"[ \t]*\(").match(self.text, self.end):  # an arrow function, or a call of something named async
            self.next()
            node = self.arguments()
            if self.value == "=>":
                return self.arrow_function(at, node)
            return ("call", at, ("id", at, "async"), node)
        if re.compile(r"[ \t]+[\w$]+\s*=>").match(self.text, self.end):
            self.next()
            return self.arrow_function(at, [("id", self.at, self.name())])
        return None

    def _new(self, at: int) -> Node:
        self.next()
        if self.value == ".":  # new.target
            self.next()
            self.next()
            return ("lit", at, None)
        callee = self.postfix(self.primary(), calls=False)
        return ("new", at, callee, self.arguments() if self.value == "(" else [])

    def _this(self, at: int) -> Node:
        self.next()
        return ("this", at)

    def _constant(self, at: int) -> Node:
        self.next()
        return ("lit", at, None)

    def _class_word(self, at: int) -> Node:
        return self.class_()

    def _key(self) -> Any:
        if self.kind in ("id", "num"):
            key: Any = self.value
        elif self.kind == "str":
            key = _unescape(self.value[1:-1])
        elif self.value == "[":
            self.next()
            node = self.assignment()
            self.take("]")
            return node[2] if node[0] == "lit" and isinstance(node[2], str) else node
        else:
            raise self.fail()
        self.next()
        return key

    def _method(self) -> Node:
        at = self.at
        return ("fn", at, None, self.arguments(), self.body(), False)

    def _object(self, at: int) -> Node:
        self.next()
        no_in, self.no_in = self.no_in, False
        items = []
        while self.value != "}" or self.kind == "str":
            if self.value == "..." and self.kind == "p":
                self.next()
                items.append((None, self.assignment()))
            else:
                self._prefix()
                here, plain = self.at, self.kind == "id"
                key = self._key()
                if self.value == ":" and self.kind == "p":
                    self.next()
                    items.append((key, self.assignment()))
                elif self.value == "(":
                    items.append((key, self._method()))
                elif plain:
                    node: Node = ("id", here, key)
                    if self.skip("="):
                        node = ("assign", here, "=", node, self.assignment())
                    items.append((key, node))
                else:
                    raise self.fail()
            if not self.skip(","):
                break
        self.take("}")
        self.no_in = no_in
        return ("obj", at, items)

    def _prefix(self) -> None:
        """get, set, async, static and * before a name."""
        while self.value in ("get", "set", "async", "static", "accessor", "*") and self.kind != "str":
            if self.value != "*" and re.compile(r"\s*[(,:=;}]").match(self.text, self.end):
                return
            self.next()

    def class_(self) -> Node:
        at = self.at
        self.next()
        name = self.name() if self.kind == "id" and self.value != "extends" else None
        parent = None
        if self.skip("extends"):
            parent = self.postfix(self.primary())
        self.take("{")
        members: list[tuple[Any, Node]] = []
        while not self.skip("}"):
            if self.skip(";"):
                continue
            self._prefix()
            if self.value == "{":  # static { }
                here = self.at
                members.append(("static", ("fn", here, None, [], self.body(), False)))
                continue
            key = self._key()
            if self.value == "(":
                members.append((key, self._method()))
            elif self.skip("="):
                members.append((key, self.assignment()))
                self.finish()
            else:
                self.finish()
        return ("class", at, name, parent, members)


_STATEMENTS = {
    "var": Parser._variables, "let": Parser._variables, "const": Parser._variables, "function": Parser._function,
    "async": Parser._async, "class": Parser._class, "return": Parser._return, "throw": Parser._throw,
    "break": Parser._jump, "continue": Parser._jump, "if": Parser._if, "for": Parser._for, "while": Parser._while,
    "do": Parser._do, "switch": Parser._switch, "try": Parser._try, "with": Parser._with,
    "import": Parser._import, "export": Parser._export,
}
_WORDS = {
    "function": Parser._function_word, "async": Parser._async_word, "new": Parser._new, "this": Parser._this,
    "null": Parser._constant, "true": Parser._constant, "false": Parser._constant, "class": Parser._class_word,
}


def parse(text: str, start: int = 0, end: int | None = None) -> list[Node]:
    """The statements of a script. Raises SyntaxProblem, or RecursionError for very deep nesting."""
    return Parser(text, start, end).program()

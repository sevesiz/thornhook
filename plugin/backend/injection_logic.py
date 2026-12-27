"""What the SQL and template injection checks send and how they judge the answers. Pure functions.

The SQL conditions only ever narrow a query. There is no OR and no comment:
either could make an UPDATE or DELETE behind the input reach more rows.
"""

from __future__ import annotations

import html
import json
import re
import secrets
from collections import Counter
from typing import Any, Mapping
from urllib.parse import quote, quote_plus

_STATIC = re.compile(r"(?i)\.(?:js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|otf|eot|mp[34]|webm|pdf|zip|gz|wasm)$")
_SQL_ERRORS = tuple((name, re.compile(pattern, re.I)) for name, pattern in (
    ("MySQL or MariaDB", r"error in your SQL syntax|check the manual that (?:corresponds to|fits) your (?:MySQL|MariaDB)|\bmysqli?_(?:query|fetch\w*|num_rows)\(|MySqlException|ER_PARSE_ERROR"),
    ("PostgreSQL", r"syntax error at or near \W|unterminated quoted string at or near|\bpg_(?:query|exec)\(|PSQLException|psycopg2?\.errors"),
    ("SQL Server", r"Unclosed quotation mark (?:after|before) the character string|Incorrect syntax near '|SqlException\b.{0,80}\bsyntax"),
    ("Oracle", r"\bORA-0(?:0933|0936|0921|1756|0911|1789)\b|quoted string not properly terminated"),
    ("SQLite", r"SQLITE_ERROR|sqlite3?\.OperationalError|near \"[^\"\n]{0,80}\": syntax error|unrecognized token: \""),
    ("a database", r"SQLSTATE\[(?:42|HY)\w{3}\]|\bSequelizeDatabaseError\b|\bSQLSyntaxErrorException\b"),
))
_VOLATILE = re.compile(r"\w{16,}|\d{10,}|(?=\w*\d)(?=\w*[A-Za-z])\w{8,}")


def takes_a_value(kind: str, name: str, value: str, segments: int) -> bool:
    """Path segments are mostly fixed names: only the last one, and those with a digit, are tried."""
    if kind != "path":
        return True
    if _STATIC.search(value):
        return False
    return name == str(segments) or any(c.isdigit() for c in value)


# --- SQL ------------------------------------------------------------------------------------

def sql_error(body: str, before: str) -> str | None:
    return next((name for name, pattern in _SQL_ERRORS if pattern.search(body) and not pattern.search(before)), None)


def conditions(value: str) -> list[tuple[str, list[tuple[str, str]]]]:
    """(where the input would be, [(always true, always false), ...]).

    The second pair turns the first around: its true condition compares
    different letters and its false one equal letters. A search engine that
    reads the payload as words answers those the other way.
    """
    a, b = secrets.SystemRandom().sample("bcdfghjkmpqrvwxz", 2)
    out = []
    if re.fullmatch(r"-?\d{1,18}(?:\.\d{1,9})?", value):
        n = secrets.randbelow(80) + 11
        out.append(("a number", [(f"{value} AND {n}={n}", f"{value} AND {n}={n + 1}"),
                                 (f"{value} AND {n}<>{n + 1}", f"{value} AND {n}<>{n}")]))
    for q, name in (("'", "a quoted text"), ('"', "a double-quoted text")):
        out.append((name, [(f"{value}{q} AND {q}{a}{q}={q}{a}", f"{value}{q} AND {q}{a}{q}={q}{b}"),
                           (f"{value}{q} AND {q}{a}{q}<>{q}{b}", f"{value}{q} AND {q}{a}{q}<>{q}{a}")]))
    # LIKE '%value%': the percent sign that follows ends up behind the last letter.
    out.insert(-1, ("a search pattern", [(f"{value}%' AND '{a}%'='{a}", f"{value}%' AND '{a}%'='{b}"),
                                         (f"{value}%' AND '{a}%'<>'{b}", f"{value}%' AND '{a}%'<>'{a}")]))
    return out


def _shape(word: str) -> str:
    return "0" if word.isdigit() else "x0" if any(c.isdigit() for c in word) else word


def noise(one: Mapping[str, Any], two: Mapping[str, Any]) -> frozenset[str]:
    """Kinds of words that differ between two answers to the same request, such as a clock."""
    a, b = content(one)[1], content(two)[1]
    return frozenset(_shape(w) for w in ((a - b) + (b - a)))


def content(answer: Mapping[str, Any], sent: str = "", value: str = "", ignore: frozenset[str] = frozenset()) -> tuple[Any, Counter[str]]:
    """The answer without what differs each time: the echo of the input, tokens, long numbers."""
    body = str(answer.get("response_body") or "")
    if sent and sent != value:
        forms = {sent, html.escape(sent), html.escape(sent).replace("&#x27;", "&#39;"), html.escape(sent, quote=False),
                 json.dumps(sent)[1:-1], quote(sent), quote(sent, safe=""), quote_plus(sent)}
        for form in sorted(forms, key=len, reverse=True):
            body = body.replace(form, value)
    words = re.findall(r"\w+", body)
    return answer.get("status_code"), Counter("#" if _VOLATILE.fullmatch(w) else w for w in words if _shape(w) not in ignore)


# --- templates --------------------------------------------------------------------------------

SYNTAXES = (
    ("{{", "}}", "Jinja2, Twig and similar"),
    ("${", "}", "FreeMarker, Mako, Thymeleaf, JSP or a JavaScript template"),
    ("#{", "}", "Ruby, Pug or JSF"),
    ("<%= ", " %>", "ERB, EJS or JSP"),
    ("{", "}", "Smarty or Latte"),
    ("@(", ")", "Razor"),
)


class Sum:
    """One multiplication in one syntax, and how to recognise that it was done."""

    def __init__(self, syntax: tuple[str, str, str]) -> None:
        opening, closing, self.engines = syntax
        self.tag = f"th{secrets.token_hex(3)}"
        a, b = secrets.randbelow(800) + 1101, secrets.randbelow(800) + 1101
        self.written = f"{opening}{a}*{b}{closing}"
        self.payload = f"{self.tag}{self.written}{self.tag}"
        # FreeMarker groups digits the way the server's language does.
        digits = r"[,.'\u00a0\u202f\u2019 ]?".join(str(a * b))
        self._result = re.compile(f"{self.tag}{digits}{self.tag}")

    def done(self, body: str) -> bool:
        return self._result.search(body) is not None

"""SQL, script and template injection checks, against real SQLite and Jinja2 behind small pages."""

from __future__ import annotations

import html
import json
import re
import sqlite3
import time
from types import SimpleNamespace
from typing import Any

import pytest
from conftest import FREE

from test_checks import checks_module

import th_checks_backend.html_context as context
import th_checks_backend.injection as injection
import th_checks_backend.injection_logic as logic

HTML = [["Content-Type", "text/html; charset=utf-8"]]


def make(app: Any, value: str, *, kind: str = "query", name: str = "q", path: str = "/items", status: int = 200):
    """(checks, scan, payloads sent); app(payload) gives a body, or (status, headers, body)."""
    sent: list[str] = []

    async def send(payload: str) -> dict[str, Any]:
        sent.append(payload)
        answer = app(payload)
        code, headers, body = answer if isinstance(answer, tuple) else (200, HTML, answer)
        return {"status_code": code, "response_headers": headers, "response_body": body}

    scan = SimpleNamespace(
        request={"status_code": status, "path": path, "method": "GET"}, send=send,
        insertion_point=SimpleNamespace(kind=kind, name=name, base_value=value))
    return injection.Injection(FREE, checks_module.usable), scan, sent


def shop(query: str, *, errors: str = "hidden", echo: bool = True) -> Any:
    db = sqlite3.connect(":memory:")
    db.executescript("CREATE TABLE items(id INTEGER, name TEXT, gone TEXT);"
                     "INSERT INTO items VALUES (1,'red apple',NULL),(2,'green apple',NULL),(3,'pear',NULL),(4,'old apple','yes')")

    def app(payload: str) -> Any:
        try:
            rows = db.execute(query.replace("@", payload)).fetchall()
        except sqlite3.Error as exc:
            if errors == "shown":
                return 500, HTML, f"sqlite3.OperationalError: {exc}"
            return (500, HTML, "something went wrong") if errors == "500" else "<p>no results</p>"
        shown = html.escape(payload) if echo else ""
        return f"<h1>Results for {shown}</h1>" + "".join(f"<li>{n} {name}</li>" for n, name in rows) + f"<i>{time.time()}</i>"

    return app


# --- SQL ------------------------------------------------------------------------------------

@pytest.mark.asyncio
@pytest.mark.parametrize(("query", "value", "place"), [
    ("SELECT id,name FROM items WHERE id=@", "2", "a number"),
    ("SELECT id,name FROM items WHERE name='@'", "pear", "a quoted text"),
    ("SELECT id,name FROM items WHERE ((name LIKE '%@%' OR id LIKE '%@%') AND gone IS NULL)", "apple", "a search pattern"),
    ("SELECT id,name FROM items WHERE ((name LIKE '%@%' OR id LIKE '%@%') AND gone IS NULL)", "", "a search pattern"),
    ('SELECT id,name FROM items WHERE name="@"', "pear", "a double-quoted text"),
])
async def test_hidden_sql_injection_is_found(query: str, value: str, place: str) -> None:
    checks, scan, sent = make(shop(query), value)
    (issue,) = await checks.sql(scan)
    assert (issue.title, issue.confidence) == ("SQL injection", "firm") and f"inside {place}." in issue.detail
    assert len(sent) <= injection.SQL_REQUESTS


@pytest.mark.asyncio
@pytest.mark.parametrize(("errors", "confidence"), [("shown", "firm"), ("500", "firm")])
async def test_sql_errors(errors: str, confidence: str) -> None:
    checks, scan, sent = make(shop("SELECT id,name FROM items WHERE name='@'", errors=errors), "pear")
    (issue,) = await checks.sql(scan)
    assert issue.confidence == confidence and len(sent) <= injection.SQL_REQUESTS


@pytest.mark.asyncio
async def test_a_failure_without_a_database_error_is_only_a_lead() -> None:
    checks, scan, _ = make(lambda p: (500, HTML, "oops") if p.count("'") % 2 else "<p>saved</p>", "pear")
    (issue,) = await checks.sql(scan)
    assert (issue.title, issue.confidence) == ("Possible SQL injection", "tentative")


def _words(payload: str) -> str:
    """A search engine: any word matches, short words count too."""
    found = {w for w in re.findall(r"\w+", payload.lower())}
    return "".join(f"<li>{d}</li>" for d in ("apple a b c d", "apple f g h", "apple k m p q", "apple 7") if found & set(d.split()))


@pytest.mark.asyncio
@pytest.mark.parametrize("app", [
    lambda p: f"<h1>{html.escape(p)}</h1>",                                         # only echoed
    lambda p: "<h1>Welcome</h1>",                                                    # not used
    lambda p: f"item {int(m[0])}" if (m := re.match(r"\d+", p)) else "no such item",  # cut to its number
    lambda p: f"item {p}" if p.isdigit() else (400, HTML, "bad number"),
    _words,
    lambda p: (403, HTML, "blocked") if "=" in p else "<h1>Welcome</h1>",             # a filter
])
@pytest.mark.parametrize("value", ["7", "apple"])
async def test_no_sql_injection_where_there_is_none(app: Any, value: str) -> None:
    for _ in range(20):  # letters and numbers are random
        checks, scan, sent = make(app, value)
        assert await checks.sql(scan) == [] and len(sent) <= injection.SQL_REQUESTS


@pytest.mark.asyncio
async def test_parameters_are_not_sql_injection() -> None:
    db = sqlite3.connect(":memory:")
    db.executescript("CREATE TABLE items(name TEXT); INSERT INTO items VALUES ('apple')")
    checks, scan, sent = make(lambda p: str(db.execute("SELECT * FROM items WHERE name LIKE ?", (f"%{p}%",)).fetchall()), "apple")
    assert await checks.sql(scan) == [] and len(sent) <= 6


def test_conditions_can_only_narrow_a_query() -> None:
    for value in ("7", "apple", ""):
        for _, pairs in logic.conditions(value):
            for text in (t for pair in pairs for t in pair):
                assert not re.search(r"(?i)\bor\b|--|#|;|/\*", text.removeprefix(value)), text
    db = sqlite3.connect(":memory:")
    db.executescript("CREATE TABLE t(owner TEXT, name TEXT); INSERT INTO t VALUES ('me','x'),('you','x'),('you','y')")
    for _, pairs in logic.conditions("x"):
        for text in (t for pair in pairs for t in pair):
            try:
                db.execute(f"DELETE FROM t WHERE name='{text}' AND owner='me'")
            except sqlite3.Error:
                continue
    assert db.execute("SELECT count(*) FROM t WHERE owner='you'").fetchone() == (2,)


# --- cross-site scripting -----------------------------------------------------------------------

def _no_tags(p: str) -> str:
    return p.replace("<", "&lt;").replace(">", "&gt;")


@pytest.mark.asyncio
@pytest.mark.parametrize(("app", "how"), [
    (lambda p: f"<p>{p}</p>", "onload handler of <svg>"),
    (lambda p: f"<title>{p}</title>", "onload handler of <svg>"),
    (lambda p: f"<textarea>{p}</textarea>", "onload handler of <svg>"),
    (lambda p: f"<!-- q={p} --><p>hi</p>", "onload handler of <svg>"),
    (lambda p: f'<input value="{p}">', "onload handler of <svg>"),
    (lambda p: f'<input value="{_no_tags(p)}">', "onfocus handler of <input>"),
    (lambda p: f"<input value='{_no_tags(p)}'>", "onfocus handler of <input>"),
    (lambda p: f"<input value={_no_tags(p)}>", "onfocus handler of <input>"),
    (lambda p: f'<a href="{html.escape(p)}">back</a>', "javascript: address"),
    (lambda p: f"<script>var q = '{_no_tags(p)}';</script>", "part of a script"),
    (lambda p: "<script>var q = '" + _no_tags(p).replace("'", "\\'") + "';</script>", "part of a script"),
    (lambda p: f"<script>var q = `{_no_tags(p)}`;</script>", "part of a script"),
    (lambda p: f"<script>var q = {_no_tags(p)};</script>", "part of a script"),
    (lambda p: "<script>var q = '" + p.replace("'", "") + "';</script>", "onload handler of <svg>"),
    (lambda p: "<script>var q = " + json.dumps(p) + ";</script>", "onload handler of <svg>"),
    (lambda p: f"<a onclick=\"go('{html.escape(p)}')\">x</a>", "onclick handler of <a>"),
])
async def test_scripting_is_found_where_it_would_run(app: Any, how: str) -> None:
    checks, scan, sent = make(app, "x")
    (issue,) = await checks.xss(scan)
    assert how in issue.detail and len(sent) <= injection.XSS_REQUESTS


@pytest.mark.asyncio
@pytest.mark.parametrize("app", [
    lambda p: f"<p>{html.escape(p)}</p>",
    lambda p: f'<input value="{html.escape(p)}">',
    lambda p: f'<input title="{p.replace(chr(34), "&quot;")}">',                       # < is harmless in there
    lambda p: f"<a href='/s?q={html.escape(p)}'>x</a>",
    lambda p: "<script>var q = " + json.dumps(p).replace("<", "\\u003c") + ";</script>",
    lambda p: "<script type='application/json'>{\"q\": " + json.dumps(p).replace("<", "\\u003c") + "}</script>",
    lambda p: "<script>var q = " + re.sub(r"\W", "", p) + ";</script>",                 # letters only
    lambda p: "<p>" + re.sub(r"<[^>]*>", "", p) + "</p>",
    lambda p: (200, [["Content-Type", "application/json"]], json.dumps({"q": p})),
    lambda p: (200, [["Content-Type", "text/plain"]], p),
    lambda p: (302, [*HTML, ["Location", "/"]], f"<p>{p}</p>"),
    lambda p: (200, [*HTML, ["Content-Disposition", "attachment; filename=a.html"]], f"<p>{p}</p>"),
])
async def test_harmless_reflections_are_not_reported(app: Any) -> None:
    status = app("x")[0] if isinstance(app("x"), tuple) else 200
    checks, scan, sent = make(app, "x", status=status)
    assert await checks.xss(scan) == [] and len(sent) <= injection.XSS_REQUESTS


@pytest.mark.asyncio
@pytest.mark.parametrize(("policy", "severity"), [
    ("default-src 'self'", "medium"), ("script-src 'unsafe-inline'", "high"), ("img-src 'self'", "high"),
    ("script-src 'unsafe-inline' 'nonce-abc'", "medium"),
])
async def test_a_policy_lowers_the_severity(policy: str, severity: str) -> None:
    checks, scan, _ = make(lambda p: (200, [*HTML, ["Content-Security-Policy", policy]], p), "x")
    (issue,) = await checks.xss(scan)
    assert issue.severity == severity


def test_script_states() -> None:
    script = "var a='M'; // M\nvar b=\"it\\\"M\"; /* M */ c=/['\"]M/; d=M; e=`M ${M} M`; f=4/2; g='M'"
    assert context.js_states(script, "M") == ["'", "comment", '"', "comment", "regex", "code", "`", "code", "`", "'"]


def test_large_and_broken_pages_are_read_quickly() -> None:
    for page in ("<" * 500_000, "<a " * 200_000, "<a b='" * 100_000, "<!--" * 200_000, "<script>" + "'\\" * 200_000,
                 "<script>" + "/" * 100_000, "<script>" + "`${" * 100_000, "<div class=x>text</div>" * 40_000, "<textarea>" * 50_000):
        started = time.process_time()
        context.attempts(page, "marker", "run")
        context.runs(page, "x", "run")
        assert time.process_time() - started < 4, page[:20]


# --- templates -------------------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_templates_are_found() -> None:
    import jinja2

    checks, scan, sent = make(lambda p: jinja2.Template(f"<p>Hi {p}</p>").render(), "bob")
    (issue,) = await checks.ssti(scan)
    assert issue.confidence == "certain" and len(sent) == 2


@pytest.mark.asyncio
@pytest.mark.parametrize(("opening", "closing"), [(o, c) for o, c, _ in logic.SYNTAXES])
@pytest.mark.parametrize("strict", [False, True])
async def test_every_syntax(opening: str, closing: str, strict: bool) -> None:
    pattern = re.compile(re.escape(opening) + r"(\d+)\*(\d+)" + re.escape(closing))

    def app(payload: str) -> Any:
        if strict and len(re.findall(r"\d+\*\d+", payload)) > 1:
            return 500, HTML, "template error"
        return pattern.sub(lambda m: f"{int(m[1]) * int(m[2]):,}", payload)

    checks, scan, sent = make(app, "bob")
    (issue,) = await checks.ssti(scan)
    assert len(sent) <= injection.SSTI_REQUESTS and issue.severity == "high"


@pytest.mark.asyncio
async def test_text_is_not_a_template() -> None:
    for app in (lambda p: p, lambda p: html.escape(p), lambda p: "hello", lambda p: (500, HTML, "oops")):
        checks, scan, sent = make(app, "bob")
        assert await checks.ssti(scan) == [] and len(sent) <= injection.SSTI_REQUESTS


# --- what is tried ----------------------------------------------------------------------------------

@pytest.mark.asyncio
@pytest.mark.parametrize(("kind", "name", "value", "tried"), [
    ("path", "1", "api", False), ("path", "2", "42", True), ("path", "3", "apple", True),
    ("path", "3", "app.js", False), ("header", "User-Agent", "x", False), ("json", "q", "x", True),
])
async def test_inputs_that_are_tried(kind: str, name: str, value: str, tried: bool) -> None:
    checks, scan, sent = make(lambda p: "same", value, kind=kind, name=name, path=f"/api/42/{value}")
    assert [await checks.sql(scan), await checks.xss(scan), await checks.ssti(scan)] == [[], [], []]
    assert bool(sent) is tried


@pytest.mark.asyncio
@pytest.mark.parametrize("check", ["sql", "xss", "ssti"])
async def test_no_answer_is_not_clean(check: str) -> None:
    for status in (None, 401, 503):
        checks, scan, _ = make(lambda p: (status, [], ""), "x")
        with pytest.raises(checks_module.ChecksError):
            await getattr(checks, check)(scan)

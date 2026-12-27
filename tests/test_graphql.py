"""GraphQL: schemas, written operations, and the endpoint check."""

from __future__ import annotations

import asyncio
import base64
import importlib.util
import json
import sys
import time
from types import SimpleNamespace
from typing import Any

import pytest

from conftest import FREE, ROOT
from graphql_server import SCHEMA, answer

PLUGIN_ID = "sevesiz.thornhook"


def _backend():
    spec = importlib.util.spec_from_file_location(
        "th_graphql_backend", ROOT / "plugin" / "backend" / "__init__.py",
        submodule_search_locations=[str(ROOT / "plugin" / "backend")],
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules["th_graphql_backend"] = module
    spec.loader.exec_module(module)
    from th_graphql_backend import graphql, graphql_schema

    return graphql, graphql_schema


module, gs = _backend()
COMPACT = gs.read({"data": {"__schema": SCHEMA}})


# --- schemas and operations --------------------------------------------------------------------

def test_requests_are_recognized() -> None:
    def looks(body: str = "", *, path: str = "/api", query: str = "", method: str = "POST") -> bool:
        return gs.is_graphql(method, path, query, body.encode())

    assert looks('{"query": "{ me { id } }"}') and looks('{"query": "# hi\\n query A { a }"}') and looks('[{"query": "mutation { x }"}]')
    assert looks(path="/v1/graphql") and looks(query="query=%7Bme%7D", method="GET") and looks('{"extensions": {"persistedQuery": {}}}')
    assert not looks('{"query": "red shoes"}') and not looks("not json") and not looks(path="/graphqlish")


def test_mutations_are_recognized_anywhere() -> None:
    assert gs.changes_data("mutation { a }") and gs.changes_data("query A { a } mutation B { b }") and gs.changes_data("\n#x\n mutation($a:Int){b}")
    assert not gs.changes_data('{ search(text: "mutation {") { id } } # mutation')
    assert gs.changes_data('{ a(t: "\\"") } mutation { b }')  # an escaped quote does not hide what follows


def test_reading_a_schema() -> None:
    assert COMPACT["query"] == "Query" and COMPACT["mutation"] == "Mutation"
    assert COMPACT["types"]["Query"]["fields"]["search"] == {"type": "[Hit!]!", "args": {"filter": {"type": "Filter!"}}}
    assert "__Schema" not in COMPACT["types"] and COMPACT["types"]["Role"]["values"] == ["USER", "ADMIN"]
    assert gs.read(SCHEMA) == COMPACT == gs.read({"__schema": SCHEMA})
    for bad in (None, [], {"data": None}, {"types": []}, {"types": [{"name": "Q"}]}):
        with pytest.raises(gs.SchemaError):
            gs.read(bad)
    assert module._unpack(module._pack(COMPACT)) == COMPACT


def test_roots_point_out_notable_names() -> None:
    found = {r["name"]: r for r in gs.roots(COMPACT)}
    assert found["user"]["notable"] == ["role", "resetToken"] and found["user"]["signature"] == "user(id: ID!, active: Boolean): User"
    assert found["setRole"]["kind"] == "mutation" and found["version"]["notable"] == []


def test_written_operations() -> None:
    made = gs.operation(COMPACT, "query", "user")
    assert made["query"].startswith("query User($id: ID!, $active: Boolean) {\n  user(id: $id, active: $active) {\n    id\n")
    assert "posts {" in made["query"] and "author" not in made["query"]  # does not go back to User
    assert "avatar" not in made["query"]  # needs an argument
    assert made["variables"] == {"id": "1"} and made["optional"] == ["active: Boolean"]
    assert "posts" not in gs.operation(COMPACT, "query", "user", 1)["query"]
    union = gs.operation(COMPACT, "query", "search")
    assert "__typename" in union["query"] and "... on Post {" in union["query"] and union["variables"] == {"filter": {"text": "test"}}
    assert gs.operation(COMPACT, "query", "version")["query"] == "query Version {\n  version\n}"
    assert gs.operation(COMPACT, "mutation", "setRole")["variables"] == {"id": "1", "role": "USER"}
    for text in (made["query"], union["query"]):
        assert text.count("{") == text.count("}")
    with pytest.raises(gs.SchemaError, match="no query named"):
        gs.operation(COMPACT, "query", "nope")


def test_self_referencing_input_types_end() -> None:
    schema = {"query": "Q", "mutation": None, "types": {
        "Q": {"kind": "OBJECT", "fields": {"find": {"type": "Int", "args": {"w": {"type": "Where!"}}}}},
        "Where": {"kind": "INPUT_OBJECT", "inputs": {"and": {"type": "Where!"}}}}}
    assert "and" in gs.operation(schema, "query", "find")["variables"]["w"]


# --- the module, against the small server ------------------------------------------------------------

class Storage(dict):
    def get(self, key: str, default: Any = None, **_: Any) -> Any:
        return super().get(key, default)

    def batch(self, values: Any, *, delete: Any = ()) -> None:
        self.update(values)


def make(*, headers: Any = (("Cookie", "s=1"),), body: bytes = b'{"query": "{me}"}', path: str = "/graphql", **server: Any):
    sent: list[tuple[str, str, dict[str, str], bytes]] = []
    stored = {"method": "POST", "scheme": "https", "host": "a.test", "port": 443, "path": path, "status_code": 200,
              "request_headers": [["Host", "a.test"], ["Content-Type", "application/json"], ["X-Csrf", "t"], *map(list, headers)],
              "request_body_base64": base64.b64encode(body).decode(), "response_body_base64": ""}

    async def send(method: str, url: str, sent_headers: Any, data: bytes, version: str) -> Any:
        names = [h[0].lower() for h in sent_headers]
        assert len(names) == len(set(names))
        sent.append((method, url, dict(sent_headers), data))
        status, text = answer(method, url, dict(sent_headers), data, **server)
        return status, [], text, "f"

    context = SimpleNamespace(storage=Storage(), flows=SimpleNamespace(get=lambda *_a, **_k: stored), log=SimpleNamespace(warning=lambda *_a, **_k: None),
                              tasks=SimpleNamespace(create=lambda c: running.append(asyncio.ensure_future(c))))
    running: list[Any] = []
    graphql = module.Graphql(context, FREE, send=send)

    async def job(**event: Any) -> dict[str, Any]:
        await graphql.begin({"flow_id": "f", **event})
        await asyncio.gather(*running)
        return graphql.job

    return graphql, sent, job


@pytest.mark.asyncio
@pytest.mark.parametrize(("introspection", "how", "count"), [("on", "", 1), ("filtered", "with a line break after __schema", 2)])
async def test_loading_a_schema(introspection: str, how: str, count: int) -> None:
    graphql, sent, job = make(introspection=introspection)
    result = await job(what="schema")
    assert result["error"] is None and result["result"]["how"] == how and len(sent) == count
    assert sent[0][2]["Cookie"] == "s=1" and sent[0][2]["X-Csrf"] == "t"
    view = graphql.view({"endpoint": "https://a.test/graphql"})
    assert len(view["roots"]) == 6 and view["endpoints"][0]["flow_id"] == "f"


@pytest.mark.asyncio
async def test_introspection_off_says_so_and_a_pasted_schema_works() -> None:
    graphql, sent, job = make(introspection="off")
    assert "introspection is not allowed" in (await job(what="schema"))["error"] and len(sent) == 3
    with pytest.raises(module.GraphqlError, match="paste the JSON"):
        graphql.load_text({"flow_id": "f", "text": "type Query {"})
    assert len(graphql.load_text({"flow_id": "f", "text": json.dumps({"data": {"__schema": SCHEMA}})})["roots"]) == 6


@pytest.mark.asyncio
async def test_sending_and_the_question_before_a_mutation() -> None:
    graphql, sent, job = make()
    made = gs.operation(COMPACT, "query", "user")
    result = await job(what="send", query=made["query"], variables=json.dumps(made["variables"]))
    assert '"resetToken": "t-991"' in result["result"]["text"]
    sent.clear()
    with pytest.raises(module.GraphqlError, match="can change data"):
        await job(what="send", query="mutation { logout }")
    with pytest.raises(module.GraphqlError, match="not valid JSON"):
        await job(what="send", query="{ me }", variables="{")
    assert sent == []
    await job(what="send", query="mutation { logout }", confirmed=True)
    assert len(sent) == 1


@pytest.mark.asyncio
async def test_check_on_an_open_endpoint() -> None:
    graphql, sent, _ = make()
    issues = await graphql.check(SimpleNamespace(request={"flow_id": "f"}))
    assert {i.fingerprint.split(":")[2]: i.severity for i in issues} == {
        "introspection": "low", "suggestions": "info", "aliases": "info", "batching": "info", "csrf": "medium"}
    assert "a GET request, an HTML form, JSON sent as text/plain" in issues[-1].detail
    # The only mutation sent is the empty one, and the cross-site tries carry no custom header.
    assert all("mutation" not in str(s[1:]) or "__typename" in str(s[1:]) for s in sent) and len(sent) == 9
    assert all("X-Csrf" not in s[2] and s[2]["Origin"] == "https://thornhook.example" for s in sent[-3:])


@pytest.mark.asyncio
async def test_check_on_a_careful_endpoint() -> None:
    graphql, _, _ = make(strict=True, introspection="off", suggestions=False, aliases=20, batching=False)
    assert await graphql.check(SimpleNamespace(request={"flow_id": "f"})) == []


@pytest.mark.asyncio
async def test_cross_site_needs_a_cookie_login() -> None:
    graphql, _, _ = make(headers=[("Authorization", "Bearer x"), ("Cookie", "theme=dark")])
    issues, notes = await graphql._look(graphql._template("f"))
    assert not any("csrf" in i.fingerprint for i in issues) and "cookie alone" in notes[0]


@pytest.mark.asyncio
async def test_check_from_the_tab_sends_once_and_records_issues() -> None:
    graphql, sent, job = make()
    recorded: list[Any] = []

    async def start(_check: str, flow_id: str, **_: Any) -> dict[str, Any]:
        recorded.extend(await graphql.check(SimpleNamespace(request={"flow_id": flow_id})))
        return {}

    graphql.context.scanner = SimpleNamespace(start=start)
    result = await job(what="check")
    assert len(result["result"]["found"]) == len(recorded) == 5 and len(sent) == 9 and graphql.looked == {}


@pytest.mark.asyncio
async def test_other_requests_are_left_alone() -> None:
    graphql, sent, job = make(path="/api/users", body=b'{"name": "x"}')
    assert await graphql.check(SimpleNamespace(request={"flow_id": "f"})) == [] and sent == []
    assert "does not look like GraphQL" in (await job(what="check"))["error"]


@pytest.mark.asyncio
async def test_storage_and_mcp_in_the_real_host(host) -> None:
    from app.db.store import FlowRecord

    host.enable(PLUGIN_ID)
    host.store.upsert(FlowRecord(id="g", method="POST", scheme="https", host="a.test", port=443, path="/graphql", started_at=1.0, status_code=200,
                                 request_headers=[("Host", "a.test")], request_body=b'{"query": "{me}"}'))

    async def invoke(action: str, **payload: Any) -> Any:
        return await host.registry.invoke_action(f"{PLUGIN_ID}.{action}", {"location": "plugin", **payload})

    assert len((await invoke("graphql-import", flow_id="g", text=json.dumps({"__schema": SCHEMA})))["roots"]) == 6
    made = await invoke("graphql-write", endpoint="https://a.test/graphql", kind="query", name="me")
    assert "resetToken" in made["query"]
    assert f"{PLUGIN_ID}.graphql_query" in {t["id"] for t in host.registry.list()["mcp_tools"]}


@pytest.mark.asyncio
async def test_a_refused_schema_says_what_the_server_said() -> None:
    graphql, _, _ = make()

    async def send(*_a: Any) -> Any:
        return 400, [], b'{"error": "unknown argument includeDeprecated"}', "f"

    graphql.send = send
    with pytest.raises(module.GraphqlError, match="status 400, it said .*unknown argument includeDeprecated"):
        await graphql.introspect("f")


def test_the_tools_offer_a_shorter_question_and_need_no_variables(host) -> None:
    import inspect

    host.enable("sevesiz.thornhook")
    tools = {k.rsplit(".", 1)[1]: i.handler.callback for k, i in host.registry._items["mcp_tools"].items()}
    assert inspect.signature(tools["graphql_query"]).parameters["variables"].default is None
    from app.db.store import FlowRecord

    host.store.upsert(FlowRecord(id="g", method="POST", scheme="http", host="127.0.0.1", port=9, path="/graphql", started_at=1.0, status_code=200))
    graphql = tools["graphql_introspect"].__closure__
    target = next(c.cell_contents for c in graphql if type(c.cell_contents).__name__ == "Graphql")

    async def send(*_a: Any) -> Any:
        return 400, [], b"no", "f"

    target.send = send
    with pytest.raises(Exception, match="try graphql_query with { __schema { types"):
        asyncio.run(tools["graphql_introspect"]("g"))


def test_mutations_do_not_hide_behind_comments_or_block_strings() -> None:
    assert gs.changes_data("# note\rmutation { logout }")
    assert gs.changes_data('{a(t:"""x \\""" y""")} mutation{b(t:"z")}')
    assert not gs.changes_data('{a(t:"""x \\""" mutation y""")}')


def test_recognizing_a_request_takes_no_time() -> None:
    start = time.monotonic()
    assert not gs.is_graphql("POST", "/x", "", json.dumps({"query": "#" * 24 + " x"}).encode())
    assert not gs.is_graphql("POST", "/x", "", json.dumps({"query": "# \n" * 20_000 + "x"}).encode())
    assert time.monotonic() - start < 0.5
    assert gs.is_graphql("POST", "/x", "", json.dumps({"query": "## a\r\n#b\n\n  mutation { x }"}).encode())


def test_an_argument_with_a_default_may_be_left_out() -> None:
    schema = {"query": "Q", "mutation": None, "types": {"Q": {"kind": "OBJECT", "fields": {"list": {"type": "String", "args": {
        "first": {"type": "Int!", "default": True}, "tags": {"type": "[String!]!", "default": True}, "id": {"type": "ID!"}, "q": {"type": "String"}}}}}}}
    made = gs.operation(schema, "query", "list")
    assert made["query"].startswith("query List($first: Int, $tags: [String!], $id: ID!, $q: String)") and made["variables"] == {"id": "1"}


def test_fields_of_a_union_with_the_same_name_do_not_collide() -> None:
    def kind(**fields: str) -> dict[str, Any]:
        return {"kind": "OBJECT", "fields": {k: {"type": v} for k, v in fields.items()}}

    schema = {"query": "Q", "mutation": None, "types": {
        "Q": kind(find="[Hit]"), "Hit": {"kind": "UNION", "possible": ["Post", "User"]}, "String": {"kind": "SCALAR"}, "Int": {"kind": "SCALAR"},
        "Post": kind(id="Int", title="String!", by="User"), "User": kind(id="String", title="String", by="Meta", age="Int"), "Meta": kind(id="Int")}}
    query = gs.operation(schema, "query", "find", 3)["query"]
    post, user = query.split("... on User {")
    assert "\n      id\n      title\n" in post and "      by {" in post
    assert "      User_id: id\n      User_title: title\n      User_by: by {\n        id\n" in user and "\n      age\n" in user


def _large(count: int) -> dict[str, Any]:
    text = {"kind": "SCALAR", "name": "String"}
    fields = [{"name": f"operation{i}", "type": text, "args": [{"name": f"argument{n}_{i}", "type": text} for n in range(12)]} for i in range(count)]
    return {"__schema": {"queryType": {"name": "Q"}, "types": [{"name": "Q", "kind": "OBJECT", "fields": fields}, {"name": "String", "kind": "SCALAR"}]}}


@pytest.mark.asyncio
async def test_a_large_schema_can_be_shown_and_searched(host) -> None:
    from app.db.store import FlowRecord

    host.enable(PLUGIN_ID)
    host.store.upsert(FlowRecord(id="g", method="POST", scheme="http", host="app.test", port=80, path="/graphql", started_at=1.0, status_code=200, request_body=b'{"query":"{a}"}'))

    async def invoke(name: str, **payload: Any) -> Any:
        return await host.registry.invoke_action(f"{PLUGIN_ID}.{name}", {"location": "plugin", **payload})

    view = await invoke("graphql-import", flow_id="g", text=json.dumps(_large(5000)))
    assert (view["total"], view["matched"], len(view["roots"])) == (5000, 5000, 400)
    found = await invoke("graphql-view", endpoint="http://app.test/graphql", search=" ARGUMENT3_4321:")
    assert [r["name"] for r in found["roots"]] == ["operation4321"] and (found["total"], found["matched"]) == (5000, 1)
    tool = next(i for k, i in host.registry._items["mcp_tools"].items() if k.endswith("graphql_operations")).handler.callback
    out = tool(endpoint="http://app.test/graphql", search="operation49")
    assert len(out["operations"]) == out["matched"] == 111 and out["total"] == 5000


@pytest.mark.asyncio
async def test_a_long_answer_fits_into_a_result() -> None:
    graphql, _, _ = make()

    async def send(*_: Any) -> Any:
        return 200, [], json.dumps({"data": ["\U0001f600" * 50] * 5000}).encode(), "n"

    graphql.send = send
    out = await graphql.run("f", "{a}", {})
    assert "cut" in out["text"] and 100_000 < len(json.dumps(out, ensure_ascii=False).encode()) < 500_000


@pytest.mark.asyncio
async def test_a_check_cut_short_keeps_what_it_found() -> None:
    graphql, _, _ = make()
    inner, sent = graphql.send, []

    async def send(*args: Any) -> Any:
        sent.append(1)
        if len(sent) == 4:
            raise module.Throttled("the server answered 429 (too busy) 3 times; not tested")
        return await inner(*args)

    graphql.send = send
    issues, notes = await graphql._look(graphql._template("f"))
    assert [i.title for i in issues][:1] == ["GraphQL introspection is enabled"] and "stopped early" in notes[-1]

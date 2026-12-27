"""GraphQL: read the schema, write operations from it, and check the endpoint.

Works from a captured request to the endpoint, whose headers carry the login.
Schemas are kept in the project. Everything is sent through the engine, at
the shared rate, and appears in HTTP history.

The check looks for introspection, field suggestions, limits that batching
gets around, and mutations that another site could trigger. It never changes
data: the only mutation it sends is ``mutation{__typename}``, which has no
effect.
"""

from __future__ import annotations

import base64
import hashlib
import json
import time
import zlib
from typing import Any, Mapping
from urllib.parse import urlencode, urlsplit, urlunsplit

from lanius_sdk import ActiveScanContext, PluginApiError, PluginContext, ScanIssue

from .common_pace import Pacer, Throttled, shared_pacer
from .common_replay import replay_send, stored_request
from .graphql_schema import (
    INTROSPECTION,
    INTROSPECTION_SPLIT,
    SchemaError,
    changes_data,
    is_graphql,
    operation,
    read,
    roots,
)
from .spec import ModuleSpec

ENDPOINTS_KEY = "graphql.endpoints"
CHECK = "graphql-check"
MAX_ENDPOINTS = 50
MAX_STORED = 900_000
MAX_SHOWN = 100_000
MAX_LISTED = 400  # operations in one answer; a result may hold 1 MiB
ALIASES = 100
NOOP_MUTATION = "mutation{__typename}"


class GraphqlError(PluginApiError):
    pass


def _key(endpoint: str) -> str:
    return "graphql.schema." + hashlib.sha256(endpoint.encode()).hexdigest()[:24]


def _pack(schema: Mapping[str, Any]) -> str:
    return base64.b64encode(zlib.compress(json.dumps(schema, separators=(",", ":")).encode(), 9)).decode()


def _unpack(text: str) -> dict[str, Any]:
    return dict(json.loads(zlib.decompress(base64.b64decode(text))))


def _json(body: bytes) -> Any:
    try:
        return json.loads(body)
    except (ValueError, RecursionError):
        return None


class Graphql:
    def __init__(self, context: PluginContext, pacer: Pacer, send: Any = None) -> None:
        self.context = context
        self.pacer = pacer
        self.send = send or (lambda *args: replay_send(*args, source="replay"))
        self.job: dict[str, Any] | None = None  # what the tab last asked for
        self.listed: tuple[str, list[dict[str, Any]]] = ("", [])  # a stored schema and its operations
        self.looked: dict[str, list[ScanIssue]] = {}  # found from the tab, for the scan job to record

    # -- requests ------------------------------------------------------------------------

    def _template(self, flow_id: Any) -> dict[str, Any]:
        if not isinstance(flow_id, str) or not flow_id:
            raise GraphqlError("select a captured GraphQL request first")
        item = stored_request(self.context.flows.get(flow_id, in_scope_only=False), flow_id)
        parts = urlsplit(item["url"])
        item["graphql"] = is_graphql(item["method"], parts.path, parts.query, item["body"])
        item["endpoint"] = urlunsplit(parts._replace(query=""))
        return item

    async def _post(self, item: Mapping[str, Any], payload: Any, *, content_type: str = "application/json", raw: bytes | None = None) -> tuple[Any, Any]:
        """(status, parsed answer)"""
        dropped = ("content-type", "content-length", "content-encoding")
        headers = [h for h in item["headers"] if h[0].lower() not in dropped] + [["Content-Type", content_type]]
        body = raw if raw is not None else json.dumps(payload).encode()
        status, _, answer, _ = await self.pacer.send(lambda: self.send("POST", item["endpoint"], headers, body, item["http_version"]))
        return status, _json(answer)

    async def _get(self, item: Mapping[str, Any], query: str) -> tuple[Any, Any]:
        headers = [h for h in item["headers"] if h[0].lower() not in ("content-type", "content-length", "content-encoding")]
        url = f"{item['endpoint']}?{urlencode({'query': query})}"
        status, _, answer, _ = await self.pacer.send(lambda: self.send("GET", url, headers, b"", item["http_version"]))
        return status, _json(answer)

    # -- schemas ----------------------------------------------------------------------------

    def _store(self, endpoint: str, flow_id: str, schema: Mapping[str, Any]) -> None:
        packed = _pack(schema)
        if len(packed) > MAX_STORED:
            raise GraphqlError("the schema is too large to keep")
        known = [e for e in self.context.storage.get(ENDPOINTS_KEY, []) if e["endpoint"] != endpoint]
        known = [{"endpoint": endpoint, "flow_id": flow_id, "at": time.time(), "types": len(schema["types"])}, *known]
        self.context.storage.batch({_key(endpoint): packed, ENDPOINTS_KEY: known[:MAX_ENDPOINTS]},
                                   delete=[_key(e["endpoint"]) for e in known[MAX_ENDPOINTS:]])

    def schema(self, endpoint: Any) -> dict[str, Any]:
        packed = self.context.storage.get(_key(str(endpoint)), None)
        if packed is None:
            raise GraphqlError("no schema loaded for that endpoint")
        return _unpack(packed)

    async def introspect(self, flow_id: Any) -> dict[str, Any]:
        """Load the schema: the usual query, then two ways around common filters."""
        item = self._template(flow_id)
        problem = "the endpoint did not answer with JSON"
        for how, ask in (
            ("", lambda: self._post(item, {"query": INTROSPECTION})),
            ("with a line break after __schema", lambda: self._post(item, {"query": INTROSPECTION_SPLIT})),
            ("as a GET request", lambda: self._get(item, INTROSPECTION_SPLIT)),
        ):
            status, answer = await ask()
            try:
                schema = read(answer)
            except SchemaError as exc:
                errors = answer.get("errors") if isinstance(answer, dict) else None
                if errors and problem.startswith("the endpoint"):
                    first = errors[0] if isinstance(errors, list) else errors
                    problem = str(first.get("message") if isinstance(first, dict) else first)[:300]
                elif isinstance(answer, dict) and answer.get("data"):
                    problem = str(exc)
                elif problem.startswith("the endpoint"):
                    said = f", it said {json.dumps(answer, ensure_ascii=False)[:200]}" if answer else ""
                    problem = f"the endpoint did not answer with a schema (status {status}{said})"
                continue
            self._store(item["endpoint"], item["flow_id"], schema)
            return {"endpoint": item["endpoint"], "types": len(schema["types"]), "how": how}
        raise GraphqlError(f"introspection failed: {problem}")

    def load_text(self, event: Mapping[str, Any]) -> dict[str, Any]:
        item = self._template(event.get("flow_id"))
        data = _json(str(event.get("text") or "").encode())
        if data is None:
            raise GraphqlError("paste the JSON of an introspection result")
        self._store(item["endpoint"], item["flow_id"], read(data))
        return self.view({"endpoint": item["endpoint"]})

    # -- the tab --------------------------------------------------------------------------------

    def open(self, event: Mapping[str, Any]) -> dict[str, Any]:
        self._template(event.get("flow_id"))
        return {"ui": {"view": "main", "mode": "tab", "context": {
            "module": "graphql", "flow_id": event["flow_id"], "opened": time.time(),
        }}}

    def describe(self, event: Mapping[str, Any]) -> dict[str, Any]:
        item = self._template(event.get("flow_id"))
        return {"flow_id": item["flow_id"], "endpoint": item["endpoint"], "graphql": item["graphql"]}

    def view(self, event: Mapping[str, Any]) -> dict[str, Any]:
        known = self.context.storage.get(ENDPOINTS_KEY, [])
        endpoint = event.get("endpoint")
        found = self._roots(endpoint) if any(e["endpoint"] == endpoint for e in known) else []
        wanted = str(event.get("search") or "").strip().lower()
        shown = [r for r in found if wanted in f"{r['kind']} {r['signature']} {' '.join(r['notable'])}".lower()] if wanted else found
        return {"endpoints": known, "endpoint": endpoint, "job": self.job,
                "roots": shown[:MAX_LISTED], "matched": len(shown), "total": len(found)}

    def _roots(self, endpoint: Any) -> list[dict[str, Any]]:
        packed = self.context.storage.get(_key(str(endpoint)), None)
        if packed is None:
            raise GraphqlError("no schema loaded for that endpoint")
        listed = self.listed
        if listed[0] != packed:  # the tab asks again and again while a request runs
            listed = self.listed = (packed, roots(_unpack(packed)))
        return listed[1]

    def write(self, event: Mapping[str, Any]) -> dict[str, Any]:
        depth = event.get("depth", 2)
        if isinstance(depth, bool) or not isinstance(depth, int):
            raise GraphqlError("depth must be a whole number")
        return operation(self.schema(event.get("endpoint")), str(event.get("kind")), str(event.get("name")), depth)

    def start(self, event: Mapping[str, Any]) -> dict[str, Any]:
        """Begin loading a schema, sending an operation or checking; the tab polls the job."""
        what = event.get("what")
        if self.job is not None and not self.job["done"]:
            raise GraphqlError("the previous request is still running")
        item = self._template(event.get("flow_id"))
        if what == "schema":
            work = self.introspect(item["flow_id"])
        elif what == "check":
            work = self._start_check(item)
        elif what == "send":
            query, variables = self._document(event)
            if changes_data(query) and event.get("confirmed") is not True:
                raise GraphqlError("this is a mutation and can change data: confirm sending it")
            work = self.run(item["flow_id"], query, variables)
        else:
            raise GraphqlError("nothing to do")
        self.job = {"what": what, "done": False, "error": None, "result": None}
        self._launch(self.job, work)
        return {"job": self.job}

    def _launch(self, job: dict[str, Any], work: Any) -> None:
        async def run() -> None:
            try:
                job["result"] = await work
            except (PluginApiError, Throttled) as exc:
                job["error"] = str(exc)
            except Exception as exc:
                job["error"] = str(exc) or type(exc).__name__
                self.context.log.warning("GraphQL %s failed", job["what"], exc_info=True)
            finally:
                job["done"] = True

        self.context.tasks.create(run())

    async def begin(self, event: Mapping[str, Any]) -> dict[str, Any]:
        return self.start(event)  # async, so that tasks start on the engine's loop

    @staticmethod
    def _document(event: Mapping[str, Any]) -> tuple[str, dict[str, Any]]:
        query = event.get("query")
        if not isinstance(query, str) or not query.strip():
            raise GraphqlError("write an operation first")
        variables = event.get("variables") or {}
        if isinstance(variables, str):
            try:
                variables = json.loads(variables)
            except (ValueError, RecursionError) as exc:
                raise GraphqlError(f"the variables are not valid JSON: {exc}") from exc
        if not isinstance(variables, dict):
            raise GraphqlError("the variables must be a JSON object")
        return query, variables

    async def run(self, flow_id: Any, query: str, variables: Mapping[str, Any]) -> dict[str, Any]:
        item = self._template(flow_id)
        started = time.monotonic()
        status, answer = await self._post(item, {"query": query, "variables": variables})
        text = json.dumps(answer, indent=2, ensure_ascii=False) if answer is not None else "(the answer is not JSON; see HTTP history)"
        return {"status": status, "ms": round((time.monotonic() - started) * 1000),
                "text": text[:MAX_SHOWN] + ("\n... cut; the whole answer is in HTTP history" if len(text) > MAX_SHOWN else "")}

    async def _start_check(self, item: Mapping[str, Any]) -> dict[str, Any]:
        if not item["graphql"]:
            raise GraphqlError("this request does not look like GraphQL")
        issues, notes = await self._look(item)
        # Only a scan job can record issues. It takes these over instead of asking again.
        self.looked[item["flow_id"]] = issues
        await self.context.scanner.start(CHECK, item["flow_id"], concurrency=1, requests_per_second=await self.pacer.rate())
        return {"found": [{"title": i.title, "severity": i.severity, "detail": i.detail} for i in issues], "notes": notes}

    # -- the check ---------------------------------------------------------------------------------

    async def _look(self, item: Mapping[str, Any]) -> tuple[list[ScanIssue], list[str]]:
        issues: list[ScanIssue] = []
        notes: list[str] = []
        try:
            await self._ask_all(item, issues, notes)
        except (Throttled, PluginApiError, OSError) as exc:  # OSError: also a timeout
            if not issues:
                raise
            notes.append(f"the check stopped early, so more may be open: {exc or 'no answer in time'}")
        return issues, notes

    async def _ask_all(self, item: Mapping[str, Any], issues: list[ScanIssue], notes: list[str]) -> None:
        """Adds to issues and notes as it goes: a refusal later does not take them along."""
        endpoint = item["endpoint"]

        def found(kind: str, title: str, severity: Any, detail: str, remediation: str, confidence: Any = "certain") -> None:
            issues.append(ScanIssue(title=title, severity=severity, confidence=confidence, detail=detail, remediation=remediation,
                                    evidence={"url": endpoint}, fingerprint=f"thornhook:graphql:{kind}:{endpoint}"))

        def data(answer: Any) -> Mapping[str, Any]:
            return answer["data"] if isinstance(answer, dict) and isinstance(answer.get("data"), dict) else {}

        _, answer = await self._post(item, {"query": "query{__typename}"})
        if not isinstance(data(answer).get("__typename"), str):
            notes.append("the endpoint did not run a plain query sent as JSON (it may accept stored queries only), so nothing was checked")
            return

        _, answer = await self._post(item, {"query": "query{__schema{queryType{name}}}"})
        if data(answer).get("__schema"):
            found("introspection", "GraphQL introspection is enabled", "low",
                  f"{endpoint} describes its whole schema to anyone who can query it, including operations the application does not use.",
                  "Turn introspection off in production, or limit it to staff.")
        _, answer = await self._post(item, {"query": "query{__typenam}"})
        if "did you mean" in json.dumps(answer).lower():
            found("suggestions", "GraphQL suggests field names", "info",
                  "Error messages complete misspelled fields, so the schema can be guessed even without introspection.",
                  "Turn off field suggestions in production.")

        _, answer = await self._post(item, {"query": "query{" + " ".join(f"a{i}:__typename" for i in range(ALIASES)) + "}"})
        if len(data(answer)) == ALIASES:
            found("aliases", "GraphQL aliases are not limited", "info",
                  f"One request ran the same field {ALIASES} times under different names. A limit that counts requests, on login or "
                  "one-time codes for example, may be passed this way. Whether it can depends on how those limits count.",
                  "Limit the number of aliases or the query cost, and count attempts per account rather than per request.")
        _, answer = await self._post(item, [{"query": "query{__typename}"}] * 2)
        if isinstance(answer, list) and len(answer) == 2 and all(data(a) for a in answer):
            found("batching", "GraphQL runs several operations in one request", "info",
                  "A list of operations is accepted. Limits that count requests may be passed this way.",
                  "Turn batching off, or limit its size and count every operation.")

        # Could another site make a visitor's browser run a mutation? Only with cookies, and
        # only where the browser needs no permission: GET, or a form's content types.
        names = {h[0].lower() for h in item["headers"]}
        if "cookie" not in names or "authorization" in names:
            notes.append("cross-site requests were not checked: the request does not log in with a cookie alone")
            return
        bare = {**item, "headers": [h for h in item["headers"] if h[0].lower() in ("host", "cookie", "user-agent", "accept")]
                + [["Origin", "https://thornhook.example"]]}
        _, answer = await self._post(item, {"query": NOOP_MUTATION})
        if not isinstance(data(answer).get("__typename"), str):
            notes.append("cross-site requests were not checked: the endpoint has no mutations, or refuses an empty one")
            return
        ways = []
        _, answer = await self._get(bare, NOOP_MUTATION)
        if data(answer).get("__typename"):
            ways.append("a GET request")
        _, answer = await self._post(bare, None, content_type="application/x-www-form-urlencoded", raw=urlencode({"query": NOOP_MUTATION}).encode())
        if data(answer).get("__typename"):
            ways.append("an HTML form")
        _, answer = await self._post(bare, None, content_type="text/plain", raw=json.dumps({"query": NOOP_MUTATION}).encode())
        if data(answer).get("__typename"):
            ways.append("JSON sent as text/plain")
        if ways:
            found("csrf", "GraphQL mutations can be sent from other sites", "medium",
                  f"{endpoint} runs mutations sent as {', '.join(ways)}, with the cookie and without any header a browser would ask "
                  "permission for. Another site can then act as the visitor, as far as the cookie's SameSite attribute lets it be sent. "
                  "Tested with an empty mutation.",
                  "Accept mutations only as application/json, and check the Origin header or a CSRF token.", "firm")

    async def check(self, scan: ActiveScanContext) -> list[ScanIssue]:
        flow_id = str(scan.request.get("flow_id") or "")
        if flow_id in self.looked:
            return self.looked.pop(flow_id)
        item = self._template(flow_id)
        if not item["graphql"]:
            return []
        try:
            return (await self._look(item))[0]
        except Throttled as exc:
            self.context.log.warning("the GraphQL check stopped: %s", exc)
            return []


def start(context: PluginContext) -> list[Any]:
    graphql = Graphql(context, shared_pacer(context))
    context.scanner.register_active(
        CHECK, "Thornhook: GraphQL", graphql.check, request_level=True,
        description="Introspection, suggestions, batching and cross-site mutations. Up to 9 requests, on GraphQL requests only.")
    actions = context.actions
    actions.register("graphql-open", "Open in Thornhook GraphQL", graphql.open, locations=("history", "flow", "request"))
    actions.register("graphql-describe", "GraphQL: request", graphql.describe, locations=("plugin",))
    actions.register("graphql-view", "GraphQL: schemas", graphql.view, locations=("plugin",))
    actions.register("graphql-import", "GraphQL: load a pasted schema", graphql.load_text, locations=("plugin",))
    actions.register("graphql-write", "GraphQL: write an operation", graphql.write, locations=("plugin",))
    actions.register("graphql-start", "GraphQL: send", graphql.begin, locations=("plugin",))

    async def graphql_introspect(flow_id: str) -> dict[str, Any]:
        """Load the schema of the GraphQL endpoint a captured request went to."""
        try:
            return await graphql.introspect(flow_id)
        except GraphqlError as exc:
            raise GraphqlError(f"{exc}. A shorter question may still be answered: try graphql_query with {{ __schema {{ types {{ name fields {{ name }} }} }} }}") from exc

    def graphql_operations(endpoint: str = "", search: str = "") -> dict[str, Any]:
        """Endpoints with a loaded schema, and the queries and mutations of one of them.
        At most 400 are listed: search narrows them by name, argument or type."""
        view = graphql.view({"endpoint": endpoint, "search": search})
        return {"endpoints": view["endpoints"], "operations": view["roots"], "matched": view["matched"], "total": view["total"]}

    def graphql_write(endpoint: str, kind: str, name: str, depth: int = 2) -> dict[str, Any]:
        """Write a query or mutation from the schema, with sample variables. Sends nothing."""
        return graphql.write({"endpoint": endpoint, "kind": kind, "name": name, "depth": depth})

    async def graphql_query(flow_id: str, query: str, variables: dict[str, Any] | None = None) -> dict[str, Any]:
        """Run a query with a captured request's login. Mutations are refused; a person sends those from the tab."""
        if changes_data(query):
            raise GraphqlError("mutations are sent from the Thornhook tab, by a person")
        return await graphql.run(flow_id, query, variables or {})

    context.mcp.register_tool("graphql_introspect", graphql_introspect, description="Load a GraphQL schema.")
    context.mcp.register_tool("graphql_operations", graphql_operations, description="List GraphQL operations.", read_only=True)
    context.mcp.register_tool("graphql_write", graphql_write, description="Write a GraphQL operation from the schema.", read_only=True)
    context.mcp.register_tool("graphql_query", graphql_query, description="Run a GraphQL query (no mutations).")
    return []


SPEC = ModuleSpec(
    id="graphql",
    title="GraphQL",
    summary="Load schemas, write and send operations from them, and check for introspection, batching and cross-site mutations.",
    start=start,
)

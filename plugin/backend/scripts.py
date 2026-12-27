"""Scripts: review the JavaScript a site sends (the code-review module).

A passive check reads every in-scope script and page as it is captured and
keeps a summary per host and port in the project: endpoints, secrets, DOM sinks and
sources and the ways between them, postMessage listeners, libraries with known problems, and source
maps. Findings that matter on their own become Issues. The Thornhook tab and
MCP tools read the summary, and a script can be analyzed in full from HTTP
history. Lanius hands the passive check at most the first 1 MiB of a body;
longer ones are read from the history, at once or when the summary is opened.

Nothing here sends requests. A source map is analyzed when it is captured,
for example after opening its URL through the proxy.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import threading
import time
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit

from lanius_sdk import PluginApiError, PluginContext, ScanIssue

from .scripts_analysis import (
    MAX_ENDPOINTS,
    analyze_text,
    content_kind,
    scripts_in,
    source_map,
    source_map_reference,
)
from .common_replay import unpack
from .common_text import text_of
from .scripts_libraries import SEVERITIES, advisories, fixed_in, script_addresses
from .spec import ModuleSpec

MAX_SCRIPTS_PER_HOST = 300
MAX_SECRETS_PER_HOST = 200
MAX_LISTENERS_PER_HOST = 100
MAX_MAPS_PER_HOST = 100
MAX_FLOWS_PER_HOST = 60
MAX_FLOW_ISSUES = 10  # of one script
MAX_VERSIONS_PER_HOST = 20  # of one library
MAX_ADVISORIES_TOLD = 40  # to an agent; some libraries have more than a hundred
MAX_ADVISORIES_LISTED = 25  # in the text of an issue
STORAGE_PREFIX = "scripts."  # + a hash: storage keys allow [A-Za-z0-9._-] only, up to 128
HOSTS_KEY = "scripts-hosts"
PASSIVE_LIMIT = 1024 * 1024  # what Lanius hands to a passive check
MAX_PENDING = 50
MAX_ADDRESS = 300  # an address is kept in many places of a summary
HISTORY_WAIT = 2.0  # s; an exchange is written to the history a moment after it is scanned
MAX_PAGES = 50  # of 100 requests, for what was called already


class ScriptsError(PluginApiError):
    pass


def _url(snapshot: Mapping[str, Any]) -> str:
    if snapshot.get("url"):
        return str(snapshot["url"])
    scheme = snapshot.get("scheme") or "http"
    port = snapshot.get("port")
    default = 443 if scheme == "https" else 80
    authority = str(snapshot.get("host") or "") + ("" if port in (None, default) else f":{port}")
    return f"{scheme}://{authority}{snapshot.get('path') or '/'}"


def _site(host: Any, port: Any) -> str:
    """The name of a summary: the host, and the port when it is not the usual one."""
    name = str(host or "").lower()
    if port in (None, 80, 443):
        return name
    return f"[{name}]:{port}" if ":" in name else f"{name}:{port}"


def _may_be_cut(snapshot: Mapping[str, Any]) -> bool:
    """Whether the body may be only the start of the real one, or a compressed one that was cut."""
    length = next((str(v) for k, v in snapshot.get("response_headers") or [] if str(k).lower() == "content-length"), "")
    body = str(snapshot.get("response_body") or "")
    return (length.isdigit() and int(length) >= PASSIVE_LIMIT) or len(body) * 4 >= PASSIVE_LIMIT and len(body.encode("utf-8", "replace")) >= PASSIVE_LIMIT - 4


def _short(url: str) -> str:
    """An address for the summary: a very long one cut, and still told apart from others."""
    return url if len(url) <= MAX_ADDRESS else f"{url[:MAX_ADDRESS - 20]}...{_digest(url)[:12]}"


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()[:24]


def _key(host: str) -> str:
    return STORAGE_PREFIX + _digest(host)


def _empty_summary() -> dict[str, Any]:
    return {
        "scripts": {}, "endpoints": [], "secrets": [], "sinks": {}, "sources": {},
        "listeners": [], "flows": [], "libraries": {}, "maps": [], "pending": {},
    }


def _decode_body(flow: Mapping[str, Any]) -> str:
    """The full response body of a stored flow, decompressed, as text."""
    raw = base64.b64decode(flow.get("response_body_base64") or "")
    encoding = next(
        (str(v).strip().lower() for k, v in flow.get("response_headers") or [] if str(k).lower() == "content-encoding"),
        "",
    )
    if encoding and encoding != "identity":
        try:
            raw = unpack(raw, encoding)
        except ValueError as exc:
            raise ScriptsError(f"cannot decode a {encoding} body: {exc}") from exc
    return text_of(raw, flow.get("response_headers") or [])


def _versions(joined: str | None) -> list[str]:
    """The versions of one library in a summary: "1.12.4, 3.5.0"."""
    return joined.split(", ") if joined else []


def _library_issue(url: str, library: Mapping[str, str], problems: list[dict[str, Any]]) -> ScanIssue:
    """One issue for a library, however many advisories it has."""
    name, version, address = library["name"], library["version"], library.get("address")
    listed = [f"- {p['id']} ({p['severity']}{'' if p.get('unfixed') or p['id'] == 'EOL' else ', fixed in ' + p['below']}): {p['summary']}{' ' + p['link'] if p.get('link') else ''}"
              for p in problems[:MAX_ADVISORIES_LISTED]]
    if len(problems) > len(listed):
        listed.append(f"and {len(problems) - len(listed)} more, listed under Scripts in the Thornhook tab.")
    where = f"the version string in {url}" if not address else f"the address {address}" + ("" if address == url else f", which {url} loads")
    fixed = fixed_in(problems)
    return ScanIssue(
        title=f"{name} {version}: {problems[0]['id']}" if len(problems) == 1 else f"{name} {version} has {len(problems)} known problems",
        severity=problems[0]["severity"],
        confidence="tentative",
        detail=f"Detected from {where}. Whether a problem is exploitable depends on how the page uses the library.\n\n" + "\n".join(listed),
        remediation=f"Update {name} to {fixed} or later." if fixed else
                    f"Replace {name} or move to a release line that is still maintained: not all of this is fixed in any version.",
        evidence={"url": url, **({"script": address} if address and address != url else {}), "library": name, "version": version},
        fingerprint=f"thornhook:library:{name}:{version}",
    )


def _flow_issue(url: str, flow: Mapping[str, Any]) -> ScanIssue:
    """What an attacker controls reaches code that makes markup, script or an address of it."""
    source, sink = flow["source"], flow["sink"]
    address = flow["kind"] == "address"
    line = f" (line {flow['to']['line']})" if "line" in flow["to"] else ""
    path = [flow["from"], *flow["steps"], flow["to"]]
    return ScanIssue(
        title=f"{'DOM-based open redirect or XSS' if address else 'DOM-based XSS'}: {source} reaches {sink}",
        severity=flow["severity"],
        confidence=flow["confidence"],
        detail=f"In {url}, {source} reaches {sink}{line}. Found by reading the script, not by running it.\n\n"
               + "".join(f"- {note}\n" for note in flow["notes"]) + "\nThe way it takes:\n"
               + "\n".join(f"{i}. {'line ' + str(p['line']) + ': ' if 'line' in p else ''}{p['snippet']}" for i, p in enumerate(path, 1)),
        remediation="Compare the address with a list of allowed ones, or accept only paths of this site." if address else
                    "Write it as text (textContent), or clean it with a maintained sanitizer such as DOMPurify first.",
        evidence={"url": url, "source": source, "sink": sink, "snippet": flow["to"]["snippet"]},
        fingerprint=f"thornhook:domflow:{_digest('|'.join((url.partition('?')[0], source, sink, flow['to']['snippet'])))}",
    )


class Scripts:
    def __init__(self, context: PluginContext) -> None:
        self.context = context
        self.lock = threading.Lock()
        self._database: Mapping[str, Any] | None = None

    @property
    def database(self) -> Mapping[str, Any]:
        if self._database is None:
            try:
                self._database = json.loads(self.context.resources.read_text("js_libraries.json"))
            except (PluginApiError, OSError, ValueError):
                self.context.log.warning("library list unavailable", exc_info=True)
                self._database = {}
        return self._database

    # -- passive check ----------------------------------------------------------

    def passive(self, snapshot: Mapping[str, Any]) -> list[ScanIssue]:
        kind = content_kind(snapshot)
        if kind is None:
            return []
        flow_id = str(snapshot.get("flow_id") or "")
        if flow_id and _may_be_cut(snapshot):
            try:
                snapshot = self._written(flow_id)
            except PluginApiError:  # not in the history yet, or too large: tried again when the summary is opened
                self._merge(_site(snapshot.get("host"), snapshot.get("port")), _url(snapshot), pending=flow_id)
        return self._review(kind, snapshot)

    def _whole(self, flow_id: str) -> dict[str, Any]:
        flow = self.context.flows.get(flow_id, in_scope_only=False)
        if not flow.get("status_code"):  # stored when the request left; the answer follows
            raise PluginApiError("the answer was not found in the history yet")
        return {**flow, "response_body": _decode_body(flow)}

    def _written(self, flow_id: str) -> dict[str, Any]:
        """_whole, once the history has it. Runs in a thread of its own; found later, its issues could not be reported."""
        end = time.monotonic() + HISTORY_WAIT
        while True:
            try:
                return self._whole(flow_id)
            except PluginApiError as exc:
                if "not found" not in str(exc) or time.monotonic() > end:
                    raise
            time.sleep(0.05)

    def _finish(self, site: str) -> None:
        """Read what the passive check saw only the start of."""
        for url, flow_id in dict(self.context.storage.get(_key(site), {}).get("pending") or {}).items():
            try:
                snapshot = self._whole(flow_id)
            except PluginApiError:
                continue  # stays listed as not read in full
            self._review(content_kind(snapshot) or "script", snapshot)
            self._merge(site, url, pending="")

    def _review(self, kind: str, snapshot: Mapping[str, Any]) -> list[ScanIssue]:
        url = _url(snapshot)
        host = _site(snapshot.get("host"), snapshot.get("port"))
        body = str(snapshot.get("response_body") or "")
        if kind == "source_map":
            summary = source_map(body)
            if summary is None:
                return []
            self._merge(host, url, maps=[{"url": url, **{k: v for k, v in summary.items() if k != "secrets"},
                                          "endpoints": len(summary["endpoints"])}],
                        endpoints=summary["endpoints"], secrets=summary["secrets"])
            return self._map_issues(url, summary)
        texts = scripts_in(snapshot)
        addresses = script_addresses(body, url) if kind == "html" else [url]
        if not texts and not addresses:
            return []
        result = analyze_text(texts if kind == "html" else texts[0] if texts else "", self.database, addresses)
        if not texts and not result["libraries"]:
            return []
        reference = source_map_reference("\n".join(texts), snapshot.get("response_headers") or [])
        self._merge(host, url, result=result, reference=reference)
        return self._issues(url, result)

    # -- per-host summary in project storage ---------------------------------------

    def _merge(
        self, host: str, url: str, *, result: Mapping[str, Any] | None = None, reference: str | None = None,
        maps: list[dict[str, Any]] | None = None, endpoints: Iterable[str] = (),
        secrets: Iterable[Mapping[str, Any]] = (), pending: str | None = None,
    ) -> None:
        """pending: the flow whose body still has to be read in full; empty once it was."""
        url = _short(url)
        maps = [{**item, "url": _short(item["url"])} for item in maps or []]
        with self.lock:
            key = _key(host)
            summary = self.context.storage.get(key, _empty_summary())
            waiting = summary.setdefault("pending", {})
            changed = False
            if pending == "":
                changed = waiting.pop(url, None) is not None
            elif pending and waiting.get(url) != pending and (url in waiting or len(waiting) < MAX_PENDING):
                waiting[url] = pending
                changed = True
            if result is not None:
                entry = {
                    "bytes": result["bytes"], "secrets": len(result["secrets"]), "endpoints": len(result["endpoints"]),
                    "sinks": sum(s["count"] for s in result["dom"]["sinks"].values()),
                    "libraries": result["libraries"], "source_map": reference,
                }
                if summary["scripts"].get(url) != entry and (url in summary["scripts"] or len(summary["scripts"]) < MAX_SCRIPTS_PER_HOST):
                    summary["scripts"][url] = entry
                    changed = True
                endpoints = list(endpoints) + result["endpoints"]
                secrets = list(secrets) + result["secrets"]
                for name, sink in result["dom"]["sinks"].items():
                    summary["sinks"].setdefault(name, {"count": 0, "scripts": []})
                    if url not in summary["sinks"][name]["scripts"]:
                        summary["sinks"][name]["count"] += sink["count"]
                        summary["sinks"][name]["scripts"] = (summary["sinks"][name]["scripts"] + [url])[:20]
                        summary["sinks"][name]["example"] = sink["examples"][0]
                        changed = True
                for name, count in result["dom"]["sources"].items():
                    if summary["sources"].get(name, 0) < count:
                        summary["sources"][name] = count
                        changed = True
                for listener in result["dom"]["message_listeners"]:
                    item = {**listener, "url": url}
                    if item not in summary["listeners"] and len(summary["listeners"]) < MAX_LISTENERS_PER_HOST:
                        summary["listeners"].append(item)
                        changed = True
                flows = summary.setdefault("flows", [])
                for flow in result["dom"]["flows"]:
                    item = {**{k: v for k, v in flow.items() if k != "steps"}, "url": url}
                    if item not in flows and len(flows) < MAX_FLOWS_PER_HOST:
                        flows.append(item)
                        changed = True
                for library in result["libraries"]:
                    versions = _versions(summary["libraries"].get(library["name"]))
                    if library["version"] not in versions and len(versions) < MAX_VERSIONS_PER_HOST:
                        summary["libraries"][library["name"]] = ", ".join([*versions, library["version"]])
                        changed = True
            known = set(summary["endpoints"])
            for endpoint in endpoints:
                if endpoint not in known and len(summary["endpoints"]) < MAX_ENDPOINTS:
                    summary["endpoints"].append(endpoint)
                    known.add(endpoint)
                    changed = True
            seen = {s["fingerprint"] for s in summary["secrets"]}
            for secret in secrets:
                fingerprint = secret["fingerprint"]
                if fingerprint not in seen and len(summary["secrets"]) < MAX_SECRETS_PER_HOST:
                    summary["secrets"].append({**secret, "fingerprint": fingerprint, "url": url})
                    seen.add(fingerprint)
                    changed = True
            for item in maps or []:
                if all(m["url"] != item["url"] for m in summary["maps"]) and len(summary["maps"]) < MAX_MAPS_PER_HOST:
                    summary["maps"].append(item)
                    changed = True
            if changed:
                hosts = self.context.storage.get(HOSTS_KEY, [])
                try:
                    if host not in hosts:
                        self.context.storage.batch({key: summary, HOSTS_KEY: sorted([*hosts, host])})
                    else:
                        self.context.storage.set(key, summary)
                except PluginApiError as exc:  # too large: the issues of this script are still reported
                    self.context.log.warning("the script summary of %s was not updated: %s", host, exc)

    # -- issues ---------------------------------------------------------------------

    def _issues(self, url: str, result: Mapping[str, Any]) -> list[ScanIssue]:
        issues = [
            ScanIssue(
                title=f"{secret['kind']} in client-side code",
                severity=secret["severity"],
                confidence=secret["confidence"],
                detail=f"{secret['kind']} {secret['value']} appears in {url}. {secret['note']}".strip(),
                remediation="Remove the credential from code sent to browsers and revoke it.",
                evidence={"url": url, "snippet": secret["snippet"]},
                fingerprint=f"thornhook:secret:{secret['fingerprint']}",
            )
            for secret in result["secrets"]
            if secret["severity"] != "info"
        ]
        for library in result["libraries"]:
            name, version = library["name"], library["version"]
            problems = [a for a in result["advisories"] if (a["library"], a["version"]) == (name, version)]
            if problems:
                issues.append(_library_issue(url, library, problems))
        issues += [_flow_issue(url, flow) for flow in result["dom"].get("flows", [])[:MAX_FLOW_ISSUES]]
        unchecked = [item for item in result["dom"]["message_listeners"] if not item["checks_origin"]]
        if unchecked:
            issues.append(ScanIssue(
                title="postMessage handler without an origin check",
                severity="low",
                confidence="tentative",
                detail=f"{len(unchecked)} message listener(s) in {url} do not mention event.origin near the handler. "
                       "Any window that can reference this page can send it messages.",
                remediation="Compare event.origin with an allowlist before using event.data.",
                evidence={"url": url, "snippet": unchecked[0]["snippet"]},
                fingerprint=f"thornhook:postmessage:{url}",
            ))
        return issues

    def _map_issues(self, url: str, summary: Mapping[str, Any]) -> list[ScanIssue]:
        issues = []
        if summary["has_contents"]:
            issues.append(ScanIssue(
                title="Source map exposes original source code",
                severity="low",
                confidence="certain",
                detail=f"{url} includes the original source of {summary['sources']} file(s) "
                       f"({summary['content_bytes']:,} characters), including comments and names the build removed.",
                remediation="Do not deploy source maps with sourcesContent to production, or restrict access to them.",
                evidence={"url": url, "sources": summary["sample_sources"][:10]},
                fingerprint=f"thornhook:sourcemap:{url}",
            ))
        issues += self._issues(url, {"secrets": summary["secrets"], "libraries": [], "advisories": [], "dom": {"message_listeners": []}})
        return issues

    # -- actions ------------------------------------------------------------------------

    def hosts(self, _event: Mapping[str, Any]) -> dict[str, Any]:
        out = []
        for host in self.context.storage.get(HOSTS_KEY, []):
            summary = self.context.storage.get(_key(host), _empty_summary())
            out.append({
                "host": host, "scripts": len(summary["scripts"]), "endpoints": len(summary["endpoints"]),
                "secrets": len(summary["secrets"]), "advisories": len(self._advisories(summary)),
                "maps": len(summary["maps"]), "flows": len(summary.get("flows", [])),
                "unchecked_listeners": sum(1 for item in summary["listeners"] if not item["checks_origin"]),
            })
        return {"hosts": out}

    def host(self, event: Mapping[str, Any]) -> dict[str, Any]:
        site = self._known(event.get("host"))
        self._finish(site)
        summary = self.context.storage.get(_key(site), _empty_summary())
        pending = summary.pop("pending", None)
        summary.setdefault("flows", [])
        summary["advisories"] = self._advisories(summary)
        return {"host": site, **summary, **({"not_read_in_full": pending} if pending else {})}

    def _advisories(self, summary: Mapping[str, Any]) -> list[dict[str, Any]]:
        """Looked up when asked for, so that a newer list also counts for what was seen before."""
        return advisories([{"name": name, "version": version} for name, versions in summary["libraries"].items()
                           for version in _versions(versions)], self.database)

    def _known(self, text: Any) -> str:
        """The summary meant by a host, a host and port, or an address."""
        known = self.context.storage.get(HOSTS_KEY, [])
        asked = str(text or "").strip().lower().rpartition("://")[2]
        asked = re.split(r"[/?#]", asked)[0].rpartition("@")[2]
        name = re.sub(r":\d*$", "", asked)
        if asked in known:
            return asked
        if asked in (f"{name}:80", f"{name}:443") and name in known:
            return name
        same = [k for k in known if re.sub(r":\d+$", "", k) == name]
        if asked == name and len(same) == 1:
            return same[0]
        listed = ", ".join((same or known)[:20])
        raise ScriptsError("no scripts captured for that host" + (f"; there are some for {listed}" if listed else ""))

    def unseen(self, host: str) -> dict[str, Any]:
        """A host's summary for an agent: first what its scripts name and nobody has called."""
        summary = self.host({"host": host})
        called: set[str] = set()
        cursor, anchor, complete = None, None, False
        for _ in range(MAX_PAGES):
            page = self.context.flows.page(limit=100, cursor=cursor, anchor=anchor, in_scope_only=False, body_limit=1)
            anchor, cursor = page.get("anchor", anchor), page.get("next_cursor")
            called |= {f"{str(i.get('method')).upper()} {_shape(str(i.get('path') or '/'))}" for i in page.get("items", []) if _site(i.get("host"), i.get("port")) == summary["host"]}
            if not page.get("has_more") or not cursor:
                complete = True
                break
        paths = {c.partition(" ")[2] for c in called}

        def known(endpoint: str) -> bool:
            method, _, path = endpoint.rpartition(" ")
            if path.startswith(("http:", "https:", "//")):
                parts = urlsplit(path)
                try:
                    port = parts.port
                except ValueError:
                    return False
                if _site(parts.hostname, port) != summary["host"]:
                    return False
                path = parts.path or "/"
            shape = _shape(path.partition("?")[0].partition("#")[0])
            if method:
                return f"{method} {shape}" in called
            return shape in paths or (shape.endswith("/") and any(p.startswith(shape) for p in paths))

        useful = {url: s for url, s in summary["scripts"].items() if s["secrets"] or s["sinks"] or s["source_map"] or s["endpoints"] > 1}
        problems = sorted(summary["advisories"], key=lambda a: SEVERITIES.index(a["severity"]))
        summary["advisories"] = problems[:MAX_ADVISORIES_TOLD]
        if len(problems) > MAX_ADVISORIES_TOLD:
            summary["advisories_left_out"] = len(problems) - MAX_ADVISORIES_TOLD
        return {"host": summary["host"], "never_requested": [e for e in summary["endpoints"] if not known(e)],
                **({} if complete else {"note": f"never_requested was compared with the newest {MAX_PAGES * 100} requests only"}),
                **{k: v for k, v in summary.items() if k not in ("host", "scripts")}, "scripts": useful}

    def analyze_flow(self, event: Mapping[str, Any]) -> dict[str, Any]:
        flow_id = event.get("flow_id")
        if not isinstance(flow_id, str) or not flow_id:
            raise ScriptsError("select a captured response first")
        try:
            flow = self.context.flows.get(flow_id, in_scope_only=False)
        except PluginApiError as exc:
            raise ScriptsError(str(exc)) from exc
        body = _decode_body(flow)
        snapshot = {**flow, "response_body": body}
        url = _url(flow)
        kind = content_kind(snapshot)
        if kind == "source_map":
            summary = source_map(body)
            if summary is None:
                raise ScriptsError("this response is not a source map")
            return {"url": url, "kind": kind, "source_map": summary}
        texts = scripts_in(snapshot) if kind else [body]
        result = analyze_text(texts if kind == "html" else texts[0] if texts else "", self.database, script_addresses(body, url) if kind == "html" else [url])
        result["source_map"] = source_map_reference("\n".join(texts), flow.get("response_headers") or [])
        return {"url": url, "kind": kind or "text", "inline_scripts": len(texts) if kind == "html" else None, **result}

    def open(self, event: Mapping[str, Any]) -> dict[str, Any]:
        flow_id = event.get("flow_id")
        if not isinstance(flow_id, str) or not flow_id:
            raise ScriptsError("select a captured response first")
        return {"ui": {"view": "main", "mode": "tab", "context": {
            "module": "scripts", "flow_id": flow_id, "opened": time.time(),
        }}}

    def forget(self, _event: Mapping[str, Any]) -> dict[str, Any]:
        with self.lock:
            hosts = self.context.storage.get(HOSTS_KEY, [])
            self.context.storage.batch({HOSTS_KEY: []}, delete=[_key(host) for host in hosts])
        return {"cleared": len(hosts)}


_VARIABLE = re.compile(r"^(?:[:$].+|\{.*\}|.*\$\{.*\}.*|\d+|[0-9a-fA-F]{8}-[0-9a-fA-F-]{27}|[0-9a-fA-F]{16,})$")


def _shape(path: str) -> str:
    """The path with changing parts alike, however a script or a request writes them."""
    return "/".join("{}" if _VARIABLE.match(part) else part for part in path.split("/"))


def start(context: PluginContext) -> list[Any]:
    scripts = Scripts(context)
    context.scanner.register_passive(
        "scripts-review",
        "Thornhook script review",
        scripts.passive,
        description="Secrets, DOM-based XSS, vulnerable libraries, exposed source maps and unchecked postMessage handlers in captured scripts.",
    )
    actions = context.actions
    actions.register("scripts-open", "Review script in Thornhook", scripts.open, locations=("history", "flow", "response"))
    actions.register("scripts-hosts", "Scripts: hosts", scripts.hosts, locations=("plugin",))
    actions.register("scripts-host", "Scripts: host summary", scripts.host, locations=("plugin",))
    actions.register("scripts-analyze-flow", "Scripts: analyze a response", scripts.analyze_flow, locations=("plugin",))
    actions.register("scripts-forget", "Scripts: clear the summary", scripts.forget, locations=("plugin",))

    def scripts_hosts() -> dict[str, Any]:
        """List hosts whose scripts were reviewed, with counts of what was found."""
        return scripts.hosts({})

    def scripts_host(host: str) -> dict[str, Any]:
        """host: a name from scripts_hosts, with its port or not. Endpoints, secrets (masked), DOM sinks, flows from what an attacker controls to a sink, postMessage listeners, libraries and source maps found in one host's scripts."""
        return scripts.unseen(host)

    def scripts_analyze(flow_id: str) -> dict[str, Any]:
        """Analyze one captured script, page or source map in full."""
        return scripts.analyze_flow({"flow_id": flow_id})

    context.mcp.register_tool("scripts_hosts", scripts_hosts, description="Hosts whose captured scripts were reviewed.", read_only=True)
    context.mcp.register_tool("scripts_host", scripts_host, description=(
        "What one host's scripts reveal; host may carry a port or be an address. never_requested lists endpoints that the scripts name and the captured traffic never used: "
        "often admin, old or half-finished functions, and the first place to look. Also secrets, libraries, source maps, DOM sinks, and flows: likely DOM-based XSS, where the address or a message reaches a sink."), read_only=True)
    context.mcp.register_tool("scripts_analyze", scripts_analyze, description="Analyze one captured script in full.", read_only=True)
    return []


SPEC = ModuleSpec(
    id="scripts",
    title="Script review",
    summary="Endpoints, secrets, DOM-based XSS, vulnerable libraries and source maps in captured JavaScript.",
    start=start,
)

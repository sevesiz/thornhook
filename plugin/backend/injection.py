"""SQL injection, cross-site scripting and template injection, for one input at a time.

The official Dynamic Audit plugin looks for the plain cases: a database
error in the answer, a tag that comes back, {{7*7}}. These look further. SQL
is also found when errors are hidden, by comparing true with false conditions;
scripting is judged by where the value lands and whether it would run there.
"""

from __future__ import annotations

import asyncio
import secrets
from typing import Any, Callable, Mapping

from lanius_sdk import ActiveScanContext, ScanIssue

from .checks_logic import header
from .common_pace import Pacer
from .common_replay import GATEWAY, REFUSED
from .html_context import attempts, inline_blocked, runs
from .injection_logic import SYNTAXES, Sum, conditions, content, noise, sql_error, takes_a_value

KINDS = ("query", "form", "json", "path")
XSS_TRIES = 6
# The most each check sends for one input.
SQL_REQUESTS = 17
XSS_REQUESTS = 1 + XSS_TRIES
SSTI_REQUESTS = 2 + len(SYNTAXES)

Answer = Mapping[str, Any]


def body_of(answer: Answer) -> str:
    return str(answer.get("response_body") or "")


class Injection:
    def __init__(self, pacer: Pacer, usable: Callable[..., None]) -> None:
        self.pacer = pacer
        self.usable = usable  # raises when the answers do not support "nothing found"

    @staticmethod
    def _applies(scan: ActiveScanContext) -> bool:
        point = scan.insertion_point
        segments = len([s for s in str(scan.request.get("path") or "/").split("/") if s])
        return point.kind in KINDS and takes_a_value(point.kind, point.name, point.base_value, segments)

    def _sender(self, scan: ActiveScanContext, statuses: list[Any]) -> Callable[[str], Any]:
        async def send(payload: str) -> Answer:
            answer = await self.pacer.send(lambda: scan.send(payload))
            statuses.append(answer.get("status_code"))
            return answer
        return send

    # -- SQL ---------------------------------------------------------------------------------

    async def sql(self, scan: ActiveScanContext) -> list[ScanIssue]:
        if not self._applies(scan):
            return []
        point, statuses = scan.insertion_point, []
        value, send = point.base_value, self._sender(scan, statuses)
        control = await send(value)
        lead = None
        if control.get("status_code") is not None and control["status_code"] < GATEWAY:
            quoted = await send(f"{value}'")
            lead = await self._sql_quote(point, value, send, control, quoted)
            if lead is not None and lead.confidence != "tentative":
                return [lead]
            ignore: frozenset[str] = frozenset()
            if content(quoted, f"{value}'", value) != content(control):
                ignore = noise(control, await send(value))
            unused = content(quoted, f"{value}'", value, ignore) == content(control, ignore=ignore)
            found = await self._sql_conditions(point, value, send, control, unused, ignore)
            if found is not None or lead is not None:
                return [found or lead]
        self.usable(scan.request.get("status_code"), statuses)
        return []

    @staticmethod
    def _sql_issue(point: Any, confidence: str, severity: str, detail: str, evidence: dict[str, Any]) -> ScanIssue:
        return ScanIssue(
            title="SQL injection" if confidence != "tentative" else "Possible SQL injection",
            severity=severity, confidence=confidence, detail=detail,
            remediation="Pass the value as a parameter of a prepared statement instead of writing it into the query.",
            parameter=point.name, evidence={"kind": point.kind, **evidence},
        )

    async def _sql_quote(self, point: Any, value: str, send: Any, control: Answer, quoted: Answer) -> ScanIssue | None:
        """One quote breaks the query, two are a quote inside the text."""
        async def breaks(one: Answer) -> tuple[str | None, bool, bool]:
            family = sql_error(body_of(one), body_of(control))
            failed = (one.get("status_code") or 0) in (500, 501) and control["status_code"] < 500
            if not family and not failed:
                return None, False, False
            two = await send(f"{value}''")
            healed = two.get("status_code") == control["status_code"] and not sql_error(body_of(two), body_of(control))
            return family, failed, healed

        family, failed, healed = await breaks(quoted)
        if family:
            return self._sql_issue(
                point, "firm" if healed else "tentative", "high" if healed else "medium",
                f"A single quote added to the {point.kind} value {point.name} brought up an error message of {family}"
                + (", and a doubled quote did not." if healed else "."),
                {"payload": f"{value}'", "database": family})
        if failed and healed and (await breaks(await send(f"{value}'")))[1:] == (True, True):
            return self._sql_issue(
                point, "tentative", "medium",
                f"A single quote added to the {point.kind} value {point.name} makes the server fail, a doubled quote does "
                "not, twice in a row. That is how a value written into a query behaves, but no database error was shown.",
                {"payload": f"{value}'"})
        return None

    async def _sql_conditions(self, point: Any, value: str, send: Any, control: Answer, unused: bool,
                              ignore: frozenset[str]) -> ScanIssue | None:
        """A true condition changes nothing, a false one does: the database read the value as SQL."""
        normal = content(control, ignore=ignore)

        async def differs(true: str, false: str) -> bool:
            if content(await send(true), true, value, ignore) != normal:
                return False
            answer = await send(false)
            status = answer.get("status_code")
            # Refusals and failures are more likely a filter that disliked the text.
            if status is None or status in (*REFUSED, 406, 429) or status >= 500:
                return False
            return content(answer, false, value, ignore) != normal

        for place, ((true, false), again) in conditions(value):
            if unused and place != "a number":
                continue  # a quote made no difference, so text conditions will not
            if not await differs(true, false):
                continue
            if not await differs(*again) or content(await send(value), ignore=ignore) != normal:
                return None  # the page changes by itself
            return self._sql_issue(
                point, "firm", "high",
                f"The {point.kind} value {point.name} is read as part of a query, inside {place}. With a condition that is "
                "always true the answer stays the same, with one that is always false it changes. Two different pairs of "
                "conditions agreed. No data was read out or changed.",
                {"true": true, "false": false, "also": list(again)})
        return None

    # -- cross-site scripting --------------------------------------------------------------------

    async def xss(self, scan: ActiveScanContext) -> list[ScanIssue]:
        if not self._applies(scan):
            return []
        point, statuses = scan.insertion_point, []
        send = self._sender(scan, statuses)
        marker, run = f"th{secrets.token_hex(4)}", f"th{secrets.token_hex(4)}"
        answer = await send(marker)
        if self._renders(answer) and marker in body_of(answer):
            tries = await asyncio.to_thread(attempts, body_of(answer), marker, run)
            for place, payload in tries[:XSS_TRIES]:
                answer = await send(payload)
                if not self._renders(answer) or run not in body_of(answer):
                    continue
                how = await asyncio.to_thread(runs, body_of(answer), payload, run)
                if how:
                    return [self._xss_issue(point, place, payload, how, answer)]
        self.usable(scan.request.get("status_code"), statuses)
        return []

    @staticmethod
    def _renders(answer: Answer) -> bool:
        """Whether a browser shows this as a page."""
        status = answer.get("status_code")
        if status is None or 300 <= status < 400:
            return False
        headers = answer.get("response_headers") or []
        kind = header(headers, "content-type").split(";")[0].strip().lower()
        if header(headers, "content-disposition").strip().lower().startswith("attachment"):
            return False
        if not kind:
            return header(headers, "x-content-type-options").lower() != "nosniff" and body_of(answer).lstrip()[:1] == "<"
        return kind in ("text/html", "application/xhtml+xml", "image/svg+xml")

    @staticmethod
    def _xss_issue(point: Any, place: str, payload: str, how: str, answer: Answer) -> ScanIssue:
        blocked = inline_blocked(answer.get("response_headers") or [])
        limits = []
        if blocked:
            limits.append("The page's Content-Security-Policy does not allow inline scripts, so a way around it is needed too.")
        if point.kind == "json":
            limits.append("The value is in a JSON body, which another site cannot send in most cases.")
        if payload.startswith("javascript:"):
            limits.append("It runs when the address is followed or loaded.")
        return ScanIssue(
            title="Cross-site scripting (reflected)", severity="medium" if limits else "high", confidence="firm",
            detail=" ".join([
                f"The {point.kind} value {point.name} comes back in {place}, and {how}. The value sent only names an unknown "
                "variable, so nothing ran, and it was not opened in a browser.", *limits]),
            remediation="Encode the value for the place it is written to: HTML text, attribute, script string and address each need their own encoding.",
            parameter=point.name,
            evidence={"kind": point.kind, "payload": payload, "place": place, "csp_blocks_inline": blocked},
        )

    # -- templates ---------------------------------------------------------------------------------

    async def ssti(self, scan: ActiveScanContext) -> list[ScanIssue]:
        if not self._applies(scan):
            return []
        point, statuses = scan.insertion_point, []
        send = self._sender(scan, statuses)
        sums = [Sum(syntax) for syntax in SYNTAXES]
        # All in one request; an engine that stumbles over the others' syntax gets them one by one.
        answer = await send("".join(s.payload for s in sums))
        hit = next((i for i, s in enumerate(sums) if s.done(body_of(answer))), None)
        if hit is None and (answer.get("status_code") or 0) in (500, 501) and (scan.request.get("status_code") or 0) < 500:
            for i, syntax in enumerate(SYNTAXES):
                one = Sum(syntax)
                if one.done(body_of(await send(one.payload))):
                    hit = i
                    break
        if hit is not None:
            again = Sum(SYNTAXES[hit])
            if again.done(body_of(await send(again.payload))):
                return [ScanIssue(
                    title="Server-side template injection", severity="high", confidence="certain",
                    detail=(f"The {point.kind} value {point.name} is run as a template: {again.written} came back calculated, twice "
                            f"with different numbers. Engines that write it this way: {again.engines}. Many of them can run "
                            "commands on the server; that was not tried."),
                    remediation="Give the value to the template as data. Do not build the template text from it.",
                    parameter=point.name, evidence={"kind": point.kind, "payload": again.payload},
                )]
        self.usable(scan.request.get("status_code"), statuses)
        return []

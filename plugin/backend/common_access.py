"""Who else gets this answer? Captured requests sent again with other logins.

One call for many requests and accounts, answered with the exceptions only.
The same file in Thornhook and Thornhook AI. Sends GET and HEAD.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any, Awaitable, Callable, Mapping, Sequence

from lanius_sdk import PluginApiError

from .common_replay import CREDENTIALS, set_cookie
from .common_text import similarity

GRACE = 4.0  # s; for a request under way when the time is up
SAME = 0.95  # share of the text that has to be equal
METHODS = ("GET", "HEAD")
NOTE = ("The same answer is only a lead: colleagues may share data by design, and some pages are public. "
        "Look for data that belongs to someone else, and at what differs from similar requests that are refused.")


def login_of(flow: Mapping[str, Any]) -> list[list[str]]:
    """The credential headers of a captured exchange, with cookies its answer set."""
    headers = [[str(k), str(v)] for k, v in flow.get("request_headers") or [] if str(k).lower() in CREDENTIALS]
    # HTTP/2 may send the cookies in several headers.
    pairs = [p.strip() for h in headers if h[0].lower() == "cookie" for p in h[1].split(";") if p.strip()]
    answered = [set_cookie(str(v)) for k, v in flow.get("response_headers") or [] if str(k).lower() == "set-cookie"]
    for name, value, ended in filter(None, answered):
        at = next((i for i, p in enumerate(pairs) if p.partition("=")[0] == name), len(pairs))
        pairs = [p for p in pairs if p.partition("=")[0] != name]
        if not ended:
            pairs.insert(at, f"{name}={value}")
    return [h for h in headers if h[0].lower() != "cookie"] + ([["Cookie", "; ".join(pairs)]] if pairs else [])


def _own(item: Mapping[str, Any]) -> list[str]:
    return sorted(str(h[1]) for h in item["headers"] if str(h[0]).lower() in CREDENTIALS)


def requests_needed(items: Sequence[Mapping[str, Any]], accounts: Mapping[str, list[list[str]]]) -> int:
    """How many requests compare_access sends for these."""
    logins = [sorted(str(h[1]) for h in login) for login in accounts.values()]
    return sum(1 + sum(login != _own(item) for login in logins)
               for item in items if item["method"] in METHODS and item["status"] and item["status"] < 300 and item["response"])


async def compare_access(
    items: Sequence[Mapping[str, Any]], accounts: Mapping[str, list[list[str]]],
    send: Callable[[Mapping[str, Any], list[list[str]], str], Awaitable[tuple[Any, bytes, Any]]], seconds: float,
) -> dict[str, Any]:
    """items: common_replay.stored_request. send(item, headers, account) -> (status, body, flow id)."""
    out: dict[str, Any] = {"same_answer_for_others": [], "same_answer_without_login": [], "another_answer": [], "refused_for_all": 0,
                           "not_tested": {}, "not_finished": []}
    if "none" in accounts:
        raise PluginApiError('an account cannot be called "none": that is the test without a login')
    accepted: set[str] = set()
    refused: set[str] = set()
    end = time.monotonic() + seconds
    for item in items:
        flow_id = item["flow_id"]
        if item["method"] not in METHODS:
            out["not_tested"][flow_id] = f"{item['method']} can change data"
            continue
        if not item["status"] or item["status"] >= 300:
            out["not_tested"][flow_id] = f"it was answered {item['status']} when captured"
            continue
        if not item["response"]:
            out["not_tested"][flow_id] = "it has no body to compare"
            continue
        if time.monotonic() > end:
            out["not_finished"].append(flow_id)
            continue
        plain = [list(h) for h in item["headers"] if str(h[0]).lower() not in CREDENTIALS]
        own = _own(item)
        same, other, silent = {}, {}, []
        for name, login in {"none": [], **accounts}.items():
            if login and sorted(str(h[1]) for h in login) == own:
                accepted.add(name)
                continue
            late = time.monotonic() > end
            try:
                if late:
                    raise TimeoutError
                status, body, new_id = await asyncio.wait_for(send(item, [*plain, *login], name), end + GRACE - time.monotonic())
            except TimeoutError:
                if late or time.monotonic() >= end + GRACE:
                    out["not_finished"].append(flow_id)
                else:
                    out["not_tested"][flow_id] = f"{name}: no answer in time"
                break
            except PluginApiError as exc:
                return {**out, "stopped": str(exc), "not_finished": [i["flow_id"] for i in items[items.index(item):]], "note": NOTE}
            except Exception as exc:
                out["not_tested"][flow_id] = str(exc) or type(exc).__name__
                break
            if status is None or status >= 500:
                silent.append(f"{name}: {'no answer' if status is None else f'answered {status}'}")
            elif status >= 300:
                refused.add(name)
            else:
                accepted.add(name)
                # In a thread: many large answers would hold up everything else in the engine.
                alike = await asyncio.to_thread(similarity, item["response"], body)
                (same if alike >= SAME else other)[name] = new_id
        if silent and flow_id not in out["not_tested"]:
            out["not_tested"][flow_id] = "; ".join(silent)
        row = {"request": f"{item['method']} {item['url']}", "flow_id": flow_id}
        if "none" in same:
            out["same_answer_without_login"].append(row)
        elif same:
            out["same_answer_for_others"].append({**row, "accounts": same})
        if other and "none" not in same:
            out["another_answer"].append({**row, "accounts": other})
        if not same and not other and flow_id not in out["not_tested"] and flow_id not in out["not_finished"]:
            out["refused_for_all"] += 1
    never = [name for name in accounts if name in refused and name not in accepted]
    if never:
        out["never_accepted"] = f"{', '.join(never)}: refused every time. Either everything is well protected or that login has ended; check it with a request of its own"
    return {**out, "note": NOTE}

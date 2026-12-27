"""Captured requests by id. Agents copy long ids wrong; say which one, and what it may have been.

The same file in Thornhook and Thornhook AI. Never uses another request than
the one asked for: it only names it.
"""

from __future__ import annotations

from typing import Any, Callable, Iterable, Mapping

PAGES = 20  # of 100 requests, newest first


def unknown(flows: Any, flow_ids: Iterable[str], usable: Callable[[Mapping[str, Any]], bool] | None = None) -> dict[str, str]:
    """What to say about each id that no captured request has."""
    near: dict[str, dict[str, str]] = {str(flow_id): {} for flow_id in flow_ids}
    cursor, anchor = None, None
    for _ in range(PAGES if any(len(flow_id) >= 8 for flow_id in near) else 0):
        page = flows.page(limit=100, cursor=cursor, anchor=anchor, in_scope_only=False, body_limit=0)
        anchor, cursor = page.get("anchor", anchor), page.get("next_cursor")
        for item in page.get("items", []):
            known = str(item.get("flow_id") or "")
            for flow_id, found in near.items():
                alike = len(flow_id) >= 8 and (known[:8] == flow_id[:8].lower() or (len(flow_id) == len(known) and known[-12:] == flow_id[-12:].lower()))
                if alike and (usable is None or usable(item)):
                    found[known] = f"{item.get('method')} {item.get('path')}"[:200]
        if not page.get("has_more") or not cursor:
            break
    out = {}
    for flow_id, found in near.items():
        text = f"no captured request has the id {flow_id[:80]}"
        if len(found) == 1:
            known, request = next(iter(found.items()))
            text += f"; did you mean {known} ({request})?"
        out[flow_id] = text
    return out

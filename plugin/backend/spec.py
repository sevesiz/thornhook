"""The description every feature module gives the toolkit."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Sequence

from lanius_sdk import PluginContext


@dataclass(frozen=True)
class ModuleSpec:
    """What the toolkit needs to know about a feature module.

    ``start`` receives the plugin context and returns the mitmproxy addons the
    module needs (usually none). Registrations made through the context are
    owned by the plugin, so the host removes them on disable or reload.
    """

    id: str
    title: str
    summary: str
    start: Callable[[PluginContext], Sequence[Any]]
    enabled_by_default: bool = True


def setting_key(module_id: str) -> str:
    return f"module_{module_id}"

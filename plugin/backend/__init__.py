"""Thornhook: an unofficial testing toolkit for Lanius.

Everything here uses the public ``lanius_sdk`` and mitmproxy APIs only, never
the engine's internal ``app`` modules, which can change between releases.
"""

from __future__ import annotations

from typing import Any

from lanius_sdk import PluginContext

from .core import Toolkit

__all__ = ["activate"]


def activate(context: PluginContext) -> list[Any]:
    return Toolkit(context).start()

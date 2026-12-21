"""Test against a real Lanius engine checkout.

Set LANIUS_ENGINE to its ``engine`` directory, or keep Lanius next to this
repository (../Lanius/engine). Tests may import the engine's internal ``app``
modules to drive the real plugin host; the plugin itself never does.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
ENGINE = Path(os.environ.get("LANIUS_ENGINE", ROOT.parent / "Lanius" / "engine")).resolve()
if not (ENGINE / "lanius_sdk").is_dir():
    raise RuntimeError(f"Lanius engine not found at {ENGINE}; set LANIUS_ENGINE")
sys.path.insert(0, str(ENGINE))
sys.path.insert(0, str(ROOT / "tools"))


class FakeAddons:
    """Stands in for mitmproxy's addon manager."""

    def __init__(self) -> None:
        self.items: list[object] = []

    def add(self, obj: object) -> None:
        self.items.append(obj)

    def remove(self, obj: object) -> None:
        self.items.remove(obj)


@pytest.fixture
def host(tmp_path):
    """The real Lanius plugin host with Thornhook installed from its archive."""
    from app.addons.plugins import PluginManager
    from app.db.store import FlowStore
    from app.plugin_packages import PluginPackageManager

    import build

    manifest = build.manifest_with_integrity()
    packages = PluginPackageManager(tmp_path / "plugins")
    packages.install(build.archive(manifest))
    store = FlowStore(tmp_path / "project.sqlite")
    manager = PluginManager(tmp_path / "plugins", store=store, addons=FakeAddons(), packages=packages)
    manager.discover()
    manager.store = store
    yield manager
    plugin = manager.get(manifest["id"])
    if plugin is not None and plugin.loaded:
        manager.disable(manifest["id"])
    store.close()

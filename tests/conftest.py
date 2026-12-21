"""Test against a real Lanius engine checkout.

Set LANIUS_ENGINE to its ``engine`` directory, or keep Lanius next to this
repository or next to its parent folder (../Lanius/engine or ../../Lanius/engine). Tests may import the engine's internal ``app``
modules to drive the real plugin host; the plugin itself never does.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_CANDIDATES = [ROOT.parent / "Lanius" / "engine", ROOT.parent.parent / "Lanius" / "engine"]
ENGINE = Path(os.environ.get("LANIUS_ENGINE") or next(
    (path for path in _CANDIDATES if (path / "lanius_sdk").is_dir()), _CANDIDATES[0]
)).resolve()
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


class _Free:
    """A pacer without a limit, for tests that are not about the rate."""

    async def wait(self) -> None:
        pass

    async def rate(self) -> float:
        return 50.0

    async def send(self, make):
        return await make()

    def paused_for(self) -> float:
        return 0.0

    def burst(self, count: int) -> None:
        pass

    def refused(self, status, headers) -> bool:
        return False


FREE = _Free()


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
    manager = PluginManager(
        tmp_path / "plugins", store=store, addons=FakeAddons(), packages=packages,
        user_values_path=tmp_path / "plugin-values.json")
    manager.discover()
    manager.store = store
    yield manager
    plugin = manager.get(manifest["id"])
    if plugin is not None and plugin.loaded:
        manager.disable(manifest["id"])
    store.close()

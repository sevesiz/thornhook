"""Modules are switched by settings and started once each."""

from __future__ import annotations

from typing import Any

import pytest

from conftest import ROOT  # noqa: F401  (puts the engine on sys.path)


class FakeSettings:
    def __init__(self, overrides: dict[str, Any] | None = None) -> None:
        self.defined: dict[str, Any] = {}
        self.overrides = overrides or {}

    def define(self, *fields: Any) -> None:
        for field in fields:
            self.defined[field.key] = field.default

    def get(self, key: str) -> Any:
        return self.overrides.get(key, self.defined[key])


class FakeContext:
    api_version = "1.8"

    def __init__(self, overrides: dict[str, Any] | None = None) -> None:
        import logging

        self.settings = FakeSettings(overrides)
        self.actions = self
        self.registered: list[str] = []
        self.log = logging.getLogger("thornhook-test")

    def register(self, action_id: str, *_args: Any, **_kwargs: Any) -> None:
        self.registered.append(action_id)


@pytest.fixture
def toolkit_types():
    import importlib.util
    import sys

    spec = importlib.util.spec_from_file_location(
        "thornhook_backend",
        ROOT / "plugin" / "backend" / "__init__.py",
        submodule_search_locations=[str(ROOT / "plugin" / "backend")],
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules["thornhook_backend"] = module
    spec.loader.exec_module(module)
    from thornhook_backend.core import Toolkit
    from thornhook_backend.spec import ModuleSpec

    return Toolkit, ModuleSpec


def test_only_enabled_modules_start(toolkit_types) -> None:
    Toolkit, ModuleSpec = toolkit_types
    started: list[str] = []
    addon = object()

    def starter(name: str, addons: list[Any]):
        def start(_context: Any) -> list[Any]:
            started.append(name)
            return addons
        return start

    modules = [
        ModuleSpec("one", "One", "First.", starter("one", [addon])),
        ModuleSpec("two", "Two", "Second.", starter("two", []), enabled_by_default=False),
        ModuleSpec("three", "Three", "Third.", starter("three", [])),
    ]
    context = FakeContext({"module_three": False})
    toolkit = Toolkit(context, modules)
    assert toolkit.start() == [addon]
    assert started == ["one"]
    assert set(context.settings.defined) == {"max_requests_per_second", "request_jitter_percent", "module_one", "module_two", "module_three"}
    assert context.settings.defined["module_two"] is False
    status = toolkit.status({})
    assert [(m["id"], m["enabled"]) for m in status["modules"]] == [
        ("one", True), ("two", False), ("three", False),
    ]

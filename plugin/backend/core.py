"""Module registry: one package, features switched on and off in Settings."""

from __future__ import annotations

from typing import Any, Mapping, Sequence

from lanius_sdk import PluginContext, SettingDefinition

from .registry import MODULES
from .spec import ModuleSpec, setting_key

VERSION = "0.1.0"


class Toolkit:
    def __init__(self, context: PluginContext, modules: Sequence[ModuleSpec] | None = None) -> None:
        self.context = context
        self.modules = tuple(MODULES if modules is None else modules)
        self.started: list[str] = []

    def start(self) -> list[Any]:
        self.context.settings.define(
            *(
                SettingDefinition(
                    setting_key(module.id),
                    module.title,
                    description=f"{module.summary} Reload the plugin after changing this.",
                    kind="boolean",
                    default=module.enabled_by_default,
                    scope="user",
                )
                for module in self.modules
            )
        )
        addons: list[Any] = []
        for module in self.modules:
            if not self.context.settings.get(setting_key(module.id)):
                continue
            addons.extend(module.start(self.context))
            self.started.append(module.id)
        self.context.actions.register(
            "status",
            "Thornhook status",
            self.status,
            locations=("plugin",),
        )
        self.context.log.info("Thornhook %s started: %s", VERSION, ", ".join(self.started) or "no modules")
        return addons

    def status(self, _event: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "version": VERSION,
            "sdk": self.context.api_version,
            "modules": [
                {
                    "id": module.id,
                    "title": module.title,
                    "summary": module.summary,
                    "enabled": module.id in self.started,
                }
                for module in self.modules
            ],
        }

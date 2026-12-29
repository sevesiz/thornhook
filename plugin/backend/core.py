"""Module registry: one package, features switched on and off in Settings."""

from __future__ import annotations

from typing import Any, Mapping, Sequence

from lanius_sdk import PluginContext, SettingDefinition

from .common_pace import JITTER_KEY, JITTER_SETTING, RATE_KEY, RATE_SETTING, clamp, clamp_jitter, set_jitter, set_rate, shared_pacer
from .registry import MODULES
from .spec import ModuleSpec, setting_key

VERSION = "0.3.0"


class Toolkit:
    def __init__(self, context: PluginContext, modules: Sequence[ModuleSpec] | None = None) -> None:
        self.context = context
        self.modules = tuple(MODULES if modules is None else modules)
        self.started: list[str] = []

    def start(self) -> list[Any]:
        self.context.settings.define(
            RATE_SETTING,
            JITTER_SETTING,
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
        self.context.actions.register("pace", "Thornhook pause state", lambda _event: shared_pacer(self.context).state(), locations=("plugin",))
        self.context.actions.register("pace-resume", "End Thornhook's pause", lambda _event: shared_pacer(self.context).resume(), locations=("plugin",))
        self.context.actions.register("rate", "Thornhook request rate", self.set_rate, locations=("plugin",))
        self.context.log.info("Thornhook %s started: %s", VERSION, ", ".join(self.started) or "no modules")
        return addons

    def set_rate(self, event: Mapping[str, Any]) -> dict[str, Any]:
        saved: dict[str, Any] = {}
        if "jitter_percent" in event:
            saved["jitter_percent"] = set_jitter(self.context, event["jitter_percent"])
        if "requests_per_second" in event or not saved:
            saved["requests_per_second"] = set_rate(self.context, event.get("requests_per_second"))
        return saved

    def status(self, _event: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "version": VERSION,
            "sdk": self.context.api_version,
            "requests_per_second": clamp(self.context.settings.get(RATE_KEY)),
            "jitter_percent": clamp_jitter(self.context.settings.get(JITTER_KEY)),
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

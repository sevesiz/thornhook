"""Feature modules. Each one exposes ``SPEC`` (a ``spec.ModuleSpec``).

Modules do not import each other, so one can later be lifted into a
standalone package.
"""

from __future__ import annotations

from ..spec import ModuleSpec

MODULES: tuple[ModuleSpec, ...] = ()

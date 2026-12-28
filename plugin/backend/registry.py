"""The feature modules, in display order.

Each module is a file directly under ``backend/`` exposing ``SPEC`` (a
``spec.ModuleSpec``), with its helpers beside it under the same prefix
(``sequencer.py``, ``sequencer_analysis.py``, ...). Modules do not import
each other, so one can later be lifted into a standalone package; code two
modules need lives in a ``common_*.py`` helper that goes with either.

Import rule for this package: write ``from .name import thing``, never
``from . import name``. Lanius imports the backend as
``lanius_plugins.p_<hex>`` without registering ``lanius_plugins`` itself,
and ``from . import name`` then fails with "No module named
'lanius_plugins'" (the other form does not touch the parent).
"""

from __future__ import annotations

from .authz import SPEC as AUTHZ
from .checks import SPEC as CHECKS
from .dom import SPEC as DOM
from .graphql import SPEC as GRAPHQL
from .race import SPEC as RACE
from .rules import SPEC as RULES
from .scripts import SPEC as SCRIPTS
from .sequencer import SPEC as SEQUENCER
from .session import SPEC as SESSION
from .spec import ModuleSpec

MODULES: tuple[ModuleSpec, ...] = (AUTHZ, SESSION, CHECKS, RULES, RACE, GRAPHQL, SEQUENCER, SCRIPTS, DOM)

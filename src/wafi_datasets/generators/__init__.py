"""First-party synthetic and tool-generated attack/benign corpus generators (`wafi_*`).

Mirror of `wafi_datasets.adapters`:
  - `adapters/`   ingests external raw corpora (Raw -> Silver)
  - `generators/` produces first-party suites (`wafi_cve_pocs`, `wafi_evasion_synth`,
                  `wafi_api_synth`, `wafi_hard_benign`, `wafi_protocol_edge`)
"""

from __future__ import annotations

import importlib
import pkgutil
from typing import Callable, Dict, List, Type

from wafi_datasets.generators.base import SuiteGenerator


_GENERATORS: Dict[str, Type[SuiteGenerator]] = {}
_DISCOVERED = False


def register_generator(name: str) -> Callable[[Type[SuiteGenerator]], Type[SuiteGenerator]]:
    def decorator(cls: Type[SuiteGenerator]) -> Type[SuiteGenerator]:
        cls.name = name
        _GENERATORS[name] = cls
        return cls

    return decorator


def discover_generators() -> None:
    global _DISCOVERED
    if _DISCOVERED:
        return
    for info in pkgutil.iter_modules(__path__):
        if info.name != "base" and not info.name.startswith("_"):
            importlib.import_module(f"{__name__}.{info.name}")
    _DISCOVERED = True


def get_generator(name: str) -> SuiteGenerator:
    discover_generators()
    if name not in _GENERATORS:
        avail = ", ".join(sorted(_GENERATORS))
        raise KeyError(f"Unknown generator {name!r}. Registered generators: {avail}")
    return _GENERATORS[name]()


def list_generators() -> List[str]:
    discover_generators()
    return sorted(_GENERATORS)

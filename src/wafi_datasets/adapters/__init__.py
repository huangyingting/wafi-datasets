"""Plugin registry for dataset source adapters."""

from __future__ import annotations

import importlib
import pkgutil
from typing import Callable, Dict, List, Type

from wafi_datasets.adapters.base import SourceAdapter


_ADAPTERS: Dict[str, Type[SourceAdapter]] = {}
_DISCOVERED = False


def register_adapter(name: str) -> Callable[[Type[SourceAdapter]], Type[SourceAdapter]]:
    def decorator(cls: Type[SourceAdapter]) -> Type[SourceAdapter]:
        cls.name = name
        _ADAPTERS[name] = cls
        return cls

    return decorator


def discover_adapters() -> None:
    """Auto-import all modules under `wafi_datasets.adapters` so new files self-register."""
    global _DISCOVERED
    if _DISCOVERED:
        return
    for info in pkgutil.iter_modules(__path__):
        if info.name != "base" and not info.name.startswith("_"):
            importlib.import_module(f"{__name__}.{info.name}")
    _DISCOVERED = True


def get_adapter(name: str) -> SourceAdapter:
    discover_adapters()
    if name not in _ADAPTERS:
        avail = ", ".join(sorted(_ADAPTERS))
        raise KeyError(f"Unknown adapter {name!r}. Registered adapters: {avail}")
    return _ADAPTERS[name]()


def list_adapters() -> List[str]:
    discover_adapters()
    return sorted(_ADAPTERS)

"""Typed domain models for WaFi dataset registry, Silver HTTP, and Gold ML records."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional


SCHEMA_VERSION_HTTP = 3
SCHEMA_VERSION_ML = 1


@dataclass(frozen=True)
class SplitPolicy:
    strategy: str = "stratified_payload_skeleton"
    group_prefix: str = ""
    holdout_start: Optional[str] = None
    val_start: Optional[str] = None
    temporal_start_year: Optional[int] = None
    drop_benign_injections: bool = False
    drop_attacks_without_payload: bool = False


@dataclass(frozen=True)
class SourceSpec:
    name: str
    enabled: bool
    track: str  # "lakehouse" | "external_benchmark"
    adapter: str
    path: str
    license: str
    description: str
    options: Dict[str, Any] = field(default_factory=dict)
    fetch: Dict[str, Any] = field(default_factory=dict)
    benchmark: Dict[str, Any] = field(default_factory=dict)
    fingerprint_format: str = "none"
    split: SplitPolicy = field(default_factory=SplitPolicy)

    def resolve_path(
        self,
        raw_root: Path,
        data_root: Optional[Path] = None,
        repo_root: Optional[Path] = None,
    ) -> Path:
        p = Path(self.path)
        if p.is_absolute():
            return p
        if self.path.startswith("artifacts/") and data_root is not None:
            return data_root / self.path.removeprefix("artifacts/")
        if self.path.startswith(("src/", "registry/")) and repo_root is not None:
            return repo_root / p
        return raw_root / p


@dataclass(frozen=True)
class RegistryConfig:
    repo_root: Path
    raw_root: Path
    data_root: Path
    split_salt: str
    holdout_ratio: float
    val_ratio_of_dev: float
    sources: Dict[str, SourceSpec]
    taxonomy: Dict[str, Any]
    ml_profiles: Dict[str, Dict[str, Any]]

    def enabled_sources(self, track: Optional[str] = None) -> List[SourceSpec]:
        out: List[SourceSpec] = []
        for spec in self.sources.values():
            if not spec.enabled:
                continue
            if track is not None and spec.track != track:
                continue
            out.append(spec)
        return out

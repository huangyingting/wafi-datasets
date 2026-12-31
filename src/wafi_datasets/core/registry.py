"""Declarative YAML registry loader and validator."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, Optional

import yaml

from wafi_datasets.core.models import RegistryConfig, SourceSpec, SplitPolicy


def find_repo_root(start: Optional[Path] = None) -> Path:
    cur = (start or Path.cwd()).resolve()
    for candidate in (cur, *cur.parents):
        if (candidate / "registry" / "sources.yaml").exists():
            return candidate
    # Fallback to package-relative location (src/wafi_datasets/core/registry.py -> repo root)
    pkg_root = Path(__file__).resolve().parents[3]
    if (pkg_root / "registry" / "sources.yaml").exists():
        return pkg_root
    raise FileNotFoundError(
        "Could not locate wafi-datasets repo root containing registry/sources.yaml"
    )


def load_registry(
    repo_root: Optional[Path] = None,
    raw_root_override: Optional[Path] = None,
    data_root_override: Optional[Path] = None,
) -> RegistryConfig:
    root = find_repo_root(repo_root)
    reg_dir = root / "registry"

    sources_doc: Dict[str, Any] = yaml.safe_load((reg_dir / "sources.yaml").read_text("utf-8"))
    taxonomy_doc: Dict[str, Any] = yaml.safe_load((reg_dir / "taxonomy.yaml").read_text("utf-8"))
    ml_doc: Dict[str, Any] = yaml.safe_load((reg_dir / "ml_profiles.yaml").read_text("utf-8"))

    defaults = sources_doc.get("defaults") or {}
    raw_env = os.environ.get("WAFI_RAW_ROOT")
    data_env = os.environ.get("WAFI_DATA_ROOT") or os.environ.get("WAFI_DATASETS_DIR")
    raw_cfg = Path(raw_env) if raw_env else Path(defaults.get("raw_root", "raw_data"))
    data_cfg = Path(data_env) if data_env else Path(defaults.get("data_root", "artifacts"))
    raw_root = raw_root_override or (raw_cfg if raw_cfg.is_absolute() else (root / raw_cfg))
    data_root = data_root_override or (data_cfg if data_cfg.is_absolute() else (root / data_cfg))
    split_salt = str(defaults.get("split_salt", "wafi-split-v2"))
    holdout_ratio = float(defaults.get("holdout_ratio", 0.20))
    val_ratio_of_dev = float(defaults.get("val_ratio_of_dev", 0.125))

    sources: Dict[str, SourceSpec] = {}
    for name, cfg in (sources_doc.get("sources") or {}).items():
        track = str(cfg.get("track", "lakehouse"))
        if track not in ("lakehouse", "external_benchmark"):
            raise ValueError(f"Invalid track {track!r} for source {name!r}")
        sp_cfg = cfg.get("split") or {}
        split_policy = SplitPolicy(
            strategy=str(sp_cfg.get("strategy", "stratified_payload_skeleton")),
            group_prefix=str(sp_cfg.get("group_prefix", "")),
            holdout_start=sp_cfg.get("holdout_start"),
            val_start=sp_cfg.get("val_start"),
            temporal_start_year=sp_cfg.get("temporal_start_year"),
            drop_benign_injections=bool(sp_cfg.get("drop_benign_injections", False)),
            drop_attacks_without_payload=bool(sp_cfg.get("drop_attacks_without_payload", False)),
        )
        sources[name] = SourceSpec(
            name=name,
            enabled=bool(cfg.get("enabled", True)),
            track=track,
            adapter=str(cfg["adapter"]),
            path=str(cfg["path"]),
            license=str(cfg.get("license", "Unknown")),
            description=str(cfg.get("description", "")),
            options=dict(cfg.get("options") or {}),
            fetch=dict(cfg.get("fetch") or {}),
            benchmark=dict(cfg.get("benchmark") or {}),
            fingerprint_format=str(cfg.get("fingerprint_format", "none")),
            split=split_policy,
        )

    return RegistryConfig(
        repo_root=root,
        raw_root=raw_root,
        data_root=data_root,
        split_salt=split_salt,
        holdout_ratio=holdout_ratio,
        val_ratio_of_dev=val_ratio_of_dev,
        sources=sources,
        taxonomy=taxonomy_doc,
        ml_profiles=dict(ml_doc.get("profiles") or {}),
    )

"""Layer 0 -> Layer 1 (Silver) deterministic ingestion pipeline (`wafi-ds ingest`)."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from wafi_datasets.adapters import get_adapter
from wafi_datasets.adapters.base import IngestContext
from wafi_datasets.core.io_zstd import ZstdJsonlWriter, sha256_file
from wafi_datasets.core.models import SCHEMA_VERSION_HTTP, RegistryConfig, SourceSpec
from wafi_datasets.core.taxonomy import TaxonomyResolver


def compute_raw_fingerprint(
    spec: SourceSpec,
    raw_root: Path,
    data_root: Optional[Path] = None,
    repo_root: Optional[Path] = None,
) -> Dict[str, Any]:
    """Fast, deterministic fingerprint of raw input + adapter config for incremental rebuilds."""
    src_path = spec.resolve_path(raw_root, data_root, repo_root)
    opt_hash = hashlib.sha256(
        json.dumps(
            {"adapter": spec.adapter, "options": spec.options},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()[:16]

    if not src_path.exists():
        return {"exists": False, "path": str(src_path), "options_hash": opt_hash}

    if src_path.is_file():
        st = src_path.stat()
        return {
            "exists": True,
            "kind": "file",
            "path": str(src_path),
            "size_bytes": st.st_size,
            "mtime_ns": st.st_mtime_ns,
            "options_hash": opt_hash,
        }

    # Directory: prefer git HEAD if inside a git repo, else count & aggregate sizes/mtimes
    git_head: Optional[str] = None
    for parent in (src_path, *src_path.parents):
        if (parent / ".git").exists():
            try:
                git_head = (
                    subprocess.check_output(
                        ["git", "-C", str(parent), "rev-parse", "HEAD"],
                        stderr=subprocess.DEVNULL,
                    )
                    .decode("ascii")
                    .strip()
                )
            except Exception:
                git_head = None
            break

    file_count = 0
    total_size = 0
    max_mtime = 0
    for p in src_path.rglob("*"):
        if p.is_file():
            st = p.stat()
            file_count += 1
            total_size += st.st_size
            if st.st_mtime_ns > max_mtime:
                max_mtime = st.st_mtime_ns

    return {
        "exists": True,
        "kind": "dir",
        "path": str(src_path),
        "git_head": git_head,
        "file_count": file_count,
        "total_size_bytes": total_size,
        "max_mtime_ns": max_mtime,
        "options_hash": opt_hash,
    }


def run_ingest(
    cfg: RegistryConfig,
    *,
    sources: Optional[List[str]] = None,
    force: bool = False,
    workers: int = 0,
    zstd_level: int = 3,
) -> Dict[str, Any]:
    out_dir = cfg.data_root / "01_canonical"
    quar_dir = out_dir / "quarantine"
    out_dir.mkdir(parents=True, exist_ok=True)
    quar_dir.mkdir(parents=True, exist_ok=True)

    manifest_path = out_dir / "manifest.json"
    manifest: Dict[str, Any] = (
        json.loads(manifest_path.read_text("utf-8"))
        if manifest_path.exists()
        else {"schema_version": SCHEMA_VERSION_HTTP, "format": "jsonl.zst", "sources": {}}
    )
    manifest["schema_version"] = SCHEMA_VERSION_HTTP
    manifest.setdefault("sources", {})

    if sources:
        specs: List[SourceSpec] = []
        for sname in sources:
            if sname not in cfg.sources:
                raise KeyError(f"Unknown source {sname!r} in registry/sources.yaml")
            spec = cfg.sources[sname]
            if spec.track != "lakehouse":
                raise ValueError(
                    f"AIR-GAP VIOLATION: source {sname!r} is track={spec.track!r} "
                    f"(external benchmarks cannot be ingested into Silver Lakehouse)."
                )
            specs.append(spec)
    else:
        specs = cfg.enabled_sources(track="lakehouse")

    taxonomy = TaxonomyResolver(cfg.taxonomy)
    eff_workers = workers if workers > 0 else min(8, os.cpu_count() or 4)

    for spec in specs:
        src_path = spec.resolve_path(cfg.raw_root, cfg.data_root, cfg.repo_root)
        if not src_path.exists():
            print(f"[ingest] SKIP {spec.name}: raw path missing ({src_path})", flush=True)
            continue

        fp = compute_raw_fingerprint(spec, cfg.raw_root, cfg.data_root, cfg.repo_root)
        out_path = out_dir / f"{spec.name}.jsonl.zst"
        quar_path = quar_dir / f"{spec.name}.dropped.jsonl.zst"

        prev = manifest["sources"].get(spec.name)
        if (
            not force
            and prev
            and prev.get("raw_fingerprint") == fp
            and out_path.exists()
            and prev.get("size_bytes") == out_path.stat().st_size
        ):
            print(
                f"[ingest] CACHED {spec.name}: unchanged raw fingerprint "
                f"(unique={prev['stats']['kept_unique']:,}, {prev['size_bytes'] / (1 << 20):.1f} MiB)",
                flush=True,
            )
            continue

        t0 = time.monotonic()
        print(f"[ingest] START {spec.name} ({spec.adapter}) <- {src_path}", flush=True)
        adapter = get_adapter(spec.adapter)

        with (
            ZstdJsonlWriter(out_path, level=zstd_level) as out_w,
            ZstdJsonlWriter(quar_path, level=zstd_level) as quar_w,
        ):
            ctx = IngestContext(
                spec=spec,
                raw_root=cfg.raw_root,
                out_writer=out_w,
                quar_writer=quar_w,
                taxonomy=taxonomy,
                workers=eff_workers,
            )
            adapter.ingest(src_path, ctx)
            st = ctx.finalized_stats()

        elapsed = round(time.monotonic() - t0, 2)
        manifest["sources"][spec.name] = {
            "source": spec.name,
            "adapter": spec.adapter,
            "license": spec.license,
            "file": out_path.name,
            "quarantine_file": f"quarantine/{quar_path.name}",
            "size_bytes": out_path.stat().st_size,
            "sha256": sha256_file(out_path),
            "quarantine_sha256": sha256_file(quar_path),
            "elapsed_sec": elapsed,
            "raw_fingerprint": fp,
            "stats": st,
        }
        print(
            f"[ingest] DONE  {spec.name}: raw={st['raw_total']:,} kept={st['kept_total']:,} "
            f"(unique={st['kept_unique']:,}) dropped={st['dropped_total']:,} "
            f"size={out_path.stat().st_size / (1 << 20):.1f} MiB ({elapsed:.1f}s)",
            flush=True,
        )

    # Prune manifest entries for sources removed or disabled (only when running full ingest)
    if not sources:
        active_names = {s.name for s in specs}
        for stale in list(manifest["sources"]):
            if stale not in active_names:
                del manifest["sources"][stale]

    manifest["generated_at_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", "utf-8")
    print(f"[ingest] manifest -> {manifest_path}", flush=True)
    return manifest

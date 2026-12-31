"""Strict naming, JSON Schema, checksum, and zero-leakage auditor (`wafi-ds verify`)."""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

import jsonschema
import pyarrow.parquet as pq

from wafi_datasets.adapters import list_adapters
from wafi_datasets.core.io_zstd import iter_jsonl_zst, sha256_file
from wafi_datasets.core.models import RegistryConfig
from wafi_datasets.pipeline.quality import write_quality_report


SOURCE_ID_RE = re.compile(r"^[a-z][a-z0-9_]{1,40}$")
ADAPTER_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{1,32}$")
PROFILE_NAME_RE = re.compile(r"^[a-z][a-z0-9_]+_v[0-9]+$")
SCHEMA_FILE_RE = re.compile(r"^[a-z][a-z0-9_]+\.v[0-9]+\.schema\.json$")


def verify_conventions(cfg: RegistryConfig) -> List[str]:
    """Enforce every naming & structural rule documented in CONVENTIONS.md."""
    errors: List[str] = []
    registered_adapters = set(list_adapters()) | {"external_verbatim"}

    for sname, spec in cfg.sources.items():
        if not SOURCE_ID_RE.match(sname):
            errors.append(f"Source ID {sname!r} violates CONVENTIONS.md regex {SOURCE_ID_RE.pattern}")
        if not ADAPTER_NAME_RE.match(spec.adapter):
            errors.append(f"Adapter name {spec.adapter!r} on {sname!r} violates naming rule")
        if spec.adapter not in registered_adapters:
            errors.append(f"Source {sname!r} references unregistered adapter {spec.adapter!r}")
        if spec.track == "external_benchmark" and spec.adapter != "external_verbatim":
            errors.append(f"Track A source {sname!r} must use adapter='external_verbatim'")

    for pname in cfg.ml_profiles:
        if not PROFILE_NAME_RE.match(pname):
            errors.append(f"ML profile {pname!r} violates naming rule {PROFILE_NAME_RE.pattern}")

    schemas_dir = cfg.repo_root / "schemas"
    for sp in sorted(schemas_dir.glob("*.json")):
        if not SCHEMA_FILE_RE.match(sp.name):
            errors.append(f"Schema filename {sp.name!r} violates <entity>.v<N>.schema.json")

    return errors


def _load_schema(repo_root: Path, filename: str) -> Dict[str, Any]:
    return json.loads((repo_root / "schemas" / filename).read_text("utf-8"))


def expected_eval_split(key: str) -> Optional[str]:
    """The `eval_split` every record of split file `key` must carry: its
    directory for the split directories; for `api_security`, `locked_holdout`
    in a `*_holdout` file and `eval_temporal` otherwise. A file must never mix
    holdout records with routine ones."""
    folder, _, name = key.partition("/")
    if folder == "api_security":
        return "locked_holdout" if name.endswith("_holdout") else "eval_temporal"
    from wafi_datasets.pipeline.split import SPLIT_NAMES

    return folder if folder in SPLIT_NAMES else None


def run_verify(
    cfg: RegistryConfig,
    *,
    sample_records: int = 50,
    write_lock: bool = False,
    snapshot_tag: Optional[str] = None,
    ml_profile: str = "semantic_cascade_v1",
) -> Dict[str, Any]:
    errors: List[str] = []
    errors.extend(verify_conventions(cfg))

    # Check holdout guard invariants
    guard_path = cfg.repo_root / "manifests" / "holdout_guard.json"
    if not guard_path.exists():
        errors.append("Missing manifests/holdout_guard.json")
        guard: Dict[str, Any] = {}
    else:
        guard = json.loads(guard_path.read_text("utf-8"))
        if guard.get("split_salt") != cfg.split_salt:
            errors.append(
                f"split_salt drift! sources.yaml={cfg.split_salt!r} != holdout_guard.json={guard.get('split_salt')!r}"
            )

    http_schema = _load_schema(cfg.repo_root, "canonical_http.v3.schema.json")
    ml_schema = _load_schema(cfg.repo_root, "ml_value.v1.schema.json")
    lock_schema = _load_schema(cfg.repo_root, "lock_manifest.v1.schema.json")

    # 1. Verify Silver Canonical HTTP manifests & sample records
    silver_dir = cfg.data_root / "01_canonical"
    silver_mpath = silver_dir / "manifest.json"
    silver_lock: Dict[str, Any] = {}
    if silver_mpath.exists():
        sm = json.loads(silver_mpath.read_text("utf-8"))
        for sname, info in (sm.get("sources") or {}).items():
            fpath = silver_dir / info["file"]
            if not fpath.exists():
                errors.append(f"Missing Silver file: {fpath}")
                continue
            got_sha = sha256_file(fpath)
            if got_sha != info["sha256"]:
                errors.append(f"SHA-256 mismatch on Silver {sname}: {got_sha} != {info['sha256']}")
            checked = 0
            for rec in iter_jsonl_zst(fpath):
                jsonschema.validate(rec, http_schema)
                checked += 1
                if checked >= sample_records:
                    break
            silver_lock[sname] = {
                "file": f"01_canonical/{info['file']}",
                "records_unique": info["stats"]["kept_unique"],
                "size_bytes": info["size_bytes"],
                "sha256": info["sha256"],
                "license": info.get("license", "Unknown"),
            }

    # 2. Verify Splits manifest, SHA-256, leakage proof & schema samples
    splits_dir = cfg.data_root / "02_splits"
    splits_mpath = splits_dir / "manifest.json"
    splits_lock: Dict[str, Any] = {}
    group_overlaps = 0
    hash_overlaps = 0
    cve_overlaps = 0
    if splits_mpath.exists():
        spm = json.loads(splits_mpath.read_text("utf-8"))
        lc = spm.get("leakage_check") or {}
        group_overlaps = int(lc.get("group_overlaps", 0))
        hash_overlaps = int(lc.get("hash_overlaps", 0))
        cve_overlaps = int(lc.get("cve_overlaps", 0))
        if not lc.get("passed") or group_overlaps or hash_overlaps or cve_overlaps:
            errors.append(f"Split leakage check failed: {lc}")
        for key, info in (spm.get("files") or {}).items():
            fpath = splits_dir / info["file"]
            if not fpath.exists():
                errors.append(f"Missing split file: {fpath}")
                continue
            if sha256_file(fpath) != info["sha256"]:
                errors.append(f"SHA-256 mismatch on split {key}")
            if info["records"] > 0:
                # Every record of the small api_security files is checked;
                # the split files are written per eval_split, so a sample.
                want = expected_eval_split(key)
                full = key.startswith("api_security/")
                checked = 0
                for rec in iter_jsonl_zst(fpath):
                    if checked < min(sample_records, 20):
                        jsonschema.validate(rec, http_schema)
                    if want is not None and rec.get("eval_split") != want:
                        errors.append(
                            f"Split {key}: a record with eval_split={rec.get('eval_split')!r}, "
                            f"expected {want!r} (a file must not mix holdout and routine records)"
                        )
                        break
                    checked += 1
                    if not full and checked >= min(sample_records, 20):
                        break
            splits_lock[key] = {
                "file": f"02_splits/{info['file']}",
                "records": info["records"],
                "size_bytes": info["size_bytes"],
                "sha256": info["sha256"],
            }

    # 3. Verify Gold ML Parquet shards & Shortcut Audit
    ml_dir = cfg.data_root / "03_ml" / ml_profile
    ml_mpath = ml_dir / "manifest.json"
    ml_lock: Dict[str, Any] = {}
    cross_track_overlaps = 0
    if ml_mpath.exists():
        mm = json.loads(ml_mpath.read_text("utf-8"))
        sa_path = ml_dir / mm["shortcut_audit_file"]
        sa = json.loads(sa_path.read_text("utf-8")) if sa_path.exists() else {}
        cross_track_overlaps = int(sa.get("train_remaining_track_a_leaks", 0))
        if not sa.get("passed"):
            errors.append(f"ML shortcut audit failed for {ml_profile}: {sa}")
        if (cfg.ml_profiles.get(ml_profile) or {}).get("quality_checks"):
            errors += [f"Quality check: {f}" for f in write_quality_report(ml_dir)["failures"]]
        for sp_name, sp_info in (mm.get("splits") or {}).items():
            for sh in sp_info.get("shards") or []:
                pq_path = ml_dir / sh["file"]
                if not pq_path.exists():
                    errors.append(f"Missing Parquet shard: {pq_path}")
                    continue
                if sha256_file(pq_path) != sh["sha256"]:
                    errors.append(f"SHA-256 mismatch on Parquet {sh['file']}")
                if sh["rows"] > 0:
                    tbl = pq.read_table(pq_path)
                    for row in tbl.slice(0, min(sample_records, 20)).to_pylist():
                        jsonschema.validate(row, ml_schema)
            ml_lock[sp_name] = {
                "total_rows": sp_info["total_rows"],
                "attack_rows": sp_info["attack_rows"],
                "benign_hard_rows": sp_info["benign_hard_rows"],
                "shards": sp_info["shards"],
            }

    passed = len(errors) == 0
    report: Dict[str, Any] = {
        "passed": passed,
        "error_count": len(errors),
        "errors": errors,
        "verified_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "silver_sources_verified": len(silver_lock),
        "splits_verified": len(splits_lock),
        "ml_splits_verified": len(ml_lock),
    }

    if write_lock and passed:
        date_s = time.strftime("%Y%m%d", time.gmtime())
        snap_id = f"{date_s}_{snapshot_tag}" if snapshot_tag else f"{date_s}_v1.0"
        lock_doc = {
            "manifest_version": 1,
            "snapshot_id": snap_id,
            "generated_at_utc": report["verified_at_utc"],
            "split_salt": cfg.split_salt,
            "silver_sources": silver_lock,
            "splits": splits_lock,
            "gold_ml": {ml_profile: ml_lock} if ml_lock else {},
            "external_benchmarks": {
                s.name: {"path": s.path, "license": s.license, "enabled": s.enabled}
                for s in cfg.sources.values()
                if s.track == "external_benchmark"
            },
            "leakage_audit": {
                "passed": True,
                "group_overlaps": group_overlaps,
                "hash_overlaps": hash_overlaps,
                "cve_overlaps": cve_overlaps,
                "cross_track_overlaps": cross_track_overlaps,
            },
        }
        jsonschema.validate(lock_doc, lock_schema)
        snaps_dir = cfg.repo_root / "manifests" / "snapshots"
        snaps_dir.mkdir(parents=True, exist_ok=True)
        latest_path = snaps_dir / "latest.lock.json"
        latest_path.write_text(json.dumps(lock_doc, indent=2, ensure_ascii=False) + "\n", "utf-8")
        if snapshot_tag:
            tagged = snaps_dir / f"{snap_id}.lock.json"
            tagged.write_text(json.dumps(lock_doc, indent=2, ensure_ascii=False) + "\n", "utf-8")
        report["lockfile"] = str(latest_path)

    return report

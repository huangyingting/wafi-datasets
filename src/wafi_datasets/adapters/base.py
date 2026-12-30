"""Abstract adapter interface and shared streaming `IngestContext`."""

from __future__ import annotations

import collections
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Dict, Optional, Set

from wafi_datasets.core.io_zstd import ZstdJsonlWriter
from wafi_datasets.core.models import SCHEMA_VERSION_HTTP, SourceSpec
from wafi_datasets.core.taxonomy import TaxonomyResolver


class IngestContext:
    """Handles exact deduplication, Schema v3 emission, quarantine logging, and stats."""

    def __init__(
        self,
        spec: SourceSpec,
        raw_root: Path,
        out_writer: ZstdJsonlWriter,
        quar_writer: ZstdJsonlWriter,
        taxonomy: TaxonomyResolver,
        workers: int = 4,
    ) -> None:
        self.spec = spec
        self.raw_root = raw_root
        self.out = out_writer
        self.quar = quar_writer
        self.taxonomy = taxonomy
        self.workers = workers
        self._seen_sha: Dict[str, Set[str]] = collections.defaultdict(set)
        self.stats: Dict[str, Any] = {
            "raw_total": 0,
            "kept_total": 0,
            "kept_unique": 0,
            "dropped_total": 0,
            "has_anon_hash": 0,
            "is_large_binary": 0,
            "kept_by_bucket": collections.Counter(),
            "kept_by_class": collections.Counter(),
            "dropped_by_reason": collections.Counter(),
            "clean_notes": collections.Counter(),
        }

    def bump_raw(self, n: int = 1) -> None:
        self.stats["raw_total"] += n

    def quarantine(
        self,
        rec_id: str,
        orig_class: str,
        reason: str,
        preview: str,
    ) -> None:
        self.stats["dropped_total"] += 1
        self.stats["dropped_by_reason"][reason] += 1
        self.quar.write(
            {
                "id": rec_id,
                "source": self.spec.name,
                "orig_class": orig_class,
                "drop_reason": reason,
                "preview": preview[:500],
            }
        )

    def emit(
        self,
        *,
        rec_id: str,
        label: str,
        bucket: str,
        attack_class: str,
        orig_class: str,
        group_id: str,
        parsed: Dict[str, Any],
        cve_id: Optional[str] = None,
        year: Optional[int] = None,
        is_kev: bool = False,
        meta: Optional[Dict[str, Any]] = None,
    ) -> None:
        norm_class = self.taxonomy.normalize_class(attack_class)
        sha = parsed["raw_sha256"]
        bset = self._seen_sha[bucket]
        is_dup = sha in bset
        if not is_dup:
            bset.add(sha)

        rec: Dict[str, Any] = {
            "schema_version": SCHEMA_VERSION_HTTP,
            "id": rec_id,
            "source": self.spec.name,
            "track": self.spec.track,
            "label": label,
            "bucket": bucket,
            "attack_class": norm_class,
            "orig_class": orig_class,
            "group_id": group_id,
            "cve_id": cve_id,
            "year": year,
            "is_kev": is_kev,
            "method": parsed["method"],
            "uri": parsed["uri"],
            "http_version": parsed["http_version"],
            "headers": parsed["headers"],
            "body": parsed["body"],
            "body_b64": parsed["body_b64"],
            "body_len": parsed["body_len"],
            "raw_sha256": sha,
            "is_exact_dup": is_dup,
            "has_anon_hash": parsed["has_anon_hash"],
            "is_large_binary": parsed["is_large_binary"],
            "clean_notes": parsed["clean_notes"],
            "meta": meta or {},
        }

        self.stats["kept_total"] += 1
        if not is_dup:
            self.stats["kept_unique"] += 1
        if parsed["has_anon_hash"]:
            self.stats["has_anon_hash"] += 1
        if parsed["is_large_binary"]:
            self.stats["is_large_binary"] += 1
        self.stats["kept_by_bucket"][bucket] += 1
        self.stats["kept_by_class"][norm_class] += 1
        for note in parsed["clean_notes"]:
            self.stats["clean_notes"][note] += 1

        self.out.write(rec)

    def finalized_stats(self) -> Dict[str, Any]:
        return {
            "raw_total": self.stats["raw_total"],
            "kept_total": self.stats["kept_total"],
            "kept_unique": self.stats["kept_unique"],
            "dropped_total": self.stats["dropped_total"],
            "has_anon_hash": self.stats["has_anon_hash"],
            "is_large_binary": self.stats["is_large_binary"],
            "kept_by_bucket": dict(self.stats["kept_by_bucket"].most_common()),
            "kept_by_class": dict(self.stats["kept_by_class"].most_common()),
            "dropped_by_reason": dict(self.stats["dropped_by_reason"].most_common()),
            "clean_notes": dict(self.stats["clean_notes"].most_common()),
        }


class SourceAdapter(ABC):
    """Base class for every pluggable dataset adapter."""

    name: str = ""

    @abstractmethod
    def ingest(self, src_path: Path, ctx: IngestContext) -> None:
        """Read raw upstream data from `src_path` and emit via `ctx`."""

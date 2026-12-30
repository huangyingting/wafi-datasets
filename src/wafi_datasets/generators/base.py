"""Abstract base class for first-party synthetic & tool-generated suites (`wafi_*`)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Dict, List, Optional

from wafi_datasets.core.http_wire import normalize_http_bytes
from wafi_datasets.core.io_zstd import ZstdJsonlWriter, sha256_file
from wafi_datasets.core.models import SCHEMA_VERSION_HTTP


class SuiteGenerator(ABC):
    """Base class for first-party corpus generators (`wafi_cve_pocs`, `wafi_evasion_synth`, ...)."""

    name: str = ""
    description: str = ""

    @abstractmethod
    def generate_records(self) -> List[Dict[str, Any]]:
        """Deterministically generate raw structured HTTP test cases."""

    def write_canonical(self, dest: Path) -> Dict[str, Any]:
        """Normalize and stream-write generated cases as Canonical HTTP v3 `.jsonl.zst`."""
        raw_cases = self.generate_records()
        attacks = 0
        benign = 0
        with ZstdJsonlWriter(dest, level=3) as w:
            for idx, item in enumerate(raw_cases):
                method = str(item.get("method") or "GET").upper()
                uri = str(item.get("uri") or "/")
                hdrs = list(item.get("headers") or [])
                body_s = str(item.get("body") or "")
                head = (
                    f"{method} {uri} HTTP/1.1\r\n"
                    + "".join(f"{k}: {v}\r\n" for k, v in hdrs)
                    + "\r\n"
                )
                raw_b = head.encode("latin-1", "replace") + body_s.encode("utf-8", "replace")
                parsed, err = normalize_http_bytes(raw_b, fix_uri_spaces=True)
                if err or parsed is None:
                    raise ValueError(f"Generator {self.name} emitted malformed HTTP at #{idx}: {err}")

                label = str(item["label"])
                if label == "attack":
                    attacks += 1
                else:
                    benign += 1

                cve_id: Optional[str] = item.get("cve_id")
                year = int(cve_id.split("-")[1]) if (cve_id and cve_id.startswith("CVE-")) else None
                rec = {
                    "schema_version": SCHEMA_VERSION_HTTP,
                    "id": f"{self.name}:{item['case_id']}",
                    "source": self.name,
                    "track": str(item.get("track", "external_benchmark")),
                    "label": label,
                    "bucket": "benign" if label == "benign" else str(item.get("bucket", "injection_attack")),
                    "attack_class": "benign" if label == "benign" else str(item.get("attack_class", "injection")),
                    "orig_class": str(item.get("orig_class") or cve_id or "benign"),
                    "group_id": f"cve:{cve_id}" if cve_id else f"{self.name}:{item['case_id']}",
                    "cve_id": cve_id,
                    "year": year,
                    "is_kev": bool(item.get("is_kev", False)),
                    "method": parsed["method"],
                    "uri": parsed["uri"],
                    "http_version": parsed["http_version"],
                    "headers": parsed["headers"],
                    "body": parsed["body"],
                    "body_b64": parsed["body_b64"],
                    "body_len": parsed["body_len"],
                    "raw_sha256": parsed["raw_sha256"],
                    "is_exact_dup": False,
                    "has_anon_hash": parsed["has_anon_hash"],
                    "is_large_binary": parsed["is_large_binary"],
                    "clean_notes": parsed["clean_notes"],
                    "meta": dict(item.get("meta") or {}),
                }
                w.write(rec)

        return {
            "generator": self.name,
            "file": str(dest),
            "total": attacks + benign,
            "attacks": attacks,
            "benign": benign,
            "sha256": sha256_file(dest),
        }

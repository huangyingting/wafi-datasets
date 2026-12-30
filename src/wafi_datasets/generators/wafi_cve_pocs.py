"""First-party generator for `wafi_cve_pocs`.

Data-driven: converts declarative JSONL/YAML CVE PoC definitions (produced by
external tools or `wafi/scripts/bench/eval/attackset.py build cve`) into
Canonical HTTP v3 `.jsonl.zst` under `artifacts/05_benchmarks/wafi_cve_pocs.jsonl.zst`.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from wafi_datasets.generators import register_generator
from wafi_datasets.generators.base import SuiteGenerator


@register_generator("wafi_cve_pocs")
class WafiCvePocsGenerator(SuiteGenerator):
    description = "First-party curated & tool-generated CVE PoC benchmark suite."

    def __init__(self, spec_path: Optional[Path] = None) -> None:
        self.spec_path = spec_path

    def generate_records(self) -> List[Dict[str, Any]]:
        if self.spec_path is None or not self.spec_path.exists():
            return []
        if self.spec_path.suffix in (".yaml", ".yml"):
            raw = yaml.safe_load(self.spec_path.read_text("utf-8"))
            items = raw if isinstance(raw, list) else (raw or {}).get("cases", [])
        else:
            items = [
                json.loads(ln)
                for ln in self.spec_path.read_text("utf-8").splitlines()
                if ln.strip()
            ]
        out: List[Dict[str, Any]] = []
        for i, row in enumerate(items):
            if not isinstance(row, dict):
                continue
            label = str(row.get("label") or "attack")
            cve = row.get("cve_id") or row.get("cve")
            if cve and str(cve).lower() == "benign":
                cve = None
            out.append(
                {
                    "case_id": str(row.get("id") or row.get("position") or i),
                    "label": label,
                    "cve_id": str(cve).upper() if cve else None,
                    "attack_class": str(row.get("attack_class") or row.get("class") or "injection"),
                    "orig_class": str(row.get("class") or cve or "benign"),
                    "method": str(row.get("method") or "GET"),
                    "uri": str(row.get("uri") or row.get("path") or "/"),
                    "headers": row.get("headers") or [],
                    "body": str(row.get("body") or ""),
                    "meta": {k: v for k, v in row.items() if k in ("drs_rule", "position", "set")},
                }
            )
        return out

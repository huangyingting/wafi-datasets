"""Track A Air-Gapped External Benchmark fingerprinting & dual-metric scorer.

1. `collect_external_fingerprints()` indexes raw hashes & normalized skeletons from
   Track A external benchmarks (BlazeHTTP, HttpParams, CSIC 2010) so the Gold ML
   exporter can purge any overlapping payload from `train` (Cross-Track Dedup Gate).
2. `score_benchmark_results()` computes BOTH:
   - Verbatim score (upstream harness convention: 400/403/405/413/414/431 = blocked)
   - Protocol-Split score (separates HTTP framing rejections 400/413/414/431 from
     genuine WAF detections 403 so strict RFC proxies aren't misread vs lenient WAFs).
"""

from __future__ import annotations

import csv
import hashlib
import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Set, Tuple

from wafi_datasets.core.http_wire import normalize_http_bytes
from wafi_datasets.core.models import RegistryConfig, SourceSpec
from wafi_datasets.core.taxonomy import payload_skeleton, value_skeleton


PROTOCOL_REJECT_STATUSES = frozenset((400, 405, 413, 414, 431))
WAF_BLOCK_STATUSES = frozenset((403, 406, 429))


@dataclass
class ExternalFingerprints:
    raw_hashes: Set[str]
    payload_skeletons: Set[str]
    value_skeletons: Set[str]
    counts_by_source: Dict[str, int]


def _scan_blazehttp(root: Path, out: ExternalFingerprints) -> int:
    from wafi_datasets.core.taxonomy import has_attack_syntax_char

    tc_dir = root / "testcases"
    if not tc_dir.is_dir():
        return 0
    n = 0
    for p in sorted(tc_dir.rglob("*")):
        if not p.is_file() or p.suffix not in (".white", ".black", ".http"):
            continue
        try:
            raw = p.read_bytes()
        except OSError:
            continue
        out.raw_hashes.add(hashlib.sha256(raw).hexdigest())
        parsed, _err = normalize_http_bytes(raw)
        if parsed is not None:
            out.raw_hashes.add(parsed["raw_sha256"])
            is_attack_file = p.suffix != ".white"
            if is_attack_file:
                out.payload_skeletons.add(payload_skeleton(parsed))
                if parsed["body"] and len(parsed["body"]) >= 6:
                    out.value_skeletons.add(value_skeleton(parsed["body"]))
                if "?" in parsed["uri"]:
                    qs = parsed["uri"].split("?", 1)[1]
                    for pair in qs.split("&")[:32]:
                        val = pair.split("=", 1)[1] if "=" in pair else pair
                        if len(val) >= 6 and has_attack_syntax_char(val):
                            out.value_skeletons.add(value_skeleton(val))
        n += 1
    return n


def _scan_httpparams_csv(csv_path: Path, out: ExternalFingerprints) -> int:
    from wafi_datasets.core.taxonomy import has_attack_syntax_char

    if not csv_path.is_file():
        return 0
    n = 0
    csv.field_size_limit(4 * 1024 * 1024)
    with csv_path.open("r", encoding="utf-8", errors="replace", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            val = row.get("payload") or row.get("value") or ""
            lbl = str(row.get("label") or "").lower()
            if val:
                n += 1
                if lbl not in ("norm", "benign", "normal", "0") and (
                    len(val) >= 6 or has_attack_syntax_char(val)
                ):
                    out.value_skeletons.add(value_skeleton(val))
    return n


def _scan_canonical_jsonl(path: Path, out: ExternalFingerprints) -> int:
    from wafi_datasets.core.io_zstd import iter_jsonl_zst
    from wafi_datasets.core.taxonomy import has_attack_syntax_char

    if not path.is_file():
        return 0
    n = 0
    for rec in iter_jsonl_zst(path):
        n += 1
        if rec.get("raw_sha256"):
            out.raw_hashes.add(str(rec["raw_sha256"]))
        if rec.get("label") == "attack":
            out.payload_skeletons.add(payload_skeleton(rec))
            body = str(rec.get("body") or "")
            if len(body) >= 6 and has_attack_syntax_char(body):
                out.value_skeletons.add(value_skeleton(body))
    return n


def _scan_csic_txt(root: Path, out: ExternalFingerprints) -> int:
    n = 0
    for fname in ("csic-anomalous-test.txt", "csic-normal-test.txt"):
        p = root / fname
        if not p.is_file():
            continue
        blob = p.read_bytes()
        for chunk in blob.split(b"\n\n\n"):
            raw = chunk.strip()
            if not raw:
                continue
            parsed, _err = normalize_http_bytes(raw)
            if parsed is not None:
                out.raw_hashes.add(parsed["raw_sha256"])
                out.payload_skeletons.add(payload_skeleton(parsed))
                n += 1
    return n


def collect_external_fingerprints(cfg: RegistryConfig) -> ExternalFingerprints:
    """Index all enabled Track A external benchmark sources for Cross-Track Dedup."""
    fps = ExternalFingerprints(
        raw_hashes=set(),
        payload_skeletons=set(),
        value_skeletons=set(),
        counts_by_source={},
    )
    for spec in cfg.enabled_sources(track="external_benchmark"):
        src_path = spec.resolve_path(cfg.raw_root, cfg.data_root)
        fmt = spec.fingerprint_format
        if not src_path.exists() or fmt == "none":
            fps.counts_by_source[spec.name] = 0
            continue
        if fmt == "blazehttp_dir":
            cnt = _scan_blazehttp(src_path, fps)
        elif fmt == "httpparams_csv":
            cnt = _scan_httpparams_csv(src_path, fps)
        elif fmt == "csic_txt":
            cnt = _scan_csic_txt(src_path, fps)
        elif fmt == "canonical_jsonl":
            cnt = _scan_canonical_jsonl(src_path, fps)
        else:
            cnt = 0
        fps.counts_by_source[spec.name] = cnt
    return fps


def score_benchmark_results(
    rows: Iterable[Dict[str, Any]],
    *,
    suite: str,
    engine: str,
) -> Dict[str, Any]:
    """Compute dual Verbatim + Protocol-Split metrics from `(label, status)` result rows."""
    atk_total = 0
    atk_verbatim_blocked = 0
    atk_waf_blocked = 0
    atk_proto_rejected = 0

    ben_total = 0
    ben_verbatim_fp = 0
    ben_waf_fp = 0
    ben_proto_rejected = 0

    for row in rows:
        lbl = str(row.get("label", "")).lower()
        status = int(row.get("status", 200))
        is_waf = status in WAF_BLOCK_STATUSES
        is_proto = status in PROTOCOL_REJECT_STATUSES
        is_blocked_verbatim = is_waf or is_proto

        if lbl in ("attack", "malicious", "anomalous", "1", "true"):
            atk_total += 1
            if is_blocked_verbatim:
                atk_verbatim_blocked += 1
            if is_waf:
                atk_waf_blocked += 1
            elif is_proto:
                atk_proto_rejected += 1
        else:
            ben_total += 1
            if is_blocked_verbatim:
                ben_verbatim_fp += 1
            if is_waf:
                ben_waf_fp += 1
            elif is_proto:
                ben_proto_rejected += 1

    def _pct(num: int, den: int) -> float:
        return round((num * 100.0 / den), 4) if den else 0.0

    return {
        "suite": suite,
        "engine": engine,
        "scored_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "attacks": {
            "total": atk_total,
            "verbatim_blocked": atk_verbatim_blocked,
            "verbatim_tpr_pct": _pct(atk_verbatim_blocked, atk_total),
            "waf_403_blocked": atk_waf_blocked,
            "waf_tpr_pct": _pct(atk_waf_blocked, atk_total),
            "protocol_rejected": atk_proto_rejected,
            "protocol_reject_pct": _pct(atk_proto_rejected, atk_total),
        },
        "benign": {
            "total": ben_total,
            "verbatim_blocked": ben_verbatim_fp,
            "verbatim_fpr_pct": _pct(ben_verbatim_fp, ben_total),
            "waf_403_blocked": ben_waf_fp,
            "waf_fpr_pct": _pct(ben_waf_fp, ben_total),
            "protocol_rejected": ben_proto_rejected,
            "protocol_reject_pct": _pct(ben_proto_rejected, ben_total),
        },
    }


def list_external_benchmarks(cfg: RegistryConfig) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for spec in cfg.sources.values():
        if spec.track != "external_benchmark":
            continue
        p = spec.resolve_path(cfg.raw_root, cfg.data_root)
        rows.append(
            {
                "name": spec.name,
                "enabled": spec.enabled,
                "license": spec.license,
                "path": str(p),
                "present_on_disk": p.exists(),
                "runner": spec.benchmark.get("runner"),
                "description": spec.description,
            }
        )
    return rows

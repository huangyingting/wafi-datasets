"""Export compact, diverse libFuzzer seed corpora from Silver + Quarantine (`wafi-ds export-fuzz`).

Produces under `artifacts/04_fuzz_seeds/`:
  - `http_wire/`       (diverse valid & malformed HTTP frames for `wafi-http/fuzz`)
  - `semantic_values/` (all 13 semantic languages + hard-benign values for `semantic_detect`)
  - `api_contract/`    (API Security CVE HTTP requests for `api_contract`)
"""

from __future__ import annotations

import collections
import hashlib
import json
import time
from pathlib import Path
from typing import Any, Dict, Set

from wafi_datasets.core.http_wire import record_to_raw_http
from wafi_datasets.core.io_zstd import iter_jsonl_zst
from wafi_datasets.core.models import RegistryConfig


def _write_seed(dest_dir: Path, data: bytes, seen: Set[str], max_bytes: int = 8192) -> bool:
    if not data or len(data) > max_bytes:
        return False
    h = hashlib.sha256(data).hexdigest()[:16]
    if h in seen:
        return False
    seen.add(h)
    (dest_dir / f"seed_{h}").write_bytes(data)
    return True


def run_export_fuzz(
    cfg: RegistryConfig,
    *,
    max_per_class: int = 40,
    max_quarantine_per_reason: int = 25,
) -> Dict[str, Any]:
    t0 = time.monotonic()
    out_root = cfg.data_root / "04_fuzz_seeds"
    wire_dir = out_root / "http_wire"
    sem_dir = out_root / "semantic_values"
    api_dir = out_root / "api_contract"
    for d in (wire_dir, sem_dir, api_dir):
        d.mkdir(parents=True, exist_ok=True)
        for old in d.glob("seed_*"):
            old.unlink()

    splits_dir = cfg.data_root / "02_splits"
    silver_dir = cfg.data_root / "01_canonical"

    wire_seen: Set[str] = set()
    sem_seen: Set[str] = set()
    api_seen: Set[str] = set()

    # 1. Diverse HTTP wire + semantic seeds from train attacks & hard-benign
    class_quota: collections.Counter[str] = collections.Counter()
    train_atk = splits_dir / "train" / "attacks_in_scope.jsonl.zst"
    if train_atk.exists():
        for rec in iter_jsonl_zst(train_atk):
            cls = str(rec.get("attack_class") or "other")
            if class_quota[cls] >= max_per_class:
                continue
            raw = record_to_raw_http(rec)
            if _write_seed(wire_dir, raw, wire_seen):
                class_quota[cls] += 1
            payload_b = (str(rec.get("uri") or "") + "\n" + str(rec.get("body") or "")).encode(
                "utf-8", "replace"
            )
            _write_seed(sem_dir, payload_b, sem_seen, max_bytes=4096)

    # Hard-benign seeds (essential so fuzzers also explore benign-like branches)
    train_hb = splits_dir / "train" / "benign_hard.jsonl.zst"
    hb_written = 0
    if train_hb.exists():
        for rec in iter_jsonl_zst(train_hb):
            if hb_written >= max_per_class * 2:
                break
            raw = record_to_raw_http(rec)
            if _write_seed(wire_dir, raw, wire_seen):
                hb_written += 1
            payload_b = (str(rec.get("uri") or "") + "\n" + str(rec.get("body") or "")).encode(
                "utf-8", "replace"
            )
            _write_seed(sem_dir, payload_b, sem_seen, max_bytes=4096)

    # 2. Malformed framing seeds from Silver quarantine/ (goldmine for HTTP parser fuzzing)
    quar_dir = silver_dir / "quarantine"
    q_quota: collections.Counter[str] = collections.Counter()
    if quar_dir.is_dir():
        for qp in sorted(quar_dir.glob("*.dropped.jsonl.zst")):
            for rec in iter_jsonl_zst(qp):
                reason = str(rec.get("drop_reason") or "unknown")
                if q_quota[reason] >= max_quarantine_per_reason:
                    continue
                prev = str(rec.get("preview") or "").encode("latin-1", "replace")
                if _write_seed(wire_dir, prev, wire_seen, max_bytes=4096):
                    q_quota[reason] += 1

    # 3. API Security seeds: the routine (temporal) part only; the holdout
    # part's records are not looked at.
    api_path = splits_dir / "api_security" / "cves_api_security_temporal.jsonl.zst"
    api_quota: collections.Counter[str] = collections.Counter()
    if api_path.exists():
        for rec in iter_jsonl_zst(api_path):
            cls = str(rec.get("attack_class") or "api")
            if api_quota[cls] >= max_per_class:
                continue
            raw = record_to_raw_http(rec)
            if _write_seed(api_dir, raw, api_seen):
                api_quota[cls] += 1

    manifest = {
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "elapsed_sec": round(time.monotonic() - t0, 2),
        "corpora": {
            "http_wire": len(wire_seen),
            "semantic_values": len(sem_seen),
            "api_contract": len(api_seen),
        },
        "quarantine_reasons_sampled": dict(sorted(q_quota.items())),
    }
    (out_root / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", "utf-8")
    print(f"[export-fuzz] DONE: {manifest['corpora']} -> {out_root}", flush=True)
    return manifest

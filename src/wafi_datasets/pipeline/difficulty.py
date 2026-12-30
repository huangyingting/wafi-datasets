"""Cross-engine difficulty grading & hard-example mining (`wafi-ds tag-difficulty`).

Assigns every record a `difficulty_tier` (`easy | medium | hard`):
  - When multi-engine per-request verdict JSONLs (`--verdicts-dir`) are provided
    (produced by `wafi-ds benchmark replay --save-verdicts`), computes empirical
    cross-engine detection rate per `raw_sha256`:
      • Attack missed by >= 50% of engines  -> `hard`   (e.g. CRS/libinjection blind spots!)
      • Attack missed by 20%..50%           -> `medium`
      • Attack caught by > 80% of engines   -> `easy`
      • Benign false-positived by >= 1      -> `hard`   (high-priority FP training examples!)
      • Benign `is_hard_benign == true`     -> `medium`
      • Clean benign                        -> `easy`
  - When no external verdict directory is given, runs fast built-in `libinjection v4.0.2`
    + encoding/obfuscation heuristics so every local build immediately gets real
    difficulty grades in `artifacts/02_splits/difficulty_index.json`.
"""

from __future__ import annotations

import base64
import collections
import json
import re
import subprocess
import time
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from wafi_datasets.core.io_zstd import iter_jsonl_zst
from wafi_datasets.core.models import RegistryConfig
from wafi_datasets.pipeline.benchmark import WAF_BLOCK_STATUSES
from wafi_datasets.pipeline.ml_export import extract_http_values
from wafi_datasets.pipeline.replay import _ensure_libinjection_binary, load_baseline_config


_DOUBLE_ENC_RE = re.compile(r"%25[0-9a-f]{2}|\\u00|\\x[0-9a-f]{2}|/\*.*?\*/|\$\{\$\{", re.I)


def load_difficulty_index(data_root: Path) -> Dict[str, str]:
    idx_path = data_root / "02_splits" / "difficulty_index.json"
    if not idx_path.is_file():
        return {}
    doc = json.loads(idx_path.read_text("utf-8"))
    return dict(doc.get("by_sha256") or {})


def run_tag_difficulty(
    cfg: RegistryConfig,
    *,
    verdicts_dir: Optional[Path] = None,
    use_libinjection: bool = True,
) -> Dict[str, Any]:
    t0 = time.monotonic()
    splits_dir = cfg.data_root / "02_splits"
    if not (splits_dir / "manifest.json").exists():
        raise FileNotFoundError(f"Split manifest missing under {splits_dir}. Run `wafi-ds split` first.")

    # 1. Aggregate any external multi-engine verdict JSONLs (`{raw_sha256, label, status, engine}`)
    eng_hits: Dict[str, int] = collections.Counter()
    eng_total: Dict[str, int] = collections.Counter()
    engines_loaded: set[str] = set()

    if verdicts_dir and verdicts_dir.is_dir():
        for vp in sorted(verdicts_dir.glob("*.jsonl*")):
            for row in iter_jsonl_zst(vp):
                sha = row.get("raw_sha256")
                if not sha:
                    continue
                eng = str(row.get("engine") or vp.stem)
                engines_loaded.add(eng)
                eng_total[sha] += 1
                if int(row.get("status", 200)) in WAF_BLOCK_STATUSES:
                    eng_hits[sha] += 1

    # 2. Fast built-in libinjection v4.0.2 baseline grading across all in-scope attacks + hard-benign
    li_bin: Optional[Path] = None
    if use_libinjection:
        try:
            base_cfg, _ = load_baseline_config(cfg.repo_root)
            li_bin = _ensure_libinjection_binary(cfg, base_cfg)
            engines_loaded.add("libinjection")
        except Exception as exc:
            print(f"[difficulty] libinjection unavailable ({exc}); using heuristic grading", flush=True)

    by_sha: Dict[str, str] = {}
    tier_counts: collections.Counter[str] = collections.Counter()

    def _grade_slice(path: Path, is_attack: bool, max_li_rows: int = 120000) -> None:
        if not path.exists():
            return
        batch_recs: List[Tuple[str, bool, bool, List[bytes]]] = []
        for rec in iter_jsonl_zst(path):
            sha = str(rec["raw_sha256"])
            if sha in by_sha:
                continue
            is_hb = bool(rec.get("is_hard_benign"))
            has_evasion = bool(
                _DOUBLE_ENC_RE.search(str(rec.get("uri") or ""))
                or _DOUBLE_ENC_RE.search(str(rec.get("body") or "")[:2048])
            )
            vals: List[bytes] = []
            if li_bin is not None and len(batch_recs) < max_li_rows:
                for _s, _k, v in extract_http_values(rec, set())[:16]:
                    if v:
                        dec = urllib.parse.unquote_plus(v) if ("%" in v or "+" in v) else v
                        vals.append(dec[:2048].encode("utf-8", "replace"))
            batch_recs.append((sha, is_hb, has_evasion, vals))

        li_blocked: Dict[str, bool] = {}
        if li_bin is not None and batch_recs:
            stdin_lines: List[bytes] = []
            counts: List[Tuple[str, int]] = []
            for sha, _hb, _ev, vals in batch_recs:
                counts.append((sha, len(vals)))
                for vb in vals:
                    stdin_lines.append(base64.b64encode(vb) + b"\n")
            if stdin_lines:
                proc = subprocess.Popen(
                    [str(li_bin)], stdin=subprocess.PIPE, stdout=subprocess.PIPE
                )
                out_b, _ = proc.communicate(input=b"".join(stdin_lines))
                out_lines = out_b.splitlines()
                pos = 0
                for sha, n in counts:
                    li_blocked[sha] = any(
                        out_lines[pos + i].strip() == b"1"
                        for i in range(n)
                        if (pos + i) < len(out_lines)
                    )
                    pos += n

        for sha, is_hb, has_evasion, _vals in batch_recs:
            tot = eng_total.get(sha, 0)
            hits = eng_hits.get(sha, 0)
            if sha in li_blocked:
                tot += 1
                if li_blocked[sha]:
                    hits += 1

            if is_attack:
                if tot > 0:
                    rate = hits / tot
                    if rate < 0.5 or has_evasion:
                        tier = "hard"
                    elif rate <= 0.8:
                        tier = "medium"
                    else:
                        tier = "easy"
                else:
                    tier = "hard" if has_evasion else "medium"
            else:
                if hits > 0:
                    tier = "hard"  # Empirical false positive on >= 1 baseline engine!
                elif is_hb:
                    tier = "medium"
                else:
                    tier = "easy"

            by_sha[sha] = tier
            tier_counts[f"{'attack' if is_attack else 'benign'}.{tier}"] += 1

    for sp in ("train", "val", "locked_holdout", "eval_temporal", "eval_fresh"):
        _grade_slice(splits_dir / sp / "attacks_in_scope.jsonl.zst", is_attack=True)
        _grade_slice(splits_dir / sp / "benign_hard.jsonl.zst", is_attack=False, max_li_rows=60000)

    out_path = splits_dir / "difficulty_index.json"
    summary = {
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "elapsed_sec": round(time.monotonic() - t0, 2),
        "engines_used": sorted(engines_loaded),
        "total_graded": len(by_sha),
        "counts": dict(sorted(tier_counts.items())),
        "by_sha256": by_sha,
    }
    out_path.write_text(json.dumps(summary, separators=(",", ":")) + "\n", "utf-8")
    print(
        f"[difficulty] graded {len(by_sha):,} records using {sorted(engines_loaded)} "
        f"({summary['elapsed_sec']}s): {summary['counts']}",
        flush=True,
    )
    return {k: v for k, v in summary.items() if k != "by_sha256"}

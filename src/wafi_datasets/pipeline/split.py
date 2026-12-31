"""Deterministic, zero-leakage 4-way split builder (`wafi-ds split`).

Produces under `artifacts/02_splits/`:
  - `train/`          (~70% of non-temporal Lakehouse; model training & grammar dev)
  - `val/`            (~10% of non-temporal Lakehouse; threshold tuning & model selection)
  - `locked_holdout/` (~20% FROZEN by `split_salt` in manifests/holdout_guard.json;
                       re-salted to `wafi-split-v2` in v2.0, so membership is drawn
                       independently of the retired v1 holdout; see DATASET_CARD.md §3)
  - `eval_temporal/`  (2025-2026+ CVEs; zero-shot temporal generalization benchmark)
  - `api_security/`   (IDOR/BOLA, Auth-Bypass/BAC, Shadow Exposure CVEs):
                       `cves_api_security_temporal` (2025+, routine) and
                       `cves_api_security_holdout` (older, a holdout), never mixed

Enforces strict global invariants:
  - 0 `split_group` overlap across all splits
  - 0 `raw_sha256` overlap across all splits (even across DIFFERENT sources!)
  - 0 `cve_id` overlap across all splits
"""

from __future__ import annotations

import collections
import datetime
import hashlib
import json
import re
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from wafi_datasets.core.http_wire import get_header
from wafi_datasets.core.io_zstd import (
    ZstdJsonlWriter,
    concat_zstd_frames,
    iter_jsonl_zst,
    sha256_file,
)
from wafi_datasets.core.models import RegistryConfig, SourceSpec
from wafi_datasets.core.taxonomy import (
    TaxonomyResolver,
    any_header_carries_attack,
    build_inspect_blobs,
    classify_benign_hard_subtype,
    is_strong_construct,
    is_unmistakable_injection,
    payload_skeleton,
    relabel_redirect_probe,
    requests_secret_file,
    uri_path_skeleton,
)


SPLIT_NAMES = ("train", "val", "locked_holdout", "eval_temporal", "eval_fresh")
SLICE_NAMES = (
    "attacks_in_scope",
    "attacks_out_of_scope",
    "benign_hard",
    "benign_hard_prose",
    "benign_hard_cookies",
    "benign_hard_api",
    "benign_full",
)

# Precedence when the exact same raw_sha256 or CVE appears in two different sources: the older evaluation splits
# win over train/val. `eval_fresh` comes last, so a fresh source keeps only what no other source already contains.
SPLIT_PRIORITY = {
    "eval_fresh": 0,
    "eval_temporal": 4,
    "locked_holdout": 3,
    "val": 2,
    "train": 1,
}


def hash_u64(salt: str, key: str) -> int:
    return int.from_bytes(
        hashlib.sha256(f"{salt}:{key}".encode("utf-8")).digest()[:8], "big"
    )


def assign_dev_holdout_stratified(
    group_to_stratum: Dict[str, str], salt: str, holdout_ratio: float = 0.20
) -> Dict[str, str]:
    """Deterministically assign ~20% of groups per stratum to locked_holdout."""
    by_stratum: Dict[str, List[str]] = collections.defaultdict(list)
    for grp, strat in group_to_stratum.items():
        by_stratum[strat].append(grp)

    step = max(2, int(round(1.0 / holdout_ratio)))
    out: Dict[str, str] = {}
    for _strat, groups in sorted(by_stratum.items()):
        groups.sort(key=lambda g: hash_u64(salt, g))
        for idx, grp in enumerate(groups):
            if len(groups) == 1:
                out[grp] = "dev"
            elif idx % step == 0:
                out[grp] = "locked_holdout"
            else:
                out[grp] = "dev"
    return out


def assign_train_val_from_dev(
    dev_group_to_stratum: Dict[str, str], salt: str, val_ratio_of_dev: float = 0.125
) -> Dict[str, str]:
    """Deterministically split `dev` (80%) into `train` (70% total) and `val` (10% total)."""
    by_stratum: Dict[str, List[str]] = collections.defaultdict(list)
    for grp, strat in dev_group_to_stratum.items():
        by_stratum[strat].append(grp)

    step = max(2, int(round(1.0 / val_ratio_of_dev)))  # 8
    out: Dict[str, str] = {}
    for _strat, groups in sorted(by_stratum.items()):
        groups.sort(key=lambda g: hash_u64(salt, f"val:{g}"))
        for idx, grp in enumerate(groups):
            if len(groups) < 3:
                out[grp] = "train"
            elif idx % step == 0:
                out[grp] = "val"
            else:
                out[grp] = "train"
    return out


def _parse_modsec_date(rec: Dict[str, Any]) -> datetime.date:
    day_s = (rec.get("meta") or {}).get("audit_day")
    if not day_s:
        parts = str(rec["id"]).split(":")
        day_s = parts[1] if len(parts) >= 2 else "01-Aug-2025"
    return datetime.datetime.strptime(str(day_s), "%d-%b-%Y").date()


_FAST_GID_RE = re.compile(rb'"group_id":"([^"]+)"')
_FAST_SHA_RE = re.compile(rb'"raw_sha256":"([0-9a-f]{64})"')


def _fast_scan_site_source(
    src_path: Path, salt: str, val_ratio_of_dev: float
) -> Tuple[Dict[str, str], List[Tuple[str, str]]]:
    """Single-pass fast byte scan for huge site-grouped benign corpora (e.g. 1M openappsec_legit)."""
    site_counts: collections.Counter[str] = collections.Counter()
    gid_sha_pairs: List[Tuple[str, str]] = []
    proc = subprocess.Popen(
        ["zstd", "-dc", str(src_path)], stdout=subprocess.PIPE, bufsize=1 << 20
    )
    assert proc.stdout is not None
    try:
        for line in proc.stdout:
            if b'"is_exact_dup":true' in line:
                continue
            mg = _FAST_GID_RE.search(line)
            ms = _FAST_SHA_RE.search(line)
            if mg and ms:
                gid = mg.group(1).decode("utf-8")
                if not gid.startswith("site:"):
                    gid = f"site:{gid}"
                site_counts[gid] += 1
                gid_sha_pairs.append((gid, ms.group(1).decode("ascii")))
    finally:
        proc.stdout.close()
        rc = proc.wait()
        if rc != 0:
            raise RuntimeError(f"zstd -dc failed on {src_path} (rc={rc})")

    sites_sorted = sorted(site_counts.keys(), key=lambda s: (-site_counts[s], s))
    dev_hold: Dict[str, str] = {}
    for start in range(0, len(sites_sorted), 5):
        band = sites_sorted[start : start + 5]
        band_h = sorted(band, key=lambda s: hash_u64(salt, s))
        for i, s in enumerate(band_h):
            dev_hold[s] = "locked_holdout" if (len(band_h) >= 2 and i == 0) else "dev"
    dev_groups = {g: "site" for g, sp in dev_hold.items() if sp == "dev"}
    tv = assign_train_val_from_dev(dev_groups, salt, val_ratio_of_dev)
    gmap = {g: (tv[g] if sp == "dev" else sp) for g, sp in dev_hold.items()}
    return gmap, gid_sha_pairs


def _precompute_group_map(
    spec: SourceSpec,
    src_path: Path,
    salt: str,
    holdout_ratio: float,
    val_ratio_of_dev: float,
) -> Optional[Dict[str, str]]:
    strat = spec.split.strategy
    if strat in ("hash_endpoint", "chronological", "fresh", "train_only", "val_only"):
        return None

    if strat == "stratified_band_site":
        site_counts: collections.Counter[str] = collections.Counter()
        for rec in iter_jsonl_zst(src_path, skip_exact_dup=True):
            gid = str(rec["group_id"])
            if not gid.startswith("site:"):
                gid = f"site:{gid}"
            site_counts[gid] += 1
        sites_sorted = sorted(site_counts.keys(), key=lambda s: (-site_counts[s], s))
        dev_hold: Dict[str, str] = {}
        for start in range(0, len(sites_sorted), 5):
            band = sites_sorted[start : start + 5]
            band_h = sorted(band, key=lambda s: hash_u64(salt, s))
            for i, s in enumerate(band_h):
                dev_hold[s] = "locked_holdout" if (len(band_h) >= 2 and i == 0) else "dev"
        dev_groups = {g: "site" for g, sp in dev_hold.items() if sp == "dev"}
        tv = assign_train_val_from_dev(dev_groups, salt, val_ratio_of_dev)
        return {g: (tv[g] if sp == "dev" else sp) for g, sp in dev_hold.items()}

    # Stratified strategies (stratified_payload_skeleton, stratified_group, temporal_and_stratified_cve)
    temporal_start = spec.split.temporal_start_year
    grp_stratum: Dict[str, str] = {}
    temporal_groups: Set[str] = set()

    for rec in iter_jsonl_zst(src_path, skip_exact_dup=True):
        if rec.get("bucket") == "api_security":
            continue
        if strat == "temporal_and_stratified_cve":
            cid = rec.get("cve_id") or rec["group_id"]
            grp = cid if str(cid).startswith("cve:") else f"cve:{cid}"
            yr = rec.get("year")
            if temporal_start is not None and yr is not None and int(yr) >= temporal_start:
                temporal_groups.add(grp)
            else:
                grp_stratum.setdefault(grp, str(rec["attack_class"]))
        elif strat == "stratified_payload_skeleton":
            prefix = "wt" if spec.name == "waftester" else f"skel:{spec.name}"
            grp = f"{prefix}:{payload_skeleton(rec)}"
            grp_stratum.setdefault(grp, str(rec.get("orig_class") or rec["attack_class"]))
        else:
            grp = f"grp:{spec.name}:{rec['group_id']}"
            grp_stratum.setdefault(grp, str(rec["attack_class"]))

    # Remove any CVE that appeared in temporal from non-temporal
    for tg in temporal_groups:
        grp_stratum.pop(tg, None)

    dev_hold = assign_dev_holdout_stratified(grp_stratum, salt, holdout_ratio)
    dev_only = {g: grp_stratum[g] for g, sp in dev_hold.items() if sp == "dev"}
    tv = assign_train_val_from_dev(dev_only, salt, val_ratio_of_dev)

    final: Dict[str, str] = {}
    for tg in temporal_groups:
        final[tg] = "eval_temporal"
    for g, sp in dev_hold.items():
        final[g] = tv[g] if sp == "dev" else sp
    return final


def _resolve_record_split(
    spec: SourceSpec,
    rec: Dict[str, Any],
    group_map: Optional[Dict[str, str]],
    salt: str,
) -> Tuple[str, str]:
    strat = spec.split.strategy
    if strat == "fresh":
        return f"fresh:{rec['group_id']}", "eval_fresh"
    if strat == "val_only":
        # Sources that never enter training: model selection needs values that a model has not seen the style of.
        return f"grp:{spec.name}:{rec['group_id']}", "val"
    if strat == "train_only":
        # Values from our own generators. In an exam they would only show that a model has learned the generator.
        return f"grp:{spec.name}:{rec['group_id']}", "train"

    if strat == "stratified_band_site":
        gid = str(rec["group_id"])
        split_group = gid if gid.startswith("site:") else f"site:{gid}"
        assert group_map is not None
        return split_group, group_map[split_group]

    if strat == "chronological":
        dt = _parse_modsec_date(rec)
        split_group = f"date:{dt.isoformat()}"
        holdout_start = datetime.date.fromisoformat(spec.split.holdout_start or "2025-08-17")
        val_start = datetime.date.fromisoformat(spec.split.val_start or "2025-08-14")
        if dt >= holdout_start:
            return split_group, "locked_holdout"
        if dt >= val_start:
            return split_group, "val"
        return split_group, "train"

    if strat == "hash_endpoint":
        host = get_header(rec.get("headers") or [], "host").lower()[:80]
        skel = uri_path_skeleton(str(rec["uri"]))
        split_group = f"wamm:{host}:{rec['method']}:{skel}"
        if hash_u64(salt, split_group) % 5 == 0:
            return split_group, "locked_holdout"
        if hash_u64(salt, f"val:{split_group}") % 8 == 0:
            return split_group, "val"
        return split_group, "train"

    if strat == "temporal_and_stratified_cve":
        cid = rec.get("cve_id") or rec["group_id"]
        split_group = cid if str(cid).startswith("cve:") else f"cve:{cid}"
        assert group_map is not None
        return split_group, group_map[split_group]

    if strat == "stratified_payload_skeleton":
        prefix = "wt" if spec.name == "waftester" else f"skel:{spec.name}"
        split_group = f"{prefix}:{payload_skeleton(rec)}"
        assert group_map is not None
        return split_group, group_map[split_group]

    split_group = f"grp:{spec.name}:{rec['group_id']}"
    assert group_map is not None
    return split_group, group_map[split_group]


def run_split(cfg: RegistryConfig, zstd_level: int = 2) -> Dict[str, Any]:
    t0 = time.monotonic()
    silver_dir = cfg.data_root / "01_canonical"
    silver_manifest_path = silver_dir / "manifest.json"
    if not silver_manifest_path.exists():
        raise FileNotFoundError(
            f"Silver manifest missing at {silver_manifest_path}. Run `wafi-ds ingest` first."
        )
    silver_manifest = json.loads(silver_manifest_path.read_text("utf-8"))
    out_dir = cfg.data_root / "02_splits"
    out_dir.mkdir(parents=True, exist_ok=True)

    taxonomy = TaxonomyResolver(cfg.taxonomy)
    specs = [
        s
        for s in cfg.enabled_sources(track="lakehouse")
        if (silver_dir / f"{s.name}.jsonl.zst").exists()
    ]
    if not specs:
        raise RuntimeError("No Silver canonical datasets found to split.")

    # Pass 1: Precompute per-source group maps AND collect global raw_sha256 -> highest-priority split
    # so cross-source duplicate requests NEVER leak from eval into train/val!
    group_maps: Dict[str, Optional[Dict[str, str]]] = {}
    global_hash_owner: Dict[str, str] = {}
    global_cve_owner: Dict[str, str] = {}

    for spec in specs:
        src_path = silver_dir / f"{spec.name}.jsonl.zst"
        if spec.split.strategy == "stratified_band_site":
            gmap, gid_sha_pairs = _fast_scan_site_source(
                src_path, cfg.split_salt, cfg.val_ratio_of_dev
            )
            group_maps[spec.name] = gmap
            for gid, sha in gid_sha_pairs:
                sp = gmap[gid]
                prev_sp = global_hash_owner.get(sha)
                if prev_sp is None or SPLIT_PRIORITY[sp] > SPLIT_PRIORITY[prev_sp]:
                    global_hash_owner[sha] = sp
            continue

        gmap = _precompute_group_map(
            spec, src_path, cfg.split_salt, cfg.holdout_ratio, cfg.val_ratio_of_dev
        )
        group_maps[spec.name] = gmap
        for rec in iter_jsonl_zst(src_path, skip_exact_dup=True):
            if rec.get("bucket") == "api_security":
                continue
            _grp, sp = _resolve_record_split(spec, rec, gmap, cfg.split_salt)
            sha = rec["raw_sha256"]
            prev_sp = global_hash_owner.get(sha)
            if prev_sp is None or SPLIT_PRIORITY[sp] > SPLIT_PRIORITY[prev_sp]:
                global_hash_owner[sha] = sp
            cid = rec.get("cve_id")
            if cid:
                prev_c = global_cve_owner.get(cid)
                if prev_c is None or SPLIT_PRIORITY[sp] > SPLIT_PRIORITY[prev_c]:
                    global_cve_owner[cid] = sp

    # Pass 2: Stream-emit enriched Canonical HTTP v3 records into per-source shards, then concat cleanly.
    source_summaries: Dict[str, Any] = {}
    cross_source_dedup_dropped = 0
    seen_global_sha: Set[str] = set()

    global_groups_by_split: Dict[str, Set[str]] = {sp: set() for sp in SPLIT_NAMES}
    global_hashes_by_split: Dict[str, Set[str]] = {sp: set() for sp in SPLIT_NAMES}
    global_cves_by_split: Dict[str, Set[str]] = {sp: set() for sp in SPLIT_NAMES}

    with tempfile.TemporaryDirectory(prefix="wafi_splits_") as tmp_s:
        tmp_dir = Path(tmp_s)
        # API security CVEs: the 2025+ part is routine evaluation
        # (eval_temporal), the older part a holdout (locked_holdout). They
        # go to separate files so that no routine file holds holdout records.
        api_holdout_shards: List[Path] = []
        api_temporal_shards: List[Path] = []
        api_counts = collections.Counter()

        for spec in specs:
            st0 = time.monotonic()
            src_path = silver_dir / f"{spec.name}.jsonl.zst"
            gmap = group_maps[spec.name]

            writers = {
                (sp, sl): ZstdJsonlWriter(
                    tmp_dir / f"{spec.name}.{sp}.{sl}.jsonl.zst", level=zstd_level, threads=1
                )
                for sp in SPLIT_NAMES
                for sl in SLICE_NAMES
            }
            api_hold_w = ZstdJsonlWriter(
                tmp_dir / f"{spec.name}.api_security.holdout.jsonl.zst", level=zstd_level, threads=1
            )
            api_tmp_w = ZstdJsonlWriter(
                tmp_dir / f"{spec.name}.api_security.temporal.jsonl.zst", level=zstd_level, threads=1
            )

            counts: collections.Counter[str] = collections.Counter()
            by_split_lang: collections.Counter[str] = collections.Counter()
            by_split_grade: collections.Counter[str] = collections.Counter()
            by_split_trust: collections.Counter[str] = collections.Counter()
            payload_seen: Set[str] = set()

            try:
                for rec in iter_jsonl_zst(src_path, skip_exact_dup=True):
                    # API Security records go to dedicated api_security/ slice
                    if rec.get("bucket") == "api_security":
                        out_rec = dict(rec)
                        yr = rec.get("year")
                        t_start = spec.split.temporal_start_year or 2025
                        is_temp = yr is not None and int(yr) >= t_start
                        out_rec["eval_split"] = "eval_temporal" if is_temp else "locked_holdout"
                        out_rec["eval_scope"] = "api_security"
                        out_rec["expected_langs"] = []
                        out_rec["eval_label_trust"] = "strict"
                        out_rec["construct_grade"] = "n/a"
                        out_rec["is_payload_unique"] = True
                        out_rec["is_hard_benign"] = False
                        out_rec["split_group"] = str(rec["group_id"])
                        out_rec["payload_skeleton"] = payload_skeleton(rec)
                        api_counts["total"] += 1
                        api_counts[f"class.{rec['attack_class']}"] += 1
                        if rec.get("is_kev"):
                            api_counts["kev"] += 1
                        if is_temp:
                            api_tmp_w.write(out_rec)
                            api_counts["temporal_2025_plus"] += 1
                        else:
                            api_hold_w.write(out_rec)
                            api_counts["holdout"] += 1
                        continue

                    # Before the drop below: this probe is kept, as the attack it is, whatever the source.
                    if relabelled := relabel_redirect_probe(rec):
                        rec = relabelled
                        counts["relabelled_redirect_probes"] += 1

                    if spec.split.drop_benign_injections and rec["label"] == "benign" and is_unmistakable_injection(rec):
                        counts["dropped_benign_injections"] += 1
                        continue

                    split_group, eval_split = _resolve_record_split(
                        spec, rec, gmap, cfg.split_salt
                    )
                    sha = rec["raw_sha256"]
                    cid = rec.get("cve_id")

                    # Global cross-source deduplication & CVE owner enforcement
                    if global_hash_owner[sha] != eval_split or sha in seen_global_sha:
                        cross_source_dedup_dropped += 1
                        continue
                    if cid and global_cve_owner.get(cid) != eval_split:
                        cross_source_dedup_dropped += 1
                        continue
                    seen_global_sha.add(sha)

                    global_groups_by_split[eval_split].add(split_group)
                    global_hashes_by_split[eval_split].add(sha)
                    if cid:
                        global_cves_by_split[eval_split].add(cid)

                    pskel = payload_skeleton(rec)
                    if rec["label"] == "benign":
                        eval_scope = "benign"
                        expected_langs: List[str] = []
                        eval_label_trust = "strict"
                        construct_grade = "n/a"
                        hard_subtype = classify_benign_hard_subtype(rec)
                        hard_b = hard_subtype != "none"
                        is_p_uniq = True
                    else:
                        short_raw, short_dec, cookie_raw, cookie_dec = build_inspect_blobs(rec)
                        c_raw = short_raw + ("\n" + cookie_raw if cookie_raw else "")
                        c_dec = short_dec + ("\n" + cookie_dec if cookie_dec else "")
                        eval_scope, expected_langs, eval_label_trust = taxonomy.resolve_semantic(
                            rec, c_raw, c_dec
                        )
                        hard_subtype = "none"
                        hard_b = False
                        if eval_scope == "in_scope":
                            # A source that states its own payload needs no pattern to confirm it. Grading such values by
                            # the patterns kept exactly the attacks that the patterns miss out of training.
                            strong = (
                                bool((rec.get("meta") or {}).get("attack_value"))
                                or requests_secret_file(str(rec.get("uri") or "").split("?", 1)[0])
                                or is_strong_construct(spec.name, short_raw, short_dec, cookie_raw, cookie_dec)
                                or any_header_carries_attack(rec)
                            )
                            if spec.split.drop_attacks_without_payload and not strong:
                                counts["dropped_attacks_without_payload"] += 1
                                continue
                            construct_grade = "strong_construct" if strong else "minimal_probe"
                            pkey = f"{spec.name}:{eval_split}:{rec['attack_class']}:{pskel}"
                            is_p_uniq = pkey not in payload_seen
                            if is_p_uniq:
                                payload_seen.add(pkey)
                        else:
                            construct_grade = "n/a"
                            is_p_uniq = True

                    out_rec = dict(rec)
                    out_rec["eval_split"] = eval_split
                    out_rec["eval_scope"] = eval_scope
                    out_rec["expected_langs"] = expected_langs
                    out_rec["eval_label_trust"] = eval_label_trust
                    out_rec["construct_grade"] = construct_grade
                    out_rec["is_payload_unique"] = is_p_uniq
                    out_rec["is_hard_benign"] = hard_b
                    out_rec["benign_hard_subtype"] = hard_subtype
                    out_rec["split_group"] = split_group
                    out_rec["payload_skeleton"] = pskel

                    line_b = (
                        json.dumps(out_rec, ensure_ascii=False, separators=(",", ":")) + "\n"
                    ).encode("utf-8")

                    if eval_scope == "benign":
                        writers[(eval_split, "benign_full")].write_raw_line(line_b)
                        counts[f"{eval_split}.benign_full"] += 1
                        if hard_b:
                            writers[(eval_split, "benign_hard")].write_raw_line(line_b)
                            counts[f"{eval_split}.benign_hard"] += 1
                            writers[(eval_split, f"benign_hard_{hard_subtype}")].write_raw_line(line_b)
                            counts[f"{eval_split}.benign_hard_{hard_subtype}"] += 1
                    elif eval_scope == "in_scope":
                        writers[(eval_split, "attacks_in_scope")].write_raw_line(line_b)
                        counts[f"{eval_split}.attacks_in_scope"] += 1
                        if is_p_uniq:
                            counts[f"{eval_split}.attacks_in_scope_payload_unique"] += 1
                        by_split_grade[f"{eval_split}.{construct_grade}"] += 1
                        by_split_trust[f"{eval_split}.{eval_label_trust}"] += 1
                        if eval_label_trust == "strict" and len(expected_langs) == 1:
                            by_split_lang[f"{eval_split}.{expected_langs[0]}"] += 1
                        else:
                            by_split_lang[f"{eval_split}.multi_or_noisy"] += 1
                    else:
                        writers[(eval_split, "attacks_out_of_scope")].write_raw_line(line_b)
                        counts[f"{eval_split}.attacks_out_of_scope"] += 1
            finally:
                for w in writers.values():
                    w.close(write_empty=False)
                api_hold_w.close(write_empty=False)
                api_tmp_w.close(write_empty=False)

            if api_hold_w.count > 0:
                api_holdout_shards.append(api_hold_w.path)
            if api_tmp_w.count > 0:
                api_temporal_shards.append(api_tmp_w.path)

            source_summaries[spec.name] = {
                "strategy": spec.split.strategy,
                "elapsed_sec": round(time.monotonic() - st0, 2),
                "counts": dict(sorted(counts.items())),
                "shard_records": {
                    f"{sp}/{sl}": writers[(sp, sl)].count for sp in SPLIT_NAMES for sl in SLICE_NAMES
                },
                "by_split_lang_strict": dict(sorted(by_split_lang.items())),
                "by_split_grade": dict(sorted(by_split_grade.items())),
                "by_split_trust": dict(sorted(by_split_trust.items())),
            }
            print(
                f"[split] {spec.name}: "
                + ", ".join(f"{k}={v:,}" for k, v in sorted(counts.items()) if v > 0),
                flush=True,
            )

        # Merge per-source shards into final split files
        files_manifest: Dict[str, Any] = {}
        for sp in SPLIT_NAMES:
            for sl in SLICE_NAMES:
                shards = [
                    tmp_dir / f"{s.name}.{sp}.{sl}.jsonl.zst"
                    for s in specs
                    if source_summaries[s.name]["shard_records"][f"{sp}/{sl}"] > 0
                ]
                total_recs = sum(
                    source_summaries[s.name]["shard_records"][f"{sp}/{sl}"] for s in specs
                )
                dest = out_dir / sp / f"{sl}.jsonl.zst"
                info = concat_zstd_frames(shards, dest)
                files_manifest[f"{sp}/{sl}"] = {
                    "file": f"{sp}/{sl}.jsonl.zst",
                    "records": total_recs,
                    **info,
                }

        # Merge API Security CVE slices: the holdout part (before
        # temporal_start_year) and the routine temporal part, never mixed.
        api_dest = out_dir / "api_security" / "cves_api_security_holdout.jsonl.zst"
        api_info = concat_zstd_frames(api_holdout_shards, api_dest)
        files_manifest["api_security/cves_api_security_holdout"] = {
            "file": "api_security/cves_api_security_holdout.jsonl.zst",
            "records": api_counts["holdout"],
            **api_info,
        }
        api_tmp_dest = out_dir / "api_security" / "cves_api_security_temporal.jsonl.zst"
        api_tmp_info = concat_zstd_frames(api_temporal_shards, api_tmp_dest)
        files_manifest["api_security/cves_api_security_temporal"] = {
            "file": "api_security/cves_api_security_temporal.jsonl.zst",
            "records": api_counts["temporal_2025_plus"],
            **api_tmp_info,
        }

    # Verify strict 0-overlap across ALL pairs of splits
    group_overlaps = 0
    hash_overlaps = 0
    cve_overlaps = 0
    for i, a in enumerate(SPLIT_NAMES):
        for b in SPLIT_NAMES[i + 1 :]:
            group_overlaps += len(global_groups_by_split[a] & global_groups_by_split[b])
            hash_overlaps += len(global_hashes_by_split[a] & global_hashes_by_split[b])
            cve_overlaps += len(global_cves_by_split[a] & global_cves_by_split[b])

    if group_overlaps or hash_overlaps or cve_overlaps:
        raise AssertionError(
            f"SPLIT LEAKAGE DETECTED: group={group_overlaps}, hash={hash_overlaps}, cve={cve_overlaps}"
        )

    manifest = {
        "split_schema_version": 3,
        "split_salt": cfg.split_salt,
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "elapsed_sec": round(time.monotonic() - t0, 2),
        "source_canonical_manifest_sha256": sha256_file(silver_manifest_path),
        "total_exact_unique_emitted": len(seen_global_sha),
        "cross_source_dedup_dropped": cross_source_dedup_dropped,
        "leakage_check": {
            "group_overlaps": group_overlaps,
            "hash_overlaps": hash_overlaps,
            "cve_overlaps": cve_overlaps,
            "passed": True,
        },
        "files": files_manifest,
        "api_security_stats": dict(sorted(api_counts.items())),
        "sources": source_summaries,
    }
    mpath = out_dir / "manifest.json"
    mpath.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", "utf-8")
    print(
        f"[split] DONE: emitted={len(seen_global_sha):,} (cross_source_dedup={cross_source_dedup_dropped:,}, "
        f"overlaps=0/0/0) -> {mpath}",
        flush=True,
    )
    return manifest

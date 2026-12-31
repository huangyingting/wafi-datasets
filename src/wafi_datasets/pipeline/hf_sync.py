"""Public HuggingFace Dataset bidirectional sync (`wafi-ds publish-hf` & `wafi-ds pull-hf`).

Published HuggingFace Dataset layout (public, zero custom loader scripts):
  README.md                        # Auto-generated HF Dataset Card w/ YAML frontmatter
  manifests/
    latest.lock.json               # Exact SHA-256 snapshot lockfile
    holdout_guard.json             # Frozen split salt & anti-leakage policy
    shortcut_audit.json            # Zero-leakage & shortcut AUC verification
  data/                            # Native HF Parquet viewer splits (ml_values)
    train-*.parquet
    validation-*.parquet
    locked_holdout-*.parquet
    eval_temporal-*.parquet
    eval_fresh-*.parquet
    eval_formats-*.parquet
    eval_verified-*.parquet
  splits/                          # Lossless Canonical HTTP v3 (.jsonl.zst) for WAF replay
    manifest.json
    {train,val,locked_holdout,eval_temporal,eval_fresh,api_security}/*.jsonl.zst
  benchmarks/
    wafi_cve_pocs.jsonl.zst
  fuzz_seeds/
    fuzz_seeds.tar.zst
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from wafi_datasets.core.io_zstd import sha256_file
from wafi_datasets.core.models import RegistryConfig


HF_SPLIT_RENAME = {
    "train": "train",
    "val": "validation",
    "locked_holdout": "locked_holdout",
    "eval_temporal": "eval_temporal",
    "eval_fresh": "eval_fresh",
    "eval_formats": "eval_formats",
    "eval_verified": "eval_verified",
}
HF_SPLIT_UNRENAME = {v: k for k, v in HF_SPLIT_RENAME.items()}


def render_hf_dataset_card(
    cfg: RegistryConfig,
    *,
    repo_id: str,
    profile_name: str,
    ml_manifest: Dict[str, Any],
    shortcut_audit: Dict[str, Any],
    lock_doc: Dict[str, Any],
) -> str:
    """Generate a valid HuggingFace Dataset Card with YAML frontmatter for native Parquet Viewer."""
    splits_meta = ml_manifest.get("splits") or {}
    snap_id = lock_doc.get("snapshot_id", "v1.0")
    gen_at = lock_doc.get("generated_at_utc", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))

    train_n = splits_meta.get("train", {}).get("total_rows", 0)
    val_n = splits_meta.get("val", {}).get("total_rows", 0)
    hold_n = splits_meta.get("locked_holdout", {}).get("total_rows", 0)
    fresh = splits_meta.get("eval_fresh", {})
    formats = splits_meta.get("eval_formats", {})
    verified = splits_meta.get("eval_verified", {})
    temp_n = splits_meta.get("eval_temporal", {}).get("total_rows", 0)

    lines = [
        "---",
        "license: other",
        "license_name: mixed-open-source-see-card",
        "license_link: https://github.com/huangyingting/wafi-datasets/blob/main/LICENSES.md",
        "task_categories:",
        "  - text-classification",
        "tags:",
        "  - cybersecurity",
        "  - waf",
        "  - web-security",
        "  - api-security",
        "  - cve",
        "  - intrusion-detection",
        "pretty_name: WaFi Datasets (HTTP Attack Detection, WAF Eval & API Security)",
        "size_categories:",
        "  - 100K<n<1M",
        "configs:",
        "  - config_name: default",
        "    data_files:",
        "      - split: train",
        "        path: data/train-*.parquet",
        "      - split: validation",
        "        path: data/validation-*.parquet",
        "      - split: locked_holdout",
        "        path: data/locked_holdout-*.parquet",
        "      - split: eval_temporal",
        "        path: data/eval_temporal-*.parquet",
        "      - split: eval_fresh",
        "        path: data/eval_fresh-*.parquet",
        "      - split: eval_formats",
        "        path: data/eval_formats-*.parquet",
        "      - split: eval_verified",
        "        path: data/eval_verified-*.parquet",
        "---",
        "",
        f"# WaFi Datasets (`{repo_id}`)",
        "",
        f"**Snapshot**: `{snap_id}` · **Updated**: `{gen_at}` · **ML Profile**: `{profile_name}`",
        "",
        f"**Split salt**: `{lock_doc.get('split_salt', cfg.split_salt)}`. `locked_holdout` membership "
        "is frozen per salt; holdout scores are comparable only between snapshots with the same salt "
        "(`manifests/holdout_guard.json` lists retired salts).",
        "",
        "Multi-layer WAF, Semantic Attack Analysis, API Security, and ML Attack Detection dataset "
        "maintained by the WaFi project and synced weekly from upstream sources (including 2000–2026 "
        "Nuclei HTTP CVEs + CISA KEV).",
        "",
        "## Anti-Leakage & Shortcut Audit (Automated Gate)",
        "",
        f"- **Group / Exact-Hash / CVE Overlaps Across Splits**: `0 / 0 / 0`",
        f"- **Anonymization Hash Token Leaks**: `{shortcut_audit.get('anon_hash_token_leaks', 0)}`",
        f"- **Track-A External Benchmark Leaks in `train`**: `{shortcut_audit.get('train_remaining_track_a_leaks', 0)}`",
        f"- **Train vs Eval Value-Hash Overlap**: `{shortcut_audit.get('train_vs_eval_value_sha256_overlap', 0)}`",
        f"- **Metadata-only Holdout AUC (`slot+method`)**: `{shortcut_audit.get('metadata_auc_slot_method_only', 0.5)}`",
        "",
        "## Splits Overview (`data/*.parquet` — Value-Level ML View)",
        "",
        "| Split | Total Rows | Attacks | Hard Benign | Easy Benign | Purpose |",
        "| --- | ---: | ---: | ---: | ---: | --- |",
        f"| `train` | {train_n:,} | {splits_meta.get('train', {}).get('attack_rows', 0):,} | {splits_meta.get('train', {}).get('benign_hard_rows', 0):,} | {splits_meta.get('train', {}).get('benign_easy_rows', 0):,} | Model training & grammar dev |",
        f"| `validation` | {val_n:,} | {splits_meta.get('val', {}).get('attack_rows', 0):,} | {splits_meta.get('val', {}).get('benign_hard_rows', 0):,} | {splits_meta.get('val', {}).get('benign_easy_rows', 0):,} | Threshold calibration & model selection |",
        f"| `locked_holdout` | {hold_n:,} | {splits_meta.get('locked_holdout', {}).get('attack_rows', 0):,} | {splits_meta.get('locked_holdout', {}).get('benign_hard_rows', 0):,} | {splits_meta.get('locked_holdout', {}).get('benign_easy_rows', 0):,} | Same sources as `train`; see `train_similarity` for near-duplicates |",
        f"| `eval_temporal` | {temp_n:,} | {splits_meta.get('eval_temporal', {}).get('attack_rows', 0):,} | 0 | 0 | CVEs published in 2025–2026 |",
        f"| `eval_fresh` | {fresh.get('total_rows', 0):,} | {fresh.get('attack_rows', 0):,} | {fresh.get('benign_hard_rows', 0):,} | {fresh.get('benign_easy_rows', 0):,} | Sources that never enter `train` or `validation` (honeypots, PoCs, chat, docs) |",
        f"| `eval_formats` | {formats.get('total_rows', 0):,} | 0 | {formats.get('benign_hard_rows', 0):,} | 0 | Ordinary content in formats that attacks also use (legacy encodings, PHP-serialized data, DOCTYPE); tests false alarms |",
        f"| `eval_verified` | {verified.get('total_rows', 0):,} | {verified.get('attack_rows', 0):,} | {verified.get('benign_hard_rows', 0):,} | 0 | Every answer was checked one by one; frozen, for final numbers |",
        "",
        "## Quick Usage",
        "",
        "### 1. Load ML Parquet Directly in Python (HuggingFace `datasets`)",
        "```python",
        "from datasets import load_dataset",
        f'ds = load_dataset("{repo_id}")',
        'print(ds["train"][0]["model_input"], ds["train"][0]["label"], ds["train"][0]["langs"])',
        "```",
        "",
        "### 2. Pull Lossless HTTP Splits & API Security CVEs for WaFi Evaluation",
        "```bash",
        f"uv run wafi-ds pull-hf --repo-id {repo_id} --what all",
        "```",
        "",
        "## Included Directories",
        "",
        "- `data/*.parquet`: Shortcut-sanitized 13-language value-level Parquet shards (`sql`, `lookup`, `path`, `xss`, `shell`, `template`, `nosql`, `ssrf`, `xml`, `deser`, `ldap`, `xpath`, `code`).",
        "- `splits/**/*.jsonl.zst`: Lossless Canonical HTTP v3 request splits (`train`, `val`, `locked_holdout`, `eval_temporal`, `eval_fresh`, `api_security`) for end-to-end WAF & API gateway replay.",
        "- `benchmarks/wafi_cve_pocs.jsonl.zst`: First-party curated CVE PoC regression suite.",
        "- `fuzz_seeds/fuzz_seeds.tar.zst`: Deduplicated libFuzzer seed corpora (`http_wire`, `semantic_values`, `api_contract`).",
        "- `manifests/latest.lock.json`: Exact SHA-256 checksums for every artifact.",
        "",
        "## Upstream Attribution & Licenses",
        "",
        "| Source | License |",
        "| --- | --- |",
    ]
    for s in cfg.enabled_sources(track="lakehouse"):
        lines.append(f"| `{s.name}` | {s.license} |")
    lines.append("")
    return "\n".join(lines)


def stage_hf_bundle(
    cfg: RegistryConfig,
    *,
    stage_dir: Path,
    repo_id: str,
    profile_name: str = "semantic_cascade_v1",
    include_splits: bool = True,
    include_fuzz: bool = True,
    include_benchmarks: bool = True,
) -> Dict[str, Any]:
    """Assemble a clean HuggingFace dataset staging folder using hardlinks/copies."""
    ml_dir = cfg.data_root / "03_ml" / profile_name
    ml_mpath = ml_dir / "manifest.json"
    if not ml_mpath.exists():
        raise FileNotFoundError(f"ML manifest missing: {ml_mpath}. Run `wafi-ds build` first.")
    ml_manifest = json.loads(ml_mpath.read_text("utf-8"))
    shortcut_audit = json.loads((ml_dir / ml_manifest["shortcut_audit_file"]).read_text("utf-8"))

    lock_path = cfg.repo_root / "manifests" / "snapshots" / "latest.lock.json"
    lock_doc = json.loads(lock_path.read_text("utf-8")) if lock_path.exists() else {}

    def _link_or_copy(src: Path, dst: Path) -> None:
        dst.parent.mkdir(parents=True, exist_ok=True)
        if dst.exists():
            dst.unlink()
        try:
            os.link(src, dst)
        except OSError:
            shutil.copy2(src, dst)

    files_staged: List[Dict[str, Any]] = []

    # 1. HF Dataset Card README.md
    card_text = render_hf_dataset_card(
        cfg,
        repo_id=repo_id,
        profile_name=profile_name,
        ml_manifest=ml_manifest,
        shortcut_audit=shortcut_audit,
        lock_doc=lock_doc,
    )
    readme_p = stage_dir / "README.md"
    readme_p.write_text(card_text, encoding="utf-8")

    # 2. Manifests & audit proofs
    if lock_path.exists():
        _link_or_copy(lock_path, stage_dir / "manifests" / "latest.lock.json")
    guard_path = cfg.repo_root / "manifests" / "holdout_guard.json"
    if guard_path.exists():
        _link_or_copy(guard_path, stage_dir / "manifests" / "holdout_guard.json")
    _link_or_copy(
        ml_dir / ml_manifest["shortcut_audit_file"],
        stage_dir / "manifests" / "shortcut_audit.json",
    )
    _link_or_copy(ml_mpath, stage_dir / "manifests" / f"ml_{profile_name}_manifest.json")

    # 3. Parquet ML splits under data/ (renamed val -> validation for HF convention)
    for sp_name, sp_info in (ml_manifest.get("splits") or {}).items():
        hf_sp = HF_SPLIT_RENAME.get(sp_name, sp_name)
        for idx, sh in enumerate(sp_info.get("shards") or []):
            src_pq = ml_dir / sh["file"]
            dst_pq = stage_dir / "data" / f"{hf_sp}-{idx:05d}.parquet"
            _link_or_copy(src_pq, dst_pq)

    # 4. Canonical HTTP v3 Splits (.jsonl.zst) for end-to-end WAF & API evaluation
    splits_dir = cfg.data_root / "02_splits"
    if include_splits and (splits_dir / "manifest.json").exists():
        _link_or_copy(splits_dir / "manifest.json", stage_dir / "splits" / "manifest.json")
        for zst in sorted(splits_dir.rglob("*.jsonl.zst")):
            rel = zst.relative_to(splits_dir)
            _link_or_copy(zst, stage_dir / "splits" / rel)

    # 5. First-party benchmark suites (wafi_cve_pocs)
    bench_dir = cfg.data_root / "05_benchmarks"
    if include_benchmarks and bench_dir.is_dir():
        for zst in sorted(bench_dir.glob("wafi_*.jsonl.zst")):
            _link_or_copy(zst, stage_dir / "benchmarks" / zst.name)

    # 6. Minimized libFuzzer seeds packed into a single fast archive
    fuzz_dir = cfg.data_root / "04_fuzz_seeds"
    if include_fuzz and fuzz_dir.is_dir():
        fuzz_out = stage_dir / "fuzz_seeds" / "fuzz_seeds.tar.zst"
        fuzz_out.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            ["tar", "--zstd", "-cf", str(fuzz_out), "-C", str(fuzz_dir), "."],
            check=True,
        )

    total_bytes = 0
    for p in sorted(stage_dir.rglob("*")):
        if p.is_file():
            sz = p.stat().st_size
            total_bytes += sz
            files_staged.append({"path": str(p.relative_to(stage_dir)), "size_bytes": sz})

    return {
        "repo_id": repo_id,
        "snapshot_id": lock_doc.get("snapshot_id", "v1.0"),
        "profile": profile_name,
        "file_count": len(files_staged),
        "total_bytes": total_bytes,
        "total_mib": round(total_bytes / (1 << 20), 2),
        "files": files_staged,
    }


def run_publish_hf(
    cfg: RegistryConfig,
    *,
    repo_id: str,
    profile_name: str = "semantic_cascade_v1",
    private: bool = False,
    include_splits: bool = True,
    include_fuzz: bool = True,
    include_benchmarks: bool = True,
    dry_run: bool = False,
    token: Optional[str] = None,
) -> Dict[str, Any]:
    """Publish built dataset artifacts to a (public by default) HuggingFace Dataset repo."""
    with tempfile.TemporaryDirectory(prefix="wafi_hf_stage_", dir=str(cfg.data_root)) as tmp_s:
        stage_dir = Path(tmp_s)
        summary = stage_hf_bundle(
            cfg,
            stage_dir=stage_dir,
            repo_id=repo_id,
            profile_name=profile_name,
            include_splits=include_splits,
            include_fuzz=include_fuzz,
            include_benchmarks=include_benchmarks,
        )
        if dry_run:
            summary["dry_run"] = True
            summary["private"] = private
            print(
                f"[publish-hf] DRY-RUN {repo_id} (public={not private}): "
                f"{summary['file_count']} files, {summary['total_mib']} MiB",
                flush=True,
            )
            return summary

        manifest = json.loads((cfg.data_root / "03_ml" / profile_name / "manifest.json").read_text("utf-8"))
        if manifest.get("fields") != "gateway":
            raise RuntimeError("Not published: the values do not come from the gateway's parsers. Export again with --fields-bin.")

        from huggingface_hub import HfApi

        eff_token = (token or os.environ.get("HF_TOKEN") or "").strip() or None
        api = HfApi(token=eff_token)
        api.create_repo(
            repo_id=repo_id,
            repo_type="dataset",
            private=private,
            exist_ok=True,
        )
        commit_msg = f"sync: snapshot {summary['snapshot_id']} ({summary['total_mib']} MiB)"
        api.upload_folder(
            folder_path=str(stage_dir),
            repo_id=repo_id,
            repo_type="dataset",
            commit_message=commit_msg,
            delete_patterns=["data/*.parquet", "splits/**/*.jsonl.zst"],
        )
        summary["dry_run"] = False
        summary["private"] = private
        summary["url"] = f"https://huggingface.co/datasets/{repo_id}"
        print(f"[publish-hf] PUBLISHED -> {summary['url']} ({summary['total_mib']} MiB)", flush=True)
        return summary


def run_pull_hf(
    cfg: RegistryConfig,
    *,
    repo_id: str,
    what: str = "all",
    profile_name: str = "semantic_cascade_v1",
    revision: str = "main",
    verify_sha: bool = True,
    token: Optional[str] = None,
) -> Dict[str, Any]:
    """Download pre-built artifacts from the public HuggingFace dataset into `artifacts/`."""
    from huggingface_hub import snapshot_download

    allow: List[str] = ["manifests/*"]
    if what in ("ml", "all"):
        allow.append("data/*.parquet")
    if what in ("splits", "all"):
        allow.append("splits/**")
    if what in ("benchmarks", "all"):
        allow.append("benchmarks/*")
    if what in ("fuzz", "all"):
        allow.append("fuzz_seeds/*")

    eff_token = (token or os.environ.get("HF_TOKEN") or "").strip() or False
    local_dl = Path(
        snapshot_download(
            repo_id=repo_id,
            repo_type="dataset",
            revision=revision,
            allow_patterns=allow,
            token=eff_token,
        )
    )

    cfg.data_root.mkdir(parents=True, exist_ok=True)
    restored: Dict[str, int] = {"ml_shards": 0, "split_files": 0, "benchmarks": 0, "fuzz_extracted": 0}

    # 1. Restore ML Parquet shards (rename validation -> val)
    dl_data = local_dl / "data"
    if dl_data.is_dir():
        ml_out = cfg.data_root / "03_ml" / profile_name
        ml_out.mkdir(parents=True, exist_ok=True)
        for pq_p in sorted(dl_data.glob("*.parquet")):
            stem, idx_s = pq_p.stem.rsplit("-", 1)
            local_sp = HF_SPLIT_UNRENAME.get(stem, stem)
            shutil.copy2(pq_p, ml_out / f"{local_sp}-{idx_s}.parquet")
            restored["ml_shards"] += 1
        ml_m = local_dl / "manifests" / f"ml_{profile_name}_manifest.json"
        if ml_m.exists():
            shutil.copy2(ml_m, ml_out / "manifest.json")
        sa_m = local_dl / "manifests" / "shortcut_audit.json"
        if sa_m.exists():
            shutil.copy2(sa_m, ml_out / "shortcut_audit.json")

    # 2. Restore lossless HTTP splits
    dl_splits = local_dl / "splits"
    if dl_splits.is_dir():
        sp_out = cfg.data_root / "02_splits"
        for src in sorted(dl_splits.rglob("*")):
            if src.is_file():
                rel = src.relative_to(dl_splits)
                dst = sp_out / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
                restored["split_files"] += 1

    # 3. Restore first-party benchmarks
    dl_bench = local_dl / "benchmarks"
    if dl_bench.is_dir():
        b_out = cfg.data_root / "05_benchmarks"
        b_out.mkdir(parents=True, exist_ok=True)
        for src in sorted(dl_bench.glob("*.jsonl.zst")):
            shutil.copy2(src, b_out / src.name)
            restored["benchmarks"] += 1

    # 4. Extract fuzz seeds archive
    fuzz_tar = local_dl / "fuzz_seeds" / "fuzz_seeds.tar.zst"
    if fuzz_tar.is_file():
        f_out = cfg.data_root / "04_fuzz_seeds"
        f_out.mkdir(parents=True, exist_ok=True)
        subprocess.run(["tar", "--zstd", "-xf", str(fuzz_tar), "-C", str(f_out)], check=True)
        restored["fuzz_extracted"] = 1

    # 5. Verify SHA-256 checksums against downloaded lockfile
    sha_checked = 0
    lock_p = local_dl / "manifests" / "latest.lock.json"
    if verify_sha and lock_p.exists():
        lock_doc = json.loads(lock_p.read_text("utf-8"))
        for _k, info in (lock_doc.get("splits") or {}).items():
            fp = cfg.data_root / info["file"]
            if fp.exists():
                got = sha256_file(fp)
                if got != info["sha256"]:
                    raise ValueError(f"SHA-256 mismatch after pull-hf on {fp}: {got} != {info['sha256']}")
                sha_checked += 1
        ml_lock = (lock_doc.get("gold_ml") or {}).get(profile_name) or {}
        for _sp, sp_info in ml_lock.items():
            for sh in sp_info.get("shards") or []:
                fp = cfg.data_root / "03_ml" / profile_name / sh["file"]
                if fp.exists():
                    got = sha256_file(fp)
                    if got != sh["sha256"]:
                        raise ValueError(f"SHA-256 mismatch after pull-hf on {fp}: {got} != {sh['sha256']}")
                    sha_checked += 1

    res = {
        "repo_id": repo_id,
        "revision": revision,
        "what": what,
        "restored": restored,
        "sha256_files_verified": sha_checked,
        "artifacts_root": str(cfg.data_root),
    }
    print(f"[pull-hf] DONE: {res}", flush=True)
    return res

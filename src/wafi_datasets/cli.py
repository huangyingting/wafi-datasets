"""Unified `wafi-ds` command-line interface."""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path
from typing import List, Optional

from wafi_datasets.adapters import list_adapters
from wafi_datasets.core.registry import load_registry
from wafi_datasets.generators import get_generator, list_generators
from wafi_datasets.pipeline.audit import run_verify
from wafi_datasets.pipeline.benchmark import list_external_benchmarks, score_benchmark_results
from wafi_datasets.pipeline.difficulty import run_tag_difficulty
from wafi_datasets.pipeline.fetch import run_fetch
from wafi_datasets.pipeline.fuzz_seeds import run_export_fuzz
from wafi_datasets.pipeline.hf_sync import run_publish_hf, run_pull_hf
from wafi_datasets.pipeline.ingest import run_ingest
from wafi_datasets.pipeline.ml_export import run_ml_export
from wafi_datasets.pipeline.replay import (
    DummyBackendServer,
    load_baseline_config,
    render_leaderboard_markdown,
    render_trend_markdown_and_svg,
    replay_suite,
    run_libinjection_suite,
    verify_engine_fairness,
)
from wafi_datasets.pipeline.scaffold import scaffold_new_source
from wafi_datasets.pipeline.split import run_split


def _cmd_status(args: argparse.Namespace) -> int:
    cfg = load_registry(raw_root_override=args.raw_root, data_root_override=args.data_root)
    print(f"Repo root : {cfg.repo_root}")
    print(f"Raw root  : {cfg.raw_root}")
    print(f"Artifacts : {cfg.data_root}")
    print(f"Adapters  : {', '.join(list_adapters())}")
    print(f"Generators: {', '.join(list_generators())}")
    print(f"Profiles  : {', '.join(sorted(cfg.ml_profiles))}")
    print("\n--- Registered Sources ---")
    print(f"{'SOURCE':24} {'TRACK':19} {'ENABLED':7} {'RAW':7} {'SILVER':7} {'ADAPTER':18} LICENSE")
    for spec in cfg.sources.values():
        raw_ok = "OK" if spec.resolve_path(cfg.raw_root, cfg.data_root, cfg.repo_root).exists() else "MISS"
        sil_ok = (
            "-"
            if spec.track == "external_benchmark"
            else ("OK" if (cfg.data_root / "01_canonical" / f"{spec.name}.jsonl.zst").exists() else "NONE")
        )
        en = "yes" if spec.enabled else "no"
        print(
            f"{spec.name:24} {spec.track:19} {en:7} {raw_ok:7} {sil_ok:7} {spec.adapter:18} {spec.license}"
        )
    return 0


def _cmd_fetch(args: argparse.Namespace) -> int:
    cfg = load_registry(raw_root_override=args.raw_root, data_root_override=args.data_root)
    srcs = [s.strip() for s in args.sources.split(",") if s.strip()] if args.sources else None
    track = None if args.track == "all" else args.track
    run_fetch(cfg, sources=srcs, track=track)
    return 0


def _cmd_publish_hf(args: argparse.Namespace) -> int:
    cfg = load_registry(raw_root_override=args.raw_root, data_root_override=args.data_root)
    summary = run_publish_hf(
        cfg,
        repo_id=args.repo_id,
        profile_name=args.profile,
        private=args.private,
        include_splits=not args.ml_only,
        include_fuzz=not args.ml_only,
        include_benchmarks=not args.ml_only,
        dry_run=args.dry_run,
    )
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


def _cmd_pull_hf(args: argparse.Namespace) -> int:
    cfg = load_registry(raw_root_override=args.raw_root, data_root_override=args.data_root)
    summary = run_pull_hf(
        cfg,
        repo_id=args.repo_id,
        what=args.what,
        profile_name=args.profile,
        revision=args.revision,
        verify_sha=not args.no_verify,
    )
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


def _cmd_ingest(args: argparse.Namespace) -> int:
    cfg = load_registry(raw_root_override=args.raw_root, data_root_override=args.data_root)
    srcs = [s.strip() for s in args.sources.split(",") if s.strip()] if args.sources else None
    run_ingest(cfg, sources=srcs, force=args.force, workers=args.workers, zstd_level=args.zstd_level)
    return 0


def _cmd_split(args: argparse.Namespace) -> int:
    cfg = load_registry(raw_root_override=args.raw_root, data_root_override=args.data_root)
    run_split(cfg, zstd_level=args.zstd_level)
    return 0


def _cmd_tag_difficulty(args: argparse.Namespace) -> int:
    cfg = load_registry(raw_root_override=args.raw_root, data_root_override=args.data_root)
    summary = run_tag_difficulty(
        cfg,
        verdicts_dir=Path(args.verdicts_dir) if args.verdicts_dir else None,
        use_libinjection=not args.no_libinjection,
    )
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


def _cmd_export_ml(args: argparse.Namespace) -> int:
    cfg = load_registry(raw_root_override=args.raw_root, data_root_override=args.data_root)
    run_ml_export(
        cfg,
        profile_name=args.profile,
        extractor=args.extractor,
        wafi_eval_bin=Path(args.wafi_eval_bin) if args.wafi_eval_bin else None,
    )
    return 0


def _cmd_export_fuzz(args: argparse.Namespace) -> int:
    cfg = load_registry(raw_root_override=args.raw_root, data_root_override=args.data_root)
    run_export_fuzz(cfg, max_per_class=args.max_per_class)
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    cfg = load_registry(raw_root_override=args.raw_root, data_root_override=args.data_root)
    report = run_verify(
        cfg,
        sample_records=args.sample_records,
        write_lock=args.write_lock,
        snapshot_tag=args.snapshot_tag,
        ml_profile=args.profile,
    )
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0 if report["passed"] else 1


def _cmd_build(args: argparse.Namespace) -> int:
    """One-command reproducible full pipeline build from raw data."""
    cfg = load_registry(raw_root_override=args.raw_root, data_root_override=args.data_root)
    if args.clean and cfg.data_root.exists():
        print(f"[build] cleaning {cfg.data_root} for fresh rebuild from raw data", flush=True)
        shutil.rmtree(cfg.data_root)
    if args.fetch:
        run_fetch(cfg)
    srcs = [s.strip() for s in args.sources.split(",") if s.strip()] if args.sources else None
    run_ingest(cfg, sources=srcs, force=(args.force or args.clean), workers=args.workers)
    run_split(cfg)
    if not args.skip_difficulty:
        run_tag_difficulty(cfg)
    run_ml_export(
        cfg,
        profile_name=args.profile,
        extractor=args.extractor,
        wafi_eval_bin=Path(args.wafi_eval_bin) if args.wafi_eval_bin else None,
    )
    if not args.skip_fuzz:
        run_export_fuzz(cfg)
    report = run_verify(
        cfg,
        write_lock=True,
        snapshot_tag=args.snapshot_tag,
        ml_profile=args.profile,
    )
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0 if report["passed"] else 1


def _cmd_benchmark(args: argparse.Namespace) -> int:
    import subprocess as _sp
    import time as _time

    cfg = load_registry(raw_root_override=args.raw_root, data_root_override=args.data_root)
    if args.bench_cmd == "list":
        base_cfg, base_fp = load_baseline_config(cfg.repo_root)
        print(
            json.dumps(
                {
                    "baseline_fingerprint": base_fp,
                    "engines": list((base_cfg.get("engines") or {}).keys()),
                    "suites": list((base_cfg.get("suites") or {}).keys()),
                    "external_benchmarks": list_external_benchmarks(cfg),
                },
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0
    if args.bench_cmd == "serve-backend":
        with DummyBackendServer(host=args.host, port=args.port) as srv:
            print(f"[backend] serving 200-OK on {srv.address[0]}:{srv.address[1]}", flush=True)
            try:
                while True:
                    _time.sleep(3600)
            except KeyboardInterrupt:
                return 0
    if args.bench_cmd == "verify-engine":
        report = verify_engine_fairness(
            args.host,
            args.port,
            wait_ready_sec=args.wait_ready,
            rewrite_host=args.rewrite_host,
            expect_xss_block=not args.no_xss_check,
        )
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report["passed"] else 1
    if args.bench_cmd == "replay":
        base_cfg, _ = load_baseline_config(cfg.repo_root)
        if args.suite == "all":
            suites = []
            for sname, scfg in base_cfg["suites"].items():
                if scfg["format"] == "canonical_jsonl" and not (cfg.data_root / str(scfg["path"])).is_file():
                    print(f"[replay] skip {sname}: not part of this snapshot", file=sys.stderr)
                    continue
                suites.append(sname)
        else:
            suites = [s.strip() for s in args.suite.split(",") if s.strip()]
        out_dir = Path(args.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        for sname in suites:
            if args.engine == "libinjection":
                res = run_libinjection_suite(cfg, suite_name=sname, full=args.full)
            else:
                if args.reset_cmd:
                    _sp.run(args.reset_cmd, shell=True, check=True)
                gate = verify_engine_fairness(
                    args.host,
                    args.port,
                    wait_ready_sec=args.wait_ready,
                    rewrite_host=args.rewrite_host,
                )
                if not gate["passed"]:
                    print(json.dumps(gate, indent=2), file=sys.stderr)
                    raise RuntimeError(f"Fairness Gate FAILED for {args.engine} before suite {sname}")
                v_out = (
                    (out_dir / f"{args.engine}__{sname}.verdicts.jsonl.zst")
                    if args.save_verdicts
                    else None
                )
                res = replay_suite(
                    cfg,
                    engine=args.engine,
                    suite_name=sname,
                    host=args.host,
                    port=args.port,
                    concurrency=args.concurrency,
                    full=args.full,
                    rewrite_host=args.rewrite_host,
                    engine_version=args.engine_version,
                    verdicts_out=v_out,
                )
            out_file = out_dir / f"{args.engine}__{sname}.json"
            out_file.write_text(json.dumps(res, indent=2, ensure_ascii=False) + "\n", "utf-8")
            print(
                f"[replay] {args.engine:18} {sname:20} | "
                f"WAF TPR={res['attacks']['waf_tpr_pct']:6.2f}% (verb={res['attacks']['verbatim_tpr_pct']:6.2f}%) | "
                f"WAF FPR={res['benign']['waf_fpr_pct']:6.2f}% (verb={res['benign']['verbatim_fpr_pct']:6.2f}%) | "
                f"err={res['conn_errors']} ({res['elapsed_sec']}s)",
                flush=True,
            )
        return 0
    if args.bench_cmd == "leaderboard":
        _, base_fp = load_baseline_config(cfg.repo_root)
        lock_p = cfg.repo_root / "manifests" / "snapshots" / "latest.lock.json"
        snap_id = (
            args.snapshot_id
            or (json.loads(lock_p.read_text("utf-8")).get("snapshot_id", "latest") if lock_p.exists() else "latest")
        )
        md = render_leaderboard_markdown(
            Path(args.results_dir),
            snapshot_id=snap_id,
            expected_baseline_fp=base_fp,
        )
        if args.out:
            out_p = Path(args.out)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(md + "\n", "utf-8")
            print(f"[leaderboard] wrote {out_p}", flush=True)
        else:
            print(md)
        return 0
    if args.bench_cmd == "trend":
        md, svg = render_trend_markdown_and_svg(Path(args.snapshots_dir), suite=args.suite)
        if args.svg:
            svg_p = Path(args.svg)
            svg_p.parent.mkdir(parents=True, exist_ok=True)
            svg_p.write_text(svg, "utf-8")
        if args.out:
            out_p = Path(args.out)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(md, "utf-8")
            print(f"[trend] wrote {out_p} + {args.svg or '(no svg)'}", flush=True)
        else:
            print(md)
        return 0
    if args.bench_cmd == "score":
        inp = Path(args.input)
        rows = [json.loads(ln) for ln in inp.read_text("utf-8").splitlines() if ln.strip()]
        res = score_benchmark_results(rows, suite=args.suite, engine=args.engine)
        out_s = json.dumps(res, indent=2, ensure_ascii=False)
        if args.out:
            out_p = Path(args.out)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(out_s + "\n", "utf-8")
        print(out_s)
        return 0
    return 2


def _cmd_generate(args: argparse.Namespace) -> int:
    cfg = load_registry(raw_root_override=args.raw_root, data_root_override=args.data_root)
    names = (
        ["wafi_api_synth", "wafi_protocol_edge", "wafi_response_dlp"]
        if args.name == "all"
        else [args.name]
    )
    results = []
    for gname in names:
        gen = get_generator(gname)
        if args.input and hasattr(gen, "spec_path"):
            gen.spec_path = Path(args.input)
        dest = (
            Path(args.out)
            if (args.out and len(names) == 1)
            else (cfg.data_root / "05_benchmarks" / f"{gname}.jsonl.zst")
        )
        results.append(gen.write_canonical(dest))
    print(json.dumps(results[0] if len(results) == 1 else results, indent=2, ensure_ascii=False))
    return 0


def _cmd_new_source(args: argparse.Namespace) -> int:
    cfg = load_registry(raw_root_override=args.raw_root, data_root_override=args.data_root)
    path, snippet = scaffold_new_source(
        cfg, name=args.name, track=args.track, license_name=args.license
    )
    if args.track == "lakehouse":
        print(f"Created adapter scaffold: {path}")
    print("\nAdd this entry to registry/sources.yaml:\n")
    print(snippet)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="wafi-ds",
        description="WaFi Datasets modular Medallion pipeline CLI.",
    )
    p.add_argument("--raw-root", type=Path, default=None, help="Override raw testdata root")
    p.add_argument("--data-root", type=Path, default=None, help="Override generated artifacts root")
    sub = p.add_subparsers(dest="command", required=True)

    sp = sub.add_parser("status", help="Show registered sources, adapters, and artifact state")
    sp.set_defaults(func=_cmd_status)

    sp = sub.add_parser("fetch", help="Sync all enabled upstream raw datasets (SHA-256 verified)")
    sp.add_argument("--sources", default=None, help="Comma-separated source IDs")
    sp.add_argument("--track", choices=["all", "lakehouse", "external_benchmark"], default="all")
    sp.set_defaults(func=_cmd_fetch)

    sp = sub.add_parser("publish-hf", help="Publish built artifacts to a HuggingFace Dataset (public by default)")
    sp.add_argument("--repo-id", required=True, help="Target HF dataset repo (e.g. huangyingting/wafi-datasets)")
    sp.add_argument("--profile", default="semantic_cascade_v1")
    sp.add_argument("--private", action="store_true", help="Create as private instead of public")
    sp.add_argument("--ml-only", action="store_true", help="Upload only Parquet ML splits and manifests")
    sp.add_argument("--dry-run", action="store_true", help="Stage bundle and render HF card without uploading")
    sp.set_defaults(func=_cmd_publish_hf)

    sp = sub.add_parser("pull-hf", help="Pull pre-built artifacts from a HuggingFace Dataset and verify SHA-256")
    sp.add_argument("--repo-id", required=True, help="Source HF dataset repo (e.g. huangyingting/wafi-datasets)")
    sp.add_argument("--what", choices=["all", "ml", "splits", "benchmarks", "fuzz"], default="all")
    sp.add_argument("--profile", default="semantic_cascade_v1")
    sp.add_argument("--revision", default="main")
    sp.add_argument("--no-verify", action="store_true")
    sp.set_defaults(func=_cmd_pull_hf)

    sp = sub.add_parser("ingest", help="Layer 0 -> Layer 1: clean raw sources to 01_canonical/")
    sp.add_argument("--sources", default=None, help="Comma-separated Lakehouse source IDs")
    sp.add_argument("--force", action="store_true", help="Ignore cached fingerprints and re-ingest")
    sp.add_argument("--workers", type=int, default=0, help="Parallel workers (0=auto)")
    sp.add_argument("--zstd-level", type=int, default=3, help="Zstd compression level")
    sp.set_defaults(func=_cmd_ingest)

    sp = sub.add_parser("split", help="Layer 1 -> Layer 2a: build zero-leakage splits in 02_splits/")
    sp.add_argument("--zstd-level", type=int, default=2, help="Zstd compression level")
    sp.set_defaults(func=_cmd_split)

    sp = sub.add_parser("tag-difficulty", help="Grade cross-engine record difficulty (easy/medium/hard)")
    sp.add_argument("--verdicts-dir", default=None, help="Optional dir of per-request verdict .jsonl.zst files")
    sp.add_argument("--no-libinjection", action="store_true", help="Skip built-in libinjection baseline")
    sp.set_defaults(func=_cmd_tag_difficulty)

    sp = sub.add_parser("export-ml", help="Layer 2b: export shortcut-free Parquet + audit in 03_ml/")
    sp.add_argument("--profile", default="semantic_cascade_v1", help="Profile in registry/ml_profiles.yaml")
    sp.add_argument("--extractor", choices=["builtin", "wafi-inspect"], default="builtin")
    sp.add_argument("--wafi-eval-bin", default=None, help="Path to compiled Rust semantic_eval binary")
    sp.set_defaults(func=_cmd_export_ml)

    sp = sub.add_parser("export-fuzz", help="Export minimized libFuzzer seed corpora to 04_fuzz_seeds/")
    sp.add_argument("--max-per-class", type=int, default=40)
    sp.set_defaults(func=_cmd_export_fuzz)

    sp = sub.add_parser("verify", help="Verify naming, schemas, SHA-256, and zero-leakage invariants")
    sp.add_argument("--sample-records", type=int, default=50)
    sp.add_argument("--write-lock", action="store_true", help="Write manifests/snapshots/latest.lock.json")
    sp.add_argument("--snapshot-tag", default=None, help="Optional snapshot tag (e.g. v1.0)")
    sp.add_argument("--profile", default="semantic_cascade_v1")
    sp.set_defaults(func=_cmd_verify)

    sp = sub.add_parser("build", help="One-command reproducible full rebuild from raw data")
    sp.add_argument("--sources", default=None, help="Optional subset of Lakehouse sources to re-ingest")
    sp.add_argument("--fetch", action="store_true", help="Also fetch/sync upstream sources first")
    sp.add_argument("--force", action="store_true", help="Force re-ingest of all enabled sources")
    sp.add_argument("--clean", action="store_true", help="Wipe artifacts/ and rebuild everything from raw")
    sp.add_argument("--workers", type=int, default=0)
    sp.add_argument("--profile", default="semantic_cascade_v1")
    sp.add_argument("--extractor", choices=["builtin", "wafi-inspect"], default="builtin")
    sp.add_argument("--wafi-eval-bin", default=None)
    sp.add_argument("--skip-difficulty", action="store_true")
    sp.add_argument("--skip-fuzz", action="store_true")
    sp.add_argument("--snapshot-tag", default=None)
    sp.set_defaults(func=_cmd_build)

    sp = sub.add_parser("benchmark", help="Fair multi-WAF benchmark & Track A scoring tools")
    bsub = sp.add_subparsers(dest="bench_cmd", required=True)
    bsub.add_parser("list", help="List fairness baseline, engines, and suites")

    bsrv = bsub.add_parser("serve-backend", help="Run shared 200-OK dummy HTTP/1.1 upstream backend")
    bsrv.add_argument("--host", default="127.0.0.1")
    bsrv.add_argument("--port", type=int, default=18080)

    bver = bsub.add_parser("verify-engine", help="Run 5-point Pre-Flight Fairness Gate on a running WAF proxy")
    bver.add_argument("--host", default="127.0.0.1")
    bver.add_argument("--port", type=int, default=18081)
    bver.add_argument("--wait-ready", type=int, default=120)
    bver.add_argument("--rewrite-host", default="bench.test")
    bver.add_argument("--no-xss-check", action="store_true")

    brep = bsub.add_parser("replay", help="Replay suites against an engine with Fairness Gate & dual metrics")
    brep.add_argument("--engine", required=True, help="Engine ID (e.g. nginx-waf, caddy-waf, libinjection, wafi-crs+semantic)")
    brep.add_argument("--suite", default="all", help="Suite name, comma-separated list, or 'all'")
    brep.add_argument("--out-dir", required=True, help="Output directory for <engine>__<suite>.json reports")
    brep.add_argument("--host", default="127.0.0.1")
    brep.add_argument("--port", type=int, default=18081)
    brep.add_argument("--concurrency", type=int, default=32)
    brep.add_argument("--wait-ready", type=int, default=120)
    brep.add_argument("--rewrite-host", default="bench.test")
    brep.add_argument("--reset-cmd", default=None, help="Optional shell command to reset engine state before each suite")
    brep.add_argument("--engine-version", default="")
    brep.add_argument("--save-verdicts", action="store_true", help="Save per-request verdict .jsonl.zst for difficulty mining")
    brep.add_argument("--full", action="store_true", help="Run full suites (100%%) instead of CI sample cap")

    blb = bsub.add_parser("leaderboard", help="Render comparative Markdown leaderboard from JSON reports")
    blb.add_argument("--results-dir", required=True)
    blb.add_argument("--out", default=None)
    blb.add_argument("--snapshot-id", default=None)

    btr = bsub.add_parser("trend", help="Render cross-snapshot trend Markdown & SVG chart")
    btr.add_argument("--snapshots-dir", default="baselines/snapshots")
    btr.add_argument("--suite", default="eval_temporal_cves")
    btr.add_argument("--out", default="baselines/TREND.md")
    btr.add_argument("--svg", default="baselines/trend.svg")

    bsp = bsub.add_parser("score", help="Score benchmark JSONL with Verbatim + Protocol-Split metrics")
    bsp.add_argument("--input", required=True, help="JSONL file with {label, status} rows")
    bsp.add_argument("--suite", required=True)
    bsp.add_argument("--engine", required=True)
    bsp.add_argument("--out", default=None)
    sp.set_defaults(func=_cmd_benchmark)

    sp = sub.add_parser("generate", help="Run a first-party generator (`wafi_*`) into 05_benchmarks/")
    sp.add_argument("name", help="Registered generator name (e.g. wafi_cve_pocs)")
    sp.add_argument("--input", default=None, help="Optional input YAML/JSONL PoC spec file")
    sp.add_argument("--out", default=None, help="Optional output .jsonl.zst path")
    sp.set_defaults(func=_cmd_generate)

    sp = sub.add_parser("new-source", help="Scaffold a new pluggable dataset adapter")
    sp.add_argument("name", help="snake_case source ID matching CONVENTIONS.md")
    sp.add_argument("--track", choices=["lakehouse", "external_benchmark"], default="lakehouse")
    sp.add_argument("--license", default="MIT")
    sp.set_defaults(func=_cmd_new_source)

    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())

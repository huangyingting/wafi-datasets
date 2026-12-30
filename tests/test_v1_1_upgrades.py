"""Comprehensive tests for v1.1 upgrades: benign_hard sub-slices, 5 first-party generators,
slot-balance shortcut elimination, cross-engine difficulty grading, and trend SVG rendering.
"""

import json
import random
from pathlib import Path

from wafi_datasets.core.taxonomy import classify_benign_hard_subtype
from wafi_datasets.generators import get_generator, list_generators
from wafi_datasets.pipeline.difficulty import run_tag_difficulty
from wafi_datasets.pipeline.ml_export import _balance_train_slots, _compute_meta_auc
from wafi_datasets.pipeline.replay import render_trend_markdown_and_svg
from wafi_datasets.core.registry import load_registry
from wafi_datasets.pipeline.ingest import run_ingest
from wafi_datasets.pipeline.split import run_split
from tests.test_pipeline_e2e import _build_mini_workspace


def test_benign_hard_subtype_separates_prose_api_and_cookies():
    prose = {
        "uri": "/search?q=How+to+select+users+from+O'Brien's+table",
        "body": "",
        "headers": [["Host", "docs.example"]],
    }
    api = {
        "uri": "/api/v1/notes",
        "body": '{"note":"Use SELECT count(*) FROM orders"}',
        "headers": [["Host", "api.example"], ["Content-Type", "application/json"]],
    }
    cookies = {
        "uri": "/home",
        "body": "",
        "headers": [
            ["Host", "shop.example"],
            ["Cookie", "prefs=theme='dark'&redirect=https://shop.example/a"],
        ],
    }
    easy = {"uri": "/products/42", "body": "", "headers": [["Host", "shop.example"]]}

    assert classify_benign_hard_subtype(prose) == "prose"
    assert classify_benign_hard_subtype(api) == "api"
    assert classify_benign_hard_subtype(cookies) == "cookies"
    assert classify_benign_hard_subtype(easy) == "none"


def test_all_six_first_party_generators_register_and_emit_valid_outputs(tmp_path: Path):
    gens = set(list_generators())
    expected = {
        "wafi_cve_pocs",
        "wafi_hard_benign",
        "wafi_evasion_synth",
        "wafi_api_synth",
        "wafi_protocol_edge",
        "wafi_response_dlp",
    }
    assert expected.issubset(gens)

    for name in ("wafi_hard_benign", "wafi_evasion_synth", "wafi_api_synth", "wafi_protocol_edge", "wafi_response_dlp"):
        gen = get_generator(name)
        summary = gen.write_canonical(tmp_path / f"{name}.jsonl.zst")
        assert summary["total"] >= 7, f"{name} emitted too few records: {summary}"
        assert (tmp_path / f"{name}.jsonl.zst").stat().st_size > 20


def test_slot_balance_crushes_method_surface_shortcut_auc():
    # Construct deliberately skewed data: attacks 95% (GET, query), benign 90% (GET, cookie) + 10% (GET, query)
    rng = random.Random(7)
    def _mk(i, label, method, surf):
        return {
            "record_id": f"r:{label}:{i}",
            "label": label,
            "method": method,
            "surface": surf,
            "param_key": "k",
            "value": f"val_{i}",
            "model_input": f"[SLOT:{surf.upper()}] [METHOD:{method}] val_{i}",
            "is_augmented": False,
            "sample_weight": 1.0,
        }

    attacks = [_mk(i, 1, "GET", "query") for i in range(400)] + [_mk(400 + i, 1, "POST", "body_arg") for i in range(20)]
    hard_ben = [_mk(i, 0, "GET", "cookie") for i in range(600)] + [_mk(600 + i, 0, "GET", "query") for i in range(150)] + [_mk(750 + i, 0, "POST", "body_arg") for i in range(150)]
    easy_ben = [_mk(1000 + i, 0, "GET", "cookie") for i in range(300)] + [_mk(1300 + i, 0, "GET", "query") for i in range(100)]

    # Holdout mirrors the real-world skew
    holdout = [_mk(i, 1, "GET", "query") for i in range(100)] + [_mk(100 + i, 0, "GET", "cookie") for i in range(100)] + [_mk(200 + i, 0, "GET", "query") for i in range(20)]

    raw_auc = _compute_meta_auc(attacks + hard_ben[:420], holdout, lambda r: (r["method"], r["surface"]))
    assert raw_auc > 0.85

    bal_atk, bal_hb, bal_eb = _balance_train_slots(
        attacks, hard_ben, easy_ben, target_hb=420, target_eb=200, include_param_key=False, w_atk_aug=0.85, rng=rng
    )
    bal_auc = _compute_meta_auc(bal_atk + bal_hb + bal_eb, holdout, lambda r: (r["method"], r["surface"]))
    assert bal_auc < raw_auc - 0.15, f"Slot balance did not reduce shortcut AUC: raw={raw_auc}, bal={bal_auc}"


def test_cross_engine_difficulty_grading_and_trend_svg(tmp_path: Path):
    mini_repo, _, data_root = _build_mini_workspace(tmp_path)
    cfg = load_registry(repo_root=mini_repo)
    run_ingest(cfg, force=True)
    run_split(cfg)

    # Create synthetic multi-engine verdict JSONL and verify difficulty_index.json is generated
    summary = run_tag_difficulty(cfg, use_libinjection=False)
    assert summary["total_graded"] > 0
    assert (data_root / "02_splits" / "difficulty_index.json").is_file()

    # Verify trend Markdown & SVG chart across two snapshots
    snaps_dir = tmp_path / "snaps"
    for snap, wafi_tpr, nginx_tpr in (("20261223_v1.0", 70.0, 58.0), ("20261230_v1.1", 76.5, 59.0)):
        d = snaps_dir / snap
        d.mkdir(parents=True)
        for eng, tpr in (("wafi-crs+semantic", wafi_tpr), ("nginx-waf", nginx_tpr)):
            (d / f"{eng}__eval_temporal_cves.json").write_text(
                json.dumps({"engine": eng, "suite": "eval_temporal_cves", "attacks": {"waf_tpr_pct": tpr}, "benign": {"waf_fpr_pct": 0.0}}),
                "utf-8",
            )
    md, svg = render_trend_markdown_and_svg(snaps_dir, suite="eval_temporal_cves")
    assert "76.50%" in md and "20261223_v1.0" in md and "20261230_v1.1" in md
    assert "<svg" in svg and "<polyline" in svg and "wafi-crs+semantic" in svg

"""Tests for declarative upstream fetch configs, HF Dataset Card staging, and GH workflows."""

import json
from pathlib import Path

import pytest
import yaml

from wafi_datasets.core.registry import load_registry
from wafi_datasets.pipeline.hf_sync import run_publish_hf, stage_hf_bundle
from wafi_datasets.pipeline.ingest import run_ingest
from wafi_datasets.pipeline.ml_export import run_ml_export
from wafi_datasets.pipeline.split import run_split
from wafi_datasets.pipeline.fuzz_seeds import run_export_fuzz
from wafi_datasets.pipeline.audit import run_verify
from tests.test_pipeline_e2e import _build_mini_workspace


SUPPORTED_FETCH_KINDS = {
    "http_file",
    "http_xz",
    "http_multi",
    "git_repo",
    "github_tarball",
    "github_sparse",
    "nuclei_git_and_kev",
}


def test_every_enabled_upstream_source_has_valid_fetch_config():
    cfg = load_registry()
    for spec in cfg.enabled_sources():
        if spec.name.startswith("wafi_"):
            continue  # First-party generated suite, not fetched externally
        if spec.adapter == "mined_values":
            continue  # Selected values are kept in registry/mined
        assert spec.fetch, f"Enabled source {spec.name!r} is missing a fetch: config"
        assert spec.fetch.get("kind") in SUPPORTED_FETCH_KINDS, (
            f"Unsupported fetch kind on {spec.name!r}: {spec.fetch.get('kind')!r}"
        )


def test_github_workflows_are_valid_yaml_with_weekly_cron():
    cfg = load_registry()
    wf_dir = cfg.repo_root / ".github" / "workflows"
    ci_doc = yaml.safe_load((wf_dir / "ci.yml").read_text("utf-8"))
    assert "jobs" in ci_doc and "test" in ci_doc["jobs"]

    weekly_doc = yaml.safe_load((wf_dir / "weekly-sync.yml").read_text("utf-8"))
    # PyYAML 1.1 parses `on:` as boolean True
    triggers = weekly_doc.get("on") or weekly_doc.get(True)
    assert triggers and "schedule" in triggers and "workflow_dispatch" in triggers
    assert triggers["schedule"][0]["cron"] == "0 3 * * 1"


def test_hf_bundle_staging_produces_valid_dataset_card_and_splits(tmp_path: Path):
    mini_repo, _, _ = _build_mini_workspace(tmp_path)
    cfg = load_registry(repo_root=mini_repo)
    run_ingest(cfg, force=True)
    run_split(cfg)
    run_ml_export(cfg, profile_name="semantic_cascade_v1")
    run_export_fuzz(cfg)
    ver = run_verify(cfg, write_lock=True, snapshot_tag="hf_test")
    assert ver["passed"] is True

    stage_dir = tmp_path / "hf_stage"
    stage_dir.mkdir()
    summary = stage_hf_bundle(
        cfg,
        stage_dir=stage_dir,
        repo_id="huangyingting/wafi-datasets",
        profile_name="semantic_cascade_v1",
    )
    assert summary["file_count"] > 5

    # Verify HF Dataset Card YAML frontmatter parses cleanly and maps every split
    card = (stage_dir / "README.md").read_text("utf-8")
    parts = card.split("---", 2)
    assert len(parts) == 3
    fm = yaml.safe_load(parts[1])
    data_files = fm["configs"][0]["data_files"]
    split_names = [d["split"] for d in data_files]
    assert split_names == ["train", "validation", "locked_holdout", "eval_temporal", "eval_fresh", "eval_formats", "eval_verified"]

    # Verify expected staged paths exist
    assert (stage_dir / "data" / "train-00000.parquet").exists()
    assert (stage_dir / "data" / "validation-00000.parquet").exists()
    assert (stage_dir / "data" / "locked_holdout-00000.parquet").exists()
    assert (stage_dir / "data" / "eval_temporal-00000.parquet").exists()
    assert (stage_dir / "manifests" / "latest.lock.json").exists()
    assert (stage_dir / "manifests" / "shortcut_audit.json").exists()
    assert (stage_dir / "splits" / "api_security" / "cves_api_security_temporal.jsonl.zst").exists()
    assert (stage_dir / "fuzz_seeds" / "fuzz_seeds.tar.zst").exists()

    # This export used the Python imitation of the gateway's parsers.
    with pytest.raises(RuntimeError, match="Not published"):
        run_publish_hf(cfg, repo_id="huangyingting/wafi-datasets")


def test_every_published_split_is_allowed_by_the_schema() -> None:
    from wafi_datasets.pipeline.hf_sync import HF_SPLIT_RENAME

    schema = json.loads((Path(__file__).parents[1] / "schemas/ml_value.v1.schema.json").read_text("utf-8"))
    assert set(HF_SPLIT_RENAME) == set(schema["properties"]["split"]["enum"])

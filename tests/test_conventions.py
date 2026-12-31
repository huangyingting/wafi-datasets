"""Automated enforcement of CONVENTIONS.md naming and structural rules."""

from pathlib import Path

from wafi_datasets.core.registry import load_registry
from wafi_datasets.pipeline.audit import verify_conventions


def test_registry_and_schemas_follow_conventions():
    cfg = load_registry()
    errors = verify_conventions(cfg)
    assert errors == [], f"Convention violations: {errors}"


def test_all_13_semantic_languages_declared():
    cfg = load_registry()
    langs = cfg.taxonomy["semantic_languages"]
    assert langs == [
        "sql",
        "lookup",
        "path",
        "xss",
        "shell",
        "template",
        "nosql",
        "ssrf",
        "xml",
        "deser",
        "ldap",
        "xpath",
        "code",
    ]


def test_source_filenames_are_snake_case():
    cfg = load_registry()
    src_root = cfg.repo_root / "src" / "wafi_datasets"
    for py_file in src_root.rglob("*.py"):
        stem = py_file.stem
        assert stem == stem.lower() and "-" not in stem, f"Bad module filename: {py_file}"


def test_cli_parser_help_strings_format_cleanly():
    from wafi_datasets.cli import build_parser

    parser = build_parser()
    assert "wafi-ds" in parser.format_help()


def test_holdout_guard_salt_matches_registry_and_retired_salts_are_recorded():
    import json

    cfg = load_registry()
    guard = json.loads((cfg.repo_root / "manifests" / "holdout_guard.json").read_text("utf-8"))
    assert guard["split_salt"] == cfg.split_salt
    assert guard["legacy_holdout_parity_sources"] == []
    retired = guard["retired_salts"]
    assert guard["split_salt"] not in {r["split_salt"] for r in retired}
    for r in retired:
        assert r["retired_on"] and r["reason"] and r["used_by"]


def test_resalting_reassigns_locked_holdout_groups():
    from wafi_datasets.pipeline.split import assign_dev_holdout_stratified

    groups = {f"grp:{i}": "sqli" for i in range(1000)}
    old = assign_dev_holdout_stratified(groups, "wafi-semantic-eval-v1")
    new = assign_dev_holdout_stratified(groups, load_registry().split_salt)
    old_hold = {g for g, sp in old.items() if sp == "locked_holdout"}
    new_hold = {g for g, sp in new.items() if sp == "locked_holdout"}
    assert len(old_hold) == len(new_hold) == 200
    # Independent salts: the overlap is ~20% of the holdout by chance, never parity.
    assert len(old_hold & new_hold) < 80


def test_split_files_never_mix_holdout_and_routine_records() -> None:
    from wafi_datasets.pipeline.audit import expected_eval_split

    assert expected_eval_split("val/benign_full") == "val"
    assert expected_eval_split("locked_holdout/attacks_in_scope") == "locked_holdout"
    assert expected_eval_split("eval_temporal/benign_full") == "eval_temporal"
    assert expected_eval_split("api_security/cves_api_security_temporal") == "eval_temporal"
    assert expected_eval_split("api_security/cves_api_security_holdout") == "locked_holdout"

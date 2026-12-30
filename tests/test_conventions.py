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

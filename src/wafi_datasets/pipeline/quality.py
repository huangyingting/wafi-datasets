"""Checks on the exported values that a row count or a hash cannot make.

Every check answers a question that once had a bad answer without anybody noticing. `run_quality_checks` returns the
measurements and the list of failures; `wafi-ds verify` fails on any of them.
"""

from __future__ import annotations

import collections
import json
import re
import urllib.parse
from pathlib import Path
from typing import Any, Callable, Dict, List, Set

import pyarrow.parquet as pq

from wafi_datasets.pipeline.ml_export import attack_shape, clean_address

LIMITS: Dict[str, float] = {
    "min_shapes_per_family_in_train": 150,
    "min_values_per_family_in_exam": 25,
    "max_group_share_of_family_in_exam": 0.45,
    "max_source_share_of_train_attacks": 0.55,
    "min_clean_address_coverage": 0.95,
    "max_attack_share_of_ordinary_format": 0.75,
    "min_short_benign_in_train": 1000,
    "min_unseen_sources_in_val": 3,
    "min_unseen_source_attacks_in_val": 300,
}
_EXAMS = ("val", "locked_holdout")
# Formats that ordinary sites use as well. When train shows one of them almost only in attacks, the model blocks the format.
_ORDINARY_FORMATS: Dict[str, Callable[[str], bool]] = {
    "not UTF-8": lambda v: _not_utf8(v),
    "%uXXXX": lambda v: re.search(r"%u[0-9a-f]{4}", v, re.I) is not None,
    "PHP serialized": lambda v: re.search(r"\b[as]:\d+:[{\"]", urllib.parse.unquote_plus(v)) is not None,
    "DOCTYPE": lambda v: re.search(r"<!DOCTYPE", urllib.parse.unquote_plus(v), re.I) is not None,
}
_COLUMNS = ["value", "label", "langs", "source", "split_group", "surface", "is_augmented", "value_sha256"]


def _not_utf8(value: str) -> bool:
    if "\ufffd" in value:  # The gateway's parser decodes the value and replaces what is not UTF-8.
        return True
    try:
        urllib.parse.unquote_to_bytes(value).decode("utf-8")
    except UnicodeDecodeError:
        return True
    return False


def _rows(profile_dir: Path, split: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for shard in sorted(profile_dir.glob(f"{split}-*.parquet")):
        out += pq.read_table(shard, columns=_COLUMNS).to_pylist()
    return [r for r in out if not r["is_augmented"]]


def run_quality_checks(profile_dir: Path, limits: Dict[str, float] | None = None) -> Dict[str, Any]:
    lim = {**LIMITS, **(limits or {})}
    failures: List[str] = []
    splits = {s: _rows(profile_dir, s) for s in ("train", *_EXAMS)}
    attacks = {s: [r for r in rows if r["label"] == 1] for s, rows in splits.items()}

    shapes: Dict[str, Set[str]] = collections.defaultdict(set)
    for r in attacks["train"]:
        for lang in r["langs"] if len(r["langs"]) < 6 else ():
            shapes[lang].add(attack_shape(r["value"]))
    families: Dict[str, Any] = {}
    for lang in sorted(shapes):
        families[lang] = {"train_shapes": len(shapes[lang])}
        if len(shapes[lang]) < lim["min_shapes_per_family_in_train"]:
            failures.append(f"{lang}: only {len(shapes[lang])} distinct attack shapes in train")
        for exam in _EXAMS:
            groups = collections.Counter(
                (r["source"], r["split_group"]) for r in attacks[exam] if lang in r["langs"] and len(r["langs"]) < 6
            )
            n = sum(groups.values())
            top = max(groups.values(), default=0) / max(1, n)
            families[lang][exam] = {"values": n, "largest_group_share": round(top, 3)}
            if n < lim["min_values_per_family_in_exam"]:
                failures.append(f"{lang}: only {n} values in {exam}")
            elif top > lim["max_group_share_of_family_in_exam"]:
                failures.append(f"{lang}: one group holds {top:.0%} of {exam}, so train may never see its kind")

    sources = collections.Counter(r["source"] for r in attacks["train"])
    largest, count = sources.most_common(1)[0] if sources else ("", 0)
    share = count / max(1, len(attacks["train"]))
    if share > lim["max_source_share_of_train_attacks"]:
        failures.append(f"{largest} supplies {share:.0%} of the train attacks")

    labels: Dict[str, Set[int]] = collections.defaultdict(set)
    for rows in splits.values():
        for r in rows:
            labels[r["value_sha256"]].add(int(r["label"]))
    contradictions = sum(len(v) > 1 for v in labels.values())
    if contradictions:
        failures.append(f"{contradictions} values are labelled both attack and benign")

    addresses = {a for r in attacks["train"] if r["surface"] == "uri_path" and (a := clean_address(r["value"]))}
    benign_values = {r["value"] for r in splits["train"] if r["label"] == 0}
    coverage = len(addresses & benign_values) / max(1, len(addresses))
    if coverage < lim["min_clean_address_coverage"]:
        failures.append(f"only {coverage:.0%} of the attacked addresses also occur in train without an attack")

    formats: Dict[str, Any] = {}
    for name, matches in _ORDINARY_FORMATS.items():
        n = collections.Counter(int(r["label"]) for r in splits["train"] if matches(r["value"]))
        formats[name] = {"benign": n[0], "attack": n[1]}
        if n[1] >= 50 and n[1] / (n[0] + n[1]) > lim["max_attack_share_of_ordinary_format"]:
            failures.append(f"{name}: {n[1] / (n[0] + n[1]):.0%} of the train values in this format are attacks, so the format gives the label away")

    short = sum(len(v) <= 8 for v in benign_values)
    numbers = sum(re.fullmatch(r"[\d:.,-]{2,8}", v) is not None for v in benign_values)
    if short < lim["min_short_benign_in_train"]:
        failures.append(f"only {short} short benign values in train, so the model never saw what most parameters hold")

    train_sources = {r["source"] for r in splits["train"]}
    unseen = collections.Counter(r["source"] for r in attacks["val"] if r["source"] not in train_sources)
    if len(unseen) < lim["min_unseen_sources_in_val"] or sum(unseen.values()) < lim["min_unseen_source_attacks_in_val"]:
        failures.append(f"val has too few attacks from sources outside train: {dict(unseen)}")

    return {
        "passed": not failures,
        "failures": failures,
        "families": families,
        "largest_attack_source": {"source": largest, "share": round(share, 3)},
        "contradictory_values": contradictions,
        "clean_address_coverage": round(coverage, 3),
        "ordinary_formats_in_train": formats,
        "short_benign_in_train": {"up_to_8_characters": short, "of_them_numbers": numbers},
        "val_attacks_from_unseen_sources": dict(unseen),
    }


def write_quality_report(profile_dir: Path) -> Dict[str, Any]:
    report = run_quality_checks(profile_dir)
    (profile_dir / "quality_report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", "utf-8")
    return report

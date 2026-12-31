"""Layer 2b (Gold ML): value-level shortcut-free Parquet exporter (`wafi-ds export-ml`).

Aligns surface extraction with production `wafi_inspect::model::RequestData`, enforces
the Track A Cross-Track Dedup Gate, masks anonymization hashes, balances all 13
semantic languages (with train-only evasion augmentation for underrepresented classes),
writes sharded Zstd Parquet files, and runs an automatic Shortcut Leak Audit.
"""

from __future__ import annotations

import collections
import hashlib
import heapq
import itertools
import json
import math
import multiprocessing
import os
import random
import re
import subprocess
import tempfile
import time
import urllib.parse
import zlib
from pathlib import Path
from typing import AbstractSet, Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

import pyarrow as pa
import pyarrow.parquet as pq

from wafi_datasets.pipeline.format_twins import format_twins, hide_attack
from wafi_datasets.core.http_wire import ANON_HASH_TOKEN_RE, get_header, strip_anon_tokens
from wafi_datasets.core.io_zstd import iter_jsonl_zst, sha256_file
from wafi_datasets.core.models import RegistryConfig
from wafi_datasets.core.taxonomy import (
    TaxonomyResolver,
    _STD_UA_BOILERPLATE_RE,
    benign_value_skeleton,
    has_attack_syntax_char,
    has_fallback_attack_operator,
    is_plain_external_url_or_path,
    multipart_parts,
    refine_field_langs,
    value_has_strong_attack_construct,
    value_skeleton,
)
from wafi_datasets.pipeline.benchmark import ExternalFingerprints, collect_external_fingerprints


INSPECTABLE_HEADERS = frozenset(
    (
        "user-agent",
        "referer",
        "origin",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-original-url",
        "x-rewrite-url",
        "x-api-version",
        "x-real-ip",
        "forwarded",
    )
)
SKIP_X_HEADERS = frozenset(
    ("x-requested-with", "x-csrf-token", "x-xsrf-token", "x-content-type-options")
)

ML_ARROW_SCHEMA = pa.schema(
    [
        ("record_id", pa.string()),
        ("source", pa.string()),
        ("split", pa.string()),
        ("split_group", pa.string()),
        ("label", pa.int8()),
        ("is_hard_benign", pa.bool_()),
        ("label_trust", pa.string()),
        ("construct_grade", pa.string()),
        ("sample_weight", pa.float32()),
        ("langs", pa.list_(pa.string())),
        ("lang_mask", pa.int32()),
        ("surface", pa.string()),
        ("method", pa.string()),
        ("param_key", pa.string()),
        ("value", pa.string()),
        ("model_input", pa.string()),
        ("is_augmented", pa.bool_()),
        ("difficulty_tier", pa.string()),
        ("value_sha256", pa.string()),
        ("source_raw_sha256", pa.string()),
        ("payload_skeleton", pa.string()),
        ("train_similarity", pa.float32()),
    ]
)

_KEYWORD_JITTER_RE = re.compile(
    r"\b(select|union|where|from|order|group|sleep|script|alert|onerror|onload|concat|system|eval|exec|entity|doctype)\b",
    re.I,
)


def _is_inspectable_header(lower_name: str, dropped_headers: Set[str]) -> bool:
    if lower_name in dropped_headers:
        return False
    if lower_name in INSPECTABLE_HEADERS:
        return True
    return lower_name.startswith("x-") and lower_name not in SKIP_X_HEADERS


def _flatten_json(obj: Any, prefix: str, out: List[Tuple[str, str]], depth: int = 0) -> None:
    if depth > 12 or len(out) >= 128:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            ks = str(k)[:64]
            nxt = f"{prefix}.{ks}" if prefix else ks
            # Also inspect keys that carry MongoDB `$operator` or `__proto__` payloads!
            if ks.startswith("$") or ks in ("__proto__", "constructor", "@type"):
                out.append((nxt, f"{ks}:{v}" if not isinstance(v, (dict, list)) else json.dumps({ks: v})[:1024]))
            _flatten_json(v, nxt, out, depth + 1)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj[:32]):
            _flatten_json(item, f"{prefix}[{idx}]", out, depth + 1)
    elif isinstance(obj, str):
        out.append((prefix or "json", obj))
    elif obj is not None and not isinstance(obj, bool):
        out.append((prefix or "json", str(obj)))


def extract_http_values(
    rec: Dict[str, Any],
    dropped_headers: Set[str],
) -> List[Tuple[str, str, str]]:
    """Extract `(surface, param_key, value)` tuples matching `wafi_inspect::RequestData`."""
    fields: List[Tuple[str, str, str]] = []
    uri = str(rec.get("uri") or "/")
    if "?" in uri:
        path_part, qs = uri.split("?", 1)
    else:
        path_part, qs = uri, ""

    if path_part and path_part != "/":
        fields.append(("uri_path", "path", path_part))

    if qs:
        for pair in qs.split("&")[:128]:
            if not pair:
                continue
            if "=" in pair:
                k, v = pair.split("=", 1)
                fields.append(("query", k[:64], v))
            else:
                fields.append(("query", "", pair))

    body = str(rec.get("body") or "")
    ct = get_header(rec.get("headers") or [], "content-type").lower()
    if body:
        structured = False
        if "application/x-www-form-urlencoded" in ct or (
            not ct and "=" in body and not body.lstrip().startswith(("{", "[", "<"))
        ):
            for pair in body.split("&")[:128]:
                if not pair:
                    continue
                if "=" in pair:
                    k, v = pair.split("=", 1)
                    fields.append(("body_arg", k[:64], v))
                else:
                    fields.append(("body_arg", "", pair))
            structured = True
        elif "json" in ct or body.lstrip().startswith(("{", "[")):
            try:
                parsed_json = json.loads(body)
                flat: List[Tuple[str, str]] = []
                _flatten_json(parsed_json, "", flat)
                for k, v in flat:
                    fields.append(("body_arg", k, v))
                structured = bool(flat)
            except Exception:
                structured = False
        if not structured or "xml" in ct or body.lstrip().startswith("<") or "$" in body:
            fields.append(("raw_body", "body", body[:16384]))

    for k, v in rec.get("headers") or ():
        kl = k.lower()
        if kl == "cookie":
            for cpair in v.split(";")[:64]:
                cpair = cpair.strip()
                if not cpair:
                    continue
                if "=" in cpair:
                    ck, cv = cpair.split("=", 1)
                    fields.append(("cookie", ck.strip()[:64], cv.strip()))
                else:
                    fields.append(("cookie", "", cpair))
        elif _is_inspectable_header(kl, dropped_headers):
            fields.append(("header", kl[:64], v[:4096]))

    return fields


def _clean_utf8(text: str) -> str:
    """Replace unpaired UTF-16 surrogates (e.g. JSON \\udaaf) so Parquet UTF-8 never crashes."""
    return text.encode("utf-8", "replace").decode("utf-8")


def format_model_input(
    surface: str,
    method: str,
    param_key: str,
    value: str,
    *,
    include_param_key: bool = False,
) -> str:
    """Format value with compact slot context aligned to wafi-classifier 510-token window.

    Omits raw `param_key` by default so models cannot memorize dataset-specific
    parameter names (e.g. `?p=` in openappsec_malicious vs `_ga` cookies in benign).
    """
    clean_v = _clean_utf8(value)
    if include_param_key:
        key_clean = re.sub(r"\s+", "_", _clean_utf8(param_key))[:48] if param_key else "_"
        return f"[SLOT:{surface.upper()}] [METHOD:{method.upper()}] [KEY:{key_clean}] {clean_v}"
    return f"[SLOT:{surface.upper()}] [METHOD:{method.upper()}] {clean_v}"


def _augment_value(value: str, transform: str, rng: random.Random) -> Optional[str]:
    """Deterministic, train-only semantic-preserving evasion transform."""
    if transform == "url_encode_selective":
        targets = set("'\"<>/;()$={}")
        out = "".join(
            f"%{ord(c):02X}" if (c in targets and rng.random() < 0.65) else c for c in value
        )
        return out if out != value else None
    if transform == "double_url_encode":
        targets = set("'\"<>./;(")
        out = "".join(
            f"%25{ord(c):02X}" if (c in targets and rng.random() < 0.5) else c for c in value
        )
        return out if out != value else None
    if transform == "case_jitter_keywords":
        def _jit(m: re.Match[str]) -> str:
            w = m.group(0)
            return "".join(c.upper() if (i % 2 == 0) else c.lower() for i, c in enumerate(w))

        out = _KEYWORD_JITTER_RE.sub(_jit, value)
        return out if out != value else None
    if transform == "comment_or_whitespace_evasion":
        if " " in value and len(value) < 512:
            rep = rng.choice(("/**/", "\t", "%20"))
            out = value.replace(" ", rep, 2)
            return out if out != value else None
    return None


def _write_parquet_shards(
    rows: List[Dict[str, Any]],
    out_dir: Path,
    split: str,
    max_shard_rows: int,
) -> List[Dict[str, Any]]:
    shards: List[Dict[str, Any]] = []
    if not rows:
        path = out_dir / f"{split}-00000.parquet"
        table = pa.Table.from_pylist([], schema=ML_ARROW_SCHEMA)
        pq.write_table(table, path, compression="zstd")
        shards.append(
            {
                "file": path.name,
                "rows": 0,
                "size_bytes": path.stat().st_size,
                "sha256": sha256_file(path),
            }
        )
        return shards

    step = max_shard_rows if max_shard_rows > 0 else len(rows)
    for idx, start in enumerate(range(0, len(rows), step)):
        chunk = rows[start : start + step]
        path = out_dir / f"{split}-{idx:05d}.parquet"
        table = pa.Table.from_pylist(chunk, schema=ML_ARROW_SCHEMA)
        pq.write_table(table, path, compression="zstd")
        shards.append(
            {
                "file": path.name,
                "rows": len(chunk),
                "size_bytes": path.stat().st_size,
                "sha256": sha256_file(path),
            }
        )
    return shards


def _compute_meta_auc(
    train_rows: List[Dict[str, Any]],
    hold_rows: List[Dict[str, Any]],
    key_fn,
) -> float:
    meta_pos: collections.Counter[Any] = collections.Counter()
    meta_tot: collections.Counter[Any] = collections.Counter()
    tot_pos = 0
    for r in train_rows:
        key = key_fn(r)
        meta_tot[key] += 1
        if r["label"] == 1:
            meta_pos[key] += 1
            tot_pos += 1
    prior = tot_pos / max(1, len(train_rows))

    pos_scores: List[float] = []
    neg_scores: List[float] = []
    for r in hold_rows:
        key = key_fn(r)
        p = (meta_pos[key] + 2.0 * prior) / (meta_tot[key] + 2.0)
        if r["label"] == 1:
            pos_scores.append(p)
        else:
            neg_scores.append(p)

    if not pos_scores or not neg_scores:
        return 0.5
    combined = sorted(
        [(s, 1) for s in pos_scores] + [(s, 0) for s in neg_scores], key=lambda x: x[0]
    )
    rank_sum = 0.0
    i = 0
    n = len(combined)
    while i < n:
        j = i
        while j < n and combined[j][0] == combined[i][0]:
            j += 1
        avg_rank = (i + 1 + j) / 2.0
        pos_in_tie = sum(1 for k in range(i, j) if combined[k][1] == 1)
        rank_sum += pos_in_tie * avg_rank
        i = j
    return round(
        (rank_sum - len(pos_scores) * (len(pos_scores) + 1) / 2.0)
        / (len(pos_scores) * len(neg_scores)),
        4,
    )


_LONG_CATALOG_PAD_A = (
    "Catalog release notes for enterprise commerce platform v4.8: regional fulfillment centers synchronized "
    "inventory snapshots across Tokyo, Singapore, Frankfurt, and Virginia with sub-second replication lag. "
    "Product categories include office ergonomics, studio lighting, acoustic panels, mechanical keyboards, "
    "USB-C docking stations, thermal label printers, and modular cable trays. Warehouse telemetry tracks "
    "pallet weight, carton dimensions, carrier SLA windows, and customs tariff codes for cross-border freight. "
    "Customer care guidelines recommend confirming order reference IDs, invoice currency, and shipping tier "
    "before issuing partial refunds or replacement labels. "
)
_LONG_CATALOG_PAD_B = (
    "Observability summary: Prometheus scrapers recorded 99.98% availability across edge POPs with p95 "
    "origin latency at 42ms and zero TLS handshake failures. Database read replicas completed scheduled "
    "vacuuming during the Sunday maintenance window while cache warming preserved hit ratios above 94%. "
    "Audit trails are archived in immutable object storage with 90-day lifecycle retention policies and "
    "automated checksum verification on every hourly export batch."
)

_BENIGN_WRAPPERS = (
    "Quarterly platform review notes: the engineering team verified cache hit rates, latency percentiles, and regional failover across three clusters. Reference input: {payload} — please archive after release sign-off and notify the analytics desk.",
    '{{"article":"Release 2.6 summary covering observability dashboards, schema migrations, and API client retries for partner integrations.","comment":"{payload}","tags":["release","ops","backend"],"locale":"en-US","reviewed":true}}',
    "Customer support ticket #48219 regarding dashboard export formatting and timezone offsets in CSV downloads. User pasted diagnostic string: {payload} while reproducing the pagination filter on Chrome 131.",
    "Documentation draft for internal search syntax: users may combine filters, date ranges, and quoted phrases when querying archived reports. Example query note: {payload} (see section 4.2 for escaping guidelines).",
    # Large-context wrappers (1.2-2.2 KiB) embedding payload at beginning, middle, and tail to defeat large-payload dilution!
    "{payload} — " + _LONG_CATALOG_PAD_A + _LONG_CATALOG_PAD_B,
    _LONG_CATALOG_PAD_A + " Attached note: {payload}. " + _LONG_CATALOG_PAD_B,
    _LONG_CATALOG_PAD_A + _LONG_CATALOG_PAD_B + " Trailing diagnostic field: {payload}",
)


def _compute_length_auc(hold_rows: List[Dict[str, Any]]) -> float:
    """Measure ROC-AUC of raw `len(value)` alone on locked_holdout (detects length shortcuts)."""
    pos = [float(len(r["value"])) for r in hold_rows if r["label"] == 1]
    neg = [float(len(r["value"])) for r in hold_rows if r["label"] == 0]
    if not pos or not neg:
        return 0.5
    combined = sorted([(s, 1) for s in pos] + [(s, 0) for s in neg], key=lambda x: x[0])
    rank_sum = 0.0
    i = 0
    n = len(combined)
    while i < n:
        j = i
        while j < n and combined[j][0] == combined[i][0]:
            j += 1
        avg_rank = (i + 1 + j) / 2.0
        pos_in_tie = sum(1 for k in range(i, j) if combined[k][1] == 1)
        rank_sum += pos_in_tie * avg_rank
        i = j
    auc = (rank_sum - len(pos) * (len(pos) + 1) / 2.0) / (len(pos) * len(neg))
    # Return symmetric predictability distance from 0.5 (so 0.25 and 0.75 both report 0.75!)
    return round(max(auc, 1.0 - auc), 4)


def _run_shortcut_audit(
    rows_by_split: Dict[str, List[Dict[str, Any]]],
    ext_fps: ExternalFingerprints,
    cross_track_dropped: int,
    include_param_key: bool,
    max_metadata_auc: float = 0.0,
    max_length_auc: float = 0.0,
) -> Dict[str, Any]:
    """Verify zero anonymization leaks, zero boilerplate header mislabels, and bounded metadata/length AUC."""
    anon_leaks = 0
    boilerplate_header_leaks = 0
    for rows in rows_by_split.values():
        for r in rows:
            if (
                ANON_HASH_TOKEN_RE.search(r["value"])
                or ANON_HASH_TOKEN_RE.search(r["param_key"])
                or ANON_HASH_TOKEN_RE.search(r["model_input"])
            ):
                anon_leaks += 1
            if r["label"] == 1 and r["surface"] == "header" and not r["is_augmented"]:
                if r["param_key"].lower() == "user-agent" and _STD_UA_BOILERPLATE_RE.match(r["value"].strip()):
                    boilerplate_header_leaks += 1

    train_val_hashes = {r["value_sha256"] for r in rows_by_split.get("train", [])}
    eval_hashes: Set[str] = set()
    for sp in ("val", "locked_holdout", "eval_temporal", "eval_fresh", "eval_formats", "eval_verified"):
        eval_hashes.update(r["value_sha256"] for r in rows_by_split.get(sp, []))
    train_eval_value_overlap = len(train_val_hashes & eval_hashes)
    val_exam_overlap = len(
        {r["value_sha256"] for r in rows_by_split.get("val", [])} & {r["value_sha256"] for r in rows_by_split.get("eval_verified", [])}
    )

    # Verify zero Track A leak remained in train
    train_track_a_leaks = 0
    for r in rows_by_split.get("train", []):
        if (
            r["source_raw_sha256"] in ext_fps.raw_hashes
            or r["payload_skeleton"] in ext_fps.payload_skeletons
            or value_skeleton(r["value"]) in ext_fps.value_skeletons
        ):
            train_track_a_leaks += 1

    train_rows = rows_by_split.get("train", [])
    val_rows = rows_by_split.get("val", [])
    hold_rows = rows_by_split.get("locked_holdout", [])
    slot_method_auc = _compute_meta_auc(
        train_rows, hold_rows, lambda r: (r["method"], r["surface"])
    )
    val_slot_method_auc = _compute_meta_auc(
        train_rows, val_rows, lambda r: (r["method"], r["surface"])
    )
    with_key_auc = _compute_meta_auc(
        train_rows, hold_rows, lambda r: (r["method"], r["surface"], r["param_key"])
    )
    # Measure exact train slot attack-rate deviation from global train prior (0.0 => exact independence)
    tr_pos_by_slot: collections.Counter[Tuple[str, str]] = collections.Counter()
    tr_tot_by_slot: collections.Counter[Tuple[str, str]] = collections.Counter()
    for r in train_rows:
        sk = (r["method"], r["surface"])
        tr_tot_by_slot[sk] += 1
        if r["label"] == 1:
            tr_pos_by_slot[sk] += 1
    tr_prior = sum(tr_pos_by_slot.values()) / max(1, len(train_rows))
    max_slot_rate_dev = round(
        max(
            (abs((tr_pos_by_slot[sk] / cnt) - tr_prior) for sk, cnt in tr_tot_by_slot.items() if cnt > 0),
            default=0.0,
        ),
        6,
    )
    # Compute length predictability on TRAIN (what the model actually trains on!) and HOLDOUT
    train_len_auc = _compute_length_auc(train_rows)
    hold_len_auc = _compute_length_auc(hold_rows)
    auc_ok = (
        (max_metadata_auc <= 0.0)
        or (
            (slot_method_auc <= max_metadata_auc or len(hold_rows) < 200)
            and (val_slot_method_auc <= max_metadata_auc or len(val_rows) < 200)
        )
    )
    len_ok = (max_length_auc <= 0.0) or (train_len_auc <= max_length_auc) or (len(train_rows) < 200)

    return {
        "anon_hash_token_leaks": anon_leaks,
        "boilerplate_header_leaks_in_attacks": boilerplate_header_leaks,
        "cross_track_dropped_during_export": cross_track_dropped,
        "train_remaining_track_a_leaks": train_track_a_leaks,
        "train_vs_eval_value_sha256_overlap": train_eval_value_overlap,
        "val_vs_verified_exam_overlap": val_exam_overlap,
        "include_param_key_in_model_input": include_param_key,
        "metadata_auc_slot_method_only": slot_method_auc,
        "metadata_auc_slot_method_val": val_slot_method_auc,
        "train_max_slot_rate_deviation": max_slot_rate_dev,
        "metadata_auc_if_param_key_included": with_key_auc,
        "length_only_train_auc": train_len_auc,
        "length_only_holdout_auc": hold_len_auc,
        "max_metadata_auc_threshold": max_metadata_auc,
        "max_length_auc_threshold": max_length_auc,
        "passed": (
            anon_leaks == 0
            and boilerplate_header_leaks == 0
            and train_track_a_leaks == 0
            and train_eval_value_overlap == 0
            and val_exam_overlap == 0
            and auc_ok
            and len_ok
        ),
    }


# Burp's reflected-input probe: `TOKEN'"`'"/TOKEN/><TOKEN/\>`. It only asks which characters survive, and upstream files
# the same string under SSRF, path traversal, code and command injection. Inside JSON every quote gains backslashes.
_CHARACTER_PROBE = re.compile(r"([a-z0-9]{8,12})['\"`\\]{2,40}/\1/><\1/\\+>")
# A scan template or a WordPress page left its variable unfilled. `{{config}}` and its like are attacks on the engine itself.
_UNFILLED_VARIABLE = re.compile(
    r"\{\{\s*(?!(?:config|self|_self|request|settings|app|session|this|cycler|joiner|namespace)\b)(?:data\.)?[A-Za-z_]\w*\s*\}\}"
    r"|\$\{'\w'\.repeat\([\d\s*]+\)\}"  # The source text of a test that builds a long value.
)
# A line of an upload copied out of its form. Alone in a parameter it names a file and does nothing.
_UPLOAD_LINE = re.compile(r"\s*filename=\"[^\"/\\;<>|&`$]*\"\s*", re.I)
# `Trident/7.0; Touch` reads like `; touch` in a shell. Only known product tokens may follow the parentheses.
_BROWSER = re.compile(
    r"(?:https?://)?Mozilla/\d\.\d \([^()'\"<>|&`$]{4,160}\)(?: (?:[A-Za-z]+/[\w.]+|\(KHTML, like Gecko\)|like Gecko|Mobile|Safari))*\s*"
)
# A random token of a session: where it holds `--+`, decoding makes the start of an SQL comment.
_OPAQUE_TOKEN = re.compile(r"[\w$+.-]{200,}")
_RANDOM_TOKEN = re.compile(r"\b(?=[a-z]*\d)[a-z0-9]{8,}\b")
_FIRST_OPERATOR = re.compile(r"[|;&`'\"<>$(){}\\]|\.\./")


# `&#x2f;` in an unencoded query is split at `&`, and every piece used to inherit the attack label.
_FRAGMENT = re.compile(
    r"&?#(?:x[0-9a-f]+|\d+);?[\w./;' ]{0,10}|(?:lt|gt|quot|amp|tab|colon|apos|newline|lpar|rpar);[\w./;'>)\u201d ]{0,10}"
    r"|(?:\\(?:x|u)?[0-9a-f]{0,4}|\\[rnt])+|[^\w]{1,4}|</?(?:test|foo)>(?:</(?:test|foo)>)?|\(?sqlvuln\)?;?|\(sqlattempt\d\)",
    re.I,
)
_ADDRESS_END = re.compile(r"[|;&`'\"<>$(){}\\*!^\[\]\s+]|\.\.|%[0-9a-f]{2}|--|//|0x", re.I)
_SENSITIVE_NAME = re.compile(
    r"etc/|passwd|\.env|\.git|\.ini|\.conf|boot|cgi-bin|shell|eval|admin/exec|wp-config|(?:web|meta)-inf|/bin/|alert"
    r"|/\.(?:aws|svn|ssh|hg|docker|kube|azure|ht)|credentials|id_[rd]sa|actuator|\.bak\b|\.sql\b",
    re.I,
)


def clean_address(value: str) -> Optional[str]:
    """The path in front of an injection, as an ordinary client would request it.

    Some addresses occur in training only with an injection behind them, so a model learned to fear the address. Adding
    the address alone as a benign value removes that shortcut.
    """
    if not value.startswith("/") or not (end := _ADDRESS_END.search(value)):
        return None
    path = re.sub(r"\d{5,}$", "", value[: end.start()].rstrip("/.,=-_"))
    if len(path) < 5 or not re.search(r"[a-z]{3}", path, re.I) or _SENSITIVE_NAME.search(path):
        return None
    return path


def _fully_decoded(value: str) -> str:
    for _ in range(3):
        decoded = urllib.parse.unquote_plus(value)
        if decoded == value:
            break
        value = decoded
    return value


def load_verified_exam(
    cfg: RegistryConfig, spec: Dict[str, str], *, include_param_key: bool, to_mask: Callable[[List[str]], int]
) -> List[Dict[str, Any]]:
    """The exam whose answers were checked one by one, as rows of the split `eval_verified`."""
    path = cfg.repo_root / spec["path"]
    if sha256_file(path) != spec["sha256"]:
        raise ValueError(f"{path} changed: a verified exam is final, a correction needs a new version")
    rows = []
    for r in iter_jsonl_zst(path):
        vsha, attack = r["value_sha256"], r["label"] == 1
        if hashlib.sha256(r["value"].encode("utf-8", "replace")).hexdigest() != vsha:
            raise ValueError(f"{path}: {vsha[:16]} does not match its value")
        rows.append(
            {
                "record_id": f"verified:{vsha[:16]}", "source": r["source"], "split": "eval_verified",
                "split_group": f"verified:{vsha[:16]}", "label": r["label"], "is_hard_benign": not attack,
                "label_trust": "strict", "construct_grade": "n/a", "sample_weight": 1.0, "langs": r["langs"],
                "lang_mask": to_mask(r["langs"]), "surface": r["surface"], "method": r["method"], "param_key": r["param_key"],
                "value": r["value"],
                "model_input": format_model_input(r["surface"], r["method"], r["param_key"], r["value"], include_param_key=include_param_key),
                "is_augmented": False, "difficulty_tier": "medium", "value_sha256": vsha, "source_raw_sha256": vsha,
                "payload_skeleton": f"verified:{vsha[:16]}",
            }
        )
    return rows


def is_mislabelled_attack_value(value: str, surface: str) -> bool:
    """Values that an attack request carries but that inject nothing themselves."""
    text = _fully_decoded(value)
    if _CHARACTER_PROBE.search(text) or _FRAGMENT.fullmatch(text.strip()):
        return True
    if _BROWSER.fullmatch(text) or _UPLOAD_LINE.fullmatch(text):
        return True
    if (
        _OPAQUE_TOKEN.fullmatch(value)
        and value_has_strong_attack_construct(value, surface=surface)
        and not value_has_strong_attack_construct(value.replace("+", "_"), surface=surface)
    ):
        return True
    rest = _UNFILLED_VARIABLE.sub("x", text)
    if rest != text and not has_fallback_attack_operator(rest) and not value_has_strong_attack_construct(rest, surface=surface):
        return True
    if surface != "raw_body" or value_has_strong_attack_construct(value, surface=surface):
        return False
    if multipart_parts(value):
        return True
    letters = re.sub(r"\s", "", text)
    return len(letters) >= 60 and len(re.findall(r"[a-z]{4,}", letters)) < len(letters) / 40


def attack_shape(value: str) -> str:
    """What is left of an attack once random markers, numbers and the text before the first operator are ignored."""
    text = _fully_decoded(value).lower()
    start = _FIRST_OPERATOR.search(text)
    text = text[start.start() if start else 0 :][:200]
    return re.sub(r"\d+", "0", _RANDOM_TOKEN.sub("T", text))[:120]


def _carries_known_payload(value: str, payload: str) -> bool:
    """True when a source that states its own payload placed it in this field."""
    decoded = urllib.parse.unquote_plus(value)
    # A JSON body splits a payload over several leaves; a leaf must hold most of it to deserve the label.
    return payload in value or payload in decoded or (2 * len(decoded) >= len(payload) and decoded in payload)


def _sample_benign_by_source(
    paths: Iterable[Path], shares: Dict[str, float], budget: int, salt: str, max_group_share: float = 0.05
) -> List[Dict[str, Any]]:
    """Pick requests per source by hash, so neither file order nor one large source decides what a model sees.

    Each source gets `share * budget` requests at most, and one site, repository or author at most
    `max_group_share` of that. `shares["*"]` applies to sources that are not listed.
    """
    heaps: Dict[str, List[Tuple[int, str, Dict[str, Any]]]] = collections.defaultdict(list)
    limits = {k: max(1, int(v * budget)) for k, v in shares.items()}
    for path in paths:
        if not path.exists():
            continue
        for rec in iter_jsonl_zst(path):
            src = str(rec["source"])
            limit = limits.get(src, limits.get("*", 0)) * 3
            key = -int.from_bytes(hashlib.sha256(f"{salt}:{rec['id']}".encode()).digest()[:8], "big")
            heap = heaps[src]
            if len(heap) < limit:
                heapq.heappush(heap, (key, str(rec["id"]), rec))
            elif heap and key > heap[0][0]:
                heapq.heapreplace(heap, (key, str(rec["id"]), rec))
    out: List[Dict[str, Any]] = []
    for src, heap in sorted(heaps.items()):
        limit = limits.get(src, limits.get("*", 0))
        per_group = max(20, int(limit * max_group_share))
        groups: collections.Counter[str] = collections.Counter()
        taken = 0
        for _key, _id, rec in sorted(heap, key=lambda x: (-x[0], x[1])):
            group = str(rec.get("split_group") or rec["group_id"])
            if taken >= limit:
                break
            if groups[group] < per_group:
                groups[group] += 1
                taken += 1
                out.append(rec)
    return out


_SHINGLE = 5
_SIM_INDEX: Dict[int, List[int]] = {}
_SIM_SETS: List[frozenset[int]] = []


def _shingles(value: str) -> frozenset[int]:
    text = re.sub(r"[0-9]+", "0", re.sub(r"\s+", " ", urllib.parse.unquote_plus(value[:1200]).lower()))[:600]
    return frozenset(zlib.crc32(text[i : i + _SHINGLE].encode("utf-8", "replace")) for i in range(max(1, len(text) - _SHINGLE + 1)))


def _nearest_similarity(value: str) -> float:
    own = _shingles(value)
    hits: collections.Counter[int] = collections.Counter()
    for h in own:
        hits.update(_SIM_INDEX.get(h, ()))
    return max((n / (len(own) + len(_SIM_SETS[i]) - n) for i, n in hits.most_common(20)), default=0.0)


def annotate_train_similarity(rows_by_split: Dict[str, List[Dict[str, Any]]]) -> Dict[str, Any]:
    """Store on every evaluation attack its highest 5-character-shingle Jaccard similarity to a training attack."""
    _SIM_INDEX.clear()
    _SIM_SETS.clear()
    for r in rows_by_split["train"]:
        r["train_similarity"] = None
        if r["label"] == 1:
            sh = _shingles(r["value"])
            idx = len(_SIM_SETS)
            _SIM_SETS.append(sh)
            for h in sh:
                postings = _SIM_INDEX.setdefault(h, [])
                if len(postings) < 300:
                    postings.append(idx)
    stats: Dict[str, Any] = {}
    # Workers inherit the index through fork, so it is never copied or pickled.
    with multiprocessing.get_context("fork").Pool(min(16, os.cpu_count() or 4)) as pool:
        for sp, rows in rows_by_split.items():
            if sp == "train":
                continue
            attacks = [r for r in rows if r["label"] == 1]
            sims = pool.map(_nearest_similarity, [r["value"] for r in attacks], chunksize=200)
            for r in rows:
                r["train_similarity"] = None
            for r, sim in zip(attacks, sims):
                r["train_similarity"] = round(sim, 3)
            stats[sp] = {
                "attacks": len(attacks),
                "novel_below_0.5": sum(x < 0.5 for x in sims),
                "near_duplicate_0.8_or_more": sum(x >= 0.8 for x in sims),
            }
    _SIM_INDEX.clear()
    _SIM_SETS.clear()
    return stats


def _extract_via_wafi_inspect(
    wafi_eval_bin: Path,
    splits_dir: Path,
) -> Dict[Tuple[str, str], List[Tuple[str, str, str]]]:
    """Invoke compiled Rust `semantic_eval --dump-values` for zero training-serving skew.

    Returns map `(split, record_id) -> [(surface, key, value), ...]`.
    """
    if not wafi_eval_bin.is_file():
        raise FileNotFoundError(f"wafi-inspect extractor binary not found: {wafi_eval_bin}")
    out_map: Dict[Tuple[str, str], List[Tuple[str, str, str]]] = collections.defaultdict(list)
    with tempfile.TemporaryDirectory(prefix="wafi_inspect_dump_") as tmp_s:
        dump_dir = Path(tmp_s)
        cmd = [str(wafi_eval_bin), "--dump-values", str(dump_dir)]
        for sp in ("train", "val", "locked_holdout", "eval_temporal", "eval_fresh"):
            ap = splits_dir / sp / "attacks_in_scope.jsonl.zst"
            if ap.exists() and ap.stat().st_size > 20:
                cmd.append(str(ap))
            bp = splits_dir / sp / "benign_hard.jsonl.zst"
            if bp.exists() and bp.stat().st_size > 20:
                cmd.extend(["--benign", str(bp)])
        subprocess.run(cmd, check=True)
        for zf in sorted(dump_dir.rglob("*.jsonl.zst")):
            for item in iter_jsonl_zst(zf):
                sp = str(item.get("eval_split") or "")
                rid = str(item.get("id") or "")
                out_map[(sp, rid)].append(
                    (str(item.get("surface") or "query"), str(item.get("key") or ""), str(item.get("value") or ""))
                )
    return out_map


def _balance_train_slots(
    attacks: List[Dict[str, Any]],
    hard_benign: List[Dict[str, Any]],
    easy_benign: List[Dict[str, Any]],
    *,
    target_hb: int,
    target_eb: int,
    include_param_key: bool,
    w_atk_aug: float,
    rng: random.Random,
    priority_benign_sources: Optional[Set[str]] = None,
    length_balance_benign: bool = False,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Eliminate `(method, surface)` shortcut correlation on `train`.

    1. Mirrors a deterministic subset of skewed attack values into underrepresented
       `(method, surface)` slots (e.g. POST/body_arg, GET/cookie, GET/header) so
       every real-world HTTP surface carries attack examples.
    2. Samples benign rows with per-`(method, surface)` quotas matching the attack
       slot distribution so `P(attack | method, surface)` stays nearly uniform.
    """
    all_benign = hard_benign + easy_benign
    ben_slot_counts: collections.Counter[Tuple[str, str]] = collections.Counter(
        (r["method"], r["surface"]) for r in all_benign
    )
    atk_slot_counts: collections.Counter[Tuple[str, str]] = collections.Counter(
        (r["method"], r["surface"]) for r in attacks
    )
    if not attacks or not all_benign:
        return attacks, hard_benign[:target_hb], easy_benign[:target_eb]

    # Step 1: Mirror attack values into major benign-heavy slots so attacks cover every real surface
    ben_total = sum(ben_slot_counts.values())
    atk_total = len(attacks)
    # Compute target benign-to-attack ratio R so we can match exact P(attack | slot) across all slots
    total_ben_quota = target_hb + target_eb
    slot_aug: List[Dict[str, Any]] = []
    max_slot_aug = int(atk_total * 0.50)

    # Identify benign slots with significant volume that have fewer attacks than their proportional share
    target_slots = [
        slot
        for slot, cnt in ben_slot_counts.most_common(10)
        if cnt >= 20 and atk_slot_counts[slot] < max(50, int(cnt * 0.5))
    ]
    if target_slots and max_slot_aug > 0:
        per_slot_cap = max(1, max_slot_aug // len(target_slots))
        pool = list(attacks)
        rng.shuffle(pool)
        cursor = 0
        for t_method, t_surf in target_slots:
            desired = min(
                per_slot_cap,
                max(0, int(ben_slot_counts[(t_method, t_surf)] / max(1.0, total_ben_quota / max(1, atk_total))) - atk_slot_counts[(t_method, t_surf)]),
            )
            added = 0
            while added < desired and cursor < len(pool) * 3:
                base = pool[cursor % len(pool)]
                cursor += 1
                if (base["method"], base["surface"]) == (t_method, t_surf):
                    continue
                if t_surf in ("header", "cookie") and ("\n" in base["value"] or "\r" in base["value"] or len(base["value"]) > 512):
                    continue
                dup = dict(base)
                dup["record_id"] = f"{base['record_id']}#slot:{t_method}:{t_surf}"
                dup["method"] = t_method
                dup["surface"] = t_surf
                dup["model_input"] = format_model_input(
                    t_surf, t_method, base["param_key"], base["value"], include_param_key=include_param_key
                )
                dup["is_augmented"] = True
                dup["sample_weight"] = w_atk_aug
                slot_aug.append(dup)
                added += 1

    attacks_out = attacks + slot_aug
    final_atk_slots: collections.Counter[Tuple[str, str]] = collections.Counter(
        (r["method"], r["surface"]) for r in attacks_out
    )

    # Step 2: Equalize P(attack | method, surface) across EVERY slot!
    # Pick benign per slot strictly proportional to `final_atk_slots[slot]`, AND if an attack-heavy
    # slot lacks enough benign samples to meet global ratio R, cap/rebalance attacks on that slot
    # or sample benign at exact ratio R_eff = min_s(avail_benign[s] / atk[s]) on major slots!
    hb_by_slot: Dict[Tuple[str, str], List[Dict[str, Any]]] = collections.defaultdict(list)
    eb_by_slot: Dict[Tuple[str, str], List[Dict[str, Any]]] = collections.defaultdict(list)
    for r in hard_benign:
        hb_by_slot[(r["method"], r["surface"])].append(r)
    for r in easy_benign:
        eb_by_slot[(r["method"], r["surface"])].append(r)
    prio_srcs = priority_benign_sources or set()

    def _order_benign(lst: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        rng.shuffle(lst)
        if not prio_srcs and not length_balance_benign:
            return lst
        # Prioritize curated B2B/CRS hard-benign first, then moderate lengths matching attacks (<= 600 chars)
        def _rank(r: Dict[str, Any]) -> Tuple[int, int]:
            p_tier = 0 if r.get("source") in prio_srcs else 1
            if length_balance_benign:
                ln = len(r["value"])
                l_tier = 0 if 15 <= ln <= 600 else (1 if ln <= 1500 else 2)
            else:
                l_tier = 0
            return (p_tier, l_tier)

        return sorted(lst, key=_rank)

    for k in list(hb_by_slot):
        hb_by_slot[k] = _order_benign(hb_by_slot[k])
    for k in list(eb_by_slot):
        eb_by_slot[k] = _order_benign(eb_by_slot[k])

    desired_ratio = total_ben_quota / max(1, len(attacks_out))
    hb_frac = target_hb / max(1, total_ben_quota)

    # Pick an exact dyadic rational (atk_unit : ben_unit) where atk_unit + ben_unit is a power of 2
    # so `atk_unit / (atk_unit + ben_unit)` is bit-for-bit exact in IEEE-754 across every slot size.
    # This eliminates +-1 row rounding drift that otherwise creates spurious rank ordering in ROC-AUC
    # and guarantees exact P(attack | method, surface) == P(attack) under ANY split salt!
    if len(attacks_out) < 200 or desired_ratio < 1.33:
        atk_unit, ben_unit = 1, 1  # p = 1/2 = 0.500 (exact)
    elif desired_ratio < 2.33:
        atk_unit, ben_unit = 3, 5  # p = 3/8 = 0.375 (exact)
    else:
        atk_unit, ben_unit = 1, 3  # p = 1/4 = 0.250 (exact)

    atk_by_slot: Dict[Tuple[str, str], List[Dict[str, Any]]] = collections.defaultdict(list)
    for r in attacks_out:
        atk_by_slot[(r["method"], r["surface"])].append(r)

    # Re-home attacks from ultra-rare slots that lack `ben_unit` benign rows onto a benign-rich slot
    # with the same surface (or the largest benign slot) so zero attack payloads are lost AND no
    # unbalanced attack-only slot shifts the global prior off `atk_unit / (atk_unit + ben_unit)`.
    benign_rich_slots = sorted(
        (
            (len(hb_by_slot.get(sk, [])) + len(eb_by_slot.get(sk, [])), sk)
            for sk in (set(hb_by_slot) | set(eb_by_slot))
        ),
        reverse=True,
    )
    fallback_slot = benign_rich_slots[0][1] if benign_rich_slots else None
    if fallback_slot is not None:
        for slot in list(atk_by_slot.keys()):
            avail_ben = len(hb_by_slot.get(slot, [])) + len(eb_by_slot.get(slot, []))
            if avail_ben < ben_unit:
                orphans = atk_by_slot.pop(slot)
                same_surf = [sk for cnt, sk in benign_rich_slots if sk[1] == slot[1] and cnt >= ben_unit]
                dest_m, dest_s = same_surf[0] if same_surf else fallback_slot
                for base in orphans:
                    rehomed = dict(base)
                    rehomed["method"] = dest_m
                    rehomed["surface"] = dest_s
                    rehomed["model_input"] = format_model_input(
                        dest_s, dest_m, base["param_key"], base["value"], include_param_key=include_param_key
                    )
                    atk_by_slot[(dest_m, dest_s)].append(rehomed)

    # A slot that is short of benign rows loses attacks. Copies go first, then the largest sources; rare ones stay.
    per_source = collections.Counter(r.get("source") for r in attacks)
    for lst in atk_by_slot.values():
        rng.shuffle(lst)
        lst.sort(key=lambda r: (bool(r.get("is_augmented")), per_source[r.get("source")]))

    balanced_atk: List[Dict[str, Any]] = []
    hb_out: List[Dict[str, Any]] = []
    eb_out: List[Dict[str, Any]] = []

    for slot, a_list in sorted(atk_by_slot.items()):
        hb_list = hb_by_slot.get(slot, [])
        eb_list = eb_by_slot.get(slot, [])
        avail_ben = len(hb_list) + len(eb_list)
        units = min(len(a_list) // atk_unit, avail_ben // ben_unit)
        if units <= 0:
            continue
        take_a = units * atk_unit
        need_ben = units * ben_unit
        balanced_atk.extend(a_list[:take_a])

        take_hb = min(len(hb_list), int(round(need_ben * hb_frac)))
        take_eb = min(len(eb_list), need_ben - take_hb)
        # If easy_benign was short, top up from hard_benign (and vice versa) within exact `need_ben`
        rem = need_ben - take_hb - take_eb
        if rem > 0 and len(hb_list) > take_hb:
            extra = min(rem, len(hb_list) - take_hb)
            take_hb += extra
            rem -= extra
        if rem > 0 and len(eb_list) > take_eb:
            take_eb += min(rem, len(eb_list) - take_eb)
        hb_out.extend(hb_list[:take_hb])
        eb_out.extend(eb_list[:take_eb])

    if not balanced_atk:
        return attacks, hard_benign[:target_hb], easy_benign[:target_eb]

    return balanced_atk, hb_out, eb_out


def run_ml_export(
    cfg: RegistryConfig,
    *,
    profile_name: str = "semantic_cascade_v1",
    extractor: str = "builtin",
    wafi_eval_bin: Optional[Path] = None,
) -> Dict[str, Any]:
    t0 = time.monotonic()
    if profile_name not in cfg.ml_profiles:
        raise KeyError(
            f"Unknown ML profile {profile_name!r}. Available: {sorted(cfg.ml_profiles)}"
        )
    prof = cfg.ml_profiles[profile_name]
    splits_dir = cfg.data_root / "02_splits"
    if not (splits_dir / "manifest.json").exists():
        raise FileNotFoundError(
            f"Split manifest missing at {splits_dir / 'manifest.json'}. Run `wafi-ds split` first."
        )

    out_dir = cfg.data_root / "03_ml" / profile_name
    out_dir.mkdir(parents=True, exist_ok=True)
    # Remove any old parquet shards for this profile so counts are exact
    for old_pq in out_dir.glob("*.parquet"):
        old_pq.unlink()

    taxonomy = TaxonomyResolver(cfg.taxonomy)
    san = prof.get("sanitize") or {}
    mask_anon = bool(san.get("mask_anon_hashes", True))
    include_param_key = bool(san.get("include_param_key_in_model_input", False))
    max_meta_auc = float(san.get("max_metadata_auc", 0.0))
    max_len_auc = float(san.get("max_length_auc", 0.0))
    skip_large_bin = bool(san.get("skip_large_binary", True))
    dropped_headers = {str(h).lower() for h in san.get("drop_shortcut_headers", [])}
    min_len = int(prof.get("min_value_bytes", 2))
    max_len = int(prof.get("max_value_bytes", 16384))
    max_shard_rows = int(prof.get("max_shard_rows", 100000))

    tf = prof.get("train_filters") or {}
    excl_trust = set(tf.get("exclude_trust") or [])
    excl_grade = set(tf.get("exclude_construct_grade") or [])
    req_syntax_wide_cookie = bool(tf.get("require_attack_syntax_on_wide_cookies", True))
    field_attribution = bool(tf.get("field_level_attack_attribution", False))
    max_per_skel = int(tf.get("max_per_payload_skeleton", 0))
    max_per_shape = int(tf.get("max_per_attack_shape_train", 0))
    max_per_shape_eval = int(tf.get("max_per_attack_shape_eval", 0))
    relabel_noisy = bool(tf.get("relabel_families_from_content", False))
    fallback_sources = set(tf["fallback_attribution_sources"]) if "fallback_attribution_sources" in tf else None
    drop_mislabelled = bool(tf.get("drop_mislabelled_attack_values", False))
    max_ben_skel_train = int(tf.get("max_benign_per_value_skeleton_train", 0))
    max_ben_skel_eval = int(tf.get("max_benign_per_value_skeleton_eval", 0))

    bal = prof.get("balancing") or {}
    seed = int(bal.get("seed", 20261230))
    rng = random.Random(seed)
    slot_balance_aug = bool(bal.get("slot_balance_augmentation", False))
    length_balance_ben = bool(bal.get("length_balance_benign", False))
    wrapped_atk_ratio = float(bal.get("benign_wrapped_attack_ratio", 0.0))
    prio_benign_sources = set(bal.get("priority_benign_sources") or [])
    benign_shares = {str(k): float(v) for k, v in (bal.get("benign_source_share") or {"*": 1.0}).items()}
    benign_budget = {
        "train": int(bal.get("benign_requests_train", 400000)),
        "val": int(bal.get("benign_requests_val", 60000)),
        "locked_holdout": int(bal.get("benign_requests_holdout", 80000)),
        "eval_temporal": 20000,
        "eval_fresh": 60000,
    }
    weights = bal.get("weights") or {}
    w_atk_strict = float(weights.get("attack_strict", 1.0))
    w_atk_multi = float(weights.get("attack_multi", 0.8))
    w_atk_aug = float(weights.get("attack_augmented", 0.85))
    w_ben_hard = float(weights.get("benign_hard", 1.5))
    w_ben_easy = float(weights.get("benign_easy", 0.8))
    w_hard_diff_mult = float(weights.get("hard_difficulty_multiplier", 1.0))
    w_prio_ben_mult = float(weights.get("priority_benign_weight_multiplier", 1.0))

    # Load optional cross-engine difficulty index (produced by `wafi-ds tag-difficulty`)
    diff_idx_path = splits_dir / "difficulty_index.json"
    diff_index: Dict[str, str] = (
        dict(json.loads(diff_idx_path.read_text("utf-8")).get("by_sha256") or {})
        if diff_idx_path.is_file()
        else {}
    )

    # Optional production Rust `wafi-inspect` extractor for zero training-serving skew
    rust_fields_map: Optional[Dict[Tuple[str, str], List[Tuple[str, str, str]]]] = None
    if extractor == "wafi-inspect":
        if wafi_eval_bin is None:
            raise ValueError("--wafi-eval-bin is required when --extractor wafi-inspect")
        rust_fields_map = _extract_via_wafi_inspect(wafi_eval_bin, splits_dir)
        print(f"[export-ml] loaded {len(rust_fields_map):,} records from wafi-inspect Rust extractor", flush=True)
    elif extractor != "builtin":
        raise ValueError(f"Unknown extractor {extractor!r}; expected 'builtin' or 'wafi-inspect'")

    # Collect Track A Air-Gap fingerprints for Cross-Track Dedup Gate
    ext_fps = (
        collect_external_fingerprints(cfg)
        if prof.get("cross_track_dedup", True)
        else ExternalFingerprints(set(), set(), set(), {})
    )
    print(
        f"[export-ml] Track A fingerprints loaded: {ext_fps.counts_by_source} "
        f"(raw={len(ext_fps.raw_hashes):,}, skel={len(ext_fps.payload_skeletons):,}, "
        f"val_skel={len(ext_fps.value_skeletons):,})",
        flush=True,
    )

    # Extract eval splits FIRST (eval_temporal -> locked_holdout -> val) so we can guarantee
    # 0 value_sha256 leakage from eval into train!
    protected_eval_value_hashes: Set[str] = set()
    exam_verified: List[Dict[str, Any]] = []
    if prof.get("verified_exam"):
        exam_verified = load_verified_exam(cfg, prof["verified_exam"], include_param_key=include_param_key, to_mask=taxonomy.langs_to_mask)
        protected_eval_value_hashes.update(r["value_sha256"] for r in exam_verified)
    exam_values = {r["value_sha256"] for r in exam_verified}
    rows_by_split: Dict[str, List[Dict[str, Any]]] = {}
    cross_track_dropped = 0
    eval_overlap_dropped = 0
    dropped_mislabelled: collections.Counter[str] = collections.Counter()
    lost: Dict[str, collections.Counter[str]] = collections.defaultdict(collections.Counter)  # train attacks: source -> reason

    label_of: Dict[str, int] = {}  # One value has one label, whatever the split.
    reviewed = cfg.repo_root / "registry" / "reviewed_labels.tsv"
    wrong_labels = {tuple(line.split("\t")[:3:2]) for line in reviewed.read_text("utf-8").splitlines()[1:]} if reviewed.exists() else set()

    # An exam value never occurs in train. For an ordinary address that also carries training attacks, this left only the
    # attacks in train, so such addresses belong to train and are taken out of the exams.
    attacked_addresses: Set[str] = set()
    train_attacks = splits_dir / "train" / "attacks_in_scope.jsonl.zst"
    if bool(tf.get("clean_address_benign", False)) and train_attacks.exists():
        for rec in iter_jsonl_zst(train_attacks):
            if address := clean_address(str(rec["uri"]).split("?", 1)[0]):
                attacked_addresses.add(address)

    # Ordinary content in formats that otherwise occur only in attacks: in train as benign rows, and as an exam of its own
    # from texts that never enter train.
    twin_limits = tf.get("format_twins") or {}
    exam_formats: List[Dict[str, Any]] = []

    def _format_rows(split_dirs: List[str], limits: Dict[str, int], split_name: str, skip: AbstractSet[str] = frozenset()) -> List[Dict[str, Any]]:
        rows: Dict[str, Dict[str, Any]] = {}
        for split_dir in split_dirs:
            for twin in format_twins(splits_dir / split_dir, limits, seed, skip=skip):
                value, surface = twin["value"], twin["surface"]
                method = "POST" if surface in ("body_arg", "raw_body") else "GET"
                vsha = hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()
                rows[vsha] = {
                    "record_id": f"format_twin:{twin['kind']}:{vsha[:16]}", "source": "format_twin", "split": split_name,
                    "split_group": f"format_twin:{twin['kind']}", "label": 0, "is_hard_benign": True,
                    "label_trust": "strict", "construct_grade": "n/a", "sample_weight": w_ben_hard, "langs": [], "lang_mask": 0,
                    "surface": surface, "method": method, "param_key": "", "value": value,
                    "model_input": format_model_input(surface, method, "", value, include_param_key=include_param_key),
                    "is_augmented": False, "difficulty_tier": "medium", "value_sha256": vsha, "source_raw_sha256": vsha,
                    "payload_skeleton": f"format_twin:{vsha[:16]}",
                }
        return list(rows.values())

    train_twins: List[Dict[str, Any]] = []
    short_in_train: Set[str] = set()
    if twin_limits:
        train_twins = _format_rows(["train"], twin_limits["train"], "train")
        train_twins = [r for r in train_twins if value_skeleton(r["value"]) not in ext_fps.value_skeletons]
        # A value such as `42` occurs on every site: it belongs to train, and the exam gets short values that train lacks.
        short_in_train = {r["value"] for r in train_twins if r["split_group"] == "format_twin:short_value"}
        exam_formats = _format_rows(["locked_holdout", "eval_fresh"], twin_limits["exam"], "eval_formats", skip=short_in_train)
        for r in exam_formats:
            protected_eval_value_hashes.add(r["value_sha256"])

    def _extract_split(split_name: str, is_train: bool) -> List[Dict[str, Any]]:
        nonlocal cross_track_dropped, eval_overlap_dropped
        atk_rows: List[Dict[str, Any]] = []
        hard_ben_rows: List[Dict[str, Any]] = []
        easy_ben_rows: List[Dict[str, Any]] = []
        seen_val_sha: Set[str] = set()
        # Models are chosen on `val`, so it may not hold a question of the verified exam either.
        kept_out: AbstractSet[str] = protected_eval_value_hashes if is_train else exam_values if split_name == "val" else frozenset()

        atk_path = splits_dir / split_name / "attacks_in_scope.jsonl.zst"
        train_skel_counts: collections.Counter[str] = collections.Counter()
        shape_counts: collections.Counter[str] = collections.Counter()
        shape_cap = max_per_shape if is_train else max_per_shape_eval
        if atk_path.exists():
            for rec in iter_jsonl_zst(atk_path):
                if skip_large_bin and rec.get("is_large_binary"):
                    continue
                trust = str(rec.get("eval_label_trust") or "strict")
                grade = str(rec.get("construct_grade") or "n/a")
                states_payload = fallback_sources is not None and rec["source"] in fallback_sources
                if is_train and (trust in excl_trust or (grade in excl_grade and not states_payload)):
                    lost[rec["source"]]["no visible attack"] += 1
                    continue
                pskel = str(rec.get("payload_skeleton") or "")
                raw_sha = str(rec["raw_sha256"])
                if is_train and (
                    raw_sha in ext_fps.raw_hashes or pskel in ext_fps.payload_skeletons
                ):
                    cross_track_dropped += 1
                    lost[rec["source"]]["also in an external benchmark"] += 1
                    continue

                langs = list(rec.get("expected_langs") or [])
                lang_mask = taxonomy.langs_to_mask(langs)
                if lang_mask == 0:
                    if is_train:
                        lost[rec["source"]]["no family"] += 1
                    continue

                fields = (
                    rust_fields_map.get((split_name, rec["id"]))
                    if rust_fields_map is not None
                    else None
                ) or extract_http_values(rec, dropped_headers)

                # Field-level attack attribution: isolate ONLY fields carrying actual attack constructs!
                known_payload = str((rec.get("meta") or {}).get("attack_value") or "")
                if known_payload:
                    selected_fields = [
                        (s, k, v) for s, k, v in fields if _carries_known_payload(v if s != "query" or v else k, known_payload)
                    ]
                elif field_attribution:
                    strong_fields = [
                        (s, k, v)
                        for s, k, v in fields
                        if min_len <= len(v) <= max_len
                        and value_has_strong_attack_construct(v, surface=s, param_key=k)
                    ]
                    if strong_fields:
                        selected_fields = strong_fields
                    elif fallback_sources is not None and rec["source"] not in fallback_sources:
                        # The label covers a whole request, and nothing says which field, if any, carries the attack.
                        dropped_mislabelled[f"{split_name}:{rec['source']}:unattributed"] += 1
                        continue
                    else:
                        # Drop generic multi-lang phishing/open-redirect URLs (e.g. hf_aiwaf 13-lang fallback)
                        if rec["source"] == "hf_aiwaf" and len(langs) >= 10:
                            continue
                        # Fallback for obfuscated/synthetic payloads: primary payload surfaces only,
                        # NEVER boilerplate UA/Referer/Cookie and NEVER plain external URLs/paths!
                        selected_fields = [
                            (s, k, v)
                            for s, k, v in fields
                            if s in ("query", "body_arg", "raw_body", "uri_path")
                            and min_len <= len(v) <= max_len
                            and not is_plain_external_url_or_path(v)
                            and (s == "raw_body" or has_fallback_attack_operator(v))
                        ]
                else:
                    selected_fields = fields

                # A noisy source files SQL injection under command injection: still an attack, only the family is wrong.
                # Keep the fields that show an attack and name the family from their content.
                relabel = relabel_noisy and trust == "noisy"
                if relabel:
                    selected_fields = [
                        (s, k, v) for s, k, v in selected_fields if value_has_strong_attack_construct(v, surface=s, param_key=k)
                    ]

                # The request skeleton masks quoted text and ignores headers. For a payload in a JSON body or a header it is
                # the same for every attack, so a source that states its payload is compared by the payload itself.
                repeat_key = pskel
                if states_payload and selected_fields:
                    repeat_key = "payload:" + attack_shape(max((v for _s, _k, v in selected_fields), key=len))
                if is_train and max_per_skel > 0 and train_skel_counts[repeat_key] >= max_per_skel:
                    lost[rec["source"]]["repeat of a kept request"] += 1
                    continue

                diff_tier = diff_index.get(raw_sha, "unknown")
                base_w = w_atk_strict if trust == "strict" else w_atk_multi
                if diff_tier == "hard":
                    base_w *= w_hard_diff_mult
                wide = len(selected_fields) > 8
                emitted_for_rec = 0
                reason = "no field carries the payload"
                for surf, key, val in selected_fields:
                    if len(val) < min_len or len(val) > max_len:
                        reason = "too short or too long"
                        continue
                    if not field_attribution:
                        if req_syntax_wide_cookie and wide and surf == "cookie" and not has_attack_syntax_char(val):
                            continue
                        if surf != "raw_body" and not has_attack_syntax_char(val):
                            continue
                    clean_val = _clean_utf8(strip_anon_tokens(val) if mask_anon else val)
                    clean_key = _clean_utf8(strip_anon_tokens(key) if mask_anon else key)
                    if is_train and value_skeleton(clean_val) in ext_fps.value_skeletons:
                        cross_track_dropped += 1
                        reason = "also in an external benchmark"
                        continue
                    vsha = hashlib.sha256(clean_val.encode("utf-8", "replace")).hexdigest()
                    if vsha in kept_out:
                        eval_overlap_dropped += 1
                        reason = "also in an exam"
                        continue
                    if vsha in seen_val_sha:
                        reason = "same value already kept"
                        continue
                    if (vsha, "attack") in wrong_labels:
                        reason = "not an attack"
                        continue
                    if label_of.get(vsha, 1) != 1:
                        reason = "also labelled benign"
                        continue
                    if drop_mislabelled and is_mislabelled_attack_value(clean_val, surf):
                        dropped_mislabelled[f"{split_name}:{rec['source']}"] += 1
                        reason = "not an attack"
                        continue
                    if shape_cap > 0:
                        shape = attack_shape(clean_val)
                        if shape_counts[shape] >= shape_cap:
                            reason = "enough values of this shape"
                            continue
                        shape_counts[shape] += 1
                    seen_val_sha.add(vsha)
                    label_of[vsha] = 1
                    if not is_train:
                        protected_eval_value_hashes.add(vsha)

                    f_langs = refine_field_langs(clean_val, langs) if field_attribution else langs
                    if relabel or (relabel_noisy and trust == "multi"):
                        f_langs = taxonomy.langs_for_class(taxonomy.infer_class_from_text(_fully_decoded(clean_val))) or f_langs
                    f_mask = taxonomy.langs_to_mask(f_langs) or lang_mask

                    atk_rows.append(
                        {
                            "record_id": _clean_utf8(rec["id"]),
                            "source": rec["source"],
                            "split": split_name,
                            "split_group": _clean_utf8(str(rec.get("split_group") or rec["group_id"])),
                            "label": 1,
                            "is_hard_benign": False,
                            "label_trust": trust,
                            "construct_grade": grade,
                            "sample_weight": base_w,
                            "langs": f_langs,
                            "lang_mask": f_mask,
                            "surface": surf,
                            "method": rec["method"],
                            "param_key": clean_key,
                            "value": clean_val,
                            "model_input": format_model_input(
                                surf,
                                rec["method"],
                                clean_key,
                                clean_val,
                                include_param_key=include_param_key,
                            ),
                            "is_augmented": False,
                            "difficulty_tier": diff_tier,
                            "value_sha256": vsha,
                            "source_raw_sha256": raw_sha,
                            "payload_skeleton": pskel,
                        }
                    )
                    emitted_for_rec += 1
                if is_train and emitted_for_rec > 0:
                    train_skel_counts[repeat_key] += 1
                    lost[rec["source"]]["kept"] += 1
                elif is_train:
                    lost[rec["source"]][reason] += 1

        # Benign extraction: requests are sampled per source, then split into hard and easy values
        full_path = splits_dir / split_name / "benign_full.jsonl.zst"

        # Compute benign extraction cap early to keep memory bounded on 870k+ requests
        if is_train:
            max_hard_cap = max(60000, int(len(atk_rows) * float(bal.get("hard_benign_to_attack_ratio", 1.5)) * 2.5))
            max_easy_cap = max(30000, int(len(atk_rows) * float(bal.get("easy_benign_to_attack_ratio", 0.75)) * 2.5))
        elif split_name == "val":
            cap = int(bal.get("max_val_benign", 60000)) or 200000
            max_hard_cap, max_easy_cap = int(cap * 0.7), int(cap * 0.3)
        elif split_name == "locked_holdout":
            cap = int(bal.get("max_holdout_benign", 80000)) or 250000
            max_hard_cap, max_easy_cap = int(cap * 0.7), int(cap * 0.3)
        else:
            max_hard_cap, max_easy_cap = 40000, 40000

        ben_val_skel_counts: collections.Counter[str] = collections.Counter()
        ben_skel_cap = max_ben_skel_train if is_train else max_ben_skel_eval

        records = _sample_benign_by_source(
            [full_path], benign_shares, benign_budget[split_name], cfg.split_salt, max_group_share=0.02
        )
        rng.shuffle(records)

        def _collect_benign(is_hard: bool, cap: int, target: List[Dict[str, Any]]) -> None:
            nonlocal cross_track_dropped, eval_overlap_dropped
            for rec in records:
                is_prio = rec.get("source") in prio_benign_sources
                if len(target) >= cap:
                    break
                if skip_large_bin and rec.get("is_large_binary"):
                    continue
                if is_hard != bool(rec.get("is_hard_benign")):
                    continue
                pskel = str(rec.get("payload_skeleton") or "")
                raw_sha = str(rec["raw_sha256"])
                if is_train and (
                    raw_sha in ext_fps.raw_hashes or pskel in ext_fps.payload_skeletons
                ):
                    cross_track_dropped += 1
                    continue
                b_fields = (
                    rust_fields_map.get((split_name, rec["id"]))
                    if rust_fields_map is not None
                    else None
                ) or extract_http_values(rec, dropped_headers)
                b_diff = diff_index.get(raw_sha, "medium" if is_hard else "easy")
                b_weight = w_ben_hard if is_hard else w_ben_easy
                if b_diff == "hard":
                    b_weight *= w_hard_diff_mult
                if is_prio and rec.get("source") == "wafi_hard_benign":
                    b_weight *= w_prio_ben_mult
                for surf, key, val in b_fields:
                    if len(val) < max(3, min_len) or len(val) > max_len:
                        continue
                    if is_hard and not has_attack_syntax_char(val):
                        continue
                    clean_val = _clean_utf8(strip_anon_tokens(val) if mask_anon else val)
                    clean_key = _clean_utf8(strip_anon_tokens(key) if mask_anon else key)
                    if not is_train and (clean_val in attacked_addresses or clean_val in short_in_train):
                        continue
                    if is_train and value_skeleton(clean_val) in ext_fps.value_skeletons:
                        cross_track_dropped += 1
                        continue
                    # Cap repeated benign value skeletons (prevents 50 copies of one telemetry YQL query
                    # or localhost WS port from hijacking val's 0.1% FPR operating threshold!).
                    # Generated hard-benign values differ only in a topic name, so they are capped per template.
                    if ben_skel_cap > 0:
                        generated = rec.get("source") == "wafi_hard_benign"
                        bskel = f"template:{rec['split_group']}" if generated else benign_value_skeleton(clean_val)
                        if ben_val_skel_counts[bskel] >= ben_skel_cap * (8 if generated and is_train else 1):
                            continue
                    vsha = hashlib.sha256(clean_val.encode("utf-8", "replace")).hexdigest()
                    if vsha in kept_out:
                        eval_overlap_dropped += 1
                        continue
                    if vsha in seen_val_sha or label_of.get(vsha, 0) != 0 or (vsha, "benign") in wrong_labels:
                        continue
                    seen_val_sha.add(vsha)
                    label_of[vsha] = 0
                    if ben_skel_cap > 0:
                        ben_val_skel_counts[bskel] += 1
                    if not is_train:
                        protected_eval_value_hashes.add(vsha)
                    target.append(
                        {
                            "record_id": _clean_utf8(rec["id"]),
                            "source": rec["source"],
                            "split": split_name,
                            "split_group": _clean_utf8(str(rec.get("split_group") or rec["group_id"])),
                            "label": 0,
                            "is_hard_benign": is_hard,
                            "label_trust": "strict",
                            "construct_grade": "n/a",
                            "sample_weight": b_weight,
                            "langs": [],
                            "lang_mask": 0,
                            "surface": surf,
                            "method": rec["method"],
                            "param_key": clean_key,
                            "value": clean_val,
                            "model_input": format_model_input(
                                surf,
                                rec["method"],
                                clean_key,
                                clean_val,
                                include_param_key=include_param_key,
                            ),
                            "is_augmented": False,
                            "difficulty_tier": b_diff,
                            "value_sha256": vsha,
                            "source_raw_sha256": raw_sha,
                            "payload_skeleton": pskel,
                        }
                    )

        _collect_benign(True, max_hard_cap, hard_ben_rows)
        _collect_benign(False, max_easy_cap, easy_ben_rows)

        if not is_train:
            combined = atk_rows + hard_ben_rows + easy_ben_rows
            rng.shuffle(combined)
            return combined

        # --- Train-only balancing & underrepresented-language evasion augmentation ---
        max_per_lang = int(bal.get("max_train_per_lang", 0))
        by_primary: Dict[str, List[Dict[str, Any]]] = collections.defaultdict(list)
        for r in atk_rows:
            primary = r["langs"][0] if len(r["langs"]) == 1 else "multi"
            by_primary[primary].append(r)

        balanced_attacks: List[Dict[str, Any]] = []
        aug_cfg = prof.get("train_augmentation") or {}
        aug_enabled = bool(aug_cfg.get("enabled", False))
        aug_thresh = int(aug_cfg.get("only_underrepresented_below", 2500))
        aug_max_var = int(aug_cfg.get("max_variants_per_value", 3))
        aug_transforms = list(aug_cfg.get("transforms") or [])

        for lang_key in sorted(by_primary.keys()):
            bucket_rows = by_primary[lang_key]
            rng.shuffle(bucket_rows)
            if max_per_lang > 0 and len(bucket_rows) > max_per_lang:
                sizes = collections.Counter(r["source"] for r in bucket_rows)
                bucket_rows.sort(key=lambda r: sizes[r["source"]])  # Cut from the largest sources first.
                for r in bucket_rows[max_per_lang:]:
                    lost[r["source"]]["values above the family limit"] += 1
                bucket_rows = bucket_rows[:max_per_lang]
            balanced_attacks.extend(bucket_rows)

            if aug_enabled and lang_key != "multi" and len(bucket_rows) < aug_thresh and aug_transforms:
                needed = min(aug_thresh - len(bucket_rows), len(bucket_rows) * aug_max_var)
                added = 0
                for base in bucket_rows:
                    if added >= needed:
                        break
                    for tr in aug_transforms[:aug_max_var]:
                        if added >= needed:
                            break
                        mut = _augment_value(base["value"], tr, rng)
                        if not mut:
                            continue
                        if value_skeleton(mut) in ext_fps.value_skeletons:
                            continue
                        msha = hashlib.sha256(mut.encode("utf-8", "replace")).hexdigest()
                        if msha in seen_val_sha or msha in protected_eval_value_hashes:
                            continue
                        seen_val_sha.add(msha)
                        aug_row = dict(base)
                        aug_row["record_id"] = f"{base['record_id']}#aug:{tr}"
                        aug_row["value"] = mut
                        aug_row["model_input"] = format_model_input(
                            base["surface"],
                            base["method"],
                            base["param_key"],
                            mut,
                            include_param_key=include_param_key,
                        )
                        aug_row["sample_weight"] = w_atk_aug
                        aug_row["is_augmented"] = True
                        aug_row["value_sha256"] = msha
                        balanced_attacks.append(aug_row)
                        added += 1

        # Train-only benign-wrapped long-context attack augmentation (eliminates length shortcut!)
        if wrapped_atk_ratio > 0 and balanced_attacks:
            n_wrap = int(len(balanced_attacks) * wrapped_atk_ratio)
            candidates = [r for r in balanced_attacks if len(r["value"]) <= 240]
            rng.shuffle(candidates)
            for wi, base in enumerate(candidates[:n_wrap]):
                tmpl = _BENIGN_WRAPPERS[wi % len(_BENIGN_WRAPPERS)]
                wrapped = tmpl.format(payload=base["value"].replace('"', "'"))
                wsha = hashlib.sha256(wrapped.encode("utf-8", "replace")).hexdigest()
                if wsha in seen_val_sha or wsha in protected_eval_value_hashes:
                    continue
                seen_val_sha.add(wsha)
                wrow = dict(base)
                wrow["record_id"] = f"{base['record_id']}#wrap:{wi}"
                wrow["method"] = "POST"
                wrow["surface"] = "body_arg"
                wrow["value"] = wrapped
                wrow["model_input"] = format_model_input(
                    "body_arg", "POST", base["param_key"], wrapped, include_param_key=include_param_key
                )
                wrow["is_augmented"] = True
                wrow["sample_weight"] = w_atk_aug
                wrow["value_sha256"] = wsha
                balanced_attacks.append(wrow)

        # The same attacks inside ordinary PHP data, documents and texts in old encodings, families in turn.
        if train_twins:
            carriers: Dict[str, List[Dict[str, Any]]] = collections.defaultdict(list)
            for r in train_twins:
                carriers[r["split_group"].removeprefix("format_twin:").split("_")[0]].append(r)
            by_family: Dict[str, List[Dict[str, Any]]] = collections.defaultdict(list)
            for r in balanced_attacks:
                if not r["is_augmented"] and r["langs"] and 6 <= len(r["value"]) <= 400:
                    by_family[r["langs"][0]].append(r)
            for lst in by_family.values():
                rng.shuffle(lst)
            in_turn = [r for group in itertools.zip_longest(*(by_family[k] for k in sorted(by_family))) for r in group if r is not None]
            position = 0
            for group, n_hidden in twin_limits.get("hidden_attacks", {}).items():
                if not carriers[group]:
                    continue
                for base in in_turn[position : position + n_hidden]:
                    carrier = rng.choice(carriers[group])
                    twin = {"kind": carrier["split_group"].removeprefix("format_twin:"), "value": carrier["value"]}
                    hidden = hide_attack(twin, _fully_decoded(base["value"]), rng)
                    if hidden is None:
                        continue
                    hsha = hashlib.sha256(hidden.encode("utf-8", "replace")).hexdigest()
                    if hsha in seen_val_sha or hsha in protected_eval_value_hashes:
                        continue
                    seen_val_sha.add(hsha)
                    balanced_attacks.append(
                        {
                            **base, "record_id": f"{base['record_id']}#in:{twin['kind']}", "method": carrier["method"], "surface": carrier["surface"],
                            "value": hidden, "is_augmented": True, "sample_weight": w_atk_aug, "value_sha256": hsha,
                            "model_input": format_model_input(carrier["surface"], carrier["method"], base["param_key"], hidden, include_param_key=include_param_key),
                        }
                    )
                position += n_hidden

        # Match benign ratios & align `(method, surface)` distribution to crush slot & length shortcuts!
        hb_ratio = float(bal.get("hard_benign_to_attack_ratio", 0.0))
        eb_ratio = float(bal.get("easy_benign_to_attack_ratio", 0.0))
        target_hb = int(math.ceil(len(balanced_attacks) * hb_ratio)) if hb_ratio > 0 else len(hard_ben_rows)
        target_eb = int(math.ceil(len(balanced_attacks) * eb_ratio)) if eb_ratio > 0 else len(easy_ben_rows)
        # Rows that balancing may cut are replaced, so that every attacked address stays.
        for benign_rows in (hard_ben_rows, easy_ben_rows):
            benign_rows[:] = [r for r in benign_rows if r["value"] not in attacked_addresses]
        for address in sorted(attacked_addresses):
            vsha = hashlib.sha256(address.encode("utf-8", "replace")).hexdigest()
            if vsha in protected_eval_value_hashes or label_of.get(vsha, 0) != 0:
                continue
            label_of[vsha] = 0
            seen_val_sha.add(vsha)
            easy_ben_rows.append(
                {
                    "record_id": f"clean_address:{vsha[:16]}", "source": "clean_address", "split": split_name,
                    "split_group": f"clean_address:{vsha[:16]}", "label": 0, "is_hard_benign": False,
                    "label_trust": "strict", "construct_grade": "n/a", "sample_weight": w_ben_hard, "langs": [], "lang_mask": 0,
                    "surface": "uri_path", "method": "GET", "param_key": "path", "value": address,
                    "model_input": format_model_input("uri_path", "GET", "path", address, include_param_key=include_param_key),
                    "is_augmented": False, "difficulty_tier": "medium", "value_sha256": vsha, "source_raw_sha256": vsha,
                    "payload_skeleton": f"clean_address:{address[:80]}",
                }
            )
        if train_twins:
            for r in train_twins:
                vsha = r["value_sha256"]
                if vsha in protected_eval_value_hashes or vsha in seen_val_sha or label_of.get(vsha, 0) != 0:
                    continue
                label_of[vsha] = 0
                seen_val_sha.add(vsha)
                hard_ben_rows.append(r)
        before = collections.Counter(r["source"] for r in balanced_attacks if not r["is_augmented"])
        if slot_balance_aug:
            balanced_attacks, hard_ben_rows, easy_ben_rows = _balance_train_slots(
                balanced_attacks,
                hard_ben_rows,
                easy_ben_rows,
                target_hb=target_hb,
                target_eb=target_eb,
                include_param_key=include_param_key,
                w_atk_aug=w_atk_aug,
                rng=rng,
                priority_benign_sources=prio_benign_sources,
                length_balance_benign=length_balance_ben,
            )
        else:
            rng.shuffle(hard_ben_rows)
            rng.shuffle(easy_ben_rows)
            if hb_ratio > 0:
                hard_ben_rows = hard_ben_rows[:target_hb]
            if eb_ratio > 0:
                easy_ben_rows = easy_ben_rows[:target_eb]
        after = collections.Counter(r["source"] for r in balanced_attacks if not r["is_augmented"])
        for source, n in (before - after).items():
            lost[source]["values cut because a slot has too few benign rows"] = n

        combined_train = balanced_attacks + hard_ben_rows + easy_ben_rows
        rng.shuffle(combined_train)
        return combined_train

    for sp in ("eval_fresh", "eval_temporal", "locked_holdout", "val", "train"):
        rows = _extract_split(sp, is_train=(sp == "train"))
        rows_by_split[sp] = rows
        atk_n = sum(1 for r in rows if r["label"] == 1)
        aug_n = sum(1 for r in rows if r["is_augmented"])
        hb_n = sum(1 for r in rows if r["label"] == 0 and r["is_hard_benign"])
        eb_n = len(rows) - atk_n - hb_n
        print(
            f"[export-ml] {sp:15}: total={len(rows):7,} (attack={atk_n:6,}, aug={aug_n:5,}, "
            f"hard_benign={hb_n:6,}, easy_benign={eb_n:6,})",
            flush=True,
        )

    if exam_verified:
        rows_by_split["eval_verified"] = exam_verified
        print(f"[export-ml] eval_verified  : total={len(exam_verified):7,} (attack={sum(r['label'] for r in exam_verified):6,})", flush=True)
    if exam_formats:
        rows_by_split["eval_formats"] = exam_formats
        print(f"[export-ml] eval_formats   : total={len(exam_formats):7,} {dict(collections.Counter(r['split_group'][12:] for r in exam_formats))}", flush=True)
    similarity = annotate_train_similarity(rows_by_split)
    print(f"[export-ml] similarity to train attacks: {similarity}", flush=True)

    # Write Parquet shards + compute per-split & per-language stats
    splits_manifest: Dict[str, Any] = {}
    for sp in ("train", "val", "locked_holdout", "eval_temporal", "eval_fresh", "eval_formats", "eval_verified"):
        if sp not in rows_by_split:
            continue
        rows = rows_by_split[sp]
        shards = _write_parquet_shards(rows, out_dir, sp, max_shard_rows)
        lang_counts: collections.Counter[str] = collections.Counter()
        for r in rows:
            if r["label"] == 0:
                lang_counts["benign_hard" if r["is_hard_benign"] else "benign_easy"] += 1
            else:
                for lg in r["langs"]:
                    lang_counts[lg] += 1
        splits_manifest[sp] = {
            "total_rows": len(rows),
            "attack_rows": sum(1 for r in rows if r["label"] == 1),
            "augmented_rows": sum(1 for r in rows if r["is_augmented"]),
            "benign_hard_rows": sum(1 for r in rows if r["label"] == 0 and r["is_hard_benign"]),
            "benign_easy_rows": sum(1 for r in rows if r["label"] == 0 and not r["is_hard_benign"]),
            "by_language_or_benign": dict(sorted(lang_counts.items())),
            "benign_by_source": dict(collections.Counter(r["source"] for r in rows if r["label"] == 0).most_common()),
            "attack_by_source": dict(collections.Counter(r["source"] for r in rows if r["label"] == 1).most_common()),
            "train_similarity": similarity.get(sp),
            "shards": shards,
        }

    shortcut_audit = _run_shortcut_audit(
        rows_by_split,
        ext_fps,
        cross_track_dropped,
        include_param_key,
        max_metadata_auc=max_meta_auc,
        max_length_auc=max_len_auc,
    )
    audit_path = out_dir / "shortcut_audit.json"
    audit_path.write_text(json.dumps(shortcut_audit, indent=2) + "\n", "utf-8")

    manifest = {
        "ml_schema_version": 1,
        "profile": profile_name,
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "elapsed_sec": round(time.monotonic() - t0, 2),
        "semantic_languages": taxonomy.languages,
        "cross_track_dedup_dropped": cross_track_dropped,
        "eval_value_overlap_dropped": eval_overlap_dropped,
        "mislabelled_values_dropped": dict(sorted(dropped_mislabelled.items())),
        "train_attack_requests": {k: dict(v.most_common()) for k, v in sorted(lost.items())},
        "shortcut_audit_file": audit_path.name,
        "shortcut_audit_passed": shortcut_audit["passed"],
        "splits": splits_manifest,
    }
    mpath = out_dir / "manifest.json"
    mpath.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", "utf-8")
    print(
        f"[export-ml] DONE profile={profile_name} ({manifest['elapsed_sec']}s) "
        f"shortcut_audit={shortcut_audit}",
        flush=True,
    )
    if not shortcut_audit["passed"]:
        raise AssertionError(f"ML Shortcut/Leakage audit FAILED: {shortcut_audit}")
    return manifest

"""Zero-code generic adapter for JSONL, JSONL.zst, JSON arrays, or CSV HTTP datasets."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any, Dict, Iterator, Set

from wafi_datasets.adapters import register_adapter
from wafi_datasets.adapters.base import IngestContext, SourceAdapter
from wafi_datasets.core.http_wire import normalize_http_bytes
from wafi_datasets.core.io_zstd import iter_jsonl_zst


def _iter_rows(path: Path, fmt: str) -> Iterator[Dict[str, Any]]:
    if fmt in ("jsonl", "jsonl.zst") or path.suffix in (".jsonl", ".zst"):
        yield from iter_jsonl_zst(path)
    elif fmt == "json" or path.suffix == ".json":
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        if isinstance(data, list):
            for row in data:
                if isinstance(row, dict):
                    yield row
    elif fmt == "csv" or path.suffix == ".csv":
        csv.field_size_limit(10 * 1024 * 1024)
        with path.open("r", encoding="utf-8", errors="replace", newline="") as f:
            for row in csv.DictReader(f):
                yield dict(row)
    else:
        raise ValueError(f"Unsupported generic format {fmt!r} for {path}")


@register_adapter("generic_jsonl")
class GenericJsonlAdapter(SourceAdapter):
    def ingest(self, src_path: Path, ctx: IngestContext) -> None:
        opts = ctx.spec.options
        fmt = str(opts.get("format", "auto")).lower()
        raw_col = opts.get("raw_http_column")
        label_col = str(opts.get("label_column", "label"))
        class_col = str(opts.get("class_column", "attack_class"))
        group_col = opts.get("group_column")
        benign_vals: Set[str] = {
            str(x).strip().lower() for x in opts.get("benign_values", ["benign", "normal", "0"])
        }

        files = sorted(src_path.rglob("*.*")) if src_path.is_dir() else [src_path]
        idx = 0
        for fpath in files:
            if not fpath.is_file():
                continue
            for row in _iter_rows(fpath, fmt):
                idx += 1
                ctx.bump_raw()
                rec_id = str(row.get("id") or f"{ctx.spec.name}:{fpath.stem}:{idx}")
                raw_lbl = str(row.get(label_col, "attack")).strip()
                is_benign = raw_lbl.lower() in benign_vals
                orig_cls = str(row.get(class_col) or raw_lbl)

                if raw_col and row.get(raw_col):
                    raw_b = str(row[raw_col]).encode("utf-8", "replace")
                else:
                    method = str(row.get("method") or "GET").upper()
                    uri = str(row.get("uri") or row.get("url") or "/")
                    hdrs = row.get("headers") or [["Host", "target.example.com"]]
                    if isinstance(hdrs, str):
                        try:
                            hdrs = json.loads(hdrs)
                        except Exception:
                            hdrs = [["Host", "target.example.com"]]
                    hdr_pairs = hdrs.items() if isinstance(hdrs, dict) else hdrs
                    body_s = str(row.get("body") or "")
                    head_s = (
                        f"{method} {uri} HTTP/1.1\r\n"
                        + "".join(f"{k}: {v}\r\n" for k, v in hdr_pairs)
                        + "\r\n"
                    )
                    raw_b = head_s.encode("latin-1", "replace") + body_s.encode("utf-8", "replace")

                parsed, err = normalize_http_bytes(raw_b, fix_uri_spaces=True)
                if err or parsed is None:
                    ctx.quarantine(
                        rec_id, orig_cls, err or "malformed_http", raw_b[:300].decode("latin-1", "replace")
                    )
                    continue

                if is_benign:
                    label, bucket, atk_cls = "benign", "benign", "benign"
                else:
                    label, bucket = "attack", str(row.get("bucket") or "injection_attack")
                    atk_cls = ctx.taxonomy.normalize_class(orig_cls)
                    if atk_cls in ("attack", "malicious", "1", "injection", "other"):
                        atk_cls = ctx.taxonomy.infer_class_from_text(
                            parsed["uri"] + "\n" + parsed["body"]
                        )

                path_no_q = parsed["uri"].split("?", 1)[0][:120]
                group_id = (
                    str(row[group_col])
                    if (group_col and row.get(group_col))
                    else f"{ctx.spec.name}:{parsed['method']}:{path_no_q}"
                )
                ctx.emit(
                    rec_id=rec_id,
                    label=label,
                    bucket=bucket,
                    attack_class=atk_cls,
                    orig_class=orig_cls,
                    group_id=group_id,
                    parsed=parsed,
                    cve_id=row.get("cve_id"),
                    year=int(row["year"]) if row.get("year") else None,
                    is_kev=bool(row.get("is_kev", False)),
                )

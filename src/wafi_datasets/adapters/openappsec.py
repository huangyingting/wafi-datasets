"""Adapter for open-appsec JSON-in-ZIP archives (both legitimate.zip and malicious.zip)."""

from __future__ import annotations

import concurrent.futures
import json
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Tuple

from wafi_datasets.adapters import register_adapter
from wafi_datasets.adapters.base import IngestContext, SourceAdapter
from wafi_datasets.core.http_wire import normalize_http_bytes


def _process_member(
    task: Tuple[str, str, str, str, bool]
) -> Tuple[str, List[Dict[str, Any]], List[Dict[str, Any]]]:
    zpath_s, member, source_name, role, strip_ce = task
    stem = Path(member).stem
    kept: List[Dict[str, Any]] = []
    dropped: List[Dict[str, Any]] = []

    with zipfile.ZipFile(zpath_s) as zf:
        data = json.loads(zf.read(member).decode("utf-8", "replace"))
    items = data if isinstance(data, list) else data.get("requests", [])

    for li, item in enumerate(items):
        if not isinstance(item, dict):
            continue
        method = str(item.get("method") or "GET").upper()
        url = str(item.get("url") or item.get("uri") or "/")
        hdrs = item.get("headers") or {}
        body_s = item.get("body") or item.get("data") or ""
        body_b = body_s.encode("latin-1", "replace") if isinstance(body_s, str) else b""
        hdr_items = hdrs.items() if isinstance(hdrs, dict) else hdrs
        head_s = (
            f"{method} {url} HTTP/1.1\r\n"
            + "".join(f"{k}: {v}\r\n" for k, v in hdr_items)
            + "\r\n"
        )
        raw_b = head_s.encode("latin-1", "replace") + body_b
        rec_id = f"{source_name}:{stem}:{li}"
        parsed, err = normalize_http_bytes(raw_b, strip_mismatched_ce=strip_ce, fix_uri_spaces=(role == "attack"))
        if err or parsed is None:
            dropped.append(
                {
                    "id": rec_id,
                    "orig_class": stem,
                    "reason": err or "malformed_http",
                    "preview": raw_b[:300].decode("latin-1", "replace"),
                }
            )
            continue
        kept.append({"rec_id": rec_id, "stem": stem, "parsed": parsed})
    return stem, kept, dropped


@register_adapter("openappsec")
class OpenAppsecAdapter(SourceAdapter):
    def ingest(self, src_path: Path, ctx: IngestContext) -> None:
        role = str(ctx.spec.options.get("role", "benign")).lower()
        strip_ce = bool(ctx.spec.options.get("strip_mismatched_ce", role == "benign"))
        workers = int(ctx.spec.options.get("workers", ctx.workers))

        with zipfile.ZipFile(src_path) as zf:
            members = sorted(
                zi.filename
                for zi in zf.infolist()
                if not zi.is_dir() and zi.filename.endswith(".json")
            )

        tasks = [(str(src_path), m, ctx.spec.name, role, strip_ce) for m in members]
        if workers <= 1 or len(tasks) <= 2:
            results = [_process_member(t) for t in tasks]
        else:
            with concurrent.futures.ProcessPoolExecutor(max_workers=workers) as ex:
                results = list(ex.map(_process_member, tasks, chunksize=4))

        for _stem, kept, dropped in results:
            for d in dropped:
                ctx.bump_raw()
                ctx.quarantine(d["id"], d["orig_class"], d["reason"], d["preview"])
            for item in kept:
                ctx.bump_raw()
                stem = item["stem"]
                if role == "benign":
                    label = "benign"
                    bucket = "benign"
                    atk_cls = "benign"
                    group_id = f"site:{stem}"
                else:
                    label = "attack"
                    bucket = "injection_attack"
                    atk_cls = ctx.taxonomy.normalize_class(stem)
                    group_id = f"openappsec:{atk_cls}"
                ctx.emit(
                    rec_id=item["rec_id"],
                    label=label,
                    bucket=bucket,
                    attack_class=atk_cls,
                    orig_class=stem,
                    group_id=group_id,
                    parsed=item["parsed"],
                )

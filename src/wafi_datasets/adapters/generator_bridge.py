"""Bridge adapter allowing any registered first-party `wafi_*` generator to ingest directly into Silver."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from wafi_datasets.adapters import register_adapter
from wafi_datasets.adapters.base import IngestContext, SourceAdapter
from wafi_datasets.core.http_wire import normalize_http_bytes
from wafi_datasets.generators import get_generator


@register_adapter("generator_bridge")
class GeneratorBridgeAdapter(SourceAdapter):
    def ingest(self, src_path: Path, ctx: IngestContext) -> None:
        gen_name = str(ctx.spec.options.get("generator") or ctx.spec.name)
        gen = get_generator(gen_name)
        for idx, item in enumerate(gen.generate_records()):
            ctx.bump_raw()
            method = str(item.get("method") or "GET").upper()
            uri = str(item.get("uri") or "/")
            hdrs = list(item.get("headers") or [])
            body_s = str(item.get("body") or "")
            head = (
                f"{method} {uri} HTTP/1.1\r\n"
                + "".join(f"{k}: {v}\r\n" for k, v in hdrs)
                + "\r\n"
            )
            raw_b = head.encode("latin-1", "replace") + body_s.encode("utf-8", "replace")
            rec_id = f"{ctx.spec.name}:{item.get('case_id', idx)}"
            parsed, err = normalize_http_bytes(raw_b, fix_uri_spaces=True)
            if err or parsed is None:
                ctx.quarantine(rec_id, str(item.get("attack_class", "unknown")), err or "malformed_http", raw_b[:300].decode("latin-1", "replace"))
                continue

            label = str(item["label"])
            bucket = "benign" if label == "benign" else str(item.get("bucket") or "injection_attack")
            atk_cls = "benign" if label == "benign" else str(item.get("attack_class") or "injection")
            year: Optional[int] = int(item["year"]) if item.get("year") is not None else None
            group_id = str(item.get("group_id") or f"{ctx.spec.name}:{item.get('case_id', idx)}")
            ctx.emit(
                rec_id=rec_id,
                label=label,
                bucket=bucket,
                attack_class=atk_cls,
                orig_class=str(item.get("orig_class") or atk_cls),
                group_id=group_id,
                parsed=parsed,
                cve_id=item.get("cve_id"),
                year=year,
                is_kev=bool(item.get("is_kev", False)),
                meta=dict(item.get("meta") or {}),
            )

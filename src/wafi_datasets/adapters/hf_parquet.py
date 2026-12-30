"""Generic HuggingFace Parquet adapter driven purely by YAML options.

Supports both raw-HTTP text columns (e.g. `muneeburrahman/ai-waf-dataset`,
`SecureAI-SE/http-attack-requests`) and structured method/uri/headers/body columns.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Set

import pyarrow.parquet as pq

from wafi_datasets.adapters import register_adapter
from wafi_datasets.adapters.base import IngestContext, SourceAdapter
from wafi_datasets.core.http_wire import normalize_http_bytes


@register_adapter("hf_parquet")
class HfParquetAdapter(SourceAdapter):
    def ingest(self, src_path: Path, ctx: IngestContext) -> None:
        opts = ctx.spec.options
        text_col = str(opts.get("text_column", "text"))
        label_col = str(opts.get("label_column", "label"))
        class_col = opts.get("class_column")
        benign_vals: Set[str] = {
            str(x).strip().lower() for x in opts.get("benign_values", ["benign", "normal", "0"])
        }
        infer_generic = bool(opts.get("infer_class_when_generic", True))
        class_map: Dict[str, str] = {
            str(k).lower(): str(v) for k, v in (opts.get("class_map") or {}).items()
        }

        files: List[Path] = sorted(src_path.rglob("*.parquet")) if src_path.is_dir() else [src_path]
        idx = 0
        for pq_path in files:
            pf = pq.ParquetFile(pq_path)
            for batch in pf.iter_batches(batch_size=4096):
                cols = batch.to_pydict()
                n_rows = batch.num_rows
                texts = cols.get(text_col)
                labels = cols.get(label_col)
                classes = cols.get(class_col) if class_col else None
                methods = cols.get("method")
                uris = cols.get("uri") or cols.get("url")
                bodies = cols.get("body")
                headers_col = cols.get("headers")

                for i in range(n_rows):
                    idx += 1
                    ctx.bump_raw()
                    rec_id = f"{ctx.spec.name}:{pq_path.stem}:{idx}"

                    raw_lbl = str(labels[i] if labels is not None else "attack").strip()
                    is_benign = raw_lbl.lower() in benign_vals
                    orig_cls = str(classes[i]) if classes is not None else raw_lbl

                    if texts is not None and texts[i] is not None:
                        raw_s = str(texts[i])
                    elif uris is not None:
                        m = str(methods[i] if methods else "GET").upper()
                        u = str(uris[i] or "/")
                        b = str(bodies[i] or "") if bodies else ""
                        h_lines = ["Host: target.example.com"]
                        if headers_col and headers_col[i]:
                            hv = headers_col[i]
                            if isinstance(hv, str):
                                try:
                                    hv = json.loads(hv)
                                except Exception:
                                    hv = {}
                            if isinstance(hv, dict):
                                h_lines = [f"{k}: {v}" for k, v in hv.items()]
                        raw_s = f"{m} {u} HTTP/1.1\r\n" + "\r\n".join(h_lines) + "\r\n\r\n" + b
                    else:
                        ctx.quarantine(rec_id, orig_cls, "missing_http_text", "")
                        continue

                    parsed, err = normalize_http_bytes(
                        raw_s.encode("utf-8", "replace"), fix_uri_spaces=True
                    )
                    if err or parsed is None:
                        ctx.quarantine(rec_id, orig_cls, err or "malformed_http", raw_s[:300])
                        continue

                    if is_benign:
                        label, bucket, atk_cls = "benign", "benign", "benign"
                    else:
                        label, bucket = "attack", "injection_attack"
                        mapped = class_map.get(orig_cls.lower(), orig_cls)
                        atk_cls = ctx.taxonomy.normalize_class(mapped)
                        if infer_generic and atk_cls in ("attack", "malicious", "1", "injection", "other"):
                            blob = parsed["uri"] + "\n" + parsed["body"]
                            atk_cls = ctx.taxonomy.infer_class_from_text(blob)

                    path_no_q = parsed["uri"].split("?", 1)[0][:120]
                    group_id = f"{ctx.spec.name}:{parsed['method']}:{path_no_q}"
                    ctx.emit(
                        rec_id=rec_id,
                        label=label,
                        bucket=bucket,
                        attack_class=atk_cls,
                        orig_class=orig_cls,
                        group_id=group_id,
                        parsed=parsed,
                    )

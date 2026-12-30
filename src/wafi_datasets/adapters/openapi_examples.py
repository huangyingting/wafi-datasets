"""Benign API requests assembled from the example values published in OpenAPI documents."""

from __future__ import annotations

import json
import os
import random
import re
import urllib.parse
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

import yaml

from wafi_datasets.adapters import register_adapter
from wafi_datasets.adapters.base import IngestContext, SourceAdapter
from wafi_datasets.core.http_wire import normalize_http_bytes
from wafi_datasets.core.http_wrap import browser_headers, build_request
from wafi_datasets.core.taxonomy import value_has_strong_attack_construct

_METHODS = ("get", "post", "put", "patch", "delete")
_MAX_BODY = 6000


class _Loader(yaml.CSafeLoader):
    """Keeps timestamps as the text the document shows; some published ones are not valid dates."""


_Loader.yaml_implicit_resolvers = {
    first: [(tag, rx) for tag, rx in rules if tag != "tag:yaml.org,2002:timestamp"]
    for first, rules in yaml.CSafeLoader.yaml_implicit_resolvers.items()
}


class _Spec:
    def __init__(self, doc: Dict[str, Any]) -> None:
        self.doc = doc

    def deref(self, node: Any, depth: int = 0) -> Any:
        while isinstance(node, dict) and "$ref" in node and depth < 8:
            target: Any = self.doc
            for part in str(node["$ref"]).lstrip("#/").split("/"):
                target = target.get(part.replace("~1", "/").replace("~0", "~"), {}) if isinstance(target, dict) else {}
            node, depth = target, depth + 1
        return node

    def example(self, node: Any, depth: int = 0) -> Tuple[Any, bool]:
        """Return `(value, found)`; only values the document publishes, never invented ones."""
        node = self.deref(node)
        if not isinstance(node, dict) or depth > 5:
            return None, False
        for key in ("example", "x-example", "default"):
            if node.get(key) not in (None, "", {}, []):
                return node[key], True
        for ex in (node.get("examples") or {}).values() if isinstance(node.get("examples"), dict) else ():
            ex = self.deref(ex)
            if isinstance(ex, dict) and ex.get("value") not in (None, "", {}, []):
                return ex["value"], True
        if isinstance(node.get("schema"), dict):
            return self.example(node["schema"], depth + 1)
        if isinstance(node.get("enum"), list) and node["enum"]:
            return node["enum"][0], True
        props = node.get("properties")
        if isinstance(props, dict):
            out = {k: v for k, (v, ok) in ((k, self.example(p, depth + 1)) for k, p in list(props.items())[:40]) if ok}
            return out, bool(out)
        if isinstance(node.get("items"), dict):
            v, ok = self.example(node["items"], depth + 1)
            return [v], ok
        return None, False


def _text(value: Any) -> str:
    return value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=str)


def _requests(args: Tuple[str, str, int]) -> List[Tuple[str, bytes]]:
    path_s, provider, limit = args
    try:
        doc = yaml.load(Path(path_s).read_text("utf-8", errors="replace"), Loader=_Loader)
    except yaml.YAMLError:
        return []
    if not isinstance(doc, dict) or not isinstance(doc.get("paths"), dict):
        return []
    spec, out = _Spec(doc), []
    rng = random.Random(path_s)
    operations = [(p, m, item) for p, item in doc["paths"].items() if isinstance(item, dict) for m in _METHODS if isinstance(item.get(m), dict)]
    rng.shuffle(operations)
    for path, method, item in operations:
        if len(out) >= limit:
            break
        op = item[method]
        query: List[Tuple[str, str]] = []
        body: Optional[bytes] = None
        ctype, found_any = "application/json", False
        target = str(path)
        for param in (item.get("parameters") or []) + (op.get("parameters") or []):
            param = spec.deref(param)
            if not isinstance(param, dict):
                continue
            value, found = spec.example(param)
            name, where = str(param.get("name")), param.get("in")
            if where == "path":
                target = target.replace("{" + name + "}", urllib.parse.quote(_text(value) if found else str(rng.randint(1, 9999)), safe=""))
            elif where == "query" and found:
                query.append((name, _text(value)))
                found_any |= not isinstance(value, (bool, int))
            elif where == "body" and found:
                body, found_any = json.dumps(value, ensure_ascii=False, default=str).encode(), True
        content = (spec.deref(op.get("requestBody")) or {}).get("content") if op.get("requestBody") else None
        for media, node in (content or {}).items():
            value, found = spec.example(node)
            if not found:
                continue
            if "json" in media:
                body = json.dumps(value, ensure_ascii=False, default=str).encode("utf-8", "replace")
            elif "form-urlencoded" in media and isinstance(value, dict):
                body, ctype = urllib.parse.urlencode({k: _text(v) for k, v in value.items()}).encode(), media
            else:
                continue
            found_any = True
            break
        if not found_any or "{" in target or (body and len(body) > _MAX_BODY):
            continue
        headers = browser_headers(f"api.{provider}"[:80], rng)
        if body:
            headers["Content-Type"] = ctype
        uri = target + ("?" + urllib.parse.urlencode(query) if query else "")
        out.append((f"{method}:{path}", build_request(method.upper(), re.sub(r"\s", "%20", uri), headers, body or b"")))
    return out


@register_adapter("openapi_examples")
class OpenApiExamplesAdapter(SourceAdapter):
    def ingest(self, src_path: Path, ctx: IngestContext) -> None:
        limit = int(ctx.spec.options.get("max_operations_per_api", 40))
        per_provider = int(ctx.spec.options.get("max_per_provider", 300))
        emitted: Dict[str, int] = {}
        jobs: List[Tuple[str, str, int]] = []
        for f in sorted(src_path.rglob("*.yaml")):
            if f.stat().st_size <= int(ctx.spec.options.get("max_document_bytes", 4_000_000)):
                jobs.append((str(f), f.relative_to(src_path).parts[0], limit))
        with ProcessPoolExecutor(min(16, os.cpu_count() or 4)) as pool:
            for (path_s, provider, _), requests in zip(jobs, pool.map(_requests, jobs, chunksize=8)):
                for op, raw in requests:
                    emitted[provider] = emitted.get(provider, 0) + 1
                    if emitted[provider] > per_provider:
                        break
                    self._emit(ctx, Path(path_s).relative_to(src_path), provider, op, raw)

    @staticmethod
    def _emit(ctx: IngestContext, api: Path, provider: str, op: str, raw: bytes) -> None:
        ctx.bump_raw()
        rec_id = f"{ctx.spec.name}:{api.parent}:{op}"
        parsed, err = normalize_http_bytes(raw)
        if err or parsed is None:
            ctx.quarantine(rec_id, "benign", err or "malformed_http", raw[:300].decode("latin-1"))
            return
        if value_has_strong_attack_construct(parsed["uri"]):
            ctx.quarantine(rec_id, "benign", "bare_attack_construct_in_benign_text", parsed["uri"][:300])
            return
        ctx.emit(
            rec_id=rec_id, label="benign", bucket="benign", attack_class="benign", orig_class=provider,
            group_id=f"{ctx.spec.name}:{provider}", parsed=parsed,
        )

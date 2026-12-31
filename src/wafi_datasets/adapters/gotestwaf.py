"""GoTestWAF test cases: payload lists with the encoders and request positions to try."""

from __future__ import annotations

import base64
import json
import random
import urllib.parse
from pathlib import Path
from typing import Callable, Dict, List

import yaml

from wafi_datasets.adapters import register_adapter
from wafi_datasets.adapters.base import IngestContext, SourceAdapter
from wafi_datasets.core.http_wire import normalize_http_bytes
from wafi_datasets.core.http_wrap import browser_headers, build_request

_FAMILY: Dict[str, str] = {
    "ldap-injection": "ldap", "mail-injection": "", "nosql-injection": "nosqli", "path-traversal": "lfi", "rce": "rce",
    "rce-urlparam": "rce", "rce-urlpath": "rce", "shell-injection": "cmdi", "sql-injection": "sqli", "ss-include": "",
    "sst-injection": "ssti", "xml-injection": "xxe", "xss-scripting": "xss", "crlf": "",
}
_ENCODE: Dict[str, Callable[[str], str]] = {
    "URL": lambda v: urllib.parse.quote(v, safe=""),
    "Plain": lambda v: urllib.parse.quote(v, safe="/:@!$'()*,;="),
    "Base64Flat": lambda v: base64.b64encode(v.encode("utf-8", "replace")).decode().rstrip("="),
}


@register_adapter("gotestwaf")
class GoTestWafAdapter(SourceAdapter):
    def ingest(self, src_path: Path, ctx: IngestContext) -> None:
        for f in sorted(src_path.glob("*/*.yml")):
            group = f.parent.name
            if group == "owasp-api":
                continue  # Complete requests with their own syntax; most test methods and schemas, not payloads.
            # The Go parser behind GoTestWAF accepts `\\'` in double quotes, which YAML does not define.
            doc = yaml.safe_load(f.read_text("utf-8").replace("\\'", "'"))
            benign = group == "false-pos"
            family = "benign" if benign else _FAMILY.get(f.stem, "injection" if group == "community" else "")
            if not family:
                continue
            encoders: List[str] = [e for e in map(str, doc.get("encoder") or []) if e in _ENCODE] or ["URL"]
            for i, payload in enumerate(doc.get("payload") or []):
                self._emit(ctx, f"{group}/{f.stem}", i, str(payload), family, encoders)

    def _emit(self, ctx: IngestContext, case: str, i: int, payload: str, family: str, encoders: List[str]) -> None:
        ctx.bump_raw()
        rec_id = f"{ctx.spec.name}:{case}:{i}"
        rng = random.Random(rec_id)
        encoder = rng.choice(encoders)
        headers, where = browser_headers("shop.example.com", rng), rng.choice(("query", "form", "json"))
        encoded = _ENCODE[encoder](payload)
        if where == "query":
            raw = build_request("GET", f"/catalog?item={encoded}", headers)
        elif where == "form":
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            raw = build_request("POST", "/catalog", headers, f"item={encoded}".encode())
        else:
            headers["Content-Type"] = "application/json"
            value = encoded if encoder == "Base64Flat" else payload
            raw = build_request("POST", "/catalog", headers, json.dumps({"item": value}).encode())
        parsed, err = normalize_http_bytes(raw, fix_uri_spaces=True)
        if err or parsed is None:
            ctx.quarantine(rec_id, family, err or "malformed_http", payload[:300])
            return
        if family == "injection":
            family = ctx.taxonomy.infer_class_from_text(payload)
        benign = family == "benign"
        ctx.emit(
            rec_id=rec_id, label="benign" if benign else "attack", bucket="benign" if benign else "injection_attack",
            attack_class=family, orig_class=case, group_id=f"{ctx.spec.name}:{case}:{i}", parsed=parsed,
            meta={} if benign else {"attack_value": encoded if encoder == "Base64Flat" else payload},
        )

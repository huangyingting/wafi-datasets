"""Nemesida `waf-bypass` payload files: one JSON per case, one key per HTTP zone."""

from __future__ import annotations

import json
import random
from pathlib import Path
from typing import Dict, Tuple

from wafi_datasets.adapters import register_adapter
from wafi_datasets.adapters.base import IngestContext, SourceAdapter
from wafi_datasets.core.http_wire import normalize_http_bytes
from wafi_datasets.core.http_wrap import browser_headers, build_request

_FAMILY: Dict[str, str] = {
    "SQLi": "sqli", "XSS": "xss", "RCE": "rce", "LFI": "lfi", "RFI": "rfi", "SSRF": "ssrf",
    "SSTI": "ssti", "LDAP": "ldap", "NoSQLi": "nosqli",
}
_FORM = "application/x-www-form-urlencoded"


@register_adapter("nemesida")
class NemesidaAdapter(SourceAdapter):
    def ingest(self, src_path: Path, ctx: IngestContext) -> None:
        for f in sorted(src_path.glob("*/*.json")):
            attack = _FAMILY.get(f.parent.name)
            if attack is None:
                continue
            for i, entry in enumerate(json.loads(f.read_text("utf-8"))["payload"]):
                if not entry.get("BLOCKED"):
                    continue
                for zone in ("ARGS", "BODY", "JSON", "COOKIE", "REFERER", "USER-AGENT"):
                    if zone in entry:
                        self._emit(ctx, attack, f"{f.parent.name}/{f.stem}:{i}", zone, entry[zone])

    def _emit(self, ctx: IngestContext, attack: str, case: str, zone: str, payload: object) -> None:
        ctx.bump_raw()
        rng = random.Random(f"{case}:{zone}")
        text = payload if isinstance(payload, str) else json.dumps(payload)
        text = text.replace("%RND%", str(rng.randint(100, 999))).strip()
        headers, body, method, target = browser_headers("shop.example.com", rng), b"", "GET", "/catalog/item"
        if zone == "ARGS":
            target = f"{target}?{text}"
        elif zone in ("BODY", "JSON"):
            method, body = "POST", text.encode("utf-8", "replace")
            headers["Content-Type"] = "application/json" if zone == "JSON" else _FORM
        else:
            headers["Cookie" if zone == "COOKIE" else zone.title()] = (
                f"pref={text}" if zone == "COOKIE" else text
            ).replace("\r", " ").replace("\n", " ")
        rec_id = f"{ctx.spec.name}:{case}:{zone}"
        parsed, err = normalize_http_bytes(build_request(method, target, headers, body), fix_uri_spaces=True)
        if err or parsed is None:
            ctx.quarantine(rec_id, attack, err or "malformed_http", text[:300])
            return
        ctx.emit(
            rec_id=rec_id, label="attack", bucket="injection_attack", attack_class=attack,
            orig_class=case.split("/")[0], group_id=f"{ctx.spec.name}:{case}", parsed=parsed,
        )

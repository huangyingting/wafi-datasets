"""Single field values selected by hand from public repositories, papers and honeypot dumps.

Extracting them needs up to 1.5 GB of downloads per source and source-specific code, so the selected values are kept in
`registry/mined/<source>.jsonl` and the registry entry names the upstream revision and licence. One line is one value:
`{"value": ..., "family": "sql" | ... | "benign", "where": "query" | "form" | "json" | "path" | "header" | "cookie" | "body"}`.
"""

from __future__ import annotations

import json
import random
import re
import urllib.parse
from pathlib import Path
from typing import Dict

from wafi_datasets.adapters import register_adapter
from wafi_datasets.adapters.base import IngestContext, SourceAdapter
from wafi_datasets.core.http_wire import normalize_http_bytes
from wafi_datasets.core.http_wrap import browser_headers, build_request

FAMILY_CLASS: Dict[str, str] = {
    "sql": "sqli", "xss": "xss", "shell": "cmdi", "path": "lfi", "template": "ssti", "lookup": "jndi", "nosql": "nosqli",
    "ssrf": "ssrf", "xml": "xxe", "deser": "deserialization", "ldap": "ldap", "xpath": "xpath", "code": "code_injection",
    "benign": "benign",
}
_ALREADY_ENCODED = re.compile(r"[!-~]*%[0-9A-Fa-f]{2}[!-~]*")
_FIELDS = ("q", "name", "filter", "input", "value", "content", "data", "path", "id")


def _encode(value: str, safe: str = "") -> str:
    """Captured values may arrive percent-encoded; encoding them twice would change what the server sees."""
    if _ALREADY_ENCODED.fullmatch(value) and not re.search(r"[&#+]", value):
        return value
    return urllib.parse.quote(value, safe=safe)


def request_for(value: str, where: str, key: str) -> bytes:
    """Put the value back where it was seen. Deterministic for a given `key`."""
    rng = random.Random(key)
    headers, field = browser_headers("www.example.net", rng), rng.choice(_FIELDS)
    if where == "path":
        return build_request("GET", "/" + _encode(value.lstrip("/"), safe="/:@!$'()*,;=\\|{}[]<>\"`^~"), headers)
    if where == "header":
        headers["X-Forwarded-Host" if len(value) < 40 else "X-Api-Context"] = re.sub(r"[\r\n]+", " ", value)
        return build_request("GET", "/", headers)
    if where == "cookie":
        headers["Cookie"] = f"{field}={_encode(value)}"
        return build_request("GET", "/account", headers)
    if where == "json":
        headers["Content-Type"] = "application/json"
        return build_request("POST", "/api/v1/items", headers, json.dumps({field: value}).encode())
    if where == "body":
        headers["Content-Type"] = "application/xml" if value.lstrip().startswith("<") else "application/json"
        return build_request("POST", "/api/v1/import", headers, value.encode("utf-8", "replace"))
    if where == "form":
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        return build_request("POST", "/submit", headers, f"{field}={_encode(value)}".encode())
    return build_request("GET", f"/search?{field}={_encode(value)}", headers)


@register_adapter("mined_values")
class MinedValuesAdapter(SourceAdapter):
    def ingest(self, src_path: Path, ctx: IngestContext) -> None:
        with src_path.open(encoding="utf-8", newline="\n") as fh:
            for i, line in enumerate(fh):
                row = json.loads(line)
                value, family = str(row["value"]), str(row["family"])
                ctx.bump_raw()
                rec_id = f"{ctx.spec.name}:{i}"
                parsed, err = normalize_http_bytes(request_for(value, str(row["where"]), rec_id), fix_uri_spaces=True)
                if err or parsed is None:
                    ctx.quarantine(rec_id, family, err or "malformed_http", value[:300])
                    continue
                benign = family == "benign"
                ctx.emit(
                    rec_id=rec_id, label="benign" if benign else "attack",
                    bucket="benign" if benign else "injection_attack", attack_class=FAMILY_CLASS[family],
                    orig_class=family, group_id=f"{ctx.spec.name}:{row.get('group', i)}", parsed=parsed,
                    meta={} if benign else {"attack_value": value},
                )

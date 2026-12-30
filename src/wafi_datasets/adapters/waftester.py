"""Adapter for waftester curated JSON attack & evasion suites."""

from __future__ import annotations

import json
import urllib.parse
from pathlib import Path
from typing import Any, Dict

from wafi_datasets.adapters import register_adapter
from wafi_datasets.adapters.base import IngestContext, SourceAdapter
from wafi_datasets.core.http_wire import normalize_http_bytes


WAFTESTER_APP_LOGIC = frozenset(
    ("auth", "cache", "logic", "rate-limit", "open-redirect", "media", "ai")
)
WAFTESTER_PROTO_EVASION = frozenset(("protocol", "request-smuggling"))
WAFTESTER_CLASS_NORM = {
    "sqli-basic": "sqli",
    "sqli-advanced": "sqli",
    "sqli-evasion": "sqli",
    "xss": "xss",
    "xss-advanced": "xss",
    "xss-evasion": "xss",
    "ssti": "ssti",
    "ssti-advanced": "ssti",
    "ssrf": "ssrf",
    "ssrf-advanced": "ssrf",
    "traversal": "lfi",
    "lfi-advanced": "lfi",
    "rce-advanced": "cmdi",
    "xxe-payloads": "xxe",
    "nosql-injection": "nosqli",
    "ldap-injection": "ldap",
    "crlf-injection": "crlf",
    "deserialization": "deserialization",
    "prototype-pollution": "deserialization",
    "request-smuggling": "http_smuggling",
    "protocol": "proto_evasion",
    "graphql": "graphql",
    "waf-bypass": "waf_bypass",
    "waf-bypass-chains": "waf_bypass",
    "waf-validation": "waf_validation",
    "polyglot": "polyglot",
    "injection": "injection",
    "fuzz": "fuzz",
    "services": "services",
}
HTTP_METHODS_PREFIX = (
    "GET ",
    "POST ",
    "PUT ",
    "DELETE ",
    "PATCH ",
    "HEAD ",
    "OPTIONS ",
    "TRACE ",
    "CONNECT ",
)


def _format_raw(item: Dict[str, Any]) -> bytes:
    payload = str(item.get("payload", ""))
    method = str(item.get("method") or "GET").upper()
    extra_headers = item.get("headers") or {}
    body_field = item.get("body")

    if any(payload.startswith(m) for m in HTTP_METHODS_PREFIX):
        norm = payload.replace("\r\n", "\n")
        if "\n" not in norm:
            first = norm if " HTTP/" in norm else f"{norm} HTTP/1.1"
            hdrs = [("Host", "target.example.com")]
            if isinstance(extra_headers, dict):
                hdrs.extend(extra_headers.items())
            body_b = str(body_field).encode("utf-8", "replace") if body_field else b""
            head = first + "\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs) + "\r\n"
            return head.encode("utf-8", "replace") + body_b
        head, body_s = norm.split("\n\n", 1) if "\n\n" in norm else (norm, "")
        lines = head.split("\n")
        if " HTTP/" not in lines[0]:
            lines[0] = f"{lines[0]} HTTP/1.1"
        if not any(ln.lower().startswith("host:") for ln in lines[1:]):
            lines.insert(1, "Host: target.example.com")
        return ("\r\n".join(lines) + "\r\n\r\n" + body_s).encode("utf-8", "replace")

    hdrs = [("Host", "target.example.com")]
    if isinstance(extra_headers, dict):
        hdrs.extend(extra_headers.items())

    if payload.startswith("/"):
        body_b = str(body_field).encode("utf-8", "replace") if body_field else b""
        if body_b and not any(k.lower() == "content-type" for k, _ in hdrs):
            ct = (
                "application/json"
                if body_b.lstrip().startswith(b"{")
                else "application/x-www-form-urlencoded"
            )
            hdrs.append(("Content-Type", ct))
        head = (
            f"{method} {payload} HTTP/1.1\r\n"
            + "".join(f"{k}: {v}\r\n" for k, v in hdrs)
            + "\r\n"
        )
        return head.encode("utf-8", "replace") + body_b

    stripped = payload.lstrip()
    if stripped.startswith("{") and stripped.endswith("}"):
        hdrs.append(("Content-Type", "application/json"))
        body_b = payload.encode("utf-8", "replace")
        head = "POST /api/submit HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs) + "\r\n"
        return head.encode("utf-8", "replace") + body_b
    if stripped.startswith("<?xml") or stripped.startswith("<!DOCTYPE"):
        hdrs.append(("Content-Type", "application/xml"))
        body_b = payload.encode("utf-8", "replace")
        head = "POST /api/xml HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs) + "\r\n"
        return head.encode("utf-8", "replace") + body_b

    if method == "POST":
        hdrs.append(("Content-Type", "application/x-www-form-urlencoded"))
        body_b = ("q=" + urllib.parse.quote_plus(payload)).encode("ascii")
        head = "POST /submit HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs) + "\r\n"
        return head.encode("utf-8", "replace") + body_b

    if "%20" in payload or "%3" in payload or "%2" in payload:
        q = payload.replace(" ", "%20").replace("\r", "%0d").replace("\n", "%0a")
    else:
        q = urllib.parse.quote(payload, safe="/:?=&'\"<>()[]{}$;|,-_.~")
    head = (
        f"{method} /search?q={q} HTTP/1.1\r\n"
        + "".join(f"{k}: {v}\r\n" for k, v in hdrs)
        + "\r\n"
    )
    return head.encode("utf-8", "replace")


@register_adapter("waftester")
class WaftesterAdapter(SourceAdapter):
    def ingest(self, src_path: Path, ctx: IngestContext) -> None:
        idx = 0
        for p in sorted(src_path.rglob("*.json")):
            if p.name in ("ids-map.json", "version.json"):
                continue
            try:
                data = json.loads(p.read_text(errors="replace"))
            except Exception:
                continue
            if not isinstance(data, list):
                continue
            rel = str(p.relative_to(src_path))
            parts = rel.split("/")
            cls = parts[1] if len(parts) > 2 else p.stem
            if cls in WAFTESTER_APP_LOGIC:
                bucket = "app_logic"
                atk_cls = cls.replace("-", "_")
            elif cls in WAFTESTER_PROTO_EVASION:
                bucket = "proto_evasion"
                atk_cls = WAFTESTER_CLASS_NORM.get(cls, "proto_evasion")
            elif cls == "graphql":
                bucket = "api_security"
                atk_cls = "graphql"
            else:
                bucket = "injection_attack"
                atk_cls = WAFTESTER_CLASS_NORM.get(cls, cls.replace("-", "_"))

            for item in data:
                if (
                    not isinstance(item, dict)
                    or item.get("expected_block") is not True
                    or "payload" not in item
                ):
                    continue
                idx += 1
                ctx.bump_raw()
                rec_id = f"{ctx.spec.name}:{item.get('id', idx)}:{idx}"
                raw_b = _format_raw(item)
                parsed, err = normalize_http_bytes(raw_b)
                if err or parsed is None:
                    ctx.quarantine(
                        rec_id, rel, err or "malformed_http", raw_b[:300].decode("latin-1", "replace")
                    )
                    continue
                ctx.emit(
                    rec_id=rec_id,
                    label="attack",
                    bucket=bucket,
                    attack_class=atk_cls,
                    orig_class=rel,
                    group_id=f"waftester:{cls}",
                    parsed=parsed,
                )

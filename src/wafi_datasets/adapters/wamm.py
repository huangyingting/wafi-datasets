"""Adapter for CyShield WAMM 2026 SQLite augmented HTTP dataset."""

from __future__ import annotations

import re
import sqlite3
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from wafi_datasets.adapters import register_adapter
from wafi_datasets.adapters.base import IngestContext, SourceAdapter
from wafi_datasets.core.http_wire import normalize_http_bytes


WAMM_CLASS_MAP: Dict[str, Tuple[str, str, str]] = {
    "000 - Normal": ("benign", "benign", "benign"),
    "66 - SQL Injection": ("attack", "injection_attack", "sqli"),
    "88 - OS Command Injection": ("attack", "injection_attack", "cmdi"),
    "126 - Path Traversal": ("attack", "injection_attack", "lfi"),
    "79 - Cross-Site Scripting": ("attack", "injection_attack", "xss"),
    "918 - SSRF": ("attack", "injection_attack", "ssrf"),
    "248 - Command Injection": ("attack", "injection_attack", "cmdi"),
    "1336 - SSTI": ("attack", "injection_attack", "ssti"),
    "94 - Code Injection": ("attack", "injection_attack", "code_injection"),
}

WAMM_MISLABEL_RULES: List[Tuple[re.Pattern[str], str, str]] = [
    (
        re.compile(
            r"(?:"
            r"(?:\.\./|\.\.\\|%2e%2e(?:%2f|%5c|/|\\)|%252e%252e|%c0%2e|%c1%9c|\.\.%2f|\.\.%5c){2,}"
            r"|(?:/|\\|%2f|%5c)(?:etc(?:/|%2f)(?:passwd|shadow|hosts)|windows(?:/|\\|%2f|%5c)win\.ini|boot\.ini|proc(?:/|%2f)self(?:/|%2f)environ)"
            r")",
            re.I,
        ),
        "injection_attack",
        "lfi",
    ),
    (re.compile(r"/%00/", re.I), "proto_evasion", "null_byte"),
    (re.compile(r"(?:<script\b|javascript:\s*alert\s*\()", re.I), "injection_attack", "xss"),
    (re.compile(r"\bunion\s+(?:all\s+)?select\b", re.I), "injection_attack", "sqli"),
    (re.compile(r"<\?php\b", re.I), "injection_attack", "code_injection"),
    (re.compile(r"<!entity\b", re.I), "injection_attack", "xxe"),
]

ATTACK_SIGNAL_RE = re.compile(
    r"(?:"
    r"['\"`<>$\\|;()\{\}]|&&"
    r"|\.\./|\.\.\\|/etc/|win\.ini|boot\.ini|cmd\.exe|/bin/|\.svn/|\.git/|\.env\b|\.htaccess|\.htpasswd|wp-config"
    r"|<!--#|<!entity|<!doctype|<\?php|\x00|%00"
    r"|oastify\.com|burpcollaborator|interact\.sh|interactsh|dnslog|ceye\.io|oast\."
    r"|169\.254\.169\.254|127\.0\.0\.1|localhost|file://|gopher://|dict://|ldap://"
    r"|union\s+(?:all\s+)?select|select\s+.{0,40}\bfrom\b|sleep\s*\(|\bsleep\s+\d+|waitfor\s+delay|pg_sleep|benchmark\s*\("
    r"|\b(?:and|or)\s+\d+\s*[=<>!]+\s*\d+"
    r"|alert\s*\(|prompt\s*\(|confirm\s*\(|document\.location|document\.cookie|onerror\s*=|onload\s*="
    r"|nslookup|ping\s+-[nc]|whoami|uname\s+-a|wget\s+http|curl\s+http"
    r"|--\s|/\*|\*/|@@version"
    r")",
    re.I,
)

BURP_ALNUM_CANARY_RE = re.compile(
    r"(?:Firefox|Chrome|Safari|Gecko|Edge)/[\d.]+[a-z][a-z0-9]{7,13}\b",
    re.I,
)


def has_real_attack_signal(parsed: Dict[str, Any]) -> bool:
    """Inspect double-URL-decoded URI, body, and headers excluding boilerplate."""
    parts = [str(parsed["uri"])]
    if parsed["body"]:
        parts.append(str(parsed["body"]))
    elif parsed["body_b64"]:
        return True
    for k, v in parsed["headers"]:
        kl = k.lower()
        if kl.startswith("sec-ch-ua") or kl in ("accept", "if-none-match", "etag", "priority"):
            v_check = re.sub(
                r'"(?:Chromium|Google Chrome|Microsoft Edge|Not[^"]{0,12}Brand|Windows|Linux|macOS|Android|\?0|\?1|[\d.]+)"',
                "",
                v,
            )
            if v_check != v:
                parts.append(v_check)
                continue
        if kl == "user-agent":
            v_check = re.sub(r"^Mozilla/5\.0 \([A-Za-z0-9;._ /:-]{5,80}\)", "", v)
            parts.append(v_check)
            continue
        parts.append(f"{k}: {v}")
    joined = "\n".join(parts)
    dec1 = urllib.parse.unquote_plus(joined)
    dec2 = urllib.parse.unquote_plus(dec1)
    return bool(ATTACK_SIGNAL_RE.search(joined) or ATTACK_SIGNAL_RE.search(dec2))


def _classify_mislabeled_normal(scan_text: str) -> Optional[Tuple[str, str]]:
    for rx, bkt, acls in WAMM_MISLABEL_RULES:
        if rx.search(scan_text):
            return bkt, acls
    return None


@register_adapter("wamm")
class WammAdapter(SourceAdapter):
    def ingest(self, src_path: Path, ctx: IngestContext) -> None:
        conn = sqlite3.connect(str(src_path))
        try:
            for rowid, col1, col2 in conn.execute(
                "SELECT rowid, col1, col2 FROM combined_data ORDER BY rowid"
            ):
                ctx.bump_raw()
                raw_s = col1 if isinstance(col1, str) else ""
                orig_cls = str(col2 or "unknown")
                label, bucket, atk_cls = WAMM_CLASS_MAP.get(
                    orig_cls, ("attack", "injection_attack", "other")
                )
                rec_id = f"{ctx.spec.name}:{rowid}"

                parsed, err = normalize_http_bytes(
                    raw_s.encode("latin-1", "replace"),
                    strip_excel_body_quote=(label == "benign"),
                )
                if err or parsed is None:
                    ctx.quarantine(rec_id, orig_cls, err or "malformed_http", raw_s)
                    continue

                if label == "benign":
                    scan_text = (
                        parsed["uri"]
                        + "\n"
                        + parsed["body"]
                        + "\n"
                        + "\n".join(
                            f"{k}: {v}"
                            for k, v in parsed["headers"]
                            if k.lower()
                            in (
                                "user-agent",
                                "referer",
                                "cookie",
                                "x-forwarded-for",
                                "x-original-url",
                                "x-rewrite-url",
                            )
                        )
                    )
                    relabel = _classify_mislabeled_normal(scan_text)
                    if relabel is not None:
                        label = "attack"
                        bucket, atk_cls = relabel
                        parsed["clean_notes"].append("relabeled_from_normal")
                else:
                    if not has_real_attack_signal(parsed):
                        reason = (
                            "benign_burp_canary"
                            if BURP_ALNUM_CANARY_RE.search(raw_s)
                            else "benign_scanner_probe_no_payload"
                        )
                        ctx.quarantine(rec_id, orig_cls, reason, raw_s)
                        continue

                path_no_q = parsed["uri"].split("?", 1)[0][:120]
                group_id = f"wamm:{parsed['method']}:{path_no_q}"
                ctx.emit(
                    rec_id=rec_id,
                    label=label,
                    bucket=bucket,
                    attack_class=atk_cls,
                    orig_class=orig_cls,
                    group_id=group_id,
                    parsed=parsed,
                )
        finally:
            conn.close()

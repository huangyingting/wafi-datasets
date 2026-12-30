"""Generic wordlist adapter (PayloadsAllTheThings / SecLists / FuzzDB).

Wraps raw attack payload lines into diverse, shortcut-free HTTP envelopes
(query, form POST, JSON POST, XML POST for XXE, or Header) with deterministically
rotated realistic Hosts, paths, parameter names, and User-Agents.
"""

from __future__ import annotations

import hashlib
import json
import random
import urllib.parse
from pathlib import Path
from typing import Dict, List

from wafi_datasets.adapters import register_adapter
from wafi_datasets.adapters.base import IngestContext, SourceAdapter
from wafi_datasets.core.http_wire import normalize_http_bytes


REALISTIC_HOSTS = (
    "api.shop-example.net",
    "portal.cloudops.io",
    "app.finledger.org",
    "search.mediahub.dev",
    "accounts.worksuite.com",
    "storefront.retailbox.co",
)
REALISTIC_UAS = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 Version/18.0 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148",
)
REALISTIC_PATHS = (
    "/api/v1/search",
    "/api/v2/items",
    "/products/filter",
    "/users/lookup",
    "/reports/export",
    "/comments/preview",
)
REALISTIC_KEYS = ("q", "filter", "query", "input", "name", "id", "redirect", "target")


def _wrap_payload_http(payload: str, atk_cls: str, rng: random.Random) -> bytes:
    host = rng.choice(REALISTIC_HOSTS)
    ua = rng.choice(REALISTIC_UAS)
    path = rng.choice(REALISTIC_PATHS)
    key = rng.choice(REALISTIC_KEYS)

    stripped = payload.lstrip()
    if atk_cls == "xxe" or stripped.startswith(("<?xml", "<!DOCTYPE", "<!ENTITY")):
        body_b = payload.encode("utf-8", "replace")
        head = (
            f"POST {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"User-Agent: {ua}\r\n"
            f"Content-Type: application/xml\r\n"
            f"Content-Length: {len(body_b)}\r\n\r\n"
        ).encode("latin-1")
        return head + body_b

    if atk_cls == "nosqli" and stripped.startswith("{") and stripped.endswith("}"):
        body_b = payload.encode("utf-8", "replace")
        head = (
            f"POST {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"User-Agent: {ua}\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {len(body_b)}\r\n\r\n"
        ).encode("latin-1")
        return head + body_b

    slot = rng.choice(("query", "form", "json"))
    if slot == "query":
        q = urllib.parse.quote(payload, safe="/:?=&'\"<>()[]{}$;|,-_.~")
        return (
            f"GET {path}?{key}={q} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"User-Agent: {ua}\r\n"
            f"Accept: application/json\r\n\r\n"
        ).encode("utf-8", "replace")
    if slot == "form":
        body_b = f"{key}={urllib.parse.quote_plus(payload)}".encode("ascii")
        head = (
            f"POST {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"User-Agent: {ua}\r\n"
            f"Content-Type: application/x-www-form-urlencoded\r\n"
            f"Content-Length: {len(body_b)}\r\n\r\n"
        ).encode("latin-1")
        return head + body_b

    body_b = json.dumps({key: payload}, ensure_ascii=False).encode("utf-8")
    head = (
        f"POST {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"User-Agent: {ua}\r\n"
        f"Content-Type: application/json\r\n"
        f"Content-Length: {len(body_b)}\r\n\r\n"
    ).encode("latin-1")
    return head + body_b


@register_adapter("payload_wordlist")
class PayloadWordlistAdapter(SourceAdapter):
    def ingest(self, src_path: Path, ctx: IngestContext) -> None:
        opts = ctx.spec.options
        file_class_map: Dict[str, str] = dict(opts.get("file_class_map") or {})
        base_seed = int(opts.get("seed", 20261230))
        max_per_file = int(opts.get("max_per_file", 0))

        idx = 0
        for fname, raw_cls in sorted(file_class_map.items()):
            fpath = src_path / fname
            if not fpath.is_file():
                continue
            atk_cls = ctx.taxonomy.normalize_class(raw_cls)
            lines: List[str] = [
                ln.strip()
                for ln in fpath.read_text(encoding="utf-8", errors="replace").splitlines()
                if ln.strip() and not ln.strip().startswith("#")
            ]
            if max_per_file > 0:
                lines = lines[:max_per_file]

            for li, payload in enumerate(lines):
                idx += 1
                ctx.bump_raw()
                rec_id = f"{ctx.spec.name}:{fpath.stem}:{li}"
                seed = int(
                    hashlib.sha256(f"{base_seed}:{fname}:{payload}".encode("utf-8")).hexdigest()[:12],
                    16,
                )
                rng = random.Random(seed)
                raw_b = _wrap_payload_http(payload, atk_cls, rng)
                parsed, err = normalize_http_bytes(raw_b, fix_uri_spaces=True)
                if err or parsed is None:
                    ctx.quarantine(
                        rec_id, fname, err or "malformed_http", raw_b[:300].decode("latin-1", "replace")
                    )
                    continue
                ctx.emit(
                    rec_id=rec_id,
                    label="attack",
                    bucket="injection_attack",
                    attack_class=atk_cls,
                    orig_class=fname,
                    group_id=f"wl:{atk_cls}:{fpath.stem}",
                    parsed=parsed,
                    meta={"wordlist_file": fname},
                )

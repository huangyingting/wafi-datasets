"""Attack requests captured by public honeypots (Finch, Flypaper, VPS attack dataset).

Nobody has a legitimate reason to call a honeypot, but most probes only look for exposed files and inject nothing.
Finch events are labelled by their Suricata signatures; the other two carry no label, so `_RULES` picks requests that
inject something and names the family. Unmatched requests are left out rather than guessed.
"""

from __future__ import annotations

import csv
import gzip
import io
import json
import re
import urllib.parse
from pathlib import Path
from typing import Callable, Dict, Iterator, List, Optional, Tuple

from wafi_datasets.adapters import register_adapter
from wafi_datasets.adapters.base import IngestContext, SourceAdapter
from wafi_datasets.core.http_wire import normalize_http_bytes
from wafi_datasets.core.http_wrap import build_request
from wafi_datasets.core.io_zstd import iter_jsonl_zst

_SURICATA: Tuple[Tuple[str, str], ...] = (
    ("Shell Command Execution", "cmdi"),
    ("WebShell Generic - wget", "cmdi"),
    ("ThinkPHP RCE", "rce"),
    ("PHP tags in HTTP POST", "code_injection"),
    ("PHP Remote File Include", "rfi"),
    ("SQL Injection", "sqli"),
    ("Path Traversal", "lfi"),
    ("/etc/passwd", "lfi"),
    ("XXE", "xxe"),
)

_COMMANDS = r"(?:wget|curl|chmod|busybox|tftp|nslookup|ping|uname|whoami|bash|sh|cat|echo|id|nc|rm|cd|python\d?|perl)"
_RULES: Tuple[Tuple[str, "re.Pattern[str]"], ...] = tuple(
    (family, re.compile(rx, re.I | re.S))
    for family, rx in (
        ("jndi", r"\$\{.{0,40}(?:jndi|::-|lower:|upper:|env:)"),
        ("xxe", r"<!(?:ENTITY|DOCTYPE)"),
        ("deserialization", r"\brO0AB|\bO:\d+:\""),
        ("code_injection", r"invokefunction|call_user_func|auto_prepend_file|allow_url_include|<\?(?:php|=)|getRuntime|ProcessBuilder|child_process|\beval\s*\(|phpinfo\s*\(|pearcmd"),
        ("cmdi", rf"(?:[;|&`\n]|\$\()\s*{_COMMANDS}\b|\bcd[ +]/(?:tmp|var|dev)|/bin/(?:ba)?sh\b|\(\)\s*\{{\s*:"),
        ("sqli", r"\bunion\b.{0,40}\bselect\b|\bsleep\s*\(|extractvalue|updatexml|information_schema|waitfor\s+delay|'\s*(?:or|and)\b"),
        ("ssti", r"\{\{.+?\}\}|\$\{\s*\d+\s*\*\s*\d+|<%="),
        ("xss", r"<(?:script|img|svg|iframe)\b|javascript:|\bon(?:error|load)\s*="),
        ("ssrf", r"(?:gopher|dict)://|=\s*https?://(?:169\.254|metadata\.|localhost|127\.|0\.0\.0\.0|\[::|10\.|192\.168\.)"),
        ("lfi", r"\.\.+[/\\;]|/etc/(?:passwd|shadow|hosts|group)\b|/proc/self|\b(?:php|file|expect|zip|phar)://"),
    )
)
_MASKED = re.compile(r"<[a-z-]*ip[a-z-]*>")
Event = Tuple[str, str, Dict[str, str], str, Optional[str], str]  # method, target, headers, body, family, note


_AGENT_RULE = re.compile(r"\$\{.{0,40}(?:jndi|::-)|\(\)\s*\{\s*:|<\?php", re.I)


def classify(target: str, agent: str) -> Optional[str]:
    """Browser strings are full of `;` and `(`, so only unmistakable payloads count there."""
    if _AGENT_RULE.search(agent):
        return "jndi" if "${" in agent else "code_injection"
    for _ in range(3):
        target = urllib.parse.unquote_plus(target)
    return next((family for family, rx in _RULES if rx.search(target)), None)


def _finch(path: Path) -> Iterator[Event]:
    for e in iter_jsonl_zst(path):
        names = " | ".join(str(m.get("msg") or m.get("name")) for m in e.get("suricataMatches") or [])
        family = next((c for text, c in _SURICATA if text in names), None)
        headers = {k: str(v) for k, v in (e.get("headers") or {}).items()}
        yield e["method"], e["request"], headers, str(e.get("body") or ""), family, names


def _flypaper(path: Path) -> Iterator[Event]:
    for f in sorted(path.rglob("*.jsonl.gz")):
        with gzip.open(f, "rt", encoding="utf-8", errors="replace", newline="\n") as fh:
            for line in fh:
                e = json.loads(line)
                target = str(e.get("path") or "/") + (f"?{e['query']}" if e.get("query") else "")
                agent = str(e.get("user_agent") or "")
                yield str(e.get("method") or "GET"), target, {"User-Agent": agent}, "", classify(target, agent), f.stem


def _vps(path: Path) -> Iterator[Event]:
    with io.TextIOWrapper(gzip.open(path, "rb"), encoding="utf-8", errors="replace", newline="") as fh:
        for e in csv.DictReader(fh):
            target, agent = str(e.get("path") or "/"), str(e.get("user_agent") or "")
            yield str(e.get("method") or "GET"), target, {"User-Agent": agent}, "", classify(target, agent), ""


_READERS: Dict[str, Callable[[Path], Iterator[Event]]] = {"finch": _finch, "flypaper": _flypaper, "vps": _vps}


def _shape(text: str) -> str:
    """Requests that differ only in random markers, numbers or the guessed file name share one shape."""
    for _ in range(2):
        text = urllib.parse.unquote_plus(text)
    text = re.sub(r"[?&](?:v|_)=[^&]*", "", text.lower())
    text = re.sub(r"\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?", "IP", text)
    text = re.sub(r"[0-9a-f]{8,}|\d+", "N", text)
    return re.sub(r"(?<=[/\\])[\w.@-]+(?=$|[?;\s])", "FILE", text)[:240]


@register_adapter("honeypot")
class HoneypotAdapter(SourceAdapter):
    def ingest(self, src_path: Path, ctx: IngestContext) -> None:
        per_shape = int(ctx.spec.options.get("max_per_shape", 4))
        shapes: Dict[str, int] = {}
        for i, (method, target, headers, body, family, note) in enumerate(
            _READERS[str(ctx.spec.options["reader"])](src_path)
        ):
            if family is None or not re.fullmatch(r"[A-Z]{3,10}", method):
                continue
            ctx.bump_raw()
            target = _MASKED.sub("192.0.2.10", target.strip())
            shape = _shape(f"{target}\n{body}")
            shapes[shape] = shapes.get(shape, 0) + 1
            if shapes[shape] > per_shape:
                continue
            clean: List[Tuple[str, str]] = [
                (k, re.sub(r"[\r\n]+", " ", v)) for k, v in headers.items()
                if k.lower() not in ("host", "content-length", "transfer-encoding") and v
            ]
            raw = build_request(
                method, re.sub(r"[\r\n]+", "%0A", target), {"Host": "target.example.com", **dict(clean)},
                body.encode("utf-8", "replace"),
            )
            rec_id = f"{ctx.spec.name}:{i}"
            parsed, err = normalize_http_bytes(raw, fix_uri_spaces=True)
            if err or parsed is None:
                ctx.quarantine(rec_id, family, err or "malformed_http", raw[:300].decode("latin-1"))
                continue
            ctx.emit(
                rec_id=rec_id, label="attack", bucket="injection_attack", attack_class=family,
                orig_class=note[:120] or family, group_id=f"{ctx.spec.name}:{shape[:160]}", parsed=parsed,
            )

"""Published HTTP proof-of-concept requests: afrog YAML templates and raw requests in Vulhub READMEs."""

from __future__ import annotations

import base64
import hashlib
import random
import re
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

import yaml

from wafi_datasets.adapters import register_adapter
from wafi_datasets.adapters.base import IngestContext, SourceAdapter
from wafi_datasets.core.http_wire import normalize_http_bytes
from wafi_datasets.core.http_wrap import browser_headers, build_request
from wafi_datasets.core.taxonomy import has_fallback_attack_operator
from wafi_datasets.pipeline.ml_export import extract_http_values

_CVE = re.compile(r"CVE-(\d{4})-\d{4,}", re.I)
_VAR = re.compile(r"\{\{\s*(.+?)\s*\}\}")
_CALL = re.compile(r"^(\w+)\((.*)\)$", re.S)
_UNRESOLVED = re.compile(r"\{\{\s*[A-Za-z_][\w.]*\s*\}\}")
_TARGET = "target.example.com"

# Ordered: a specific class wins over the generic "rce".
_TAG_CLASS: Tuple[Tuple[str, str], ...] = (
    ("sqli", "sqli"), ("sql-injection", "sqli"), ("xss", "xss"), ("ssti", "ssti"), ("xxe", "xxe"),
    ("ssrf", "ssrf"), ("lfi", "lfi"), ("fileread", "lfi"), ("file-read", "lfi"), ("traversal", "lfi"),
    ("deserialization", "deserialization"), ("log4j", "jndi"), ("jndi", "jndi"), ("ognl", "jndi"),
    ("cmdi", "cmdi"), ("command-injection", "cmdi"), ("fileupload", "file_upload"), ("rce", "rce"),
)


def _evaluate(expr: str, env: Dict[str, str], rng: random.Random) -> Optional[str]:
    expr = expr.strip()
    if expr in env:
        return env[expr]
    if len(expr) > 1 and expr[0] == expr[-1] and expr[0] in "\"'":
        return expr[1:-1]
    m = _CALL.match(expr)
    if not m:
        return expr if re.fullmatch(r"\d+", expr) else None
    name, arg = m[1], m[2]
    if name == "randomLowercase":
        return "".join(rng.choices("abcdefghijklmnopqrstuvwxyz", k=int(arg)))
    if name == "randomInt":
        lo, hi = sorted(int(x) for x in arg.split(","))
        return str(rng.randint(lo, hi))
    inner = _evaluate(arg, env, rng)
    if inner is None:
        return None
    if name in ("string", "bytes", "urlencode"):
        return inner
    if name == "md5":
        return hashlib.md5(inner.encode()).hexdigest()
    if name == "base64":
        return base64.b64encode(inner.encode()).decode()
    return None


def _render(text: str, env: Dict[str, str], rng: random.Random) -> str:
    """Fill known variables and leave everything else, such as an SSTI payload `{{7*7}}`, untouched."""
    text = re.sub(r"\{\{\s*\w+\.(?:HTTP|DNS|url|URL)\s*\}\}", "http://oob.example.net/x", text)
    return _VAR.sub(lambda m: v if (v := _evaluate(m[1], env, rng)) is not None else m[0], text)


def carries_payload(parsed: Dict[str, Any]) -> bool:
    """Drops set-up steps such as `GET /login`: at least one field must contain attack-like operators."""
    return any(has_fallback_attack_operator(v) for _s, _k, v in extract_http_values(parsed, {"user-agent", "origin", "referer"}))


def _afrog(root: Path) -> Iterator[Tuple[str, str, Optional[str], bytes]]:
    for f in sorted(root.rglob("*.yaml")):
        doc = yaml.safe_load(f.read_text("utf-8", errors="replace")) or {}
        info = doc.get("info") or {}
        tags = {t.strip().lower() for t in str(info.get("tags") or "").split(",")}
        attack = next((c for tag, c in _TAG_CLASS if tag in tags), None)
        if attack is None:
            continue
        rng = random.Random(str(doc.get("id")))
        env = {"hostname": _TARGET, "baseurl": f"http://{_TARGET}", "BaseURL": f"http://{_TARGET}", "Hostname": _TARGET}
        for k, v in (doc.get("set") or {}).items():
            value = _evaluate(str(v), env, rng)
            if value is not None:
                env[str(k)] = value
            elif "url" not in str(v):
                env[str(k)] = "oob.example.net"
        cve = _CVE.search(str(doc.get("id")) + " " + f.name)
        for step in (doc.get("rules") or {}).values():
            req = (step or {}).get("request") or {}
            if req.get("raw"):
                raw = _render(str(req["raw"]), env, rng).lstrip().replace("\r\n", "\n")
                head, _, body = raw.partition("\n\n")
                raw_b = head.replace("\n", "\r\n").encode("latin-1", "replace") + b"\r\n\r\n" + body.rstrip("\n").encode()
            elif req.get("path"):
                headers = browser_headers(_TARGET, rng)
                headers.update({str(k): _render(str(v), env, rng) for k, v in (req.get("headers") or {}).items()})
                body = _render(str(req.get("body") or ""), env, rng).encode("utf-8", "replace")
                path = _render(str(req["path"]), env, rng).replace("^", "", 1)
                raw_b = build_request(str(req.get("method") or "GET").upper(), path, headers, body)
            else:
                continue
            yield str(doc.get("id")), attack, cve[0].upper() if cve else None, raw_b


_HTTP_BLOCK = re.compile(r"```[a-z]*\n((?:GET|POST|PUT|PATCH|DELETE) \S.*?)\n```", re.S)


def _vulhub(root: Path) -> Iterator[Tuple[str, str, Optional[str], bytes]]:
    for f in sorted(root.rglob("README.md")):
        text = f.read_text("utf-8", errors="replace")
        case = str(f.parent.relative_to(root))
        cve = _CVE.search(case)
        for block in _HTTP_BLOCK.findall(text):
            head, _, body = block.replace("\r\n", "\n").partition("\n\n")
            head = re.sub(r"your-ip(:\d+)?", _TARGET, head).replace("\n", "\r\n")
            yield case, "injection", cve[0].upper() if cve else None, head.encode("latin-1", "replace") + b"\r\n\r\n" + body.encode()


@register_adapter("poc_http")
class PocHttpAdapter(SourceAdapter):
    def ingest(self, src_path: Path, ctx: IngestContext) -> None:
        reader = {"afrog": _afrog, "vulhub": _vulhub}[str(ctx.spec.options["reader"])]
        counts: Dict[str, int] = {}
        for case, attack, cve, raw in reader(src_path):
            ctx.bump_raw()
            counts[case] = counts.get(case, 0) + 1
            rec_id = f"{ctx.spec.name}:{case}:{counts[case]}"
            parsed, err = normalize_http_bytes(raw, fix_uri_spaces=True)
            if err or parsed is None:
                ctx.quarantine(rec_id, attack, err or "malformed_http", raw[:300].decode("latin-1"))
                continue
            if _UNRESOLVED.search(parsed["uri"] + parsed["body"]):
                ctx.quarantine(rec_id, attack, "unresolved_template_variable", parsed["uri"][:300])
                continue
            if not carries_payload(parsed):
                ctx.quarantine(rec_id, attack, "no_payload_in_request", parsed["uri"][:300])
                continue
            if attack == "injection":
                attack = ctx.taxonomy.infer_class_from_text(parsed["uri"] + "\n" + parsed["body"])
            ctx.emit(
                rec_id=rec_id,
                label="attack",
                bucket="injection_attack",
                attack_class=attack,
                orig_class=case,
                group_id=f"cve:{cve}" if cve else f"{ctx.spec.name}:{case}",
                parsed=parsed,
                cve_id=cve,
                year=int(cve.split("-")[1]) if cve else None,
            )

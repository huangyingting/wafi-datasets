"""Serialized PHP objects built from the class definitions of PHPGGC gadget chains.

PHPGGC needs a PHP interpreter to emit payloads. Detection only needs their shape: real class names, property names and
visibility markers in PHP's serialization format. This adapter reads the class declarations and nests them with random
values, so the output has the right syntax and vocabulary but is not guaranteed to be a working chain.
"""

from __future__ import annotations

import base64
import random
import re
import urllib.parse
from pathlib import Path
from typing import List, Tuple

from wafi_datasets.adapters import register_adapter
from wafi_datasets.adapters.base import IngestContext, SourceAdapter
from wafi_datasets.core.http_wire import normalize_http_bytes
from wafi_datasets.core.http_wrap import browser_headers, build_request

_COMMENT = re.compile(r"/\*.*?\*/|//[^\n]*", re.S)
_TOKEN = re.compile(
    r"namespace\s+(?P<ns>[\w\\]+)|(?:abstract\s+|final\s+)*class\s+(?P<cls>\w+)"
    r"|(?P<vis>public|protected|private|var)\s+(?:\??[\w\\|]+\s+)?\$(?P<prop>\w+)"
)
_FUNCTIONS = ("system", "exec", "passthru", "shell_exec", "assert", "phpinfo", "file_put_contents")
_ARGUMENTS = ("id", "whoami", "uname -a", "ls -la", "cat /etc/hosts", "1", "/var/www/html/x.php", "touch /tmp/x")

Property = Tuple[str, str]
GadgetClass = Tuple[str, List[Property]]


def read_classes(source: str) -> List[GadgetClass]:
    namespace, out = "", []
    for m in _TOKEN.finditer(_COMMENT.sub("", source)):
        if m["ns"]:
            namespace = m["ns"] + "\\"
        elif m["cls"]:
            out.append((namespace + m["cls"], []))
        elif out and all(m["prop"] != name for _vis, name in out[-1][1]):
            out[-1][1].append((m["vis"], m["prop"]))
    return out


def _string(text: str) -> str:
    return f's:{len(text.encode("utf-8"))}:"{text}";'


def _scalar(rng: random.Random) -> str:
    kind = rng.randrange(6)
    if kind == 0:
        return f"i:{rng.randint(0, 9999)};"
    if kind == 1:
        return f"b:{rng.randint(0, 1)};"
    if kind == 2:
        return "N;"
    if kind == 3:
        return f"a:1:{{i:0;{_string(rng.choice(_FUNCTIONS))}}}"
    return _string(rng.choice(_FUNCTIONS if kind == 4 else _ARGUMENTS))


def serialize(classes: List[GadgetClass], rng: random.Random) -> str:
    """Nest the classes in random order; each object holds the next one in one of its properties."""
    order = rng.sample(classes, k=min(len(classes), rng.randint(1, 4)))
    inner = _scalar(rng)
    for name, props in reversed(order):
        used = props[: rng.randint(1, max(1, len(props)))] if props else []
        slot = rng.randrange(len(used)) if used else -1
        body = ""
        for i, (visibility, prop) in enumerate(used):
            key = {"private": f"\0{name}\0{prop}", "protected": f"\0*\0{prop}"}.get(visibility, prop)
            body += _string(key) + (inner if i == slot else _scalar(rng))
        inner = f'O:{len(name)}:"{name}":{len(used)}:{{{body}}}'
    return f"a:2:{{i:7;{inner}i:7;i:7;}}" if rng.random() < 0.2 else inner


@register_adapter("phpggc")
class PhpGgcAdapter(SourceAdapter):
    def ingest(self, src_path: Path, ctx: IngestContext) -> None:
        per_chain = int(ctx.spec.options.get("variants_per_chain", 8))
        for f in sorted(src_path.rglob("gadgets.php")):
            classes = read_classes(f.read_text("utf-8", errors="replace"))
            if not classes:
                continue
            chain = f.parent.relative_to(src_path)
            for i in range(per_chain):
                self._emit(ctx, str(chain), chain.parts[0], i, classes)

    @staticmethod
    def _emit(ctx: IngestContext, chain: str, framework: str, i: int, classes: List[GadgetClass]) -> None:
        ctx.bump_raw()
        rec_id = f"{ctx.spec.name}:{chain}:{i}"
        rng = random.Random(rec_id)
        payload = serialize(classes, rng)
        value = base64.b64encode(payload.encode()).decode() if rng.random() < 0.25 else payload
        encoded = urllib.parse.quote(value, safe="")
        headers, where = browser_headers("shop.example.com", rng), rng.choice(("cookie", "query", "form"))
        if where == "cookie":
            headers["Cookie"] = f"prefs={encoded}"
            raw = build_request("GET", "/account", headers)
        elif where == "query":
            raw = build_request("GET", f"/account?state={encoded}", headers)
        else:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            raw = build_request("POST", "/account", headers, f"state={encoded}".encode())
        parsed, err = normalize_http_bytes(raw)
        if err or parsed is None:
            ctx.quarantine(rec_id, "deserialization", err or "malformed_http", chain)
            return
        ctx.emit(
            rec_id=rec_id, label="attack", bucket="injection_attack", attack_class="deserialization",
            orig_class=chain, group_id=f"{ctx.spec.name}:{framework}", parsed=parsed, meta={"attack_value": value},
        )

"""Turn a piece of user text into the kind of HTTP request that would normally carry it."""

from __future__ import annotations

import hashlib
import json
import random
import urllib.parse
from typing import Callable, Dict, List, Tuple

_AGENTS = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{v}.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.{m} Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:{v}.0) Gecko/20100101 Firefox/{v}.0",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{v}.0.0.0 Mobile Safari/537.36",
    "okhttp/4.{m}.0",
    "python-requests/2.3{m}.0",
)

# (method, path, content type, body builder). `None` content type means the text travels in the query string.
Template = Tuple[str, str, str | None, Callable[[str, random.Random], object]]
_SHORT: Tuple[Template, ...] = (
    ("GET", "/search", None, lambda t, r: {"q": t, "page": r.randint(1, 9)}),
    ("GET", "/api/v2/suggest", None, lambda t, r: {"term": t, "limit": 10}),
    ("GET", "/tickets", None, lambda t, r: {"filter": t, "sort": "-created_at"}),
)
_ANY: Tuple[Template, ...] = (
    ("POST", "/comments", "application/x-www-form-urlencoded", lambda t, r: {"comment": t, "post_id": r.randint(100, 99999)}),
    ("POST", "/support/tickets", "application/x-www-form-urlencoded", lambda t, r: {"message": t, "priority": "normal"}),
    ("POST", "/api/v1/messages", "application/json", lambda t, r: {"channel": f"c{r.randint(1, 999)}", "text": t}),
    ("POST", "/v1/chat/completions", "application/json",
     lambda t, r: {"model": "default", "messages": [{"role": "user", "content": t}], "temperature": 0.7}),
    ("PUT", "/api/v1/documents/{n}", "application/json", lambda t, r: {"body": t, "format": "markdown", "draft": True}),
    ("PATCH", "/api/v1/notes/{n}", "application/json", lambda t, r: {"content": t}),
)
_GRAPHQL: Tuple[Template, ...] = (
    ("POST", "/graphql", "application/json", lambda t, r: {"query": t, "variables": {}}),
    ("GET", "/graphql", None, lambda t, r: {"query": t}),
)


def build_request(method: str, target: str, headers: Dict[str, str], body: bytes = b"") -> bytes:
    if body:
        headers = {**headers, "Content-Length": str(len(body))}
    head = f"{method} {target} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in headers.items()) + "\r\n"
    return head.encode("latin-1", "replace") + body


def browser_headers(host: str, rng: random.Random) -> Dict[str, str]:
    agent = rng.choice(_AGENTS).format(v=rng.randint(118, 143), m=rng.randint(0, 9))
    return {"Host": host, "User-Agent": agent, "Accept": "*/*"}


def wrap_text(text: str, key: str, *, style: str = "text", host: str = "app.example.com") -> bytes:
    """Deterministic for a given `key`; short texts may travel in the query string, long ones only in a body."""
    rng = random.Random(int.from_bytes(hashlib.sha256(key.encode()).digest()[:8], "big"))
    if style == "graphql":
        choices: List[Template] = list(_GRAPHQL)
    else:
        choices = list(_ANY) + (list(_SHORT) * 2 if len(text) <= 300 else [])
    method, path, ctype, build = rng.choice(choices)
    fields = build(text, rng)
    path = path.replace("{n}", str(rng.randint(1, 99999)))
    headers = browser_headers(host, rng)
    if ctype is None:
        return build_request(method, f"{path}?{urllib.parse.urlencode(fields)}", headers)
    headers["Content-Type"] = ctype
    if ctype == "application/json":
        body = json.dumps(fields, ensure_ascii=rng.random() < 0.3).encode("utf-8", "replace")
    else:
        body = urllib.parse.urlencode(fields).encode("ascii")
    return build_request(method, path, headers, body)

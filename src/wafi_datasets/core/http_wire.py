"""Lossless HTTP wire parser, normalizer, and deterministic reconstructor."""

from __future__ import annotations

import base64
import hashlib
import re
from typing import Any, Dict, List, Optional, Tuple


VALID_METHOD_RE = re.compile(r"^[A-Z!#$%&'*+\-.^_`|~]{2,20}$")
HTTP_VER_RE = re.compile(r"^HTTP/\d(?:\.\d)?$")
ANON_HASH_TOKEN_RE = re.compile(r"\b[a-z]_[0-9a-f]{8,}\b")
LARGE_BODY_THRESHOLD = 65536
LARGE_BIN_THRESHOLD = 4096


def record_to_raw_http(rec: Dict[str, Any]) -> bytes:
    """Deterministically reconstruct exact HTTP wire bytes from a canonical record."""
    if rec.get("body_b64") is not None:
        body_b = base64.b64decode(rec["body_b64"])
    else:
        body_b = (rec.get("body") or "").encode("utf-8")
    head_lines = [f"{rec['method']} {rec['uri']} {rec.get('http_version') or 'HTTP/1.1'}"]
    for k, v in rec.get("headers") or ():
        head_lines.append(f"{k}: {v}")
    head_b = ("\r\n".join(head_lines) + "\r\n\r\n").encode("latin-1", "replace")
    return head_b + body_b


def normalize_http_bytes(
    raw: bytes,
    *,
    default_host: str = "target.example.com",
    strip_mismatched_ce: bool = False,
    strip_excel_body_quote: bool = False,
    fix_uri_spaces: bool = False,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Parse and normalize raw HTTP wire bytes into structured fields.

    Never mutates attack payloads; only repairs wire framing (CRLF separator,
    missing Host, mismatched single Content-Length, and optionally mismatched
    Content-Encoding on already-decompressed HAR captures).
    """
    notes: List[str] = []
    if not raw or not raw.strip():
        return None, "empty_request"

    idx_crlf = raw.find(b"\r\n\r\n")
    idx_lf = raw.find(b"\n\n")
    if idx_crlf != -1 and (idx_lf == -1 or idx_crlf <= idx_lf):
        head_b = raw[:idx_crlf]
        body_b = raw[idx_crlf + 4 :]
    elif idx_lf != -1:
        head_b = raw[:idx_lf]
        body_b = raw[idx_lf + 2 :]
    else:
        head_b = raw.rstrip(b"\r\n")
        body_b = b""
        notes.append("add_crlf_sep")

    if (
        strip_excel_body_quote
        and len(body_b) >= 2
        and body_b[0:1] == b"'"
        and body_b[1:2] in (b"-", b"=", b"+", b"@")
    ):
        body_b = body_b[1:]
        notes.append("strip_excel_quote")

    head_lines = head_b.replace(b"\r\n", b"\n").split(b"\n")
    while head_lines and not head_lines[0].strip():
        head_lines.pop(0)
    if not head_lines:
        return None, "empty_request_line"

    req_line = head_lines[0].decode("latin-1", "replace").strip()
    parts = req_line.split(" ")
    if len(parts) < 2:
        return None, "malformed_http"
    method = parts[0]
    if not VALID_METHOD_RE.match(method):
        return None, "malformed_http"
    if len(parts) >= 3 and HTTP_VER_RE.match(parts[-1]):
        http_ver = parts[-1]
        uri = " ".join(parts[1:-1])
    else:
        uri = " ".join(parts[1:])
        if not (
            uri.startswith("/")
            or uri.startswith("http://")
            or uri.startswith("https://")
            or uri == "*"
        ):
            return None, "malformed_http"
        http_ver = "HTTP/1.1"
        notes.append("add_http_ver")
    if fix_uri_spaces and (" " in uri):
        uri_clean = uri.strip()
        if " " in uri_clean:
            uri_clean = uri_clean.replace(" ", "%20")
        if uri_clean != uri:
            uri = uri_clean
            notes.append("fix_uri_space")
    if not uri:
        return None, "malformed_http"

    headers: List[List[str]] = []
    has_host = False
    cl_indices: List[int] = []
    ce_indices: List[int] = []
    for ln_b in head_lines[1:]:
        ln = ln_b.decode("latin-1", "replace")
        if ":" not in ln:
            continue
        k, v = ln.split(":", 1)
        k = k.strip()
        v = v.strip()
        if not k:
            continue
        kl = k.lower()
        if kl == "host":
            has_host = True
        elif kl == "content-length":
            cl_indices.append(len(headers))
        elif kl == "content-encoding":
            ce_indices.append(len(headers))
        headers.append([k, v])

    if not has_host:
        headers.insert(0, ["Host", default_host])
        cl_indices = [i + 1 for i in cl_indices]
        ce_indices = [i + 1 for i in ce_indices]
        notes.append("add_host")

    body_len = len(body_b)
    if cl_indices:
        # Preserve multi-CL smuggling tests untouched; only repair single CL mismatch.
        if len(cl_indices) == 1:
            ci = cl_indices[0]
            try:
                old_cl = int(headers[ci][1])
            except ValueError:
                old_cl = -1
            if old_cl != body_len:
                headers[ci][1] = str(body_len)
                notes.append("recalc_cl")
    elif body_len > 0 and not any(k.lower() == "transfer-encoding" for k, _ in headers):
        headers.append(["Content-Length", str(body_len)])
        notes.append("add_cl")

    if strip_mismatched_ce and ce_indices and body_len > 0:
        is_gzip_magic = body_b[:2] == b"\x1f\x8b"
        if not is_gzip_magic:
            try:
                body_b.decode("utf-8")
                headers = [h for idx, h in enumerate(headers) if idx not in ce_indices]
                notes.append("strip_mismatched_ce")
            except UnicodeDecodeError:
                pass

    body_str = ""
    body_b64: Optional[str] = None
    if body_len > 0:
        if b"\x00" not in body_b:
            try:
                body_str = body_b.decode("utf-8")
            except UnicodeDecodeError:
                body_b64 = base64.b64encode(body_b).decode("ascii")
        else:
            body_b64 = base64.b64encode(body_b).decode("ascii")

    has_anon = bool(
        ANON_HASH_TOKEN_RE.search(uri)
        or (body_str and ANON_HASH_TOKEN_RE.search(body_str[:4096]))
        or any(ANON_HASH_TOKEN_RE.search(v) for _, v in headers)
    )
    is_large_bin = (body_len > LARGE_BODY_THRESHOLD) or (
        body_b64 is not None and body_len > LARGE_BIN_THRESHOLD
    )

    parsed: Dict[str, Any] = {
        "method": method,
        "uri": uri,
        "http_version": http_ver,
        "headers": headers,
        "body": body_str,
        "body_b64": body_b64,
        "body_len": body_len,
        "has_anon_hash": has_anon,
        "is_large_binary": is_large_bin,
        "clean_notes": notes,
    }
    canon_raw = record_to_raw_http(parsed)
    parsed["raw_sha256"] = hashlib.sha256(canon_raw).hexdigest()
    return parsed, None


def strip_anon_tokens(text: str, placeholder: str = "<ANON>") -> str:
    """Replace anonymization hash tokens so ML models cannot memorize them."""
    return ANON_HASH_TOKEN_RE.sub(placeholder, text)


def get_header(headers: List[List[str]], name_lower: str) -> str:
    for k, v in headers:
        if k.lower() == name_lower:
            return v.strip()
    return ""

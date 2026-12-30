"""Adapter for ModSecurity audit-log ZIP archives (e.g. modsec30d / Zenodo 17178461)."""

from __future__ import annotations

import re
import zipfile
from pathlib import Path
from typing import List, Optional, Tuple

from wafi_datasets.adapters import register_adapter
from wafi_datasets.adapters.base import IngestContext, SourceAdapter
from wafi_datasets.core.http_wire import normalize_http_bytes


MODSEC_SEC_RE = re.compile(rb"^--([0-9a-fA-F]+)-([A-Z])--\r?$", re.M)
MODSEC_ID_RE = re.compile(rb'\[id "(\d+)"\]')
MODSEC_VAR_RE = re.compile(r'(?:at|against)\s+"?([A-Z0-9_]+)(?::[^"\s.]+)?"?')
ANON_COOKIE_RE = re.compile(rb"(?i)^cookie:.*\bc_[0-9a-f]{10,}", re.M)

PROTO_EVASION_RULES = frozenset(
    (
        "920100",
        "920120",
        "920121",
        "920160",
        "920170",
        "920171",
        "920180",
        "920190",
        "920200",
        "920220",
        "920230",
        "920240",
        "920250",
        "920260",
        "920270",
        "920271",
        "920272",
        "920273",
        "920274",
        "920280",
        "920470",
    )
)

MODSEC_BODY_VARS = frozenset(
    (
        "ARGS",
        "ARGS_NAMES",
        "ARGS_POST",
        "ARGS_POST_NAMES",
        "FILES",
        "FILES_NAMES",
        "FILES_COMBINED_SIZE",
        "MULTIPART_PART_HEADERS",
        "MULTIPART_STRICT_ERROR",
        "REQUEST_BODY",
        "XML",
        "JSON",
    )
)
MODSEC_NONBODY_VARS = frozenset(
    (
        "REQUEST_HEADERS",
        "REQUEST_HEADERS_NAMES",
        "REQUEST_URI",
        "REQUEST_URI_RAW",
        "REQUEST_FILENAME",
        "REQUEST_LINE",
        "REQUEST_COOKIES",
        "REQUEST_COOKIES_NAMES",
        "QUERY_STRING",
        "ARGS_GET",
        "ARGS_GET_NAMES",
        "REQUEST_METHOD",
    )
)

CRS_PREFIX_MAP: List[Tuple[str, str, str]] = [
    ("942", "injection_attack", "sqli"),
    ("941", "injection_attack", "xss"),
    ("932", "injection_attack", "cmdi"),
    ("930", "injection_attack", "lfi"),
    ("931", "injection_attack", "rfi"),
    ("933", "injection_attack", "code_injection"),
    ("934", "injection_attack", "code_injection"),
    ("944", "injection_attack", "code_injection"),
    ("921", "proto_evasion", "http_smuggling"),
    ("913", "injection_attack", "scanner"),
]

RESCUE_444444_RULES: List[Tuple[re.Pattern[bytes], str]] = [
    (re.compile(rb"(?i)(?:<\?(?:php|=)|eval-stdin\.php|base64_decode\s*\()"), "code_injection"),
    (
        re.compile(
            rb"(?i)(?:\.\./|\.\.\\|%2e%2e|/etc/(?:passwd|shadow)|win\.ini|boot\.ini|wp-config\.php|\.env\b|\.git/config)"
        ),
        "lfi",
    ),
    (re.compile(rb"(?i)(?:union\s+(?:all\s+)?select)"), "sqli"),
    (re.compile(rb"(?i)(?:<script\b)"), "xss"),
    (
        re.compile(
            rb"(?i)(?:\$\{jndi:|/bin/(?:ba)?sh|cmd\.exe|system\s*\(|passthru\s*\(|shell_exec\s*\()"
        ),
        "cmdi",
    ),
]


def _rescue_444444(sb: bytes, sc: bytes) -> Optional[str]:
    first = sb.split(b"\n", 1)[0]
    parts = first.split(b" ")
    uri = parts[1] if len(parts) >= 2 else first
    for rx, acls in RESCUE_444444_RULES:
        if rx.search(uri) or (sc and rx.search(sc)):
            return acls
    return None


@register_adapter("modsec_audit")
class ModsecAuditAdapter(SourceAdapter):
    def ingest(self, src_path: Path, ctx: IngestContext) -> None:
        idx = 0
        with zipfile.ZipFile(src_path) as zf:
            for zi in sorted(zf.infolist(), key=lambda x: x.filename):
                if not zi.filename.endswith(".log"):
                    continue
                day = Path(zi.filename).parent.name
                blob = zf.read(zi.filename)
                matches = list(MODSEC_SEC_RE.finditer(blob))

                cur_tx: Optional[str] = None
                sec_b = b""
                sec_c = b""
                sec_h = b""

                def handle_tx(txid: str, sb: bytes, sc: bytes, sh: bytes) -> None:
                    nonlocal idx
                    if not sb:
                        return
                    idx += 1
                    ctx.bump_raw()
                    rec_id = f"{ctx.spec.name}:{day}:{txid}:{idx}"
                    ids = [m.decode("ascii", "ignore") for m in MODSEC_ID_RE.findall(sh)]
                    non_summary = [r for r in ids if not r.startswith(("949", "980"))]

                    rescued_cls: Optional[str] = None
                    if non_summary and all(r == "444444" for r in non_summary):
                        rescued_cls = _rescue_444444(sb, sc)
                        if rescued_cls is None:
                            ctx.quarantine(
                                rec_id,
                                "custom_444444",
                                "custom_bot_rule",
                                sb[:300].decode("latin-1", "replace"),
                            )
                            return
                    if not non_summary:
                        ctx.quarantine(
                            rec_id,
                            "no_rule",
                            "no_detection_rule",
                            sb[:300].decode("latin-1", "replace"),
                        )
                        return

                    h_text = sh.decode("latin-1", "replace")
                    matched_vars = set()
                    for ln in h_text.splitlines():
                        if 'id "949' in ln or 'id "980' in ln or 'id "444444"' in ln:
                            continue
                        if 'id "' in ln:
                            for vm in MODSEC_VAR_RE.finditer(ln):
                                matched_vars.add(vm.group(1))

                    first_tok = sb.split(b" ", 1)[0].upper()
                    cl_m = re.search(rb"(?i)^content-length:\s*(\d+)", sb, re.M)
                    orig_cl = int(cl_m.group(1)) if cl_m else 0
                    if first_tok in (b"POST", b"PUT", b"PATCH") and orig_cl > 0 and not sc:
                        has_body_var = bool(matched_vars & MODSEC_BODY_VARS)
                        has_nonbody_var = bool(matched_vars & MODSEC_NONBODY_VARS)
                        if has_body_var and not has_nonbody_var:
                            ctx.quarantine(
                                rec_id,
                                ",".join(sorted(set(non_summary))[:3]),
                                "missing_body_payload",
                                sb[:300].decode("latin-1", "replace"),
                            )
                            return

                    if (
                        matched_vars
                        and matched_vars.issubset({"REQUEST_COOKIES", "REQUEST_COOKIES_NAMES"})
                        and ANON_COOKIE_RE.search(sb)
                    ):
                        ctx.quarantine(
                            rec_id,
                            ",".join(sorted(set(non_summary))[:3]),
                            "anon_wiped_cookie",
                            sb[:300].decode("latin-1", "replace"),
                        )
                        return

                    bucket: Optional[str] = None
                    atk_cls: Optional[str] = None
                    if rescued_cls is not None:
                        bucket, atk_cls = "injection_attack", rescued_cls
                    else:
                        for pref, bkt, acls in CRS_PREFIX_MAP:
                            if any(r.startswith(pref) for r in non_summary):
                                bucket, atk_cls = bkt, acls
                                break
                    if bucket is None:
                        if any(r in PROTO_EVASION_RULES for r in non_summary):
                            bucket, atk_cls = "proto_evasion", "proto_evasion"
                        elif any(r.startswith(("920", "911", "200")) for r in non_summary):
                            bucket, atk_cls = "proto_policy", "proto_policy"
                        else:
                            bucket, atk_cls = "injection_attack", "other"

                    raw = sb.rstrip(b"\r\n") + b"\r\n\r\n" + sc
                    parsed, err = normalize_http_bytes(raw)
                    if err or parsed is None:
                        ctx.quarantine(
                            rec_id,
                            atk_cls or "other",
                            err or "malformed_http",
                            sb[:300].decode("latin-1", "replace"),
                        )
                        return
                    if rescued_cls is not None:
                        parsed["clean_notes"].append("rescued_from_444444")

                    orig_cls = ",".join(sorted(set(non_summary))[:4])
                    path_no_q = parsed["uri"].split("?", 1)[0][:120]
                    group_id = f"modsec30d:{parsed['method']}:{path_no_q}"
                    ctx.emit(
                        rec_id=rec_id,
                        label="attack",
                        bucket=bucket,
                        attack_class=atk_cls or "other",
                        orig_class=orig_cls,
                        group_id=group_id,
                        parsed=parsed,
                        meta={"audit_day": day},
                    )

                for mi, m in enumerate(matches):
                    txid = m.group(1).decode("ascii", "ignore")
                    part = m.group(2).decode("ascii", "ignore")
                    start = m.end() + (1 if blob[m.end() : m.end() + 1] == b"\n" else 0)
                    end = matches[mi + 1].start() if mi + 1 < len(matches) else len(blob)
                    if cur_tx is not None and txid != cur_tx:
                        handle_tx(cur_tx, sec_b, sec_c, sec_h)
                        sec_b = sec_c = sec_h = b""
                    cur_tx = txid
                    if part == "B":
                        sec_b = blob[start:end]
                    elif part == "C":
                        sec_c = blob[start:end].rstrip(b"\r\n")
                    elif part == "H":
                        sec_h = blob[start:end]
                if cur_tx is not None:
                    handle_tx(cur_tx, sec_b, sec_c, sec_h)

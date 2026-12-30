"""Adapter for projectdiscovery/nuclei-templates HTTP CVEs (2020+) + CISA KEV.

Produces BOTH:
  - `bucket="injection_attack"` (active payload WAF CVEs across all 13 semantic languages)
  - `bucket="api_security"` (IDOR/BOLA, Auth-Bypass/BAC, Shadow Exposure CVEs)
with `cve_id`, `year`, and `is_kev` metadata for temporal & deduplicated splitting.
"""

from __future__ import annotations

import hashlib
import json
import random
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import yaml

from wafi_datasets.adapters import register_adapter
from wafi_datasets.adapters.base import IngestContext, SourceAdapter
from wafi_datasets.adapters.wamm import has_real_attack_signal
from wafi_datasets.core.http_wire import normalize_http_bytes
from wafi_datasets.core.nuclei_dsl import (
    NUCLEI_BROKEN_HOST_RE,
    NUCLEI_BUILTINS,
    NUCLEI_FLOW_SET_RE,
    UNRESOLVED_VAR_RE,
    default_nuclei_var_value,
    expand_nuclei_payloads,
    materialize_bin_sentinels,
    render_nuclei_text,
)


WAF_INJECTION_TAGS: Set[str] = {
    "sqli",
    "sql-injection",
    "xss",
    "rce",
    "lfi",
    "local-file-inclusion",
    "arbitrary-file-read",
    "file-read",
    "file-inclusion",
    "rfi",
    "remote-file-inclusion",
    "ssti",
    "template-injection",
    "ssrf",
    "xxe",
    "xml-injection",
    "xpath",
    "xpath-injection",
    "cmdi",
    "command-injection",
    "os-command-injection",
    "code-injection",
    "eval-injection",
    "php-injection",
    "injection",
    "traversal",
    "path-traversal",
    "nosqli",
    "nosql",
    "nosql-injection",
    "ldap",
    "ldap-injection",
    "ognl",
    "jndi",
    "log4j",
    "log4shell",
    "spel",
    "el-injection",
    "deserialization",
    "java-deserialization",
    "php-deserialization",
    "pickle",
    "prototype-pollution",
    "crlf",
    "fileupload",
    "file-upload",
}

TAG_PRECEDENCE = (
    "sqli",
    "sql-injection",
    "xss",
    "ssti",
    "template-injection",
    "xxe",
    "xml-injection",
    "xpath",
    "xpath-injection",
    "cmdi",
    "command-injection",
    "os-command-injection",
    "lfi",
    "local-file-inclusion",
    "traversal",
    "path-traversal",
    "arbitrary-file-read",
    "file-read",
    "file-inclusion",
    "rfi",
    "remote-file-inclusion",
    "ssrf",
    "nosqli",
    "nosql",
    "nosql-injection",
    "ldap",
    "ldap-injection",
    "jndi",
    "log4j",
    "log4shell",
    "ognl",
    "spel",
    "el-injection",
    "deserialization",
    "java-deserialization",
    "php-deserialization",
    "pickle",
    "prototype-pollution",
    "code-injection",
    "eval-injection",
    "php-injection",
    "rce",
    "fileupload",
    "file-upload",
    "crlf",
    "injection",
)

PASSIVE_VERSION_TAGS = frozenset(("passive", "detect", "tech", "version", "fingerprint"))

ACTIVE_PAYLOAD_RE = re.compile(
    r"(?:"
    r"\.\.[\\/]|%2e%2e|%252e|/etc/passwd|/etc/shadow|win\.ini|boot\.ini|web\.config|/proc/self"
    r"|<\s*script|onerror\s*=|onload\s*=|onfocus\s*=|onmouseover\s*=|javascript:|<\s*svg|<\s*img|<\s*iframe|alert\s*\(|prompt\s*\(|confirm\s*\("
    r"|\bunion\b.{0,40}\bselect\b|\bwaitfor\b.{0,20}\bdelay\b|\bsleep\s*\(|\bpg_sleep\s*\(|\bdbms_pipe\b|\bbenchmark\s*\(|\bextractvalue\s*\(|\bupdatexml\s*\(|'\s*(?:or|and)\s+['\d(]"
    r"|\$\{jndi:|\$\{[^\s{}]{2,}|#\{[^\s{}]{2,}|\{\{.{1,80}\}\}|<%[=@]?|@java\.lang\.|getRuntime\s*\("
    r"|<!ENTITY\b|<!DOCTYPE\b.{0,80}(?:SYSTEM|PUBLIC|ENTITY)"
    r"|169\.254\.169\.254|127\.0\.0\.1|localhost|metadata\.google\.internal|oast\.pro|oast\.live|interact\.sh|file://|gopher://|dict://|ldap://|ldaps://|rmi://|php://|expect://|jar://"
    r"|<\?php|\b(?:system|exec|passthru|shell_exec|popen|proc_open|eval|assert|base64_decode|phpinfo|Runtime\.getRuntime|ProcessBuilder|__import__|os\.system|subprocess|child_process)\s*\("
    r"|(?:;|\|\||&&|\||`|\$\()\s*(?:id|whoami|uname|cat|curl|wget|ping|nslookup|dig|sleep|echo|printf|sh|bash|cmd|powershell|certutil|python|perl|ruby|nc|ncat|busybox|expr)\b"
    r"|O:\d+:\"[^\"]+\":\d+:\{|rO0AB|aced0005|__proto__|constructor\.prototype|\"@type\"|!!(?:java|javax|python|ruby)|ysoserial|java\.lang\.ProcessBuilder"
    r"|\$(?:ne|gt|gte|lt|lte|regex|where|exists|in|nin|elemMatch)\b"
    r"|\)\s*\(\s*[|&!]\s*\("
    r"|%0d%0a|\r\n(?:Set-Cookie|Location|X-Injected):"
    r"|filename=\"[^\"]*\.(?:php\d?|phtml|jsp|jspx|asp|aspx|cfm|sh|py|pl|cgi)\""
    r")",
    re.IGNORECASE | re.DOTALL,
)

PASSIVE_API_PATH_RE = re.compile(
    r"(?:^/$|/readme\.txt$|/changelog\.txt$|/license\.txt$|/robots\.txt$|/favicon\.ico$|\.(?:css|js|png|jpg|jpeg|gif|svg|ico|woff2?)(?:\?|$))",
    re.IGNORECASE,
)


def _load_kev(kev_path: Path) -> Dict[str, dict]:
    if not kev_path.exists():
        return {}
    data = json.loads(kev_path.read_text(encoding="utf-8"))
    out: Dict[str, dict] = {}
    for v in data.get("vulnerabilities", []):
        cid = str(v.get("cveID", "")).upper()
        if cid:
            out[cid] = v
    return out


def _step_looks_preflight(parsed: Dict[str, Any]) -> bool:
    if parsed["method"] not in ("GET", "HEAD"):
        return False
    if parsed["body_len"] > 0 or "?" in parsed["uri"]:
        return False
    if has_real_attack_signal(parsed):
        return False
    return True


def _has_active_payload(parsed: Dict[str, Any]) -> bool:
    parts = [parsed["uri"], parsed.get("body") or ""]
    for k, v in parsed.get("headers") or []:
        if k.lower() not in ("host", "content-length", "connection", "accept-encoding"):
            parts.append(v)
    blob = "\n".join(parts)
    return bool(ACTIVE_PAYLOAD_RE.search(blob) or has_real_attack_signal(parsed))


def _classify_api_security(tags: Set[str], name: str) -> Optional[str]:
    nl = name.lower()
    if "idor" in tags or "bola" in tags or "idor" in nl or "insecure direct object" in nl:
        return "idor_bola"
    if (
        "auth-bypass" in tags
        or "unauth" in tags
        or "broken-access-control" in tags
        or "bac" in tags
        or "authentication bypass" in nl
        or "missing authorization" in nl
        or "improper access control" in nl
        or "privilege escalation" in nl
    ):
        return "auth_bypass_bac"
    if (
        "exposure" in tags
        or "disclosure" in tags
        or "info-leak" in tags
        or "sensitive-data" in tags
        or "config" in tags
        or "backup" in tags
    ):
        return "shadow_exposure"
    return None


def _render_template(
    doc: dict, cve_id: str, oast_domain: str
) -> Tuple[List[Tuple[Dict[str, Any], bytes]], int, bool, bool]:
    rng = random.Random(int(hashlib.sha256(cve_id.encode()).hexdigest()[:12], 16))
    env: Dict[str, str] = dict(NUCLEI_BUILTINS)
    env["interactsh-url"] = oast_domain

    raw_yaml_str = json.dumps(doc.get("http") or "", default=str)
    uses_oast = "interactsh-url" in raw_yaml_str

    flow_s = doc.get("flow")
    if isinstance(flow_s, str):
        for fname_v in NUCLEI_FLOW_SET_RE.findall(flow_s):
            env.setdefault(fname_v, default_nuclei_var_value(fname_v))
    for block in doc.get("http") or []:
        if not isinstance(block, dict):
            continue
        for ext in block.get("extractors") or []:
            if isinstance(ext, dict) and ext.get("name"):
                env.setdefault(str(ext["name"]), default_nuclei_var_value(str(ext["name"])))

    raw_vars = doc.get("variables")
    if isinstance(raw_vars, dict):
        for vk, vv in raw_vars.items():
            vks = str(vk)
            vvs = "" if vv is None else str(vv)
            if vvs.strip() == f"{{{{{vks}}}}}":
                env[vks] = default_nuclei_var_value(vks)
                continue
            rendered_v, _ = render_nuclei_text(vvs, env, rng)
            env[vks] = rendered_v

    candidates: List[Tuple[Dict[str, Any], bytes]] = []
    malformed = 0
    unresolved_any = False

    for block in doc.get("http") or []:
        if not isinstance(block, dict):
            continue
        attack_mode = str(block.get("attack") or "pitchfork").lower()
        payload_combos = (
            expand_nuclei_payloads(block["payloads"], attack_mode)
            if isinstance(block.get("payloads"), dict)
            else [{}]
        )
        for pcombo in payload_combos:
            step_env = dict(env)
            for pk, pv in pcombo.items():
                rv, _ = render_nuclei_text(pv, step_env, rng)
                step_env[pk] = rv

            if block.get("raw"):
                for rtxt in block["raw"]:
                    if not isinstance(rtxt, str):
                        continue
                    r_lines = rtxt.replace("\r\n", "\n").lstrip("\n").split("\n")
                    while r_lines and re.match(r"^@[A-Za-z0-9_-]+\s*:", r_lines[0].strip()):
                        r_lines.pop(0)
                    rtxt_clean = NUCLEI_BROKEN_HOST_RE.sub(
                        "target.example.com", "\n".join(r_lines)
                    )
                    rendered, dsl_used = render_nuclei_text(rtxt_clean, step_env, rng)
                    if UNRESOLVED_VAR_RE.search(rendered):
                        unresolved_any = True
                    raw_b = materialize_bin_sentinels(rendered).lstrip(b"\r\n")
                    parsed, _err = normalize_http_bytes(raw_b, fix_uri_spaces=True)
                    if parsed is not None:
                        if dsl_used:
                            parsed["clean_notes"].append("nuclei_dsl_rendered")
                        candidates.append((parsed, raw_b))
                    else:
                        malformed += 1
            elif block.get("path"):
                method = str(block.get("method") or "GET").upper()
                hdrs = [("Host", "target.example.com")]
                dsl_used = False
                if isinstance(block.get("headers"), dict):
                    for hk, hv in block["headers"].items():
                        rhv, ch = render_nuclei_text(str(hv), step_env, rng)
                        dsl_used = dsl_used or ch
                        hdrs.append((str(hk), rhv))
                body_raw_s, ch = render_nuclei_text(str(block.get("body") or ""), step_env, rng)
                dsl_used = dsl_used or ch
                body_b = materialize_bin_sentinels(body_raw_s)
                for ptxt in block["path"]:
                    if not isinstance(ptxt, str):
                        continue
                    p_norm = re.sub(
                        r"^\{\{(?:BaseURL|RootURL)\}\}", "", ptxt.strip(), flags=re.I
                    )
                    ruri, ch2 = render_nuclei_text(p_norm, step_env, rng)
                    dsl_used = dsl_used or ch2
                    if UNRESOLVED_VAR_RE.search(ruri) or UNRESOLVED_VAR_RE.search(body_raw_s):
                        unresolved_any = True
                    if not ruri.startswith("/"):
                        ruri = "/" + ruri
                    ruri = ruri.replace(" ", "%20")
                    head_b = (
                        f"{method} {ruri} HTTP/1.1\r\n"
                        + "".join(f"{k}: {v}\r\n" for k, v in hdrs)
                        + "\r\n"
                    ).encode("latin-1", "replace")
                    raw_b = head_b + body_b
                    parsed, _err = normalize_http_bytes(raw_b)
                    if parsed is not None:
                        if dsl_used:
                            parsed["clean_notes"].append("nuclei_dsl_rendered")
                        candidates.append((parsed, raw_b))
                    else:
                        malformed += 1

    return candidates, malformed, uses_oast, unresolved_any


@register_adapter("nuclei_cve")
class NucleiCveAdapter(SourceAdapter):
    def ingest(self, src_path: Path, ctx: IngestContext) -> None:
        since_year = int(ctx.spec.options.get("since_year", 2020))
        until_year = int(ctx.spec.options.get("until_year", 2026))
        oast_domain = str(ctx.spec.options.get("oast_domain", "a1b2c3d4.oast.pro"))
        include_api = bool(ctx.spec.options.get("include_api_security", True))
        kev_opt = ctx.spec.options.get("kev_path")
        kev_path = (
            (Path(kev_opt) if Path(kev_opt).is_absolute() else ctx.raw_root / kev_opt)
            if kev_opt
            else src_path.parent / "cisa_kev.json"
        )
        kev_map = _load_kev(kev_path)

        mode = str(ctx.spec.options.get("layout", "by_year")).lower()
        year_file_pairs: List[Tuple[Optional[int], Path]] = []
        if mode == "flat":
            for p in sorted(src_path.rglob("*.yaml")):
                year_file_pairs.append((None, p))
        else:
            for year in range(since_year, until_year + 1):
                yr_dir = src_path / str(year)
                if not yr_dir.is_dir():
                    continue
                for p in sorted(yr_dir.rglob("*.yaml")):
                    year_file_pairs.append((year, p))

        idx = 0
        for year, p in year_file_pairs:
            try:
                doc = yaml.safe_load(p.read_text(errors="replace"))
            except Exception:
                continue
            if not isinstance(doc, dict) or not doc.get("http"):
                continue

            raw_id = str(doc.get("id") or p.stem)
            is_cve = raw_id.upper().startswith("CVE-")
            cve_id = raw_id.upper() if is_cve else None
            tpl_key = cve_id or raw_id
            info = doc.get("info") or {}
            name = str(info.get("name") or "")
            tags_raw = info.get("tags", "")
            tags = {
                t.strip().lower()
                for t in (
                    tags_raw.split(",") if isinstance(tags_raw, str) else (tags_raw or [])
                )
                if t and str(t).strip()
            }
            is_kev = bool(cve_id and cve_id in kev_map)

            inj_tags = tags & WAF_INJECTION_TAGS
            api_cat = _classify_api_security(tags, name) if (include_api and not inj_tags) else None

            if not inj_tags and api_cat is None:
                continue

            candidates, malformed, uses_oast, unresolved = _render_template(
                doc, tpl_key, oast_domain
            )
            for _ in range(malformed):
                idx += 1
                ctx.bump_raw()
                ctx.quarantine(f"{ctx.spec.name}:{tpl_key}:m{idx}", tpl_key, "malformed_http", tpl_key)

            if not candidates:
                continue

            if inj_tags:
                orig_cls = next((t for t in TAG_PRECEDENCE if t in tags), sorted(inj_tags)[0])
                atk_cls = ctx.taxonomy.normalize_class(orig_cls)
                active_steps = [
                    (si, parsed, raw_b)
                    for si, (parsed, raw_b) in enumerate(candidates)
                    if _has_active_payload(parsed)
                ]
                if not active_steps:
                    reason = (
                        "passive_version_fingerprint"
                        if (tags & PASSIVE_VERSION_TAGS)
                        else "passive_no_payload"
                    )
                    idx += 1
                    ctx.bump_raw()
                    ctx.quarantine(
                        f"{ctx.spec.name}:{tpl_key}:p{idx}",
                        f"{tpl_key}:{orig_cls}",
                        reason,
                        candidates[0][1][:300].decode("latin-1", "replace"),
                    )
                    continue

                has_non_preflight = any(
                    not _step_looks_preflight(parsed) for _, parsed, _ in active_steps
                )
                for si, parsed, raw_b in active_steps:
                    idx += 1
                    ctx.bump_raw()
                    rec_id = f"{ctx.spec.name}:{tpl_key}:s{si}:{idx}"
                    if len(active_steps) > 1 and has_non_preflight and _step_looks_preflight(parsed):
                        ctx.quarantine(
                            rec_id,
                            tpl_key,
                            "preflight_step",
                            raw_b[:300].decode("latin-1", "replace"),
                        )
                        continue
                    ctx.emit(
                        rec_id=rec_id,
                        label="attack",
                        bucket="injection_attack",
                        attack_class=atk_cls,
                        orig_class=f"{tpl_key}:{orig_cls}",
                        group_id=f"cve:{cve_id}" if cve_id else f"vuln:{tpl_key}",
                        parsed=parsed,
                        cve_id=cve_id,
                        year=year,
                        is_kev=is_kev,
                        meta={"uses_oast": uses_oast, "unresolved_var": unresolved},
                    )
            elif api_cat is not None:
                for si, (parsed, raw_b) in enumerate(candidates):
                    if PASSIVE_API_PATH_RE.search(parsed["uri"]):
                        continue
                    idx += 1
                    ctx.bump_raw()
                    ctx.emit(
                        rec_id=f"{ctx.spec.name}:{tpl_key}:api{si}:{idx}",
                        label="attack",
                        bucket="api_security",
                        attack_class=api_cat,
                        orig_class=f"{tpl_key}:{api_cat}",
                        group_id=f"cve:{cve_id}" if cve_id else f"vuln:{tpl_key}",
                        parsed=parsed,
                        cve_id=cve_id,
                        year=year,
                        is_kev=is_kev,
                        meta={"api_category": api_cat, "cve_name": name[:120]},
                    )

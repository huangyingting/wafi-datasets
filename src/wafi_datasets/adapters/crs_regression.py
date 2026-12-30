"""Adapter for OWASP CRS go-ftw regression YAML test suites.

Extracts BOTH positive rule-triggering attack tests (`expect_ids`) AND explicit
false-positive benign tests (`no_expect_ids`), preserving rule family taxonomy.
"""

from __future__ import annotations

import base64
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml

from wafi_datasets.adapters import register_adapter
from wafi_datasets.adapters.base import IngestContext, SourceAdapter
from wafi_datasets.core.http_wire import normalize_http_bytes


# Rule-narrowing / PL-boundary CRS `no_expect_ids` tests that actually carry real exploit payloads
# (caught by sibling CRS rules or higher paranoia levels) — never mislabel them as benign!
_CRS_NARROWING_ATTACK_DESC_RE = re.compile(
    r"(?:(?<!false\s)positive\s+test|true\s+positive|false[- ]negative|cannot\s+be\s+catched|"
    r"should\s+not\s+be\s+detected\s+at\s+pl|system\s+command\s+injection|"
    r"unix\s+command\s+injection|detects\s+chained\s+sql|path\s+traversal\s+attack|"
    r"ssrf\s*-\s*negative\s+test|rce\s+(?:from|passed)|concatenation\s+with\s+rce)",
    re.I,
)
_CRS_EMBEDDED_EXPLOIT_RE = re.compile(
    r"(?:union\s+all\s+select\s+null|pg_sleep\s*\(|dbms_ldap|select\s*\(\s*sleep\s*\(|"
    r"\(\)\s*(?:%20|\s)*\{\s*(?:%20|\s)*:;\s*\};|xp_cmdshell|<\?php\s+(?:var_dump|system|eval|exec|shell_exec)\b|"
    r"\{\{[^}]{1,80}\|\s*repeat\s+\d+)",
    re.I,
)


CRS_DIR_TO_CLASS: List[Tuple[str, str, str]] = [
    ("REQUEST-942-", "injection_attack", "sqli"),
    ("REQUEST-941-", "injection_attack", "xss"),
    ("REQUEST-932-", "injection_attack", "cmdi"),
    ("REQUEST-930-", "injection_attack", "lfi"),
    ("REQUEST-931-", "injection_attack", "rfi"),
    ("REQUEST-933-", "injection_attack", "code_injection"),
    ("REQUEST-934-", "injection_attack", "code_injection"),
    ("REQUEST-944-", "injection_attack", "deserialization"),
    ("REQUEST-921-", "proto_evasion", "http_smuggling"),
    ("REQUEST-922-", "proto_evasion", "proto_evasion"),
    ("REQUEST-920-", "proto_policy", "proto_policy"),
    ("REQUEST-913-", "injection_attack", "scanner"),
    ("REQUEST-911-", "proto_policy", "proto_policy"),
]


def _classify_crs_dir(dir_name: str) -> Optional[Tuple[str, str]]:
    for prefix, bucket, atk_cls in CRS_DIR_TO_CLASS:
        if dir_name.startswith(prefix):
            return bucket, atk_cls
    return None


def _stage_to_raw_http(inp: Dict[str, Any]) -> Optional[bytes]:
    if inp.get("encoded_request"):
        try:
            return base64.b64decode(str(inp["encoded_request"]))
        except Exception:
            return None
    if inp.get("raw_request"):
        return str(inp["raw_request"]).encode("latin-1", "replace")

    method = str(inp.get("method") or "GET").upper()
    uri = str(inp.get("uri") or "/")
    version = str(inp.get("version") or "HTTP/1.1")
    if not version.startswith("HTTP/"):
        version = f"HTTP/{version}"
    hdrs = inp.get("headers") or {}
    lines = [f"{method} {uri} {version}"]
    if isinstance(hdrs, dict):
        for k, v in hdrs.items():
            lines.append(f"{k}: {v}")
    data = inp.get("data")
    if isinstance(data, list):
        body_s = "\r\n".join(str(x) for x in data)
    elif data is None:
        body_s = ""
    else:
        body_s = str(data)
    head_b = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1", "replace")
    return head_b + body_s.encode("utf-8", "replace")


@register_adapter("crs_regression")
class CrsRegressionAdapter(SourceAdapter):
    def ingest(self, src_path: Path, ctx: IngestContext) -> None:
        idx = 0
        for p in sorted(src_path.rglob("*.yaml")):
            dir_name = p.parent.name
            mapped = _classify_crs_dir(dir_name)
            if mapped is None:
                continue
            default_bucket, default_cls = mapped

            try:
                doc = yaml.safe_load(p.read_text(errors="replace"))
            except Exception:
                continue
            if not isinstance(doc, dict):
                continue
            rule_id = str(doc.get("rule_id") or p.stem)

            for test in doc.get("tests") or []:
                if not isinstance(test, dict):
                    continue
                test_id = str(test.get("test_id") or idx)
                stages = test.get("stages") or []
                for si, stage in enumerate(stages):
                    if not isinstance(stage, dict):
                        continue
                    inp = stage.get("input")
                    out = stage.get("output") or {}
                    if not isinstance(inp, dict) or not isinstance(out, dict):
                        continue
                    log = out.get("log") or {}
                    if not isinstance(log, dict):
                        log = {}

                    expect_ids = log.get("expect_ids") or []
                    no_expect_ids = log.get("no_expect_ids") or []
                    match_regex = log.get("match_regex")
                    status = out.get("status")
                    desc_s = str(test.get("desc") or "")

                    if (
                        expect_ids
                        or match_regex
                        or (isinstance(status, int) and status in (400, 403, 405, 413))
                    ):
                        label = "attack"
                        bucket = default_bucket
                        atk_cls = default_cls
                    elif no_expect_ids or log.get("no_match_regex") or status == 200:
                        if _CRS_NARROWING_ATTACK_DESC_RE.search(desc_s):
                            continue
                        label = "benign"
                        bucket = "benign"
                        atk_cls = "benign"
                    else:
                        continue

                    raw_b = _stage_to_raw_http(inp)
                    if not raw_b:
                        continue
                    if label == "benign" and _CRS_EMBEDDED_EXPLOIT_RE.search(
                        raw_b.decode("latin-1", "replace")
                    ):
                        continue
                    idx += 1
                    ctx.bump_raw()
                    rec_id = f"{ctx.spec.name}:{rule_id}:t{test_id}:s{si}:{idx}"
                    parsed, err = normalize_http_bytes(raw_b, fix_uri_spaces=True)
                    if err or parsed is None:
                        ctx.quarantine(
                            rec_id,
                            f"{dir_name}/{rule_id}",
                            err or "malformed_http",
                            raw_b[:300].decode("latin-1", "replace"),
                        )
                        continue

                    # Group by rule_id + test_id so multi-stage tests never split across train/holdout
                    group_id = f"crs:{rule_id}:{test_id}"
                    ctx.emit(
                        rec_id=rec_id,
                        label=label,
                        bucket=bucket,
                        attack_class=atk_cls,
                        orig_class=f"{dir_name}/{rule_id}",
                        group_id=group_id,
                        parsed=parsed,
                        meta={"crs_rule_id": rule_id, "desc": str(test.get("desc") or "")[:120]},
                    )

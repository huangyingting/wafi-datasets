"""13-language taxonomy resolver, construct-grade & hard-benign detectors, and skeletons."""

from __future__ import annotations

import hashlib
import re
import urllib.parse
from typing import Any, Dict, Iterable, List, Optional, Tuple


FLAGS = re.I | re.ASCII

UUID_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", FLAGS
)
ANON_HASH_RE = re.compile(r"\b[a-z]_[0-9a-f]{8,}\b", FLAGS)
HEX_SEG_RE = re.compile(r"\b[0-9a-f]{12,}\b", FLAGS)
NUM_SEG_RE = re.compile(r"\b\d+\b", re.ASCII)
QUOTED_LIT_RE = re.compile(r"'[^'\n]{0,40}'|\"[^\"\n]{0,40}\"", re.ASCII)

LOOKUP_SIGNAL_RE = re.compile(
    r"\$\{\s*(?:jndi|env|sys|lower|upper|java|ctx|base64)\s*:|\bT\s*\(\s*java\.lang\.|\#_memberAccess\b",
    FLAGS,
)

# Engine-independent strong syntactic construct signals across all 13 semantic languages.
STRONG_CONSTRUCT_RES: Tuple[re.Pattern[str], ...] = (
    # 1. SQLi
    re.compile(
        r"\b(?:union\s+(?:all\s+)?select|insert\s+into|delete\s+from|drop\s+(?:table|database)"
        r"|waitfor\s+delay|pg_sleep|dbms_pipe|benchmark\s*\(|sleep\s*\(|extractvalue\s*\("
        r"|updatexml\s*\(|order\s+by\s+\d+|group\s+by\s+\d+|having\s+\d+|declare\s+@|xp_dirtree"
        r"|exec\s*\(|execute\s+immediate|cast\s*\(|convert\s*\(|information_schema|sys\.sql_logins"
        r"|sqlite_master|load_file\s*\(|into\s+(?:out|dump)file|chr\s*\(\d+|char\s*\(\d+|ascii\s*\(|substring\s*\()\b",
        FLAGS,
    ),
    re.compile(r"\bselect\b[^\n]{1,60}\bfrom\b", FLAGS),
    re.compile(
        r"(?:['\"`]\s*(?:or|and)\s+['\"`\d\(]|(?:\b(?:or|and)\s+\d{1,8}\s*(?:=|!=|<>|<|>)\s*\d{1,8})"
        r"|(?:\b(?:or|and)\s+true\b)|(?:['\"]\s*\|\|\s*['\"])|(?:['\"]\s*\+\s*['\"]))",
        FLAGS,
    ),
    # `rr3---sn-x` is a host of YouTube, `59----1751` a trace id and `<!-- x` HTML: none of them ends an SQL statement.
    re.compile(
        r"(?:['\"`]--(?:\s|$|-)|\d--(?:\s|$)|(?<!<!)--\s|/\*[^*\n]{0,64}\*/|;\s*(?:select|drop|declare|waitfor|exec|shutdown|insert|update|delete)\b)",
        FLAGS,
    ),
    re.compile(
        r"(?:['\"`)]\s*(?:and|or|xor|r?like|regexp|having|between)\b[^\n]{0,80}[(=<>]"
        r"|\bcase\s+when\b[^\n]{1,80}\bthen\b|\(\s*select\s+(?:\(|case\b|concat|count))",
        FLAGS,
    ),
    # 2. XSS
    re.compile(r"(?:\b(?:alert|prompt|confirm)\s*[(`]|<[a-z][^>\n]{0,200}[\s/\"']on[a-z]{4,20}\s*=)", FLAGS),
    re.compile(
        r"(?:<\s*(?:script|svg|img|iframe|object|embed|body|details|marquee|video|audio|math|style|input|form|a|link|meta|base|template)\b"
        r"|&#(?:0*60|x0*3c);|javascript\s*:|vbscript\s*:|data\s*:\s*text/html"
        r"|\bon(?:error|load|click|mouseover|focus|autofocus|toggle|animationstart|pointerenter|beforetoggle|cut|copy|paste)\s*=)",
        FLAGS,
    ),
    # 3. Path / LFI
    re.compile(
        r"(?:\.\./|\.\.\\|%2e%2e|%252e|\.\.%2f|\.\.%5c|\.\.%c0%af|\.\.%25c0%25af|%2e\./|\.%2e/"
        r"|/etc/passwd|/etc/shadow|/etc/hosts|/proc/self|/proc/version"
        r"|boot\.ini|win\.ini|c:\\windows|c:/windows|web-inf/web\.xml"
        r"|/\.env\b|/\.git/config|/\.htpasswd|/wp-config\.php|php://|file://|expect://|phar://|zip://|jar://|/\.\.;/)",
        FLAGS,
    ),
    # 4. Shell / CMDi
    re.compile(
        r"(?:(?:;|\|\||&&|\||`|\$\()\s*(?:cat|id|whoami|uname|ls|dir|pwd|echo|printf|curl|wget|nc|ncat|bash|sh|zsh|cmd|powershell|pwsh|nslookup|dig|ping|sleep|perl|python|python3|php|ruby|awk|sed|touch|chmod|chown|netstat|env|set|type|ver)\b"
        r"|\b(?:nslookup|whoami|ifconfig|ipconfig|net\s+user|uname\s+-a|/bin/sh|/bin/bash|cmd\.exe|powershell\.exe)\b"
        r"|&\s*(?:cat|sleep|ping|whoami|curl|wget|nslookup)[\s$%]|\bfor\s+(?:/\w\s+)?%%?\w\s+in\b"
        r"|\(\)\s*\{\s*[:_];\s*\}"
        r"|\bping\s+-[nc]\s+\d+|\bsleep\s+\d+|\$\{IFS\}|\$IFS\b)",
        FLAGS,
    ),
    # 5. Template / SSTI & Lookup / EL / SpEL / OGNL
    re.compile(
        r"(?:\{\{[^}\n]{1,512}\}\}|\{%[^%\n]{1,256}%\}|\$\{[^}\n]{2,256}\}|\#\{[^}\n]{2,256}\}"
        r"|\%\{[^}\n]{2,256}\}|<%[^%\n]{1,256}%>|<!--\s*#(?:set|echo|exec|include|config|printenv)\b"
        r"|#set\s*\(|java\.lang\.Runtime|\bT\s*\(\s*java\.lang\.|\#_memberAccess\b|__class__|__mro__|__subclasses__|__globals__)",
        FLAGS,
    ),
    # 6. XML / XXE
    re.compile(r"(?:<!DOCTYPE\b|<!ENTITY\b|xi:include|<\?xml-stylesheet\b)", FLAGS),
    # 7. SSRF / OAST
    re.compile(
        r"(?:169\.254\.169\.254|100\.100\.100\.200|100\.65\.190\.0|fd00:ec2::254"
        r"|metadata\.google\.internal|metadata\.azure|/latest/meta-data|computeMetadata"
        r"|oastify\.com|burpcollaborator|oast\.|interact\.sh|dnslog\.cn|ceye\.io"
        r"|https?://(?:127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\]|0x7f|2130706433|10\.\d|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.)"
        r"|(?:gopher|dict|ldap|ldaps|ftp|tftp|sftp|netdoc)://)",
        FLAGS,
    ),
    # 8. NoSQLi
    re.compile(
        r"(?:(?:\"|'|\[|\.)\$(?:ne|gt|gte|lt|lte|regex|options|where|in|nin|or|and|not|nor|exists|expr|function|elemMatch|jsonSchema|accumulator)\b"
        r"|\bdb\.\w+\.\w+\s*\(|;\s*return\s+true\b)",
        FLAGS,
    ),
    # A busy wait: the JavaScript form of `sleep`, sent to find server-side evaluation.
    re.compile(r"\bnew\s+Date\b[^\n]{0,80}\bwhile\s*\([^\n]{0,60}<\s*\d{3,}", FLAGS),
    # 9. Deserialization / Prototype Pollution
    re.compile(
        r"(?:O:\d+:\"[^\"]+\":\d+:\{|rO0AB|aced0005|__proto__|constructor\.prototype|\"@type\"|!!(?:java|javax|python|ruby)|ysoserial|java\.lang\.ProcessBuilder)",
        FLAGS,
    ),
    # 10. LDAP injection
    re.compile(r"(?:\)\s*\(\s*[|&!]\s*\(|\*\)\s*\(\w+=|\)\s*\(\|\(\w+=\*)", FLAGS),
    # 11. XPath injection
    re.compile(
        r"(?:\b(?:string-length|substring|count|normalize-space|local-name)\s*\(|/\*\[|//\*\[|'\s*or\s*'1'='1'\s*or\s*'a'='a)",
        FLAGS,
    ),
    # 12. Code injection (PHP/Python/Node/Ruby/Java eval)
    re.compile(
        r"(?:<\?(?:php|=)|\b(?:eval|assert|system|exec|passthru|shell_exec|popen|proc_open|base64_decode|phpinfo|__import__|os\.system|subprocess\.|child_process|Runtime\.getRuntime)\s*\()",
        FLAGS,
    ),
)

HARD_BENIGN_RES: Tuple[re.Pattern[str], ...] = (
    re.compile(r"(?:<\s*[a-z/!]|-->)", FLAGS),
    re.compile(r"(?:\.\./|\.\.\\|%2e%2e)", FLAGS),
    re.compile(r"(?:\{\{|\$\{|\#\{|\%\{|<%)", FLAGS),
    re.compile(r"(?:['\"`]\s*(?:or|and|select|union|from|where)\b|\b(?:select|union|order\s+by|group\s+by)\b)", FLAGS),
    re.compile(r"(?:https?://|javascript:|file://)", FLAGS),
    re.compile(r"(?:\$(?:ne|gt|lt|in|or|where|regex)\b|\$\(|\|\||&&|`)", FLAGS),
    re.compile(r"(?:'[^'\n]{1,32}')", FLAGS),
)

_HARD_FAST_RE = re.compile(
    r"(?:['<`]|%27|%3c|%2e%2e|%7b|%24|\.\.[/\\]|\{\{|\$\{|\#\{|\%\{|<%|https?://|javascript:|file://|\$\(|\|\||&&|\$(?:ne|gt|lt|in|or|where|regex)\b|\b(?:select|union|order\s+by|group\s+by)\b)",
    FLAGS,
)

# Used to infer attack_class on generic binary-labeled datasets (e.g. hf_aiwaf).
CLASS_INFER_RULES: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("xxe", re.compile(r"(?:<!DOCTYPE\b|<!ENTITY\b|xi:include)", FLAGS)),
    ("nosqli", re.compile(r"(?:\$(?:ne|gt|gte|lt|lte|regex|where|exists|in|nin|elemMatch)\b|db\.\w+\.\w+\s*\()", FLAGS)),
    ("jndi", LOOKUP_SIGNAL_RE),
    ("deserialization", re.compile(r"(?:O:\d+:\"[^\"]+\":\d+:\{|rO0AB|aced0005|__proto__|\"@type\"|!!(?:java|python))", FLAGS)),
    ("ldap", re.compile(r"(?:\)\s*\(\s*[|&!]\s*\(|\*\)\s*\(\w+=)", FLAGS)),
    ("xpath", re.compile(r"(?:\b(?:string-length|local-name)\s*\(|//\*\[)", FLAGS)),
    ("ssti", re.compile(r"(?:\{\{[^}\n]{1,200}\}\}|\{%[^%\n]{1,128}%\}|__class__|__subclasses__)", FLAGS)),
    ("xss", re.compile(r"(?:<\s*(?:script|svg|img|iframe|body|details)\b|javascript\s*:|\bon(?:error|load|click|focus|mouseover)\s*=)", FLAGS)),
    ("sqli", re.compile(r"(?:\bunion\s+(?:all\s+)?select\b|\bwaitfor\s+delay\b|\b(?:pg_sleep|sleep|benchmark|extractvalue|updatexml)\s*\(|['\"`]\s*(?:or|and)\s+['\"`\d\(]|\bselect\b[^\n]{1,40}\bfrom\b|@@version|information_schema)", FLAGS)),
    ("lfi", re.compile(r"(?:\.\./|\.\.\\|%2e%2e|/etc/passwd|/etc/shadow|win\.ini|boot\.ini|php://|file://|/proc/self)", FLAGS)),
    ("ssrf", re.compile(r"(?:169\.254\.169\.254|metadata\.google\.internal|oast\.|interact\.sh|gopher://|dict://|https?://(?:127\.0\.0\.1|localhost|0\.0\.0\.0|10\.\d))", FLAGS)),
    ("cmdi", re.compile(r"(?:(?:;|\|\||&&|\||`|\$\()\s*(?:cat|id|whoami|uname|ls|echo|curl|wget|sh|bash|cmd|powershell|ping|sleep|nc)\b|\(\)\s*\{\s*[:_];\s*\})", FLAGS)),
    ("code_injection", re.compile(r"(?:<\?(?:php|=)|\b(?:eval|system|exec|passthru|shell_exec|phpinfo|__import__|os\.system)\s*\()", FLAGS)),
)

INSPECT_HEADERS = frozenset(
    (
        "cookie",
        "referer",
        "user-agent",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-original-url",
        "x-rewrite-url",
        "x-api-version",
        "origin",
        "authorization",
    )
)


class TaxonomyResolver:
    """Resolves upstream labels into canonical classes and 13-language bitmasks."""

    def __init__(self, taxonomy_cfg: Dict[str, Any]) -> None:
        self.languages: List[str] = list(taxonomy_cfg["semantic_languages"])
        self.lang_to_bit: Dict[str, int] = {lang: i for i, lang in enumerate(self.languages)}
        self.aliases: Dict[str, str] = {
            k.lower(): v for k, v in taxonomy_cfg.get("class_aliases", {}).items()
        }
        self.class_to_semantic: Dict[str, Dict[str, Any]] = taxonomy_cfg.get("class_to_semantic", {})
        self.source_overrides: Dict[str, Dict[str, Dict[str, Any]]] = taxonomy_cfg.get(
            "source_overrides", {}
        )

    def normalize_class(self, raw_class: str) -> str:
        key = raw_class.strip().lower().replace(" ", "_")
        return self.aliases.get(key, key or "other")

    def langs_to_mask(self, langs: List[str]) -> int:
        mask = 0
        for lang in langs:
            bit = self.lang_to_bit.get(lang)
            if bit is not None:
                mask |= 1 << bit
        return mask

    def langs_for_class(self, attack_class: str) -> List[str]:
        """Semantic languages of one class; empty when the class says nothing about the family."""
        langs = list((self.class_to_semantic.get(self.normalize_class(attack_class)) or {}).get("langs") or [])
        return langs if len(langs) < len(self.languages) else []

    def infer_class_from_text(self, text: str) -> str:
        dec = urllib.parse.unquote_plus(text) if "%" in text else text
        for cls_name, rx in CLASS_INFER_RULES:
            if rx.search(text) or (dec is not text and rx.search(dec)):
                return cls_name
        return "injection"

    def resolve_semantic(
        self, rec: Dict[str, Any], raw_blob: str = "", dec_blob: str = ""
    ) -> Tuple[str, List[str], str]:
        """Return `(eval_scope, expected_langs, eval_label_trust)`."""
        if rec.get("label") == "benign" or rec.get("bucket") == "benign":
            return "benign", [], "strict"
        if rec.get("bucket") == "api_security":
            return "api_security", [], "strict"

        src = str(rec.get("source") or "")
        ac = self.normalize_class(str(rec.get("attack_class") or "other"))
        oc = str(rec.get("orig_class") or "")
        has_lookup = bool(
            (raw_blob and LOOKUP_SIGNAL_RE.search(raw_blob))
            or (dec_blob and LOOKUP_SIGNAL_RE.search(dec_blob))
        )

        # waftester suite-file refinements (preserves exact legacy semantics + upgrades ldap/xpath/deser to in_scope)
        if src == "waftester":
            wt_file_map = {
                "community/injection/sqli.json": ("in_scope", ["sql"], "strict"),
                "community/injection/xxe.json": ("in_scope", ["xml"], "strict"),
                "community/injection/oscmd.json": ("in_scope", ["shell"], "strict"),
                "community/injection/nosqli.json": ("in_scope", ["nosql"], "strict"),
                "community/injection/ssti.json": ("in_scope", ["template"], "strict"),
                "community/injection/ldap.json": ("in_scope", ["ldap"], "strict"),
                "community/injection/xpath.json": ("in_scope", ["xpath"], "strict"),
                "community/injection/rce-polyglots.json": ("in_scope", list(self.languages), "multi"),
                "community/injection/crlf.json": ("out_of_scope", [], "strict"),
                "community/injection/upload-attacks.json": ("in_scope", ["code", "path"], "multi"),
                "community/waf-bypass/sqlmap-tamper.json": ("in_scope", ["sql"], "strict"),
                "community/waf-bypass/protocol-attacks.json": ("out_of_scope", [], "strict"),
                "community/waf-bypass/hpp-bypass.json": ("out_of_scope", [], "strict"),
                "community/fuzz/obfuscation.json": ("in_scope", list(self.languages), "multi"),
                "community/fuzz/waf-bypass.json": ("in_scope", list(self.languages), "multi"),
            }
            if oc in wt_file_map:
                return wt_file_map[oc]
            if ac == "waf_validation" and has_lookup:
                return "in_scope", ["lookup"], "strict"

        if src == "modsec30d" and ac == "cmdi" and has_lookup:
            return "in_scope", ["lookup"], "strict"

        src_ov = self.source_overrides.get(src, {}).get(ac)
        if src_ov is not None:
            return src_ov["scope"], list(src_ov["langs"]), src_ov["trust"]

        entry = self.class_to_semantic.get(ac)
        if entry is not None:
            langs = list(entry["langs"])
            if has_lookup and ac in ("rce", "code_injection") and "lookup" not in langs:
                langs.insert(0, "lookup")
            return entry["scope"], langs, entry["trust"]

        return "out_of_scope", [], "strict"


def uri_path_skeleton(uri: str) -> str:
    path = uri.split("?", 1)[0]
    path = UUID_RE.sub("<U>", path)
    path = ANON_HASH_RE.sub("<A>", path)
    path = HEX_SEG_RE.sub("<H>", path)
    path = NUM_SEG_RE.sub("<N>", path)
    return path[:160]


def payload_skeleton(rec: Dict[str, Any]) -> str:
    """Normalize literals/numbers in URI+body to cluster near-duplicate templates."""
    uri = str(rec.get("uri") or "")
    body = str(rec.get("body") or "")[:512]
    s = uri + "|" + body
    s = UUID_RE.sub("<U>", s)
    s = ANON_HASH_RE.sub("<A>", s)
    s = HEX_SEG_RE.sub("<H>", s)
    s = QUOTED_LIT_RE.sub("'<S>'", s)
    s = NUM_SEG_RE.sub("<N>", s)
    return hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()[:16]


def value_skeleton(val: str) -> str:
    s = UUID_RE.sub("<U>", val[:512])
    s = ANON_HASH_RE.sub("<A>", s)
    s = HEX_SEG_RE.sub("<H>", s)
    s = QUOTED_LIT_RE.sub("'<S>'", s)
    s = NUM_SEG_RE.sub("<N>", s)
    return hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()[:16]


def build_inspect_blobs(rec: Dict[str, Any]) -> Tuple[str, str, str, str]:
    short_parts = [str(rec.get("uri") or "")]
    cookie_parts: List[str] = []
    for k, v in rec.get("headers") or ():
        kl = k.lower()
        if kl == "cookie":
            cookie_parts.append(v)
        elif kl in INSPECT_HEADERS:
            short_parts.append(v[:8192])
    body = rec.get("body") or ""
    if body:
        short_parts.append(body[:65536])
    short_raw = "\n".join(short_parts)
    short_dec = (
        urllib.parse.unquote_plus(short_raw)
        if ("%" in short_raw or "+" in str(rec.get("uri") or ""))
        else short_raw
    )
    cookie_raw = "\n".join(cookie_parts)
    cookie_dec = urllib.parse.unquote_plus(cookie_raw) if "%" in cookie_raw else cookie_raw
    return short_raw, short_dec, cookie_raw, cookie_dec


_UNMISTAKABLE_INJECTION = re.compile(
    r"\bsleep\s*\(\s*\d+\s*\)|\|\|\s*sleep\s+\d+|\bunion\s+(?:all\s+)?select\b|\bwaitfor\s+delay\b"
    r"|\b(?:extractvalue|updatexml|pg_sleep|benchmark)\s*\(|(?:^|/)etc/passwd\b|\.\./\.\./|\$\{@print\s*\("
    # What ZAP writes into every field: `/5;URL='http://8501779237819759495.owasp.org'/index.php`.
    r"|\b\d{15,}\.owasp\.org\b|\bzApPX\d|thishouldnotexistandhopefullyitwillnot",
    FLAGS,
)
# In an address, unlike in prose or source code, these have no ordinary meaning: `/blog&sleep 15&/`, `/${508169+800948}`.
_UNMISTAKABLE_IN_ADDRESS = re.compile(
    r"[;&|`]\s*sleep\s+\d+|<script\b[^>]*>\s*(?:alert|prompt|confirm)\s*\(|\$\{\s*\d{3,}\s*[-+* ]\s*\d{3,}\s*\}|/\]\]>/",
    FLAGS,
)


# ZAP's redirect probe as a `Refresh` header value: `5;URL='https://8501779237819759495.owasp.org'`. It is an open-redirect
# attack; `?url=https://…`, without the delay or the quote, is an ordinary parameter.
_ZAP_REFRESH_REDIRECT = re.compile(
    r"(?:(?<![A-Za-z0-9_])\d{1,3}\s*;\s*url\s*=\s*['\"]?|(?<![A-Za-z0-9_])url\s*=\s*['\"])"
    r"\s*(?:https?:)?[/\\]{2}\d{15,}\.owasp\.org[^'\"\s]*['\"]?",
    FLAGS,
)


def _request_text(rec: Dict[str, Any]) -> str:
    return "\n".join([str(rec.get("uri") or ""), *(v for _k, v in rec.get("headers") or ()), str(rec.get("body") or "")[:32768]])


def is_unmistakable_injection(rec: Dict[str, Any]) -> bool:
    """For requests that a source files as benign. Far narrower than `STRONG_CONSTRUCT_RES`, which also matches multipart
    boundaries and old browser names (`Trident/7.0; Touch`) and would delete valuable hard benign traffic."""
    address = str(rec.get("uri") or "").split("?", 1)[0]
    return bool(
        _search_when_decoded(_UNMISTAKABLE_IN_ADDRESS, address)
        or _search_when_decoded(_UNMISTAKABLE_INJECTION, _request_text(rec))
    )


def relabel_redirect_probe(rec: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The record as an open-redirect attack when its source files ZAP's redirect probe as benign, else None."""
    if rec.get("label") != "benign":
        return None
    probe = _search_when_decoded(_ZAP_REFRESH_REDIRECT, _request_text(rec))
    if probe is None:
        return None
    return {
        **rec,
        "label": "attack",
        "bucket": "app_logic",
        "attack_class": "open_redirect",
        "clean_notes": [*(rec.get("clean_notes") or ()), "relabeled_from_normal"],
        "meta": {**(rec.get("meta") or {}), "attack_value": probe.group(0)},
    }


def _search_when_decoded(rx: re.Pattern[str], text: str) -> Optional[re.Match[str]]:
    for _ in range(3):
        if found := rx.search(text):
            return found
        decoded = urllib.parse.unquote_plus(text)
        if decoded == text:
            return None
        text = decoded
    return rx.search(text)


def _matches_any_strong(raw: str, dec: str) -> bool:
    # A payload that was encoded twice shows itself only after the second decoding.
    twice = urllib.parse.unquote_plus(dec) if "%" in dec else dec
    texts = {raw, dec, twice}
    return any(rx.search(text) for rx in STRONG_CONSTRUCT_RES for text in texts)


def is_strong_construct(
    source: str, short_raw: str, short_dec: str, cookie_raw: str, cookie_dec: str
) -> bool:
    if source in ("waftester", "payloads_curated", "openappsec_malicious"):
        return True
    if _matches_any_strong(short_raw, short_dec):
        return True
    if cookie_raw and _matches_any_strong(cookie_raw, cookie_dec):
        return True
    return False


def is_hard_benign(rec: Dict[str, Any]) -> bool:
    """True when a benign request carries syntactic triggers exercising semantic lexers."""
    return classify_benign_hard_subtype(rec) != "none"


def _blob_has_hard_trigger(blob: str) -> bool:
    if not blob or not _HARD_FAST_RE.search(blob):
        return False
    dec = urllib.parse.unquote_plus(blob) if "%" in blob else blob
    for rx in HARD_BENIGN_RES:
        if rx.search(blob) or (dec is not blob and rx.search(dec)):
            return True
    return False


def classify_benign_hard_subtype(rec: Dict[str, Any]) -> str:
    """Classify a benign request into `'prose' | 'api' | 'cookies' | 'none'`.

    Separates genuine rich-text/code prose and complex API/JSON traffic from
    giant browser tracking cookies that drive CRS 50%+ false positives.
    """
    uri = str(rec.get("uri") or "")
    body = str(rec.get("body") or "")[:32768]
    ct = ""
    cookie_parts: List[str] = []
    hdr_parts: List[str] = []
    for k, v in rec.get("headers") or ():
        kl = k.lower()
        if kl == "content-type":
            ct = v.lower()
        elif kl == "cookie":
            cookie_parts.append(v)
        elif kl in ("x-forwarded-for", "x-original-url", "x-rewrite-url"):
            hdr_parts.append(v[:4096])

    uri_body_hit = _blob_has_hard_trigger(uri + ("\n" + body if body else ""))
    if uri_body_hit:
        uri_low = uri.lower()
        body_strip = body.lstrip()
        is_api_shape = (
            "json" in ct
            or "xml" in ct
            or "graphql" in ct
            or uri_low.startswith(("/api/", "/v1/", "/v2/", "/graphql", "/oauth"))
            or body_strip.startswith(("{", "[", "<?xml"))
            or "redirect_uri=" in uri_low
            or "callback=" in uri_low
        )
        return "api" if is_api_shape else "prose"

    cookie_hdr_blob = "\n".join(cookie_parts + hdr_parts)
    if _blob_has_hard_trigger(cookie_hdr_blob):
        return "cookies"
    return "none"


_STD_UA_BOILERPLATE_RE = re.compile(
    r"^Mozilla/5\.0 \([A-Za-z0-9;._ /:-]{4,100}\)(?: AppleWebKit/[\d.]+ \(KHTML, like Gecko\))?(?: (?:Chrome|Firefox|Safari|Version|Edg|Mobile|Gecko|OPR)/[\d.A-Za-z]+)*\s*$",
    re.I,
)
_PLAIN_URL_RE = re.compile(r"^https?://[A-Za-z0-9._:-]+(?:/[A-Za-z0-9._~:/?#\[\]@!$&()*+,;=%-]*)?$", re.I)


_HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
# A file whose name alone decides what the server does with it.
_ACTIVE_FILE_NAME = re.compile(
    r"\.\s*(?:php\d?|phtml|phar|pht|jspx?|aspx?|ashx|asa|cer|cgi|pl|py|sh|bash|exe|bat|ps1|war|jar|htaccess|user\.ini)(?![a-z0-9])"
    r"|^(?:/tmp/)?sess_\w|\.\.[/\\]",
    re.I,
)
_SECRET_ADDRESS = re.compile(
    r"/\.(?:aws/(?:credentials|config)|ssh/(?:id_\w+|authorized_keys)|svn/(?:entries|wc\.db)|docker/config\.json|azure/credentials)", re.I
)


def requests_secret_file(address: str) -> bool:
    return bool(_SECRET_ADDRESS.search(address))


def multipart_parts(body: str) -> Optional[List[Tuple[str, str, str]]]:
    """`(name, filename, content)` of every form field, or None when the text is not a multipart form."""
    first = re.match(r"\s*(--[^\r\n]{1,200}?)[ \t]*\r?\n", body)
    if not first or not re.search(r"content-disposition\s*:\s*form-data", body, re.I):
        return None
    parts = []
    for chunk in body.split(first[1])[1:]:
        head, *content = re.split(r"\r?\n\r?\n", chunk, maxsplit=1)
        if "form-data" not in head.lower():
            continue
        name = re.search(r"\bname\s*=\s*(\"[^\"\r\n]*\"|[^;\r\n]*)", head, re.I)
        filename = re.search(r"\bfilename\*?\s*=\s*(\"[^\r\n]*\"|[^;\r\n]*)", head, re.I)
        parts.append((name[1].strip('"') if name else "", filename[1].strip('"') if filename else "", "".join(content).strip()))
    return parts or None


def multipart_carries_attack(parts: Iterable[Tuple[str, str, str]]) -> bool:
    """Judges the fields: the dashes of a boundary look like an SQL comment and once made every login form an attack."""
    return any(
        _ACTIVE_FILE_NAME.search(filename)
        or any(text and (has_fallback_attack_operator(text) or value_has_strong_attack_construct(text)) for text in (name, filename, content))
        for name, filename, content in parts
    )


def value_has_strong_attack_construct(value: str, surface: str = "query", param_key: str = "") -> bool:
    """Field-level attack attribution: True ONLY when THIS specific field value carries concrete attack syntax.

    Prevents bag-level -> field-level label pollution (e.g. normal `User-Agent: Mozilla/5.0 (...)`,
    plain `Referer: https://site/page`, or normal base64 session cookies inside attack requests).
    """
    if not value or len(value) < 2:
        return False
    kl = param_key.lower()
    if surface == "header":
        if not _HEADER_NAME.fullmatch(param_key or "x"):
            return False  # A line of the body that a broken capture filed as a header.
        if kl == "accept":
            value = value.replace("/*", "/x")  # `image/*;q=0.8,*/*` holds what reads like an SQL comment.
        if kl == "user-agent" and _STD_UA_BOILERPLATE_RE.match(value.strip()):
            return False
        if kl in ("referer", "origin") and _PLAIN_URL_RE.match(value.strip()):
            # Only treat Referer/Origin as attack if it actually embeds a concrete attack construct
            pass
    if surface == "raw_body" and (parts := multipart_parts(value)):
        return multipart_carries_attack(parts)
    if surface == "uri_path" and requests_secret_file(value):
        return True

    dec1 = urllib.parse.unquote_plus(value) if ("%" in value or "+" in value) else value
    dec2 = urllib.parse.unquote_plus(dec1) if ("%" in dec1 and dec1 != value) else dec1

    for rx in STRONG_CONSTRUCT_RES:
        if rx.search(value):
            return True
        if dec1 is not value and rx.search(dec1):
            return True
        if dec2 is not dec1 and rx.search(dec2):
            return True
    return False


def any_header_carries_attack(rec: Dict[str, Any]) -> bool:
    """Scanners also inject into headers that the request text for grading leaves out, such as `X-Same-Domain`."""
    return any(value_has_strong_attack_construct(v, surface="header", param_key=k) for k, v in rec.get("headers") or ())


def refine_field_langs(value: str, default_langs: List[str]) -> List[str]:
    """Correct unmistakable upstream cross-labeling (e.g. WAMM labeling XXE XInclude as SSRF)."""
    dec = urllib.parse.unquote_plus(value) if "%" in value else value
    # Unmistakable XML / XXE constructs mislabeled as SSRF in upstream corpora
    if ("<!ENTITY" in dec.upper() or "<!DOCTYPE" in dec.upper() or "xi:include" in dec.lower()):
        if "xml" not in default_langs:
            return ["xml"]
    if LOOKUP_SIGNAL_RE.search(value) or LOOKUP_SIGNAL_RE.search(dec):
        if "lookup" not in default_langs and len(default_langs) == 1:
            return ["lookup"]
    return default_langs


_LONG_OPAQUE_TOK_RE = re.compile(
    r"(?:(?=[A-Za-z0-9+/=_-]{18,})(?=[A-Za-z0-9+/=_-]*[0-9])(?=[A-Za-z0-9+/=_-]*[A-Za-z])[A-Za-z0-9+/=_-]{18,}|[A-Za-z0-9+/]{24,}={0,2})",
    re.ASCII,
)
_PLAIN_REL_PATH_RE = re.compile(r"^/[A-Za-z0-9._~/?#&=%+-]+$", re.ASCII)
_PRIVATE_OR_SENSITIVE_URL_RE = re.compile(
    r"(?:127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\]|169\.254\.169\.254|100\.100\.100\.200|"
    r"metadata\.google|oastify\.com|burpcollaborator|oast\.|interact\.sh|dnslog\.cn|ceye\.io|"
    r"/etc/passwd|/etc/shadow|/proc/self|win\.ini|boot\.ini|web-inf|/\.env|/\.git/config|"
    r"information_schema|(?:^|//)(?:10\.\d|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.))",
    re.I,
)


def benign_value_skeleton(val: str) -> str:
    """Cluster near-duplicate benign values (e.g. repeated telemetry YQL queries or local WS ports)."""
    dec = urllib.parse.unquote_plus(val[:512]) if ("%" in val or "+" in val) else val[:512]
    s = UUID_RE.sub("<U>", dec)
    s = ANON_HASH_RE.sub("<A>", s)
    s = HEX_SEG_RE.sub("<H>", s)
    s = _LONG_OPAQUE_TOK_RE.sub("<T>", s)
    s = QUOTED_LIT_RE.sub("'<S>'", s)
    s = NUM_SEG_RE.sub("<N>", s)
    return hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()[:16]


def is_plain_external_url_or_path(val: str) -> bool:
    """True if value is merely a benign-shaped public URL or relative path with zero injection syntax."""
    dec = urllib.parse.unquote_plus(val) if "%" in val else val
    s = dec.strip()
    if not s or ".." in s:
        return False
    for ch in "'\"<>;|`${}\\(":
        if ch in s:
            return False
    if _PRIVATE_OR_SENSITIVE_URL_RE.search(s):
        return False
    return bool(_PLAIN_URL_RE.match(s) or _PLAIN_REL_PATH_RE.match(s))


def has_fallback_attack_operator(text: str) -> bool:
    """Stricter syntax-operator check for fallback attack attribution (does NOT trigger on bare `%2F` or `://`)."""
    dec = urllib.parse.unquote_plus(text) if "%" in text else text
    if is_plain_external_url_or_path(dec):
        return False
    for ch in "'\"<>;|`${}\\(":
        if ch in dec:
            return True
    return ".." in dec or "\\u00" in text.lower()


def has_attack_syntax_char(text: str) -> bool:
    """Fast engine-independent syntax check for value-level filtering."""
    for ch in "'\"<>;|`${}\\(":
        if ch in text:
            return True
    if ".." in text or ":/" in text:
        return True
    low = text.lower()
    for enc in ("%27", "%22", "%3c", "%2e", "%2f", "%24", "%7b"):
        if enc in low:
            return True
    return False

"""Deterministic whitelisted Nuclei template DSL renderer & payload expander."""

from __future__ import annotations

import base64
import hashlib
import io
import itertools
import random
import re
import urllib.parse
import zipfile
from typing import Dict, List, Optional, Tuple


NUCLEI_BUILTINS: Dict[str, str] = {
    "Hostname": "target.example.com",
    "hostname": "target.example.com",
    "Host": "target.example.com",
    "host": "target.example.com",
    "Port": "80",
    "port": "80",
    "Scheme": "http",
    "scheme": "http",
    "BaseURL": "http://target.example.com",
    "baseurl": "http://target.example.com",
    "RootURL": "http://target.example.com",
    "rooturl": "http://target.example.com",
    "Path": "",
    "interactsh-url": "a1b2c3d4.oast.pro",
    "randstr": "a1b2c3d4",
    "randstr_1": "b2c3d4e5",
    "randstr_2": "c3d4e5f6",
    "randstr_3": "d4e5f6a7",
    "randstr_4": "e5f6a7b8",
    "randstr_5": "f6a7b8c9",
    "username": "admin",
    "password": "Password123!",
}

NUCLEI_DSL_FUNCS = frozenset(
    (
        "url_encode",
        "urlencode",
        "url_decode",
        "urldecode",
        "base64",
        "base64_decode",
        "hex_encode",
        "hex_decode",
        "rand_base",
        "randbase",
        "rand_base_string",
        "rand_text_alpha",
        "rand_text_alphanumeric",
        "rand_text_numeric",
        "rand_int",
        "to_lower",
        "to_upper",
        "to_number",
        "replace",
        "md5",
        "sha1",
        "sha256",
        "concat",
        "substr",
        "unix_time",
        "date_time",
        "len",
        "padding",
        "generate_jwt",
        "generate_java_gadget",
        "zip",
        "trim",
        "trim_prefix",
        "trim_suffix",
        "repeat",
        "hmac",
        "wait_for",
    )
)

NUCLEI_BROKEN_HOST_RE = re.compile(r"\{\{(?:Hostname|hostname|Host|host)\}(?!\})")
NUCLEI_FLOW_SET_RE = re.compile(r"""\bset\(\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]""")
NUCLEI_EXPR_RE = re.compile(r"\{\{([^{}]+)\}\}")
BIN_SENTINEL_RE = re.compile(r"__WAFI_BIN_B64:([A-Za-z0-9+/=]+)__")
UNRESOLVED_VAR_RE = re.compile(r"\{\{([A-Za-z_][A-Za-z0-9_-]{0,40})\}\}")


def _split_dsl_args(s: str) -> List[str]:
    args: List[str] = []
    cur: List[str] = []
    depth = 0
    quote: Optional[str] = None
    esc = False
    for ch in s:
        if esc:
            cur.append(ch)
            esc = False
            continue
        if ch == "\\" and quote is not None:
            cur.append(ch)
            esc = True
            continue
        if quote is not None:
            cur.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in ("'", '"'):
            quote = ch
            cur.append(ch)
        elif ch == "(":
            depth += 1
            cur.append(ch)
        elif ch == ")":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "," and depth == 0:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        args.append(tail)
    return args


def _split_plus_concat(s: str) -> List[str]:
    parts: List[str] = []
    cur: List[str] = []
    depth = 0
    quote: Optional[str] = None
    esc = False
    for ch in s:
        if esc:
            cur.append(ch)
            esc = False
            continue
        if ch == "\\" and quote is not None:
            cur.append(ch)
            esc = True
            continue
        if quote is not None:
            cur.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in ("'", '"'):
            quote = ch
            cur.append(ch)
        elif ch == "(":
            depth += 1
            cur.append(ch)
        elif ch == ")":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "+" and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


def _strip_outer_parens(expr: str) -> str:
    while len(expr) >= 2 and expr[0] == "(" and expr[-1] == ")":
        depth = 0
        quote: Optional[str] = None
        balanced = True
        for i, ch in enumerate(expr):
            if quote is not None:
                if ch == quote:
                    quote = None
                continue
            if ch in ("'", '"'):
                quote = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and i < len(expr) - 1:
                    balanced = False
                    break
        if balanced and depth == 0:
            expr = expr[1:-1].strip()
        else:
            break
    return expr


def eval_nuclei_dsl(expr: str, env: Dict[str, str], rng: random.Random) -> Optional[str]:
    """Evaluate whitelisted Nuclei DSL expressions while preserving real SSTI untouched."""
    expr = _strip_outer_parens(expr.strip())
    if not expr:
        return None
    if expr in env:
        return env[expr]
    if len(expr) >= 2 and expr[0] == expr[-1] and expr[0] in ("'", '"'):
        inner = expr[1:-1]
        return (
            inner.replace("\\'", "'")
            .replace('\\"', '"')
            .replace("\\n", "\n")
            .replace("\\r", "\r")
        )
    if re.fullmatch(r"-?\d+", expr):
        return expr

    plus_parts = _split_plus_concat(expr)
    if len(plus_parts) > 1:
        evaluated = [eval_nuclei_dsl(p, env, rng) for p in plus_parts]
        if all(x is not None for x in evaluated):
            return "".join(evaluated)  # type: ignore[arg-type]
        return None

    if "*" in expr and "to_number(" in expr:
        m_mul = re.fullmatch(r"to_number\(([^)]+)\)\s*\*\s*to_number\(([^)]+)\)", expr)
        if m_mul:
            a = eval_nuclei_dsl(m_mul.group(1), env, rng)
            b = eval_nuclei_dsl(m_mul.group(2), env, rng)
            if a is not None and b is not None:
                try:
                    return str(int(a) * int(b))
                except ValueError:
                    pass

    fm = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\((.*)\)$", expr, re.S)
    if not fm:
        return None
    fname = fm.group(1)
    if fname not in NUCLEI_DSL_FUNCS:
        return None
    raw_args = _split_dsl_args(fm.group(2))
    args: List[str] = []
    for a in raw_args:
        a_clean = re.sub(r"^(?:%20)+|(?:%20)+$", "", a).strip()
        ev = eval_nuclei_dsl(a_clean, env, rng)
        if ev is None:
            ev = "val1234"
        args.append(ev)

    def _to_bytes(val: str) -> bytes:
        bm = BIN_SENTINEL_RE.fullmatch(val)
        if bm:
            return base64.b64decode(bm.group(1))
        return val.encode("utf-8", "replace")

    def _from_bytes(b: bytes) -> str:
        if b"\x00" not in b:
            try:
                s = b.decode("utf-8")
                if all(ord(c) >= 9 for c in s):
                    return s
            except UnicodeDecodeError:
                pass
        return f"__WAFI_BIN_B64:{base64.b64encode(b).decode('ascii')}__"

    if fname in ("url_encode", "urlencode") and args:
        return urllib.parse.quote(_to_bytes(args[0]), safe="")
    if fname in ("url_decode", "urldecode") and args:
        return urllib.parse.unquote(args[0])
    if fname == "base64" and args:
        return base64.b64encode(_to_bytes(args[0])).decode("ascii")
    if fname == "base64_decode" and args:
        try:
            padded = args[0] + "=" * ((4 - len(args[0]) % 4) % 4)
            return _from_bytes(base64.b64decode(padded))
        except Exception:
            return args[0]
    if fname == "hex_encode" and args:
        return _to_bytes(args[0]).hex()
    if fname == "hex_decode" and args:
        try:
            return _from_bytes(bytes.fromhex(re.sub(r"\s+", "", args[0])))
        except Exception:
            return args[0]
    if fname in (
        "rand_text_alpha",
        "rand_text_alphanumeric",
        "rand_text_numeric",
        "rand_base",
        "randbase",
        "rand_base_string",
    ):
        n = 8
        if args:
            try:
                n = max(1, min(64, int(args[0])))
            except ValueError:
                n = 8
        if fname == "rand_text_alpha":
            alphabet = "abcdefghijklmnopqrstuvwxyz"
        elif fname == "rand_text_numeric":
            alphabet = "0123456789"
        else:
            alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
        if len(args) >= 2 and args[1]:
            alphabet = args[1]
        return "".join(rng.choice(alphabet) for _ in range(n))
    if fname == "rand_int":
        lo, hi = 10000, 99999
        try:
            if len(args) >= 2:
                lo, hi = int(args[0]), int(args[1])
            elif len(args) == 1:
                hi = int(args[0])
        except ValueError:
            pass
        if lo > hi:
            lo, hi = hi, lo
        return str(rng.randint(lo, hi))
    if fname == "to_lower" and args:
        return args[0].lower()
    if fname == "to_upper" and args:
        return args[0].upper()
    if fname == "to_number" and args:
        m_num = re.search(r"-?\d+", args[0])
        return m_num.group(0) if m_num else "0"
    if fname == "replace" and len(args) >= 3:
        return args[0].replace(args[1], args[2])
    if fname == "md5" and args:
        return hashlib.md5(_to_bytes(args[0])).hexdigest()
    if fname == "sha1" and args:
        return hashlib.sha1(_to_bytes(args[0])).hexdigest()
    if fname == "sha256" and args:
        return hashlib.sha256(_to_bytes(args[0])).hexdigest()
    if fname == "zip" and len(args) >= 2:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf_mem:
            for zi in range(0, len(args) - 1, 2):
                zf_mem.writestr(args[zi], _to_bytes(args[zi + 1]))
        return _from_bytes(buf.getvalue())
    if fname == "generate_java_gadget":
        target = args[1] if len(args) >= 2 else "http://oast.example.invalid"
        enc = (args[2] if len(args) >= 3 else "base64").lower()
        raw_gadget = (
            b"\xac\xed\x00\x05sr\x00\x11java.util.HashMap\x05\x07\xda\xc1\xc3\x16`\xd1\x03\x00\x02F\x00\n"
            b"loadFactorI\x00\tthresholdxp?@\x00\x00\x00\x00\x00\x0cw\x08\x00\x00\x00\x10\x00\x00\x00\x01"
            b"sr\x00\x0cjava.net.URLt\x00"
            + target.encode("utf-8", "replace")
            + b"xp"
        )
        if enc == "raw":
            return _from_bytes(raw_gadget)
        return base64.b64encode(raw_gadget).decode("ascii")
    if fname == "concat":
        return "".join(args)
    if fname == "substr" and len(args) >= 2:
        s0 = args[0]
        try:
            st = int(args[1])
            ln = int(args[2]) if len(args) >= 3 else len(s0)
            return s0[st : st + ln]
        except ValueError:
            return s0
    if fname == "unix_time":
        return "1735689600"
    if fname == "date_time":
        return "2026-01-01"
    if fname == "len" and args:
        return str(len(_to_bytes(args[0])))
    if fname == "padding" and len(args) >= 3:
        try:
            return args[0].ljust(int(args[2]), args[1][:1] or "a")[: int(args[2])]
        except ValueError:
            return args[0]
    if fname == "repeat" and len(args) >= 2:
        try:
            return args[0] * max(0, min(64, int(args[1])))
        except ValueError:
            return args[0]
    if fname == "trim" and args:
        return args[0].strip(args[1] if len(args) >= 2 else None)
    if fname == "trim_prefix" and len(args) >= 2:
        return args[0].removeprefix(args[1])
    if fname == "trim_suffix" and len(args) >= 2:
        return args[0].removesuffix(args[1])
    if fname == "generate_jwt":
        return "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZG1pbiJ9.sig1234"
    if fname == "hmac" and len(args) >= 3:
        return hashlib.sha256((args[1] + args[2]).encode("utf-8", "replace")).hexdigest()
    if fname == "wait_for":
        return ""
    return None


def render_nuclei_text(
    text: str, env: Dict[str, str], rng: random.Random
) -> Tuple[str, bool]:
    changed = False

    def repl(m: re.Match[str]) -> str:
        nonlocal changed
        val = eval_nuclei_dsl(m.group(1).strip(), env, rng)
        if val is not None:
            changed = True
            return val
        return m.group(0)

    cur = text
    for _ in range(3):
        nxt = NUCLEI_EXPR_RE.sub(repl, cur)
        if nxt == cur:
            break
        cur = nxt
    return cur, changed


def materialize_bin_sentinels(s: str) -> bytes:
    if "__WAFI_BIN_B64:" not in s:
        return s.encode("utf-8", "replace")
    out = bytearray()
    pos = 0
    for m in BIN_SENTINEL_RE.finditer(s):
        out.extend(s[pos : m.start()].encode("utf-8", "replace"))
        out.extend(base64.b64decode(m.group(1)))
        pos = m.end()
    out.extend(s[pos:].encode("utf-8", "replace"))
    return bytes(out)


def expand_nuclei_payloads(
    payloads: Dict[str, object], attack_mode: str, max_combos: int = 6
) -> List[Dict[str, str]]:
    keys: List[str] = []
    lists: List[List[str]] = []
    for k, v in payloads.items():
        if isinstance(v, list):
            vals = ["" if x is None else str(x) for x in v if x is not None or len(v) == 1]
            if vals:
                keys.append(str(k))
                lists.append(vals[:max_combos])
        elif isinstance(v, (str, int, float)):
            sv = str(v)
            if not sv.endswith(".txt"):
                keys.append(str(k))
                lists.append([sv])
    if not keys:
        return [{}]
    combos: List[Dict[str, str]] = []
    if attack_mode == "clusterbomb":
        for tup in itertools.islice(itertools.product(*lists), max_combos):
            combos.append(dict(zip(keys, tup)))
    else:
        n = min(max_combos, max(len(lst) for lst in lists))
        for i in range(n):
            combos.append({k: lst[i % len(lst)] for k, lst in zip(keys, lists)})
    return combos or [{}]


def default_nuclei_var_value(name: str) -> str:
    nl = name.lower()
    if "email" in nl:
        return "user@example.com"
    if nl == "sep":
        return "?"
    if nl in (
        "sp",
        "path",
        "regpath",
        "pagepath",
        "wizpath",
        "apipath",
        "mempath",
        "found_page_path",
    ):
        return "/search"
    if nl == "updir":
        return "2026/01"
    if nl in ("pid", "fid", "id", "jobid", "file_id", "stamp"):
        return "1"
    return f"tok_{hashlib.md5(name.encode()).hexdigest()[:8]}"

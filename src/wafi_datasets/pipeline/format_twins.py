"""Ordinary content in formats that training otherwise shows only in attacks.

A model learns the format instead of the attack when nearly every value of a format is hostile. Before these rows,
PHP-serialized data was 98.6% attacks in train, `%uXXXX` text 99.8% and text that is not UTF-8 89.5%, and the model
blocked shopping carts and Chinese or Russian search words. The content is real benign data of the same split: texts are
encoded again, JSON bodies are written as PHP would, and documents and phrases are taken as they are.
"""

from __future__ import annotations

import collections
import hashlib
import itertools
import json
import random
import re
import urllib.parse
from pathlib import Path
from typing import AbstractSet, Any, Callable, Dict, Iterable, Iterator, List, Optional, Set, Tuple

from wafi_datasets.core.io_zstd import iter_jsonl_zst
from wafi_datasets.core.taxonomy import is_unmistakable_injection

Twin = Tuple[str, str, str]  # kind, surface, value
_READ_ALL = 60_000  # Of a larger source, every eighth further request is read.

_SCRIPTS: List[Tuple[re.Pattern[str], Tuple[str, ...]]] = [
    (re.compile(r"[\u3040-\u30ff]"), ("shift_jis", "euc_jp")),
    (re.compile(r"[\uac00-\ud7af]"), ("euc_kr",)),
    (re.compile(r"[\u4e00-\u9fff]"), ("gbk", "big5")),
    (re.compile(r"[\u0400-\u04ff]"), ("cp1251", "koi8_r")),
    (re.compile(r"[\u0370-\u03ff]"), ("iso8859_7",)),
    (re.compile(r"[\u0600-\u06ff]"), ("cp1256",)),
    (re.compile(r"[\u0590-\u05ff]"), ("cp1255",)),
    (re.compile(r"[\u0e00-\u0e7f]"), ("cp874",)),
    (re.compile(r"[\u011e\u011f\u0130\u0131\u015e\u015f]"), ("iso8859_9",)),
    (re.compile(r"[\u0100-\u017f]"), ("iso8859_2",)),
    (re.compile(r"[\u00c0-\u00ff]"), ("latin_1",)),
]
_FOREIGN = re.compile(r"[^\x00-\xbf]")
_PHRASE_END = re.compile(r"[\n\r\t.,;:!?()\[\]{}\"“”«»|/\\<>=&*#。，、；：！？（）「」『』《》…]+")
_DOCTYPE = re.compile(r"<!DOCTYPE\s", re.I)
_LAYOUT = re.compile(r"\b(?:contenteditable|tabindex|draggable|autofocus|frameset|optgroup|allowfullscreen)\b|@keyframes", re.I)
_ACTIVE = re.compile(r"\bon\w{3,}\s*=|javascript:|<script|<!ENTITY|\beval\(|base64_decode", re.I)
_KEYWORD = re.compile(
    r"\b(?:sleep|union|passwd|password|select|drop|delete|insert|update|exec|execute|alert|script|order by|group by|concat|benchmark|cat|ping|"
    r"wget|curl|bin|null|having|table|where|eval|system|shell|runtime|admin|root|cast|like|and|or|not)\b", re.I)
_PLAIN_PHRASE = re.compile(r"[A-Za-z][A-Za-z0-9 ,.?!'-]{4,59}")
_JAVA_NAME = re.compile(r"\b(?:java|javax|jakarta|org|com|net|io)(?:\.[a-z]\w*){1,5}\.[A-Z]\w+\b")


# Deduplication treats all numbers as one value and balancing prefers longer ones, so train held no short number at all.
_SHORT = re.compile(r"(?!.*(?:\.\.|--))[\w:., +\-/!?~]{2,8}", re.A)
_SHORT_PROBE = re.compile(r"/.*(?:etc|bin|env|git|cmd|proc|sh|id|ls)\b|\bor\b|\band\b", re.I)
_PER_SHAPE = 40


def php_serialize(value: Any) -> str:
    """What PHP's `serialize` writes for scalars and arrays. Objects are left out: they are what attacks use."""
    if value is None:
        return "N;"
    if isinstance(value, bool):
        return f"b:{int(value)};"
    if isinstance(value, int):
        return f"i:{value};"
    if isinstance(value, float):
        return f"d:{value!r};"
    if isinstance(value, str):
        return f's:{len(value.encode("utf-8", "replace"))}:"{value}";'
    items = list(value.items()) if isinstance(value, dict) else list(enumerate(value))
    inner = "".join(php_serialize(int(k) if isinstance(k, str) and re.fullmatch(r"0|[1-9]\d{0,17}", k) else k) + php_serialize(v) for k, v in items)
    return f"a:{len(items)}:{{{inner}}}"


def js_escape(text: str) -> str:
    """JavaScript's `escape`, which older sites still use for cookies."""
    out = []
    for unit in re.findall(rb"..", text.encode("utf-16-be", "surrogatepass"), re.S):
        code = int.from_bytes(unit, "big")
        ch = chr(code)
        out.append(ch if code < 128 and (ch.isalnum() or ch in "@*_+-./") else f"%{code:02X}" if code < 256 else f"%u{code:04X}")
    return "".join(out)


def phrases(text: str, rng: random.Random) -> Iterator[str]:
    """Up to two short pieces of a text, as someone would type them into a form."""
    parts = [p.strip() for p in _PHRASE_END.split(text[:2000]) if _FOREIGN.search(p)]
    for part in rng.sample(parts, min(2, len(parts))):
        words = part.split()
        if len(words) > 2:
            n = rng.randint(1, min(7, len(words)))
            at = rng.randint(0, len(words) - n)
            yield " ".join(words[at : at + n])
        else:
            n = rng.randint(2, 16)
            at = rng.randint(0, max(0, len(part) - n))
            yield part[at : at + n]


def _legacy_text(text: str, rng: random.Random) -> Iterator[Twin]:
    for phrase in phrases(text, rng):
        for pattern, encodings in _SCRIPTS:
            if not pattern.search(phrase):
                continue
            for encoding in encodings:
                try:
                    raw = phrase.encode(encoding)
                except UnicodeEncodeError:
                    continue
                quote: Callable[[bytes], str] = rng.choice((urllib.parse.quote_plus, urllib.parse.quote))
                surface = rng.choice(("query", "query", "body_arg", "body_arg", "uri_path"))
                yield f"text_{encoding}", surface, ("/" + urllib.parse.quote(raw) if surface == "uri_path" else quote(raw))
            if ord(max(phrase)) > 255:
                yield "text_js_escape", rng.choice(("query", "cookie", "body_arg")), js_escape(phrase)
            break


def _parts(node: Any, depth: int = 0) -> Iterator[Any]:
    if isinstance(node, (dict, list)) and depth < 4:
        if node:
            yield node
        for child in node.values() if isinstance(node, dict) else node[:8]:
            yield from _parts(child, depth + 1)


def _strings(node: Any, depth: int = 0) -> Iterator[str]:
    if isinstance(node, str):
        yield node
    elif isinstance(node, (dict, list)) and depth < 8:
        for child in node.values() if isinstance(node, dict) else node:
            yield from _strings(child, depth + 1)


def _php_values(body: Any, rng: random.Random) -> Iterator[Twin]:
    parts = list(itertools.islice(_parts(body), 200))
    for part in rng.sample(parts, min(4, len(parts))):
        text = php_serialize(part)
        if len(text) > 1200:
            continue
        surface = rng.choice(("body_arg", "body_arg", "cookie", "query"))
        yield "php_serialized", surface, (text if surface == "body_arg" and rng.random() < 0.6 else urllib.parse.quote_plus(text))
        return


def _scalars(node: Any, depth: int = 0) -> Iterator[str]:
    if isinstance(node, (str, int, float)) or node is None:
        yield node if isinstance(node, str) else json.dumps(node)
    elif isinstance(node, (dict, list)) and depth < 8:
        for child in node.values() if isinstance(node, dict) else node:
            yield from _scalars(child, depth + 1)


def short_values(rec: Dict[str, Any], body: Any) -> Iterator[Tuple[str, str]]:
    """Surface and text of every value of 2 to 8 ordinary characters."""
    pairs = [("query", p.partition("=")[2]) for p in str(rec["uri"]).partition("?")[2].split("&")[:64]]
    if body is not None:
        pairs += [("body_arg", v) for v in itertools.islice(_scalars(body), 200)]
    elif "=" in (text := str(rec.get("body") or "")[:4000]) and text[:1] != "<":
        pairs += [("body_arg", p.partition("=")[2]) for p in text.split("&")[:64]]
    for name, value in rec.get("headers") or []:
        if str(name).lower() == "cookie":
            pairs += [("cookie", c.partition("=")[2].strip()) for c in str(value).split(";")[:64]]
    for surface, value in pairs:
        if _SHORT.fullmatch(value) and not _SHORT_PROBE.search(value) and value.strip():
            yield surface, value


def _most_common_by_shape(counts: Dict[Tuple[str, str], int], cap: int, skip: AbstractSet[str]) -> List[Dict[str, str]]:
    """The most frequent short values, at most `_PER_SHAPE` for each shape such as `00:00` or `aa-0`."""
    per_shape: collections.Counter[str] = collections.Counter()
    out: List[Dict[str, str]] = []
    taken: Set[str] = set()
    for (surface, value), _n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])):
        shape = re.sub(r"[A-Za-z_]", "a", re.sub(r"\d", "0", value))
        if value in taken or value in skip or per_shape[shape] >= _PER_SHAPE:
            continue
        taken.add(value)
        per_shape[shape] += 1
        out.append({"kind": "short_value", "surface": surface, "value": value, "origin": "traffic"})
        if len(out) == cap:
            break
    return out


def _parsed_body(rec: Dict[str, Any]) -> Any:
    text = str(rec.get("body") or "")
    if text[:1] in ("{", "["):
        try:
            return json.loads(text)
        except (ValueError, RecursionError):
            return None
    return None


def twins_of(rec: Dict[str, Any], body: Any, rng: random.Random) -> Iterator[Twin]:
    body_text = str(rec.get("body") or "")
    texts = list(_strings(body)) if body is not None else [urllib.parse.unquote_plus(p.partition("=")[2] or p) for p in body_text.split("&")[:40]]
    texts += [urllib.parse.unquote_plus(p.partition("=")[2]) for p in str(rec["uri"]).partition("?")[2].split("&")[:40]]
    if body_text[:1] == "<":
        texts.append(body_text)
    if isinstance(body, (dict, list)):
        yield from _php_values(body, rng)
    for text in texts:
        if _FOREIGN.search(text, 0, 2000) and "\ufffd" not in text[:2000]:
            yield from _legacy_text(text, rng)
        if _DOCTYPE.search(text[:400]) and not re.search(r"<!ENTITY", text, re.I):
            yield "doctype", rng.choice(("raw_body", "body_arg")), text[: rng.choice((600, 1500, 4000))]
        elif _LAYOUT.search(text) and "<" in text and len(text) <= 4000 and not _ACTIVE.search(text):
            yield "layout_attributes", "body_arg", text
        if _KEYWORD.search(text) and _PLAIN_PHRASE.fullmatch(text) and len(text.split()) >= 2:
            yield "keyword_phrase", rng.choice(("query", "body_arg")), text
        for name in _JAVA_NAME.findall(text[:4000])[:3]:
            yield "java_name", "body_arg", name


_PHP_STRING = re.compile(r's:\d+:"([^"]*)";')


def hide_attack(twin: Dict[str, str], attack: str, rng: random.Random) -> Optional[str]:
    """`attack` inside the ordinary content of `twin`. Without such rows the format would count as proof of innocence."""
    kind, value = twin["kind"], twin["value"]
    if kind == "php_serialized":
        encoded = "%" in value and '"' not in value
        text = urllib.parse.unquote_plus(value) if encoded else value
        strings = list(_PHP_STRING.finditer(text))
        if not strings:
            return None
        at = rng.choice(strings)
        text = text[: at.start()] + php_serialize(attack) + text[at.end() :]
        return urllib.parse.quote_plus(text, errors="replace") if encoded else text
    if kind in ("doctype", "layout_attributes"):
        ends = [m.end() for m in re.finditer(r">", value)][1:]
        if not ends:
            return None
        cut = rng.choice(ends)
        return value[:cut] + attack + value[cut:]
    if kind.startswith("text_"):
        return value + urllib.parse.quote_plus(" " + attack, errors="replace")
    return None


def format_twins(split_dir: Path, limits: Dict[str, int], seed: int, *, share_per_source: float = 0.5, skip: AbstractSet[str] = frozenset()) -> List[Dict[str, str]]:
    """At most `limits[kind]` values per kind, chosen by hash and spread over the sources."""
    seen_records: collections.Counter[str] = collections.Counter()
    short: collections.Counter[Tuple[str, str]] = collections.Counter()
    found: Dict[str, Dict[str, Dict[str, str]]] = collections.defaultdict(dict)
    default = limits.get("*", 0)
    for path in sorted(split_dir.glob("benign*.jsonl.zst")):
        for rec in iter_jsonl_zst(path):
            seen_records[rec["source"]] += 1
            if rec.get("is_large_binary") or (seen_records[rec["source"]] > _READ_ALL and seen_records[rec["source"]] % 8):
                continue
            rng = random.Random(f"{seed}:{rec['id']}")
            hostile: Optional[bool] = None
            body = _parsed_body(rec)
            if limits.get("short_value"):
                found_short = set(short_values(rec, body))
                if found_short and not is_unmistakable_injection(rec):
                    short.update(found_short)
            for kind, surface, value in twins_of(rec, body, rng):
                if not 2 <= len(value) <= 6000 or not limits.get(kind, default):
                    continue
                if hostile is None:
                    hostile = is_unmistakable_injection(rec)
                if not hostile:
                    found[kind].setdefault(value, {"kind": kind, "surface": surface, "value": value, "origin": rec["source"]})
    out: List[Dict[str, str]] = []
    for kind in sorted(found):
        cap = limits.get(kind, default)
        per_origin: collections.Counter[str] = collections.Counter()
        many = len({t["origin"] for t in found[kind].values()}) > 1
        chosen: List[Dict[str, str]] = []
        for twin in _by_hash(found[kind].values(), seed):
            if len(chosen) == cap:
                break
            if many and per_origin[twin["origin"]] >= cap * share_per_source:
                continue
            per_origin[twin["origin"]] += 1
            chosen.append(twin)
        out += chosen
    return out + _most_common_by_shape(short, limits.get("short_value", 0), skip)


def _by_hash(twins: Iterable[Dict[str, str]], seed: int) -> List[Dict[str, str]]:
    return sorted(twins, key=lambda t: hashlib.sha256(f"{seed}:{t['value']}".encode("utf-8", "replace")).digest())

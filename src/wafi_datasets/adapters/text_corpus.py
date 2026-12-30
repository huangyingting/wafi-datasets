"""Benign text corpora (chat prompts, docs, advisories, SQL, code) wrapped into ordinary HTTP requests.

Options:
  reader        parquet | jsonl | markdown | advisory
  columns       parquet/jsonl: text columns to emit
  where         parquet/jsonl: {column: [allowed values]}
  group_column  parquet/jsonl: column that keeps related rows in one split
  glob          file pattern below the source path
  style         text | graphql
  max_records   deterministic sample size (0 keeps everything)
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Tuple

import pyarrow.parquet as pq

from wafi_datasets.adapters import register_adapter
from wafi_datasets.adapters.base import IngestContext, SourceAdapter
from wafi_datasets.core.http_wire import normalize_http_bytes
from wafi_datasets.core.http_wrap import wrap_text
from wafi_datasets.core.taxonomy import value_has_strong_attack_construct

Text = Tuple[str, str]  # (group, text)

MAX_CHARS = 6000
_FRONT_MATTER = re.compile(r"\A---\n.*?\n---\n", re.S)
_FENCE = re.compile(r"^(```|~~~).*?^\1[^\n]*$", re.S | re.M)
_WORD = re.compile(r"[^\W\d_]{2,}")


def _reads_like_prose(text: str) -> bool:
    """At least 12 words that make up most of the text: a quoted payload inside a sentence, not a bare payload."""
    words = _WORD.findall(text)
    return len(words) >= 12 and sum(map(len, words)) >= 0.6 * len(re.sub(r"\s", "", text))


def _rows(path: Path, opts: Dict[str, Any]) -> Iterator[Text]:
    columns = list(opts["columns"])
    where = {k: {str(x) for x in v} for k, v in (opts.get("where") or {}).items()}
    group_col = opts.get("group_column")
    files = sorted(path.glob(str(opts["glob"]))) if path.is_dir() else [path]

    def _records() -> Iterator[Dict[str, Any]]:
        for f in files:
            if f.suffix == ".parquet":
                for batch in pq.ParquetFile(f).iter_batches(batch_size=4096):
                    yield from batch.to_pylist()
            else:
                with f.open("r", encoding="utf-8", newline="\n") as fh:
                    for line in fh:
                        if line.strip():
                            yield json.loads(line)

    for i, rec in enumerate(_records()):
        if any(str(rec.get(k)) not in allowed for k, allowed in where.items()):
            continue
        for col in columns:
            text = rec.get(col)
            if isinstance(text, str):
                yield str(rec.get(group_col) if group_col else i), text


def _blocks(text: str) -> Iterator[str]:
    """Paragraph groups of roughly 200 to 2,500 characters."""
    buf = ""
    for para in re.split(r"\n\s*\n", text):
        buf = f"{buf}\n\n{para}" if buf else para
        if len(buf) >= 200:
            yield buf[:2500]
            buf = ""
    if len(buf) >= 40:
        yield buf[:2500]


def _markdown(path: Path, opts: Dict[str, Any]) -> Iterator[Text]:
    for f in sorted(path.glob(str(opts.get("glob", "**/*.md")))):
        body = _FRONT_MATTER.sub("", f.read_text("utf-8", errors="replace"))
        group = str(f.relative_to(path))
        for block in _blocks(body):
            yield group, block


def _advisory(path: Path, opts: Dict[str, Any]) -> Iterator[Text]:
    """Advisory summaries and prose. Fenced proof-of-concept blocks are removed: alone they are payloads."""
    for f in sorted(path.glob(str(opts.get("glob", "**/*.json")))):
        doc = json.loads(f.read_text("utf-8"))
        if doc.get("summary"):
            yield doc["id"], doc["summary"]
        for block in _blocks(_FENCE.sub("", doc.get("details") or "")):
            yield doc["id"], block


_READERS: Dict[str, Callable[[Path, Dict[str, Any]], Iterator[Text]]] = {
    "parquet": _rows,
    "jsonl": _rows,
    "markdown": _markdown,
    "advisory": _advisory,
}


@register_adapter("text_corpus")
class TextCorpusAdapter(SourceAdapter):
    def ingest(self, src_path: Path, ctx: IngestContext) -> None:
        opts = ctx.spec.options
        name = ctx.spec.name
        seen: set[bytes] = set()
        kept: List[Tuple[bytes, str, str]] = []
        for group, raw in _READERS[str(opts["reader"])](src_path, opts):
            ctx.bump_raw()
            text = raw.replace("\x00", "").strip()[:MAX_CHARS]
            if opts.get("style") == "graphql":
                text = re.sub(r"\A```\w*\n|\n?```\Z", "", text)
            key = hashlib.sha256(text.encode("utf-8", "replace")).digest()
            if len(text) < 3 or key in seen:
                continue
            seen.add(key)
            if value_has_strong_attack_construct(text) and not _reads_like_prose(text):
                ctx.quarantine(f"{name}:{key.hex()[:16]}", "benign", "bare_attack_construct_in_benign_text", text[:300])
                continue
            kept.append((key, group, text))

        limit = int(opts.get("max_records", 0))
        kept.sort()
        for key, group, text in kept[:limit] if limit else kept:
            rec_id = f"{name}:{key.hex()[:16]}"
            parsed, err = normalize_http_bytes(wrap_text(text, rec_id, style=str(opts.get("style", "text"))))
            if err or parsed is None:
                ctx.quarantine(rec_id, "benign", err or "malformed_http", text[:300])
                continue
            ctx.emit(
                rec_id=rec_id,
                label="benign",
                bucket="benign",
                attack_class="benign",
                orig_class=name,
                group_id=f"{name}:{group}",
                parsed=parsed,
            )

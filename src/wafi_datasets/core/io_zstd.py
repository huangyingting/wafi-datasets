"""High-throughput streaming Zstd JSONL reader/writer and checksum utilities."""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path
from typing import Dict, Iterator, List, Optional


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class ZstdJsonlWriter:
    """Streams compact UTF-8 JSONL directly into `/usr/bin/zstd`."""

    def __init__(self, path: Path, level: int = 3, threads: int = 2) -> None:
        self.path = path
        self.level = level
        self.threads = threads
        self.proc: Optional[subprocess.Popen[bytes]] = None
        self._buf: List[bytes] = []
        self._buf_bytes = 0
        self.count = 0

    def _ensure_open(self) -> None:
        if self.proc is not None:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.proc = subprocess.Popen(
            ["zstd", "-q", f"-{self.level}", "-f", f"-T{self.threads}", "-o", str(self.path)],
            stdin=subprocess.PIPE,
            bufsize=1 << 20,
        )

    def write(self, obj: Dict[str, object]) -> None:
        line = (json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        self.write_raw_line(line)

    def write_raw_line(self, line: bytes) -> None:
        self._ensure_open()
        self._buf.append(line)
        self._buf_bytes += len(line)
        self.count += 1
        if self._buf_bytes >= (1 << 19):
            self.flush()

    def flush(self) -> None:
        if self._buf and self.proc is not None and self.proc.stdin is not None:
            self.proc.stdin.write(b"".join(self._buf))
            self._buf.clear()
            self._buf_bytes = 0

    def close(self, write_empty: bool = True) -> None:
        if self.proc is None:
            if write_empty:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                subprocess.run(["zstd", "-q", "-f", "-o", str(self.path)], input=b"", check=True)
            return
        self.flush()
        assert self.proc.stdin is not None
        self.proc.stdin.close()
        rc = self.proc.wait()
        self.proc = None
        if rc != 0:
            raise RuntimeError(f"zstd exited with {rc} for {self.path}")

    def __enter__(self) -> "ZstdJsonlWriter":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close(write_empty=(exc_type is None))


def iter_jsonl_zst(path: Path, skip_exact_dup: bool = False) -> Iterator[dict]:
    """Stream-parse a `.jsonl.zst` (or plain `.jsonl`) file line by line."""
    if path.suffix == ".zst":
        proc = subprocess.Popen(
            ["zstd", "-dc", str(path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            bufsize=1 << 20,
        )
        assert proc.stdout is not None
        completed = False
        try:
            for line in proc.stdout:
                if skip_exact_dup and b'"is_exact_dup":true' in line:
                    continue
                if not line.strip():
                    continue
                rec = json.loads(line)
                if skip_exact_dup and rec.get("is_exact_dup"):
                    continue
                yield rec
            completed = True
        finally:
            proc.stdout.close()
            if not completed and proc.poll() is None:
                proc.terminate()
            rc = proc.wait()
            if completed and rc != 0:
                raise RuntimeError(f"zstd -dc failed on {path} (rc={rc})")
    else:
        with path.open("rb") as f:
            for line in f:
                if skip_exact_dup and b'"is_exact_dup":true' in line:
                    continue
                if not line.strip():
                    continue
                rec = json.loads(line)
                if skip_exact_dup and rec.get("is_exact_dup"):
                    continue
                yield rec


def concat_zstd_frames(src_paths: List[Path], dest: Path) -> Dict[str, object]:
    """Concatenate RFC-8878 Zstd frames deterministically and verify integrity."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    h = hashlib.sha256()
    wrote = False
    with dest.open("wb") as out_f:
        for p in src_paths:
            if not p.exists() or p.stat().st_size == 0:
                continue
            wrote = True
            with p.open("rb") as in_f:
                while True:
                    chunk = in_f.read(4 << 20)
                    if not chunk:
                        break
                    out_f.write(chunk)
                    h.update(chunk)
    if not wrote:
        subprocess.run(["zstd", "-q", "-f", "-o", str(dest)], input=b"", check=True)
        h = hashlib.sha256(dest.read_bytes())
    subprocess.run(["zstd", "-t", "-q", str(dest)], check=True)
    return {
        "size_bytes": dest.stat().st_size,
        "sha256": h.hexdigest(),
    }

"""The values the gateway would give a model, from the gateway's own parsers.

`wafi_inspect::fields::classifier_fields` is the only definition of what a model reads. This module runs the small program
that applies it (`crates/wafi-inspect/examples/classifier_fields.rs` in huangyingting/wafi), so training, evaluation and
the gateway cannot drift apart. `extract_http_values` in `ml_export.py` imitates it in Python for tests and quick looks.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from types import TracebackType
from typing import Any, Dict, List, Optional, Tuple, Type

Fields = List[Tuple[str, str, str]]


class GatewayFields:
    """Calls the program once per request and keeps it running in between."""

    def __init__(self, binary: Path) -> None:
        if not binary.is_file():
            raise FileNotFoundError(f"{binary}: build it with `cargo build --release -p wafi-inspect --example classifier_fields` in wafi")
        self._proc = subprocess.Popen([str(binary)], stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    def __call__(self, rec: Dict[str, Any]) -> Fields:
        assert self._proc.stdin is not None and self._proc.stdout is not None
        request = {
            "method": str(rec.get("method") or "GET"),
            "uri": str(rec.get("uri") or "/"),
            "http_version": str(rec.get("http_version") or "HTTP/1.1"),
            "headers": [[str(k), str(v)] for k, v in rec.get("headers") or ()],
            "body": rec.get("body") or "",
            "body_b64": rec.get("body_b64"),
        }
        self._proc.stdin.write(json.dumps(request).encode("ascii") + b"\n")
        self._proc.stdin.flush()
        answer = self._proc.stdout.readline()
        if not answer:
            raise RuntimeError(f"classifier_fields stopped (exit {self._proc.wait(timeout=10)}) at request {rec.get('id')}")
        fields = json.loads(answer)
        if fields is None:
            raise ValueError(f"classifier_fields could not read request {rec.get('id')}")
        return [(slot, (name.lower() if slot == "header" else name)[:64], value) for slot, name, value in fields]

    def close(self) -> None:
        assert self._proc.stdin is not None
        self._proc.stdin.close()
        self._proc.wait(timeout=30)

    def __enter__(self) -> "GatewayFields":
        return self

    def __exit__(self, kind: Optional[Type[BaseException]], error: Optional[BaseException], trace: Optional[TracebackType]) -> None:
        self.close()

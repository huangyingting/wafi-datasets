"""Scaffold generator for onboarding a new custom dataset (`wafi-ds new-source`)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Tuple

from wafi_datasets.core.models import RegistryConfig


SOURCE_ID_RE = re.compile(r"^[a-z][a-z0-9_]{1,40}$")

ADAPTER_TEMPLATE = '''"""Adapter for {name} dataset."""

from __future__ import annotations

from pathlib import Path

from wafi_datasets.adapters import register_adapter
from wafi_datasets.adapters.base import IngestContext, SourceAdapter
from wafi_datasets.core.http_wire import normalize_http_bytes


@register_adapter("{name}")
class {class_name}Adapter(SourceAdapter):
    def ingest(self, src_path: Path, ctx: IngestContext) -> None:
        # TODO: Iterate deterministically (use sorted(...)) over raw records in `src_path`.
        for idx, raw_bytes in enumerate(self._iter_raw(src_path)):
            ctx.bump_raw()
            rec_id = f"{{ctx.spec.name}}:{{idx}}"
            parsed, err = normalize_http_bytes(raw_bytes)
            if err or parsed is None:
                ctx.quarantine(rec_id, "unknown", err or "malformed_http", raw_bytes[:300].decode("latin-1", "replace"))
                continue
            ctx.emit(
                rec_id=rec_id,
                label="attack",
                bucket="injection_attack",
                attack_class="injection",
                orig_class="raw",
                group_id=f"{name}:{{parsed['method']}}:{{parsed['uri'].split('?', 1)[0][:80]}}",
                parsed=parsed,
            )

    def _iter_raw(self, src_path: Path):
        raise NotImplementedError(f"Implement raw reader for {{src_path}}")
'''


def _to_pascal(snake: str) -> str:
    return "".join(part.capitalize() for part in snake.split("_") if part)


def scaffold_new_source(
    cfg: RegistryConfig,
    *,
    name: str,
    track: str = "lakehouse",
    license_name: str = "MIT",
) -> Tuple[Path, str]:
    if not SOURCE_ID_RE.match(name):
        raise ValueError(
            f"Invalid source name {name!r}: must match CONVENTIONS.md regex {SOURCE_ID_RE.pattern}"
        )
    if track not in ("lakehouse", "external_benchmark"):
        raise ValueError(f"Invalid track {track!r}")

    adapter_path = cfg.repo_root / "src" / "wafi_datasets" / "adapters" / f"{name}.py"
    if track == "lakehouse":
        if adapter_path.exists():
            raise FileExistsError(f"Adapter already exists: {adapter_path}")
        adapter_path.write_text(
            ADAPTER_TEMPLATE.format(name=name, class_name=_to_pascal(name)),
            encoding="utf-8",
        )
        yaml_snippet = (
            f"  {name}:\n"
            f"    enabled: true\n"
            f"    track: lakehouse\n"
            f"    adapter: {name}\n"
            f"    path: {name}/data\n"
            f"    license: {license_name}\n"
            f"    description: TODO describe {name}\n"
            f"    split:\n"
            f"      strategy: stratified_payload_skeleton\n"
        )
    else:
        yaml_snippet = (
            f"  {name}:\n"
            f"    enabled: true\n"
            f"    track: external_benchmark\n"
            f"    adapter: external_verbatim\n"
            f"    path: {name}\n"
            f"    license: {license_name}\n"
            f"    description: TODO external benchmark {name}\n"
            f"    benchmark:\n"
            f"      runner: custom\n"
            f"    fingerprint_format: none\n"
        )
    return adapter_path, yaml_snippet

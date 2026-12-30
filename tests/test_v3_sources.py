"""Fresh-source split, source-balanced benign sampling, near-duplicate marking and the v3 adapters."""

from __future__ import annotations

import collections
from pathlib import Path

import yaml

from wafi_datasets.adapters.honeypot import classify
from wafi_datasets.adapters.openapi_examples import _requests
from wafi_datasets.adapters.poc_http import _afrog
from wafi_datasets.adapters.text_corpus import _advisory, _reads_like_prose
from wafi_datasets.core.http_wire import normalize_http_bytes
from wafi_datasets.core.http_wrap import wrap_text
from wafi_datasets.core.io_zstd import ZstdJsonlWriter
from wafi_datasets.core.registry import load_registry
from wafi_datasets.generators.wafi_rare_families import WafiRareFamiliesGenerator
from wafi_datasets.pipeline.ml_export import (
    _carries_known_payload,
    _sample_benign_by_source,
    annotate_train_similarity,
    extract_http_values,
)
from wafi_datasets.pipeline.split import SPLIT_PRIORITY, _resolve_record_split


def test_wrapped_text_reaches_the_model_unchanged() -> None:
    text = "Why does O'Connor see 100% CPU?\n用户 & <b>bold</b>"
    for i in range(40):
        rec, err = normalize_http_bytes(wrap_text(text, f"k{i}"))
        assert err is None
        import urllib.parse

        values = [urllib.parse.unquote_plus(v) for _s, _k, v in extract_http_values(rec, {"user-agent"})]
        assert any(text == v or text in v for v in values), rec["uri"]


def test_benign_sampling_limits_every_source_and_group(tmp_path: Path) -> None:
    path = tmp_path / "benign.jsonl.zst"
    with ZstdJsonlWriter(path) as w:
        for i in range(3000):
            w.write({"id": f"big:{i}", "source": "big", "split_group": f"g{i % 2 if i < 2500 else i}"})
        for i in range(50):
            w.write({"id": f"small:{i}", "source": "small", "split_group": f"s{i}"})
    out = _sample_benign_by_source([path], {"big": 0.3, "*": 0.3}, 1000, "salt", max_group_share=0.1)
    by_source = collections.Counter(r["source"] for r in out)
    assert by_source["small"] == 50 and by_source["big"] <= 300
    assert max(collections.Counter(r["split_group"] for r in out).values()) <= 30
    assert out == _sample_benign_by_source([path], {"big": 0.3, "*": 0.3}, 1000, "salt", max_group_share=0.1)


def test_train_similarity_separates_copies_from_new_attacks() -> None:
    def row(value: str, label: int = 1) -> dict:
        return {"value": value, "label": label}

    rows = {
        "train": [row("id=1 union all select null,null,version()"), row("hello there", 0)],
        "val": [row("id=77 UNION ALL select null,null,version()"), row("completely different content"), row("x", 0)],
    }
    stats = annotate_train_similarity(rows)
    assert rows["val"][0]["train_similarity"] > 0.9 and rows["val"][1]["train_similarity"] < 0.2
    assert rows["val"][2]["train_similarity"] is None
    assert stats["val"]["novel_below_0.5"] == 1


def test_only_the_field_that_holds_the_payload_is_an_attack() -> None:
    payload = "x' or name()='username' or 'x'='y"
    assert _carries_known_payload("x%27+or+name%28%29%3D%27username%27+or+%27x%27%3D%27y", payload)
    assert not _carries_known_payload("username", payload)


def test_fresh_sources_never_displace_or_enter_other_splits() -> None:
    cfg = load_registry()
    fresh = [s for s in cfg.enabled_sources(track="lakehouse") if s.split.strategy == "fresh"]
    assert {"flypaper_honeypot", "afrog_pocs", "vulhub_pocs", "oasst2_prompts", "kubernetes_docs"} <= {s.name for s in fresh}
    assert _resolve_record_split(fresh[0], {"group_id": "g"}, None, cfg.split_salt)[1] == "eval_fresh"
    assert SPLIT_PRIORITY["eval_fresh"] == min(SPLIT_PRIORITY.values())


def test_honeypot_rules_ignore_file_probes_and_browser_strings() -> None:
    agent = "Mozilla/5.0 (Linux; id; cat 5) AppleWebKit/537.36"
    assert classify("/.env", agent) is None
    assert classify("/xmlrpc.php", agent) is None
    assert classify("/static/%2e%2e/%2e%2e/etc/passwd", agent) == "lfi"
    assert classify("/fetch?url=http%3A%2F%2F169.254.169.254%2Flatest%2F", agent) == "ssrf"


def test_afrog_variables_are_filled_but_template_payloads_survive(tmp_path: Path) -> None:
    doc = {
        "id": "CVE-2024-12345", "info": {"tags": "ssti,cve"}, "set": {"r1": "randomInt(900, 100)"},
        "rules": {"r0": {"request": {"method": "GET", "path": "/p?a={{r1}}&b={{7*7}}"}}},
    }
    (tmp_path / "a.yaml").write_text(yaml.safe_dump(doc))
    ((_case, family, cve, raw),) = list(_afrog(tmp_path))
    assert family == "ssti" and cve == "CVE-2024-12345"
    assert b"{{7*7}}" in raw and b"{{r1}}" not in raw


def test_openapi_requests_use_only_published_examples(tmp_path: Path) -> None:
    spec = {
        "paths": {
            "/pets/{id}": {"get": {"parameters": [
                {"name": "id", "in": "path", "example": "rex-1"}, {"name": "q", "in": "query", "example": "a b"},
                {"name": "undocumented", "in": "query", "schema": {"type": "string"}}]}},
            "/plain": {"get": {"parameters": [{"name": "n", "in": "query", "schema": {"type": "integer"}}]}},
        }
    }
    f = tmp_path / "openapi.yaml"
    f.write_text(yaml.safe_dump(spec))
    out = _requests((str(f), "pets.example", 10))
    assert len(out) == 1 and out[0][1].startswith(b"GET /pets/rex-1?q=a+b HTTP/1.1")


def test_advisory_reader_drops_fenced_exploits_and_keeps_prose(tmp_path: Path) -> None:
    text = "An attacker can bypass the filter because the parser trusts the second header value completely.\n\n```\nPAYLOAD-ONLY\n```\n"
    (tmp_path / "GHSA-1.json").write_text('{"id": "GHSA-1", "summary": "Filter bypass", "details": ' + __import__("json").dumps(text) + "}")
    blocks = [t for _g, t in _advisory(tmp_path, {})]
    assert blocks[0] == "Filter bypass" and not any("PAYLOAD-ONLY" in b for b in blocks)
    assert _reads_like_prose(text) and not _reads_like_prose("{{config}} | ls")


def test_rare_family_templates_render_completely() -> None:
    records = WafiRareFamiliesGenerator().generate_records()
    families = collections.Counter(r["attack_class"] for r in records)
    assert len(families) == 9 and min(families.values()) >= 80
    assert len({r["group_id"] for r in records}) >= 150
    assert records == WafiRareFamiliesGenerator().generate_records()

"""Fresh-source split, source-balanced benign sampling, near-duplicate marking and the v3 adapters."""

from __future__ import annotations

import collections
import json
import random
import re
from pathlib import Path

import pytest

import yaml

from wafi_datasets.adapters.honeypot import classify
from wafi_datasets.adapters.openapi_examples import _requests
from wafi_datasets.adapters.mined_values import FAMILY_CLASS, request_for
from wafi_datasets.adapters.phpggc import read_classes, serialize
from wafi_datasets.adapters.poc_http import _afrog
from wafi_datasets.adapters.text_corpus import _advisory, _reads_like_prose
from wafi_datasets.core.http_wire import normalize_http_bytes
from wafi_datasets.core.http_wrap import wrap_text
from wafi_datasets.core.io_zstd import ZstdJsonlWriter
from wafi_datasets.core.registry import load_registry
from wafi_datasets.core.taxonomy import TaxonomyResolver, is_unmistakable_injection, value_has_strong_attack_construct
from wafi_datasets.generators.wafi_rare_families import WafiRareFamiliesGenerator
from wafi_datasets.pipeline.ml_export import (
    _carries_known_payload,
    _sample_benign_by_source,
    annotate_train_similarity,
    attack_shape,
    extract_http_values,
    is_mislabelled_attack_value,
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


def test_scanner_character_probe_is_not_an_attack_but_echo_injection_is() -> None:
    probe = "https%3A%2F%2Fa.example%2F%3Fk3nvkz73lr%2527%2522%60'%22%2Fk3nvkz73lr%2F%3E%3Ck3nvkz73lr%2F%5C%3Eiwfypou5cb"
    assert is_mislabelled_attack_value(probe, "body_arg")
    assert is_mislabelled_attack_value("{{watch_url}}", "query")
    assert not is_mislabelled_attack_value("{{7*7}}", "query")
    assert not is_mislabelled_attack_value("fb.1.17506689|echo q4svs0t21g po8bikyq7o||a #'", "cookie")


def test_attack_shape_ignores_random_markers_and_the_text_before_the_payload() -> None:
    first = attack_shape("fb.1.1750668951|echo q4svs0t21g po8bikyq7o||a #'")
    assert first == attack_shape("SID=abcdef%7Cecho%20icbm9xqh21%20c6qp7vfps0%7C%7Ca%20%23'")
    assert first != attack_shape("fb.1.1750668951|nslookup q4svs0t21g.example||a #'")


def test_noisy_family_labels_keep_the_attack_and_take_the_family_from_the_content() -> None:
    cfg = load_registry()
    taxonomy = TaxonomyResolver(cfg.taxonomy)
    assert "noisy" not in cfg.ml_profiles["semantic_cascade_v1"]["train_filters"]["exclude_trust"]
    assert taxonomy.langs_for_class(taxonomy.infer_class_from_text("1 union select 2")) == ["sql"]
    assert taxonomy.langs_for_class(taxonomy.infer_class_from_text("a|echo x y||b")) == ["shell"]
    assert taxonomy.langs_for_class("injection") == []


def test_php_objects_follow_the_serialization_format() -> None:
    source = "namespace A\\\\B { class C extends D { private $x; protected ?array $y; public $z = 1; /* public $no; */ } }"
    classes = read_classes(source.replace("\\\\", "\\"))
    assert classes == [("A\\B\\C", [("private", "x"), ("protected", "y"), ("public", "z")])]
    for seed in range(50):
        text = serialize(classes, random.Random(seed))
        for m in re.finditer(r's:(\d+):"', text):
            end = m.end() + int(m[1])
            assert text[end : end + 2] == '";', text
        assert text.count("{") == text.count("}") and 'O:5:"A\\B\\C":' in text


def test_request_level_labels_are_not_spread_over_ordinary_fields() -> None:
    filters = load_registry().ml_profiles["semantic_cascade_v1"]["train_filters"]
    assert not {"crs_regression", "nuclei_cves", "wamm", "modsec30d"} & set(filters["fallback_attribution_sources"])


@pytest.mark.parametrize(
    "value",
    [
        "/blog/2020') RLIKE (SELECT (CASE WHEN (1=1) THEN 20 ELSE 0x28 END))",
        "x\\'+alert(1),//",
        '<bdi draggable="true" ondrag="confirm(1)">test</bdi>',
        "FOR %%G IN (a,b,c) DO echo %%G",
        "/index.php&sleep$mc 15&/feed",
    ],
)
def test_attacks_that_earlier_patterns_missed_are_attributed(value: str) -> None:
    assert value_has_strong_attack_construct(value, surface="query")


@pytest.mark.parametrize("value", ["a=1&id=2&category=cat&sleepy=no", "/.aws/credentials", "Sales for Q3 in Europe (net)", "it's on sale = yes"])
def test_ordinary_values_are_not_attributed(value: str) -> None:
    assert not value_has_strong_attack_construct(value, surface="query")


def test_generated_attacks_never_reach_an_exam() -> None:
    cfg = load_registry()
    for name in ("phpggc_objects", "wafi_rare_families"):
        spec = next(s for s in cfg.enabled_sources(track="lakehouse") if s.name == name)
        assert {_resolve_record_split(spec, {"group_id": f"g{i}"}, None, "salt")[1] for i in range(50)} == {"train"}


def test_mined_values_are_registered_and_carry_no_private_data() -> None:
    cfg = load_registry()
    specs = {s.name: s for s in cfg.enabled_sources(track="lakehouse") if s.adapter == "mined_values"}
    folder = cfg.repo_root / "registry" / "mined"
    assert set(specs) == {f.stem for f in folder.glob("*.jsonl")}
    private = re.compile(r"AKIA[0-9A-Z]{12}|gh[pousr]_\w{20}|xox[abprs]-|PRIVATE KEY-|/home/(?!user|runner|ubuntu|app|node)\w+/")
    attributable = set(cfg.ml_profiles["semantic_cascade_v1"]["train_filters"]["fallback_attribution_sources"])
    for name in specs:
        rows = [json.loads(line) for line in (folder / f"{name}.jsonl").open(encoding="utf-8", newline="\n")]
        assert {r["family"] for r in rows} <= set(FAMILY_CLASS)
        assert not [r["value"][:60] for r in rows if private.search(r["value"])], name
        assert name in attributable or all(r["family"] == "benign" for r in rows), name


@pytest.mark.parametrize("where", ["query", "form", "json", "cookie"])
@pytest.mark.parametrize("value", ["1' or 1=1 -- &x=2", "%27%20or%201=1", "{\"$ne\": null}", "a+b=c; id"])
def test_a_mined_value_survives_the_trip_through_a_request(where: str, value: str) -> None:
    parsed, err = normalize_http_bytes(request_for(value, where, "k"), fix_uri_spaces=True)
    assert not err and parsed is not None
    assert any(_carries_known_payload(v, value) for _s, _k, v in extract_http_values(parsed, {"user-agent", "host"}))


@pytest.mark.parametrize("uri", ["/blog%20/%20sleep(15)%20/index.php", "/a?q=1%20union%20all%20select%20null", "/x/..%2f..%2f..%2fetc%2fpasswd"])
def test_injections_filed_as_benign_are_recognised(uri: str) -> None:
    assert is_unmistakable_injection({"uri": uri, "headers": [], "body": ""})


def test_ordinary_requests_that_look_odd_stay_benign() -> None:
    agent = "Mozilla/5.0 (Windows NT 6.3; WOW64; Trident/7.0; Touch; MALNJS; rv:11.0) like Gecko"
    form = '------boundary\r\nContent-Disposition: form-data; name="ts"\r\n\r\n1750584\r\n------boundary--'
    for rec in (
        {"uri": "/edit-profile/{{ data.url }}", "headers": [("User-Agent", agent)], "body": form},
        {"uri": "/q", "headers": [], "body": "SELECT best option FROM list and sleep well"},
    ):
        assert not is_unmistakable_injection(rec)

"""Unit tests for 13-language taxonomy resolution, Nuclei DSL, and adapter discovery."""

import random

from wafi_datasets.adapters import list_adapters
from wafi_datasets.core.nuclei_dsl import render_nuclei_text
from wafi_datasets.core.registry import load_registry
from wafi_datasets.core.taxonomy import TaxonomyResolver, is_hard_benign


def test_all_builtin_adapters_self_register():
    adapters = set(list_adapters())
    expected = {
        "wamm",
        "modsec_audit",
        "openappsec",
        "nuclei_cve",
        "waftester",
        "crs_regression",
        "hf_parquet",
        "payload_wordlist",
        "generic_jsonl",
    }
    assert expected.issubset(adapters)


def test_taxonomy_maps_all_13_languages_and_bitmasks():
    cfg = load_registry()
    tax = TaxonomyResolver(cfg.taxonomy)
    cases = [
        ("sqli", "sql"),
        ("log4shell", "lookup"),
        ("traversal", "path"),
        ("xss", "xss"),
        ("shellshock", "shell"),
        ("ssti", "template"),
        ("nosql-injection", "nosql"),
        ("ssrf", "ssrf"),
        ("xxe", "xml"),
        ("java-deserialization", "deser"),
        ("ldap-injection", "ldap"),
        ("xpath-injection", "xpath"),
    ]
    seen_bits = set()
    for raw_cls, exp_lang in cases:
        norm = tax.normalize_class(raw_cls)
        scope, langs, trust = tax.resolve_semantic(
            {"source": "test", "label": "attack", "bucket": "injection_attack", "attack_class": norm}
        )
        assert scope == "in_scope"
        assert langs == [exp_lang]
        assert trust == "strict"
        mask = tax.langs_to_mask(langs)
        assert mask > 0 and mask not in seen_bits
        seen_bits.add(mask)


def test_nuclei_dsl_renders_whitelisted_funcs_but_preserves_ssti():
    rng = random.Random(42)
    env = {"Hostname": "target.example.com", "randstr": "abcd1234"}
    rendered, changed = render_nuclei_text(
        "GET /tpl?a={{url_encode('a b')}}&b={{7*7}}&h={{Hostname}}", env, rng
    )
    assert changed is True
    assert "a=a%20b" in rendered
    assert "b={{7*7}}" in rendered  # Real SSTI expression MUST NOT be clobbered!
    assert "h=target.example.com" in rendered


def test_hard_benign_ignores_boilerplate_referer_but_catches_syntax_triggers():
    easy = {
        "uri": "/products/42",
        "body": "",
        "headers": [["Referer", "https://google.com/"], ["Host", "shop.example.com"]],
    }
    hard = {
        "uri": "/search?q=O'Brien+select+items",
        "body": "",
        "headers": [["Host", "shop.example.com"]],
    }
    assert is_hard_benign(easy) is False
    assert is_hard_benign(hard) is True

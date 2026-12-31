"""Fresh-source split, source-balanced benign sampling, near-duplicate marking and the v3 adapters."""

from __future__ import annotations

import collections
import json
import random
import sys
import re
import urllib.parse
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
from wafi_datasets.core.taxonomy import (
    TaxonomyResolver,
    any_header_carries_attack,
    build_inspect_blobs,
    is_strong_construct,
    is_unmistakable_injection,
    relabel_redirect_probe,
    value_has_strong_attack_construct,
)
from wafi_datasets.generators.wafi_rare_families import WafiRareFamiliesGenerator
from wafi_datasets.pipeline.format_twins import format_twins, hide_attack, php_serialize
from wafi_datasets.pipeline.gateway_fields import GatewayFields
from wafi_datasets.pipeline.ml_export import (
    KeptOut,
    _carries_known_payload,
    _sample_benign_by_source,
    annotate_train_similarity,
    attack_shape,
    clean_address,
    extract_http_values,
    is_mislabelled_attack_value,
    load_verified_exam,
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
    entity = "x'||xmltype('<!DOCTYPE root [ <!ENTITY %% %s SYSTEM \"http://oob.example/\">')"
    assert attack_shape(entity % "fhklu") == attack_shape(entity % "grorj")


def test_an_exam_question_is_recognised_in_any_encoding() -> None:
    exam = KeptOut(["%3Cb%3Ehi%3C/b%3E"])
    assert "<b>hi</b>" in exam and "%253Cb%253Ehi%3C%2Fb%3E" in exam
    assert "<b>hello</b>" not in exam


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


def _form(*fields: tuple[str, str, str]) -> str:
    lines = []
    for name, filename, content in fields:
        extra = f'; filename="{filename}"' if filename else ""
        lines += ["------WebKitFormBoundaryX1", f'Content-Disposition: form-data; name="{name}"{extra}', "", content]
    return "\r\n".join([*lines, "------WebKitFormBoundaryX1--", ""])


@pytest.mark.parametrize(
    ("fields", "attack"),
    [
        ([("user", "", "admin"), ("pass", "", "Password123!"), ("submit", "", "Login")], False),
        ([("file", "report.txt", "a1b2c3d4")], False),
        ([("user", "", "admin' or 1=1-- "), ("pass", "", "x")], True),
        ([("file", "test. php.jpg", "harmless")], True),
        ([("file", "/tmp/sess_d8ew88tq", "harmless")], True),
        ([("id' or '1'='1", "", "1")], True),
    ],
)
def test_a_form_is_judged_by_its_fields_and_not_by_its_dashes(fields: list, attack: bool) -> None:
    body = _form(*fields)
    assert value_has_strong_attack_construct(body, surface="raw_body") is attack
    assert is_mislabelled_attack_value(body, "raw_body") is not attack


@pytest.mark.parametrize(
    ("value", "attack"),
    [
        ("Mozilla/5.0 (Windows Phone 8.1; ARM; Trident/7.0; Touch; rv:11.0; NOKIA; Lumia 920) like Gecko", False),
        ("Mozilla/5.0 (X11; Linux x86_64; rv:70.0) Gecko/20100101 Firefox/70.0 UNION ALL select NULL --", True),
        ("Notification - {{watch_url}}", False),
        ("/edit-profile/post.php/?action=edit&post={{ data.id }}", False),
        ("/edit-profile/{{ data.icon }} UNION ALL select NULL --", True),
        ("{{config}}", True),
        ("JWT ${'x'.repeat(8000)}", False),
        ('filename="shell.php"', False),
        ('filename="../../../shell.php"', True),
        ("0bNDCCR9O3XLuKenZS_Vw1XW" * 9 + "--+Tail", False),
        ("0bNDCCR9O3XLuKenZS_Vw1XW" * 9 + "' or 4046=4046--+", True),
        ('select * from x where a = \'{"_R":"/?q=rsohbpo92c\\\'"`\\\\\\\'"/rsohbpo92c/><rsohbpo92c/\\\\>"}\'', False),
    ],
)
def test_what_looks_like_an_attack_only_by_its_format_is_not_one(value: str, attack: bool) -> None:
    assert is_mislabelled_attack_value(value, "query") is not attack


@pytest.mark.parametrize(
    "value",
    ["/pixel' (function(){var a=new Date();do{var b=new Date();}while(b-a<20000);}()) '", "/openam/oauth2/..;/ccversion/Version", "/public/.aws/credentials"],
)
def test_attacks_that_once_had_no_pattern_are_attributed(value: str) -> None:
    assert value_has_strong_attack_construct(value, surface="uri_path")


@pytest.mark.parametrize(
    ("value", "attack"),
    [("1--", True), ("admin'-- -", True), ("https://rr3---sn-uxax.example/x", False), ("0-1-423787-6b41575f2b09cb59----1751363099209", False), ("<!-- wp:image -->", False)],
)
def test_dashes_are_an_sql_comment_only_where_one_can_stand(value: str, attack: bool) -> None:
    assert value_has_strong_attack_construct(value) is attack


def test_a_request_is_graded_after_two_decodings_and_with_every_header() -> None:
    twice = {"uri": "/blog%2527%2520and%25200%2520in%2520(select%2520sleep(15)%2520)%2520--%2520/index.php", "headers": [], "body": ""}
    assert is_strong_construct("wamm", *build_inspect_blobs(twice))
    assert any_header_carries_attack({"headers": [("X-Same-Domain", "1||pg_sleep(20)--")]})
    ordinary = [("Accept", "text/html,image/svg+xml,image/*,*/*;q=0.8"), ("Accept", "image/png,image/*;q=0.8,*/*;q=0.5"), ('{"events"', """[{"attribution":"//*[@id='nav-orders']/SPAN[2]"}]""")]
    assert not any_header_carries_attack({"headers": ordinary})


@pytest.mark.parametrize(
    "uri",
    [
        "/blog%20/%20sleep(15)%20/index.php", "/a?q=1%20union%20all%20select%20null", "/x/..%2f..%2f..%2fetc%2fpasswd",
        "/blog%26sleep%2015%26/wp-login.php", "/'%22%3Cscript%3Ealert(1);%3C/script%3E/wp-login.php", "/blog/$%7B508169+800948%7D/x",
        "/blog/5;URL='http://8501779237819759495.owasp.org'/index.php",
    ],
)
def test_injections_filed_as_benign_are_recognised(uri: str) -> None:
    assert is_unmistakable_injection({"uri": uri, "headers": [], "body": ""})


@pytest.mark.parametrize(
    "rec",
    [
        {"uri": "/blog/5;URL='http://8501779237819759495.owasp.org'/index.php"},
        {"uri": "/go?next=5%3BURL%3D%27https%3A%2F%2F8501779237819759495.owasp.org%27"},
        {"uri": "/go?next=5%253BURL%253D%2527HtTp%253A%255C%255C8501779237819759495.owasp.org%2527"},
        {"uri": "/q", "headers": [("Referer", 'URL="//8501779237819759495.owasp.org"')]},
        {"uri": "/api", "body": '{"next":"0; url=https://8501779237819759495.owasp.org/"}'},
    ],
)
def test_redirect_probes_filed_as_benign_become_attacks(rec: dict) -> None:
    out = relabel_redirect_probe({"label": "benign", "bucket": "benign", "attack_class": "benign", "headers": [], "body": "", **rec})
    assert out is not None
    assert (out["label"], out["bucket"], out["attack_class"]) == ("attack", "app_logic", "open_redirect")
    assert "owasp.org" in out["meta"]["attack_value"]
    assert out["clean_notes"] == ["relabeled_from_normal"]


@pytest.mark.parametrize(
    "rec",
    [
        {"uri": "/login?url=https://example.org"},
        {"uri": "/login?url=http://8501779237819759495.owasp.org"},
        {"uri": "/page", "body": "<meta http-equiv=\"refresh\" content=\"0;url='https://example.org'\">"},
        {"uri": "/search?q=owasp.org+top+10"},
        {"uri": "/blog%20/%20sleep(15)%20/index.php"},
    ],
)
def test_ordinary_redirects_are_not_relabelled(rec: dict) -> None:
    assert relabel_redirect_probe({"label": "benign", "headers": [], "body": "", **rec}) is None


def test_only_benign_records_are_relabelled() -> None:
    probe = "/5;URL='http://8501779237819759495.owasp.org'"
    assert relabel_redirect_probe({"label": "attack", "attack_class": "sqli", "uri": probe, "headers": [], "body": ""}) is None


def test_ordinary_requests_that_look_odd_stay_benign() -> None:
    agent = "Mozilla/5.0 (Windows NT 6.3; WOW64; Trident/7.0; Touch; MALNJS; rv:11.0) like Gecko"
    form = '------boundary\r\nContent-Disposition: form-data; name="ts"\r\n\r\n1750584\r\n------boundary--'
    for rec in (
        {"uri": "/edit-profile/{{ data.url }}", "headers": [("User-Agent", agent)], "body": form},
        {"uri": "/q", "headers": [], "body": "SELECT best option FROM list and sleep well"},
        {"uri": "/q?code=make%20%26%20sleep%205", "headers": [], "body": "<script>alert(1)</script>"},
    ):
        assert not is_unmistakable_injection(rec)


@pytest.mark.parametrize(
    ("value", "address"),
    [
        ("/openrtb2/auction59236195'%20or%208745%3d8745'--%20", "/openrtb2/auction"),
        ("/blog/index.php) UNION ALL SELECT NULL", "/blog/index.php"),
        ("/cgi-bin/../../etc/passwd", None),
        ("/wp-config.php.bak'", None),
        ("/home/ubuntu/.aws/credentials'", None),
        ("/ordinary/path", None),
        ("q=1' or 1=1", None),
    ],
)
def test_clean_address_is_what_stands_before_the_injection(value: str, address: str | None) -> None:
    assert clean_address(value) == address


@pytest.mark.parametrize("value", ["#x27;", "#x2f;etc", "Tab;ript:al"[:4], "||", "\\x27", "lt;"])
def test_pieces_of_a_split_attack_are_not_attacks(value: str) -> None:
    assert is_mislabelled_attack_value(value, "query")


@pytest.mark.parametrize("value", ["..%uFF0F..%uFF0Fetc%uFF0Fpasswd", "top['alert'](1)", ";/???/c?t /???/p?sswd", "'] | //* | a['a'='a", "*)(uid=*"])
def test_rare_but_real_attacks_are_kept(value: str) -> None:
    assert not is_mislabelled_attack_value(value, "query")


def test_quality_checks_notice_what_once_went_wrong(tmp_path: Path) -> None:
    import pyarrow as pa
    import pyarrow.parquet as pq

    from wafi_datasets.pipeline.quality import run_quality_checks

    def row(value: str, label: int, source: str, group: str) -> dict:
        return {"value": value, "label": label, "langs": ["deser"] if label else [], "source": source, "split_group": group,
                "surface": "uri_path", "is_augmented": False, "value_sha256": value}

    rows = {
        "train": [row(f"/shop/item{'abcdefgh'[i]}' or {i}=1", 1, "a", "g") for i in range(8)] + [row("both", 0, "b", "g")]
        + [row(f"%c0%ae{i}", 1, "a", "g") for i in range(60)] + [row(f"<!DOCTYPE {i}", i % 2, "a", "g") for i in range(120)],
        "val": [row(f"O:{i}:x", 1, "a", "one") for i in range(30)] + [row("both", 1, "a", "two")],
        "locked_holdout": [],
    }
    for split, data in rows.items():
        table = pa.Table.from_pylist(data) if data else pa.Table.from_pylist([row("", 0, "", "")]).slice(0, 0)
        pq.write_table(table, tmp_path / f"{split}-00000.parquet")
    text = " | ".join(run_quality_checks(tmp_path)["failures"])
    for expected in ("distinct attack shapes", "one group holds", "supplies 100%", "both attack and benign", "attacked addresses", "outside train", "only 0 values in locked_holdout", "not UTF-8: 100%", "short benign values"):
        assert expected in text, text
    assert "DOCTYPE" not in text


def test_a_stated_payload_is_found_whether_or_not_it_was_decoded() -> None:
    wire = "%27%3Becho%20md5(1)%3B%27"
    assert _carries_known_payload("';echo md5(1);'", wire) and _carries_known_payload(wire, "';echo md5(1);'")
    assert not _carries_known_payload("1", wire)
    assert value_has_strong_attack_construct("json.user.$ne", surface="body_arg")


def test_the_verified_exam_is_final(tmp_path: Path) -> None:
    from types import SimpleNamespace

    cfg = load_registry()
    spec = cfg.ml_profiles["semantic_cascade_v1"]["verified_exam"]
    rows = load_verified_exam(cfg, spec, include_param_key=False, to_mask=lambda _langs: 1)
    assert min(collections.Counter(r["label"] for r in rows).values()) > 900
    assert len({r["value_sha256"] for r in rows}) == len(rows)
    assert not [r["value"] for r in rows if r["label"] == 1 and is_mislabelled_attack_value(r["value"], r["surface"])]

    with ZstdJsonlWriter(tmp_path / "exam.jsonl.zst") as out:
        out.write({"value": "changed"})
    with pytest.raises(ValueError, match="is final"):
        load_verified_exam(SimpleNamespace(repo_root=tmp_path), {**spec, "path": "exam.jsonl.zst"}, include_param_key=False, to_mask=lambda _langs: 1)


def test_values_come_from_the_gateways_program_in_step_with_the_requests(tmp_path: Path) -> None:
    program = tmp_path / "fields"
    program.write_text(
        f"#!{sys.executable}\n"
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    r = json.loads(line)\n"
        "    if r['uri'] == '/stop': sys.exit(3)\n"
        "    bad = r['uri'] == '/bad'\n"
        "    print(json.dumps(None if bad else [['header', 'X-Name', r['uri']], ['query', 'Key', r['body']]]), flush=True)\n"
    )
    program.chmod(0o755)
    with GatewayFields(program) as fields:
        assert fields({"uri": "/\u00e9\n", "body": "a\nb"}) == [("header", "x-name", "/\u00e9\n"), ("query", "Key", "a\nb")]
        with pytest.raises(ValueError, match="r7"):
            fields({"uri": "/bad", "id": "r7"})
        assert fields({"uri": "/2"})[0][2] == "/2"
        with pytest.raises(RuntimeError, match="exit 3"):
            for _ in range(2):
                fields({"uri": "/stop"})


def test_php_serialize_writes_what_php_writes() -> None:
    assert php_serialize({"7": "\u00e9", "ok": True, "x": [1.5, None, -3]}) == 'a:3:{i:7;s:2:"\u00e9";s:2:"ok";b:1;s:1:"x";a:3:{i:0;d:1.5;i:1;N;i:2;i:-3;}}'


def test_format_twins_keep_the_content_and_skip_hostile_requests(tmp_path: Path) -> None:
    def rec(i: int, text: str) -> dict:
        return {"id": str(i), "source": f"s{i % 2}", "uri": "/", "method": "POST", "headers": [], "label": "benign", "body": json.dumps({"text": text})}

    with ZstdJsonlWriter(tmp_path / "benign_hard.jsonl.zst") as out:
        for i, word in enumerate(["\u4e0a\u6d77\u5929\u6c14", "\u041c\u043e\u0441\u043a\u0432\u0430", "sleep mode"]):
            out.write(rec(i, word))
        out.write(rec(9, "1' UNION SELECT username, password FROM users-- "))
    twins = format_twins(tmp_path, {"*": 5}, seed=1)
    values = {(t["kind"], t["value"]) for t in twins}
    assert ("keyword_phrase", "sleep mode") in values
    russian = next(v for k, v in values if k == "text_cp1251")
    assert urllib.parse.unquote(russian.lstrip("/"), encoding="cp1251") in "\u041c\u043e\u0441\u043a\u0432\u0430"
    assert not any("UNION" in v for _k, v in values)
    assert len(format_twins(tmp_path, {"php_serialized": 1}, seed=1)) == 1


@pytest.mark.parametrize("encoded", [False, True])
def test_an_attack_hidden_in_php_data_keeps_the_data_valid(encoded: bool) -> None:
    attack = "1' or \u00e9=1-- "
    value = php_serialize({"name": "Tom", "qty": 1})
    twin = {"kind": "php_serialized", "value": urllib.parse.quote_plus(value) if encoded else value}
    hidden = hide_attack(twin, attack, random.Random(3))
    assert hidden is not None and (urllib.parse.unquote_plus(hidden) if encoded else hidden) in {
        php_serialize({"name": attack, "qty": 1}), php_serialize({attack: "Tom", "qty": 1}), php_serialize({"name": "Tom", attack: 1}),
    }


def test_common_short_values_are_taken_from_traffic_but_probes_are_not(tmp_path: Path) -> None:
    def rec(i: int, query: str) -> dict:
        return {"id": str(i), "source": "s", "uri": f"/?q={query}", "method": "GET", "label": "benign", "body": "", "headers": [["Cookie", "a=0:; b=x"]]}

    with ZstdJsonlWriter(tmp_path / "benign_full.jsonl.zst") as out:
        for i, query in enumerate(["42", "42", "7%27", "../..", "/etc", "1 or 1"] + [f"{n}" for n in range(100, 200)]):
            out.write(rec(i, query))
    values = [t["value"] for t in format_twins(tmp_path, {"short_value": 500}, seed=1)]
    assert values[:2] == ["0:", "42"], "the most common first"
    assert not {"7%27", "../..", "/etc", "1 or 1"} & set(values)
    assert len(values) == 2 + 40, "one shape does not fill the list"
    assert "42" not in {t["value"] for t in format_twins(tmp_path, {"short_value": 500}, seed=1, skip={"42"})}

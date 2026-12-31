# WaFi Datasets — Dataset Card

## 1. Purpose & Intended Use

`wafi-datasets` provides a single, deterministic, auditable data backbone serving three strictly separated workloads:

1. **External WAF Benchmarking (Track A — Air-Gapped)**: Unmodified external suites (`blazehttp`, `attackset_httpparams`, `attackset_csic2010`) evaluated verbatim and with protocol-split scoring (`400/413/414/431` protocol rejections separated from `403` WAF detections). **Never used for training or tuning.**
2. **Internal Evaluation, Regression & Profiling (Track B — Silver & Splits)**: Lossless Canonical HTTP v3 records split with zero group, request-hash and CVE overlap (`train` ~70%, `val` ~10%, `locked_holdout` ~20%, `eval_temporal` 2025+ CVEs, `eval_fresh` from sources that never enter training, plus `api_security`; the ML view adds `eval_formats` and `eval_verified`).
3. **ML Attack Detection Training (Track B — Gold ML Parquet)**: Value-level contextual records (`[SLOT:...] [METHOD:...] <value>`, with raw `param_key` omitted from `model_input` by default to prevent parameter-name shortcuts) aligned with `wafi-inspect` and `wafi-classifier` (DeBERTa-v3 CPU inference).

---

## 2. Anti-Leakage & Shortcut Mitigation Guarantees

Every build verified by `wafi-ds verify` enforces:

- **Zero Group Overlap**: Websites (`site:`), calendar days (`date:`), CVE IDs (`cve:`), endpoint skeletons (`wamm:`), and payload skeletons (`wt:`/`skel:`) never span splits.
- **Zero Exact Hash Overlap (Even Cross-Source)**: If an identical HTTP request (`raw_sha256`) appears in two sources, the highest-priority evaluation split (`eval_temporal > locked_holdout > val > train > eval_fresh`) claims it exclusively. `eval_fresh` comes last on purpose: a fresh source keeps only requests and CVEs that no other source contains.
- **Zero CVE Overlap**: No `CVE-ID` can exist in both `train` and `locked_holdout`/`eval_temporal`.
- **Cross-Track Dedup Gate**: Any `train` request or parameter value whose `raw_sha256`, `payload_skeleton`, or `value_skeleton` matches Track A external benchmarks is purged prior to Parquet export.
- **Zero Value-Hash Overlap**: No `value_sha256` present in any evaluation split is allowed in `train`. This catches exact copies only; see `train_similarity` below for near-duplicates.
- **Shortcut Sanitization & Purification (`v1.2 → v2.0`)**:
  - **Salt-Invariant Exact Dyadic Slot Balancing (`v2.0`)**: Every `(method, surface)` slot in `train` is balanced in exact dyadic rational units (`3:5` → exact IEEE-754 `0.375`, `1:1` → `0.5`, `1:3` → `0.25`) with scarce-benign orphan attacks re-homed to a benign-rich slot of the same surface. Guarantees `train_max_slot_rate_deviation == 0.0` and `metadata_auc_slot_method_only == 0.5000` on BOTH `locked_holdout` and `val` under any split salt (gated at `<= 0.60`, verified by multi-salt tests).
  - **Field-Level Attack Attribution (`v1.2`)**: Only fields carrying actual attack constructs are labeled positive in attack requests; normal `User-Agent`, `Referer`, and session `Cookie` values inside attack requests are never mislabeled (`boilerplate_header_leaks_in_attacks == 0`), and multi-label languages are refined per field (e.g., XXE inside SSRF).
  - **Length-Shortcut Mitigation & Long-Context Wrapping (`v1.2 → v2.0`)**: Near-duplicate payload skeletons are capped (`max_per_payload_skeleton: 5`), benign lengths are prioritized toward attack-comparable ranges, and 15% of train attacks are embedded into 200B–2.2 KiB realistic prose/JSON wrappers (at beginning, middle, and tail), keeping `length_only_train_auc <= 0.65` and `length_only_holdout_auc <= 0.65`.
  - **Benign Value-Skeleton Deduplication & Strict Fallback Attribution (`v2.1`)**: Near-duplicate benign templates (e.g., repeated telemetry queries or localhost WebSocket ports) are capped via `benign_value_skeleton` (`max_benign_per_value_skeleton_train: 5`, `eval: 2`) so repeated browser clones cannot hijack `val`'s 0.1% FPR threshold; fallback attack attribution rejects plain external URLs/paths (`is_plain_external_url_or_path`) and generic 13-lang `hf_aiwaf` open-redirect URLs.
  - **CRS Negative-Test & Hard-Benign Hygiene (`v2.0 → v2.1`)**: Rule-narrowing OWASP CRS `no_expect_ids` tests carrying real RCE/SQLi/Shellshock/PHP exploits and unexpanded go-ftw `{{ ... | repeat N }}` template macros are excluded from benign ingestion, while `wafi_hard_benign` (2,790 unique requests) includes developer SQL/HTML/Jinja/Python/TS snippets, local WebSocket callbacks, modern APIs, cookies, **symmetrically encoded benign** (URL/Base64/Hex/JSON `\u00XX`), and **quoted-attack support-ticket/doc prose** (`priority_benign_sources` reserved ahead of cap truncation).
  - Anonymization hash tokens (`\b[a-z]_[0-9a-f]{8,}\b`) are replaced with `<ANON>` in ML views (`anon_hash_token_leaks == 0`).
  - Shortcut headers (`Host`, `Connection`, `Content-Length`, `Accept-Encoding`, `Sec-CH-UA*`) are excluded from value-level ML features.
  - Oversized binary uploads (`is_large_binary`) are excluded from text ML training while kept lossless in Silver HTTP.
  - Classes whose upstream label mixes up attack families (`wamm` CWE-248/CWE-94) stay in, and their family is read from the content. `minimal_probe` rows are excluded from training unless their source states the payload. See the `v3.1` and `v3.2` changes below.
- **Train-Only Augmentation**: Evasion transforms (selective/double URL encoding, keyword case jitter, comment/whitespace substitution, and long-context wrapping) run **only** on `train` and never touch `val`, `locked_holdout`, or `eval_temporal`.

### Changes in `v3.5`

**ZAP's redirect probe is an attack.** `/5;URL='http://8501779237819759495.owasp.org'/index.php` and its other spellings as a
`Refresh` value (encoded, `//host`, without the delay when the address is quoted) were filed as benign by `wamm` and dropped from
`v3.3` on. Where a source files one as benign it is now an `open_redirect` attack (`relabel_redirect_probe`). Like every open
redirect it is out of scope for the semantic languages: it is in `attacks_out_of_scope`, and no model trains on it. An ordinary
`?url=https://…` stays benign, and the other scanner probes and injections are handled as before.

### Changes in `v3.4`

**A model now trains on exactly what the gateway will send it.** Until `v3.3` a Python imitation of the gateway's parsers cut requests
into values. Compared with the real parsers, 13% of the attack values and 29% of the benign values were missing or only partly there.
The export now runs WaFi's own code (`wafi_inspect::fields::classifier_fields`): decoded values, every JSON and form field on its own,
the whole body only when it is XML, an upload or cannot be parsed. `publish-hf` refuses an export made with the imitation.

| Found while switching | Fix |
| --- | --- |
| Exam questions were kept out of `train` only when the text was identical. Written in another encoding, 50 of the 1,924 verified questions were in the `train` of `v3.3`, and 40 in `val`. | Values are compared after decoding. Both numbers are 0. |
| Sources state a payload as it travels (`%3Cscript%3E`), the gateway gives it decoded, and about 370 attacks in each exam lost their label. | Both sides are decoded before the comparison. |
| Benign rows added on purpose (documents with a DOCTYPE, ordinary phrases) were skipped when the same value also came from a request, and that other row could then be cut. | The added row replaces the other one. DOCTYPE values: 65% attacks (72% before). |
| One Oracle XXE payload counted as 186 different attacks, because every copy names its XML entity at random. | Entity names count as random markers. |
| Attacks behind a raw `#` in the address, and parameters named `__proto__` or `constructor`, did not reach the model at all. | Fixed in WaFi. |

`train` has 53,379 attacks, 56,136 augmented attacks and 182,525 benign values. For every split, the attacks of `v3.3` were looked up
one by one in `v3.4`: apart from repeats of `wamm`, what is missing equals an exam question once decoded, or is a whole JSON body whose
attacking field is there instead. `eval_verified` did not change.

### Changes in `v3.3`

Labels were cleaned before any new training. Rules were written from what was read, and every rule was run over all values first:
several of them deleted real attacks in their first version.

| Fault in `v3.2` | Fix in `v3.3` |
| --- | --- |
| `train` held 7,792 scanner probes as benign values, for example `/5;URL='http://8501779237819759495.owasp.org'/index.php`. A model learned that an address with a quote and a semicolon is ordinary. `wamm` files them, and a few real injections (`/blog&sleep 15&/`), as benign. | `wamm` requests with such a probe or injection are dropped (`is_unmistakable_injection`). They are not turned into attacks. |
| Requests were graded after one decoding, so an attack that was encoded twice had "no payload" and never reached `train`. | The grade decodes twice. `train` holds 218 such addresses (3 before). |
| The grade read only a few headers. Attacks in others were lost, such as `X-Same-Domain: 1\|\|pg_sleep(20)--`, Log4Shell in `Accept-Language` and shell injection in `Host`. | It reads every header. Header attacks in `train`: 749 (661 before). |
| 16,377 `wamm` requests carry the attack label only because a scanner's whole crawl does. `GET news.yahoo.com/` is one. They reached no value, but counted as missed attacks in every request-level figure. | Dropped (`drop_attacks_without_payload`). |
| Multipart forms counted as attacks because the dashes of their boundary read like an SQL comment. | A form is judged by its fields and file names (`multipart_carries_attack`). |
| Ordinary formats read like attacks: `Trident/7.0; Touch` in a browser name, `image/*,*/*` in `Accept`, `rr3---sn-x` in a host name, `{{ data.id }}` in a WordPress page, `filename="shell.php"` alone in a parameter. | One narrow rule for each, with a test for the attack that looks like it. |
| 183 more labels were wrong, most of them titles and messages of test suites (`Detect eval() calls.`). | `registry/reviewed_labels.tsv`, now 212 entries. |

`train` has 55,214 attacks (59,928 before), 51,337 augmented attacks and 177,585 benign values. The attacks that are gone are variants
of `wamm` payloads: with fewer benign addresses, balancing keeps fewer repeats. No other source lost any to balancing.

**New exam `eval_verified`: use it for final numbers.** 949 attacks and 975 benign values from `locked_holdout`, drawn evenly over
the sources without looking at any model. Each one was read, by an AI assistant, not by a person. Of the 2,000 drawn, 35 labels were
wrong and 41 could not be decided; all 76 were left out. `registry/exams/verified_v1.jsonl.zst` is frozen: the export stops when its
SHA-256 changes, and a correction needs a new version. No value of it is in `train` or `val`.

What it does not say: its sources also feed `train`, so scores on it are higher than on a new source, and rare attacks are far more
common in it than in traffic. The rules above were written after reading examples from `locked_holdout`, so that split is no longer
blind to them.

### Changes in `v3.2`

Before training Student `v6`, every step that removes an attack was made to report why. That and a comparison of formats between
attack and benign rows found these faults:

| Fault in `v3.1` | Fix in `v3.2` |
| --- | --- |
| `train` left out attacks without a familiar pattern (`minimal_probe`), but the exams kept them. This removed 2,186 of the rarest new attacks. | A source that states its payload is exempt. |
| When a slot had too few benign rows, or a family too many values, attacks were cut at random. | Copies go first, then values of the largest sources. |
| Payloads in JSON bodies and headers looked like repeats of each other, because the comparison masked quoted text. One group of 915 GitHub test payloads kept 5. | They are compared by payload. |
| Only about 10% of the attacked URLs also occurred without an attack, so the address alone gave the label away. | Each address is added as a benign value (`clean_address_benign`). |
| Some formats occurred almost only in attacks: `%uXXXX` text (99.8% attacks), PHP-serialized data (98.6%), text that is not UTF-8 (89.5%), documents with a DOCTYPE (88.5%). The model blocked the format itself. | About 8,650 benign rows with real content in these formats (`pipeline/format_twins.py`), and about 3,900 attacks hidden in the same formats. |
| `train` held no short number at all, although traffic is full of them: deduplication counts all numbers as one value, values under 3 characters were skipped, and balancing prefers 15 to 600 characters. The model blocked 23% of plain numbers. | The most common values of 2 to 8 characters are taken from the traffic, at most 40 per shape (1,616 rows). |
| All sources of `val` were also in `train`, so `val` overstated progress. | `internet_noise`, `indonesia_web_logs` and `http_tarpit` are used in `val` only (1,051 attacks). |
| 29 labels were wrong. | `registry/reviewed_labels.tsv` leaves the values out. 27 were found because the rule engine and the model both disagreed with the label. |

Of the attacks from GitHub test suites, 93% now reach `train` (71% before the payload comparison was fixed); from Metasploit, 95% (79%).

**Quality checks.** `pipeline/quality.py` checks what can be counted (shapes per family, one-sided formats, short values, clean addresses,
sources outside `train`, contradictory labels), and `wafi-ds verify` fails when a limit is broken.
`manifest.json` lists per source what happened to every attack request (`train_attack_requests`).

**New exam `eval_formats`.** 2,247 ordinary values, short ones and ones in formats that attacks also use, made from texts of `locked_holdout` and
`eval_fresh`. Every alarm on it is false. `registry/benign_formats.tsv` holds 385 hand-written values of 32 kinds for choosing between
models. No value of `eval_formats` occurs in `train`. The hand-written file is never a source of training data, but common values
such as `42` occur in traffic as well and so can be in `train`.

**What stays weak.** Documents with a DOCTYPE are still 72% attacks in `train`, because few benign ones have a licence that allows
their use. The re-encoded and serialized rows contain real content, but nobody recorded them in that format.

### Changes in `v3.1`

The model trained on `v3.0` missed command injections and several rare families. The cause was the pipeline, not a lack of data:

| Fault in `v3.0` | Fix in `v3.1` |
| --- | --- |
| All `wamm` command and code injection was marked `noisy`, and `train` excluded that mark. This removed 24,690 requests, 88% of all command-injection requests, although only 1,238 of them had the wrong family. | They are kept, and the family is read from the content (`relabel_families_from_content`). They hold about 1,100 distinct shapes; the rest are repeats with other random markers. |
| Burp's reflected-character probe was filed under SSRF, path traversal, code and command injection. | It injects nothing and is dropped everywhere. |
| "Remote code execution" labels put one value into five families, so one miss counted five times. | The content decides the family when it can. |
| `train` excluded requests without a visible attack construct, but the evaluation splits kept them. | One rule for all splits (`fallback_attribution_sources`). |
| The attribution patterns missed some real attacks, for example `RLIKE (SELECT`, `CASE WHEN`, rare HTML events and Windows `FOR` loops. | Patterns added. |
| Values from our own generators were in `train` and in the exams. A model that learned the generator scored 98% on deserialization, against 84% to 86% on values written by others. | Generated attacks use the `train_only` split strategy. |
| One repository is one split group, so a large collection could land in an exam as a whole. All .NET gadgets were in `locked_holdout` and none in `train`. | Repositories with more than 100 values are grouped by file. |
| `wamm` files about 1,500 `/ sleep(15) /` injections as benign. They took up the whole 0.1% false-positive budget, so a model that recognised them scored worse. | Dropped for every split and suite (`drop_benign_injections`). The rule is narrow on purpose: broad attack patterns also match multipart boundaries and old browser names. |
| Repeats of one attack shape could fill an exam. | At most 60 values per shape in `train` and 20 in each evaluation split. |

**Consequence.** The value-level exams are easier than in `v3.0`, because values that cannot be attributed are gone. Never compare a `v3.1` value-level score with a published `v3.0` score: score both models on the same snapshot. Request-level suites (`wafi-ml evaluate`) are not affected by attribution.

**New sources.** 29,031 single field values from 22 sources and about 1,500 GitHub repositories were added under `registry/mined/`: about 10,100 attacks and 14,300 benign values for `train`, `val` and `locked_holdout`, and about 1,170 attacks and 3,530 benign values for `eval_fresh`. They target families that had fewer than 1,000 distinct shapes. [docs/DATA_SOURCE_LOG.md](docs/DATA_SOURCE_LOG.md) (Chinese) lists what was used, what was rejected and why; [LICENSES.md](LICENSES.md) lists origins and licences.

**Label quality of the new sources.** Labels were read by hand on random samples in three rounds. Clear errors fell from about 5% to about 2% (3 of 150 in the last round, so the true rate may be anywhere between 0.5% and 6%). About 6% are ambiguous: the text alone does not tell whether, for example, `http://127.0.0.1:3000/ui` is an attack.

**The 2026 exam.** `eval_2026_attacks` and `eval_2026_benign` in `registry/benchmark_baseline.yaml` hold values first seen or published after October 2026, plus GoTestWAF. Attacks with a near-duplicate in `train` were removed. The honeypot part is labelled by rules, so it favours attacks that rules recognise.

**What remains blind.** Attribution still relies on patterns. An attack that no pattern recognises is missing from `train` and from the value-level exams alike.

### Changes in `v3.0`

> `v3.0` builds from this repository. The snapshot on HuggingFace is still `v2.1` until the redistribution terms of
> `openappsec_malicious` and `wamm` are settled (see [LICENSES.md](LICENSES.md)).

An audit of `v2.1` found four weaknesses. Each has a fix in this version:

| Weakness in `v2.1` | Fix in `v3.0` |
| --- | --- |
| 91% of the benign training values came from one source. `wamm` had 24,065 attack values but only 2,232 benign ones, so its style alone gave the label away. | Benign requests are sampled per source (`benign_source_share`), with a cap per site, author or repository. Nine permissively licensed text, code and API sources were added. The largest benign source is now 38%. |
| About 82% of sampled `locked_holdout` attacks had a near-duplicate in `train`, so holdout scores were optimistic. | Every evaluation attack carries `train_similarity`, its highest 5-character-shingle Jaccard similarity to a training attack. Report results for `train_similarity < 0.5` as well. |
| All `wafi_hard_benign` templates appeared in both `train` and the evaluation splits. | They are grouped by template. |
| Every evaluation split shared its sources with `train`. | `eval_fresh` holds sources that never enter `train` or `val`: two honeypots, afrog and Vulhub proofs of concept, OASST2 prompts and Kubernetes documentation. 78% of its attack values have no near-duplicate in `train`. |

**How honeypot requests are labelled.** Most probes only look for exposed files and inject nothing. Finch events are labelled by Suricata signatures. Flypaper and the VPS dataset carry no labels, so a request counts as an attack only when an explicit rule in `adapters/honeypot.py` recognises an injection; the rest is left out. Recall on these two sources therefore says nothing about attacks that those rules miss.

**Rare families.** `wafi_rare_families` is a first-party grammar (171 templates, 9 families). Since `v3.1` it is used in `train` only.

**What `locked_holdout` can still be used for.** Membership of the older sources is unchanged, but its errors guided the `v2.1` cleaning. Use it to compare versions, not as a blind result. `eval_fresh` stays blind only while nobody tunes on it: select models on `val`.

---

## 3. Holdout Immutability

`manifests/holdout_guard.json` pins `split_salt = "wafi-split-v2"` and `temporal_cve_cutoff_year = 2025`, and `registry/sources.yaml` must carry the same salt (`wafi-ds verify` fails on drift). Every source keeps identical `locked_holdout` membership across rebuilds under that salt, so snapshot baselines in `baselines/snapshots/` remain directly comparable within a salt generation.

**Re-salt of 2026-12-30 (owner decision, snapshot `v2.0`, `guard_version` 2).** Snapshots `v1.0` to `v1.2` used `split_salt = "wafi-semantic-eval-v1"`, and `openappsec_legit`, `wamm`, `modsec30d` and `waftester` were kept at parity with an older holdout. That holdout was reported many times during WaFi development, so it is no longer blind. From `v2.0` the salt is `wafi-split-v2` and the legacy parity list is empty: every salted split group is reassigned, so `locked_holdout` is fresh. Scores on `v1.x` and `v2.x` holdouts are not comparable. What the salt does not move:

- `modsec30d` splits chronologically (`holdout_start`/`val_start` in `registry/sources.yaml`), so its `locked_holdout` days are the same as in `v1.x`.
- `eval_temporal` (CVE year >= 2025) and `api_security` are assigned by year and bucket, not by salt.

The new salt is frozen the same way as the old one: it is never altered again without a recorded owner decision, which goes into `retired_salts` in `manifests/holdout_guard.json` and into this section, with a `guard_version` bump and a new snapshot major version.

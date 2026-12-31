# WaFi Datasets Naming & Structural Conventions

Every file, source identifier, record key, split slice, and snapshot lock in
`wafi-datasets` follows strict naming rules so new datasets can be added and
updated without drift. These rules are automatically enforced by
`wafi-ds verify` and `tests/test_conventions.py`.

---

## 1. Repository & Artifact Layout

| Path | Tracked in Git | Purpose |
| --- | :---: | --- |
| `registry/*.yaml` | Yes | Declarative source catalog, 13-language taxonomy, ML export profiles |
| `registry/reviewed_labels.tsv` | Yes | Values that were read and whose upstream label is wrong, by SHA-256; the ML export leaves them out |
| `registry/exams/*.jsonl.zst` | Yes | Verified exams: every answer was checked, and the SHA-256 in `ml_profiles.yaml` freezes the file. A correction is a new file |
| `registry/benign_formats.tsv` | Yes | Hand-written ordinary values by kind, for false-alarm tests only; never training data |
| `registry/mined/<source_id>.jsonl` | Yes | Selected field values of sources that are too large to download on every build, plus `ATTRIBUTION.tsv` |
| `schemas/<entity>.v<N>.schema.json` | Yes | Draft 2020-12 JSON Schemas for every contract boundary |
| `manifests/holdout_guard.json` | Yes | Frozen split salt, retired salts (owner decision, date, reason) & anti-leakage invariants |
| `manifests/snapshots/<id>.lock.json` | Yes | Immutable build lockfiles (paths, row counts, SHA-256, leakage proof) |
| `baselines/<suite>/<version>.json` | Yes | Lightweight historical & current benchmark score reports |
| `src/wafi_datasets/{core,adapters,pipeline}/` | Yes | Modular Python package & `wafi-ds` CLI |
| `tests/test_<module>.py` | Yes | Automated unit, convention, and anti-leakage tests |
| `artifacts/01_canonical/` | No | Layer 1 (Silver): per-source lossless HTTP v3 `.jsonl.zst` + `quarantine/` |
| `artifacts/02_splits/` | No | Leakage-free splits (`train`, `val`, `locked_holdout`, `eval_temporal`, `api_security`) |
| `artifacts/03_ml/<profile>/` | No | Layer 2b (Gold ML): Parquet shards, `manifest.json`, `shortcut_audit.json` |
| `artifacts/04_fuzz_seeds/<target>/` | No | Minimized libFuzzer seed corpora derived from Silver + Quarantine |
| `artifacts/05_benchmarks/` | No | Track A Air-Gapped competitor benchmark outputs |

---

## 2. Code File Naming Rules

All Python files use lowercase `snake_case`, one cohesive responsibility per file:

- **`src/wafi_datasets/core/`** — Domain primitives (noun-based):
  - `models.py`, `registry.py`, `http_wire.py`, `taxonomy.py`, `io_zstd.py`, `nuclei_dsl.py`
- **`src/wafi_datasets/adapters/`** — Pluggable external dataset adapters (source or format noun, matching `@register_adapter("<name>")`):
  - `base.py` (ABC + `IngestContext`)
  - Source-specific: `wamm.py`, `modsec_audit.py`, `openappsec.py`, `nuclei_cve.py`, `waftester.py`, `crs_regression.py`
  - Format-generic (zero-code onboarding): `hf_parquet.py`, `payload_wordlist.py`, `generic_jsonl.py`
- **`src/wafi_datasets/generators/`** *(reserved for first-party synthetic & tool-generated suites)* — Active attack/benign corpus generators paired with `wafi_*` source IDs:
  - `wafi_cve_pocs` (curated & tool-generated CVE PoCs + obfuscation variants)
  - `wafi_evasion_synth` (encoding / mutation / adversarial evasion suites)
  - `wafi_api_synth` (OpenAPI / GraphQL / gRPC contract attack suites)
  - `wafi_hard_benign` (developer prose / code-snippet / rich-text hard negatives)
  - `wafi_protocol_edge` (HTTP / Multipart / JSON parser-differential edge cases)
- **`src/wafi_datasets/pipeline/`** — Ordered Medallion stage modules (stage verb/noun):
  - `fetch.py`, `ingest.py`, `split.py`, `difficulty.py`, `ml_export.py`, `fuzz_seeds.py`, `benchmark.py`, `replay.py`, `hf_sync.py`, `audit.py`, `scaffold.py`
- **`tests/`** — Mirror source structure: `test_<topic>.py` (e.g. `test_conventions.py`, `test_http_wire.py`, `test_split_and_leakage.py`).

---

## 3. Identifiers & Data Keys

| Entity | Pattern | Example |
| --- | --- | --- |
| **Source ID** (`registry/sources.yaml`) | `^[a-z][a-z0-9_]{1,40}$` (`<origin>_<subset>`) | `openappsec_legit`, `nuclei_cves`, `crs_regression`, `wafi_cve_pocs` |
| **First-party generated source** | `^wafi_[a-z][a-z0-9_]{1,35}$` | `wafi_cve_pocs`, `wafi_evasion_synth`, `wafi_api_synth`, `wafi_hard_benign` |
| **Adapter name** | `^[a-z][a-z0-9_]{1,32}$` | `modsec_audit`, `hf_parquet`, `payload_wordlist` |
| **ML profile name** | `^[a-z][a-z0-9_]+_v[0-9]+$` | `semantic_cascade_v1`, `full_eval_v1` |
| **Record ID** | `<source_id>:<stable_local_key>` | `nuclei_cves:CVE-2025-1234:s0:1` |
| **Split Group ID** | `<kind>:<normalized_value>` | `site:amazon`, `date:2025-08-17`, `cve:CVE-2024-9999`, `ep:...`, `skel:...` |
| **Semantic Language** | Exact `wafi_semantic::Language::as_str()` | `sql`, `lookup`, `path`, `xss`, `shell`, `template`, `nosql`, `ssrf`, `xml`, `deser`, `ldap`, `xpath`, `code` |
| **Attack Class** | Canonical `snake_case` in `registry/taxonomy.yaml` | `sqli`, `xss`, `lfi`, `cmdi`, `ssti`, `ssrf`, `xxe`, `nosqli`, `deserialization` |

---

## 4. Artifact File Naming Rules

- **Canonical Silver files**:
  - `artifacts/01_canonical/<source_id>.jsonl.zst`
  - `artifacts/01_canonical/quarantine/<source_id>.dropped.jsonl.zst`
  - `artifacts/01_canonical/manifest.json`
- **Split files**:
  - `artifacts/02_splits/<split>/<slice>.jsonl.zst`
  - Allowed `<split>`: `train`, `val`, `locked_holdout`, `eval_temporal`, `api_security`
  - Allowed `<slice>`: `attacks_in_scope`, `attacks_out_of_scope`, `benign_hard`, `benign_full`; in `api_security`: `cves_api_security_temporal` (routine, `eval_split` `eval_temporal`) and `cves_api_security_holdout` (`eval_split` `locked_holdout`, read only like `locked_holdout`). A split file never mixes `eval_split` values (`wafi-ds verify` checks it).
- **ML Parquet shards**:
  - `artifacts/03_ml/<profile>/<split>-<00000>.parquet` (5-digit zero-padded shard index)
  - `artifacts/03_ml/<profile>/manifest.json`
  - `artifacts/03_ml/<profile>/shortcut_audit.json`
- **Snapshot lockfiles**:
  - `manifests/snapshots/<YYYYMMDD>_<tag>.lock.json` and `manifests/snapshots/latest.lock.json`
  - Release tags are `v<major>.<minor>`; a new `split_salt` (re-salted holdout) bumps the major version (`v2.0` = `wafi-split-v2`); scheduled syncs use `weekly-<YYYYMMDD>`
- **Schema files**:
  - `schemas/<entity>.v<N>.schema.json`

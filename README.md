# WaFi Datasets

Standalone dataset repository and reproducible Medallion pipeline (`wafi-ds`) for WaFi's WAF, Semantic Analysis, API Security, and ML Attack Classifier workloads.

All naming and structural rules are defined and lint-enforced in [`CONVENTIONS.md`](CONVENTIONS.md).

---

## Architecture (Air-Gapped Dual-Track Medallion)

```text
Raw Upstream Vault ($WAFI_RAW_ROOT, default ./raw_data)
 ├── Track A: Air-Gapped External Benchmarks (NEVER trained on!)
 │     • blazehttp, attackset_httpparams, attackset_csic2010
 │     • Verbatim + Protocol-Split competitor comparison (`wafi-ds benchmark`)
 │     • Feeds the Cross-Track Dedup Gate to purge overlapping payloads from ML train
 │
 └── Track B: Lakehouse Pipeline (100% reproducible from raw data)
       ├── artifacts/01_canonical/   Silver: lossless HTTP v3 (.jsonl.zst) + quarantine/
       ├── artifacts/02_splits/      Zero-leakage splits: train / val / locked_holdout / eval_temporal / api_security
       ├── artifacts/03_ml/          Gold ML: shortcut-free value-level Parquet + shortcut_audit.json
       └── artifacts/04_fuzz_seeds/  Minimized libFuzzer seeds (http_wire, semantic_values, api_contract)
```

---

## Quickstart

For exact `wafi` gateway/WAF/API/ML/Fuzz consumer commands, see **[`docs/WAFI_INTEGRATION.md`](docs/WAFI_INTEGRATION.md)**.
Which data sources were searched, used and rejected, and why: **[`docs/DATA_SOURCE_LOG.md`](docs/DATA_SOURCE_LOG.md)** (Chinese).

```bash
# Install isolated Python environment
uv sync --extra dev

# Fast path: pull pre-built public artifacts from HuggingFace (SHA-256 verified)
uv run wafi-ds pull-hf --repo-id huangyingting/wafi-datasets --what all

# Or reproduce 100% locally from raw upstream data (every source is fetched at a pinned revision)
uv run wafi-ds fetch
(cd ../wafi && cargo build --release -p wafi-inspect --example classifier_fields)  # the gateway's own parsers
export WAFI_FIELDS_BIN=../wafi/target/release/examples/classifier_fields
uv run wafi-ds build --snapshot-tag v3.4

# Publish a public HuggingFace Dataset snapshot (supports --dry-run)
uv run wafi-ds publish-hf --repo-id huangyingting/wafi-datasets --dry-run
HF_TOKEN=hf_xxx uv run wafi-ds publish-hf --repo-id huangyingting/wafi-datasets

# Run individual stages & tests
uv run wafi-ds status
uv run wafi-ds tag-difficulty
uv run wafi-ds export-ml --profile semantic_cascade_v1
uv run wafi-ds generate all
uv run wafi-ds verify --write-lock
uv run pytest
```

### Weekly Automatic Sync (`.github/workflows/weekly-sync.yml`)
Runs every **Monday 03:00 UTC** (and on manual `workflow_dispatch`): fetches fresh upstream data (including latest 2000–2026 Nuclei CVEs + CISA KEV), runs deterministic `wafi-ds build` + zero-leakage `wafi-ds verify`, publishes to the public HuggingFace dataset (`vars.HF_DATASET_REPO` using `secrets.HF_TOKEN`), and commits the updated `manifests/snapshots/latest.lock.json`. Scheduled runs tag the snapshot `weekly-<YYYYMMDD>`; a manual run can set the `snapshot_tag` input (e.g. `v2.0`) for a release.

---

## Automated Multi-WAF Benchmarking & Leaderboard

All engines run under an identical, audited configuration ([`registry/benchmark_baseline.yaml`](registry/benchmark_baseline.yaml) + [`benchmarks/shared/waf.conf.in`](benchmarks/shared/waf.conf.in)) and must pass a **5-point Pre-Flight Fairness Gate** before scoring:
- **Latest Leaderboard & Trend**: [`baselines/LEADERBOARD.md`](baselines/LEADERBOARD.md) · [`baselines/TREND.md`](baselines/TREND.md) (archived per snapshot in `baselines/snapshots/<snapshot_id>/`, plus updates appended to the single pinned `[Leaderboard]` Issue).
- **Competitor Matrix (`benchmark-competitors.yml` + `benchmark-safeline.yml`)**: Runs automatically whenever `weekly-sync.yml` publishes a new snapshot across `nginx-waf`, `caddy-waf`, `envoy-waf`, `openappsec-waf`, `libinjection`, plus dedicated async `safeline-waf`.
- **Reverse-Triggered WaFi Evaluation (`benchmark-wafi.yml`)**: Private `huangyingting/wafi` triggers `eval-wafi` via `repository_dispatch` to evaluate `wafi-waf`, `wafi-semantic`, `wafi-crs+semantic`, and `api_cve_eval` on free public runners and merge directly into `baselines/LEADERBOARD.md`. See [`docs/WAFI_INTEGRATION.md`](docs/WAFI_INTEGRATION.md) §4.

---

## Adding or Updating a Dataset

### Option 1 — Zero-Code Onboarding (Standard Formats)
For Parquet (`hf_parquet`), JSONL/JSON/CSV (`generic_jsonl`), wordlists (`payload_wordlist`), OpenAppSec ZIP (`openappsec`), or Nuclei YAML (`nuclei_cve`), add a YAML block in `registry/sources.yaml` and run:
```bash
uv run wafi-ds build --sources <new_source_id>
```

### Option 2 — Custom Raw Format (1-File Plugin)
```bash
uv run wafi-ds new-source my_corpus --track lakehouse --license MIT
# 1. Implement `_iter_raw()` in src/wafi_datasets/adapters/my_corpus.py
# 2. Paste the printed YAML snippet into registry/sources.yaml
# 3. Rebuild & verify zero leakage:
uv run wafi-ds build --sources my_corpus
```

### Updating an Existing Source
Replace or fetch the upstream raw files (e.g. `uv run wafi-ds fetch --sources nuclei_cves`) and run `uv run wafi-ds build`. Raw fingerprinting detects changed inputs automatically, re-ingests only what changed, rebuilds splits/ML deterministically, and re-verifies every zero-leakage invariant.

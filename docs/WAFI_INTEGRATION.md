# WaFi Integration Guide (`wafi` ↔ `wafi-datasets`)

This guide defines the exact interface contract so `huangyingting/wafi` (and CI / training jobs) can consume `wafi-datasets` with zero guesswork — either by pulling pre-built artifacts from the **public HuggingFace dataset** or by rebuilding locally from raw upstream sources.

---

## 1. Environment Variables & Acquisition

Set one environment variable in `wafi` scripts or CI:

```bash
export WAFI_DATASETS_DIR=./artifacts
export WAFI_RAW_ROOT=./raw_data
export WAFI_HF_DATASET_REPO=huangyingting/wafi-datasets
```

### Option A — Fast Path: Pull Pre-Built Artifacts from Public HuggingFace (Recommended for CI & Dev)
No raw downloads or 5-minute rebuild needed; SHA-256 checksums are verified automatically against `latest.lock.json`:

```bash
# Pull everything (ML Parquet + lossless HTTP splits + API CVEs + fuzz seeds + wafi_cve_pocs)
uv run wafi-ds pull-hf --repo-id "$WAFI_HF_DATASET_REPO" --what all

# Or pull only what a job needs:
uv run wafi-ds pull-hf --repo-id "$WAFI_HF_DATASET_REPO" --what splits   # WAF / API eval only
uv run wafi-ds pull-hf --repo-id "$WAFI_HF_DATASET_REPO" --what ml       # ML training only
uv run wafi-ds pull-hf --repo-id "$WAFI_HF_DATASET_REPO" --what fuzz     # cargo-fuzz seeds only
```

### Option B — Full Reproducible Rebuild from Raw Upstream Data
```bash
uv run wafi-ds fetch                          # Fetches all 12 enabled Track A + Track B sources (SHA-256 verified)
uv run wafi-ds build --snapshot-tag local     # Rebuilds Silver -> Splits -> Gold ML -> Fuzz Seeds -> Verify
```

---

## 2. Consuming Data in `wafi`

### A. `wafi-semantic` & `wafi-modsec` Evaluation (`semantic_eval`)

All `02_splits/**/*.jsonl.zst` files use **Canonical HTTP v3** (a strict superset of Schema v2), so `wafi-modsec`'s `semantic_eval` example reads them directly with **zero code changes**:

```bash
cd <path-to-wafi>

# 1. Dev / tuning diagnostics (OK to inspect bad cases)
cargo run --release -p wafi-modsec --example semantic_eval -- \
  --eval "$WAFI_DATASETS_DIR/02_splits/train/attacks_in_scope.jsonl.zst"

# 2. Validation threshold calibration
cargo run --release -p wafi-modsec --example semantic_eval -- \
  --eval "$WAFI_DATASETS_DIR/02_splits/val/benign_hard.jsonl.zst"

# 3. Locked blind holdout: NOT a routine command. It gives a release's final
#    numbers once, totals only (DATASET_CARD.md §3), and WaFi runs it itself:
#    `scripts/waf/regression.sh --totals locked_holdout` (the release workflow) and
#    `scripts/waf/semantic-eval.sh --holdout "<reason>"`. WaFi's evaluation examples
#    stop on locked_holdout files and records unless those scripts pass --holdout.
#    Compare holdout numbers only between snapshots with the same split_salt.

# 4. Zero-shot temporal CVE generalization (2025-2026+ unseen CVEs)
cargo run --release -p wafi-modsec --example semantic_eval -- \
  --eval "$WAFI_DATASETS_DIR/02_splits/eval_temporal/attacks_in_scope.jsonl.zst" \
  --json-out /tmp/temporal_cves.json
```

### B. API Security Contract Engine Evaluation (`#149` / `#169` / `api_cve_eval`)

```bash
cd <path-to-wafi>

# The routine API security CVEs (2025-2026: IDOR/BOLA, Auth-Bypass/BAC, Shadow
# Exposure, GraphQL), with the contract engine's false-positive baseline on val
cargo run --release -p wafi-core --example api_cve_eval -- \
  --cves "$WAFI_DATASETS_DIR/02_splits/api_security/cves_api_security_temporal.jsonl.zst" \
  --benign "$WAFI_DATASETS_DIR/02_splits/val/benign_full.jsonl.zst" \
  --benign-limit 5000
```

`api_security/` holds two files that never mix: `cves_api_security_temporal`
(CVEs from `temporal_start_year`, 2025, on; every record's `eval_split` is
`eval_temporal`) is for routine evaluation, and `cves_api_security_holdout` (the
older CVEs; `eval_split` `locked_holdout`) is a holdout, read only as
`locked_holdout` is. The false-positive baseline (`--benign`) is run and tuned
against routinely, so it reads `val`, never `locked_holdout`. Up to snapshot
v2.1 the file `cves_api_security` held both parts (944 `locked_holdout` records
beside the 681 `eval_temporal` ones); do not evaluate it.

### C. Competitor WAF Benchmarking (Track A — Air-Gapped)

Track A datasets (`blazehttp`, `attackset_httpparams`, `attackset_csic2010`, `wafi_cve_pocs`) are **never** included in ML training or grammar tuning:

```bash
# List Track A external suites
uv run wafi-ds benchmark list

# Score any engine's replay output JSONL (`{"label":"attack|benign","status":403}`)
# with dual Verbatim + Protocol-Split metrics (separating 400/413/431 HTTP rejects from 403 WAF blocks)
uv run wafi-ds benchmark score \
  --input /tmp/wafi_blazehttp_results.jsonl \
  --suite blazehttp \
  --engine wafi \
  --out "$WAFI_DATASETS_DIR/05_benchmarks/$(date -u +%Y%m%d)_blazehttp_wafi.json"
```

### D. Training an Attack Classifier for `wafi-classifier` (DeBERTa-v3 CPU Inference)

Load directly from the **public HuggingFace dataset** (no local repo needed on GPU training nodes) or local Parquet shards:

```python
from datasets import load_dataset

# Direct from HuggingFace Public Dataset:
ds = load_dataset("huangyingting/wafi-datasets")

# Or from local Parquet shards:
# ds = load_dataset("parquet", data_files={
#     "train": "./artifacts/03_ml/semantic_cascade_v1/train-*.parquet",
#     "validation": "./artifacts/03_ml/semantic_cascade_v1/val-*.parquet",
#     "locked_holdout": "./artifacts/03_ml/semantic_cascade_v1/locked_holdout-*.parquet",
#     "eval_temporal": "./artifacts/03_ml/semantic_cascade_v1/eval_temporal-*.parquet",
# })
```

#### Parquet Columns Contract (`schemas/ml_value.v1.schema.json`)

| Column | Type | How to Use in Training |
| --- | --- | --- |
| `model_input` | `string` | Primary tokenizer input (`[SLOT:QUERY] [METHOD:GET] <sanitized_value>`), fits `wafi-classifier` 510-token window |
| `label` | `int8` | Binary target: `0` = benign, `1` = attack |
| `lang_mask` | `int32` | 13-bit multi-label bitmask (`bit i = 1` for `taxonomy.yaml` language `i`: `sql, lookup, path, xss, shell, template, nosql, ssrf, xml, deser, ldap, xpath, code`) |
| `langs` | `list<string>` | Human-readable semantic language labels |
| `sample_weight` | `float32` | Per-row loss weight (`benign_hard=1.5`, multiplied by `1.5x` for `difficulty_tier == "hard"`) |
| `difficulty_tier` | `string` | Cross-engine difficulty grade (`easy`, `medium`, `hard`, `unknown`) from `wafi-ds tag-difficulty` |
| `is_hard_benign` | `bool` | Slice flag for evaluating hard-negative FPR independently (see also `benign_hard_{prose,cookies,api}`) |
| `is_augmented` | `bool` | `true` only on train-only evasion & slot-balance variants (always `false` in eval splits) |

#### Values come from the gateway's own parsers (`--fields-bin`)
`wafi_inspect::fields::classifier_fields` in WaFi is the only definition of what a model reads of a request. The export runs it, so a
model is trained on exactly what the gateway will send:
```bash
(cd <path-to-wafi> && cargo build --release -p wafi-inspect --example classifier_fields)
export WAFI_FIELDS_BIN=<path-to-wafi>/target/release/examples/classifier_fields   # or --fields-bin
uv run wafi-ds export-ml --profile semantic_cascade_v1
```
Without the program, a Python imitation extracts the values. That is enough for tests, but `publish-hf` refuses the result. When
`classifier_fields` changes, update `WAFI_FIELDS_COMMIT` in `.github/workflows/weekly-sync.yml`, export again and train again.

#### Deploying the Fine-Tuned Model into `crates/wafi-classifier`
1. Fine-tune `microsoft/deberta-v3-xsmall` (or `deberta-v3-small`) on `model_input` with `label` (binary head) and optional 13-class auxiliary head (`lang_mask`).
2. Save HuggingFace artifacts: `config.json`, `tokenizer.json`, `model.safetensors` (with `id2label: {"0": "BENIGN", "1": "ATTACK"}`).
3. Load directly in WaFi with **zero new runtime dependencies**:
   ```rust
   let clf = wafi_classifier::Classifier::load(model_dir, "ATTACK", wafi_classifier::Options::default())?;
   let score = clf.score(&formatted_slot_value);
   ```
4. Calibrate the blocking threshold strictly on **`validation` (`benign_hard` FPR ≤ 0.1%)**, then report final blind numbers on **`locked_holdout`** and **`eval_temporal` (2025–2026 CVEs)**.

### E. Continuous Fuzzing Seeds (`fuzz/` & `crates/wafi-http/fuzz`)

```bash
# HTTP wire parser fuzzer (includes real malformed quarantine frames!)
cp "$WAFI_DATASETS_DIR/04_fuzz_seeds/http_wire/"* <path-to-wafi>/crates/wafi-http/fuzz/corpus/

# Semantic engine fuzzer (all 13 languages + hard benign)
cp "$WAFI_DATASETS_DIR/04_fuzz_seeds/semantic_values/"* <path-to-wafi>/fuzz/corpus/semantic_detect/

# API contract fuzzer
cp "$WAFI_DATASETS_DIR/04_fuzz_seeds/api_contract/"* <path-to-wafi>/fuzz/corpus/api_contract/
```

### F. Real-Distribution Performance Profiling

Replay `02_splits/val/benign_full.jsonl.zst` (real multi-site Chrome traffic) mixed with 1–5% `02_splits/val/attacks_in_scope.jsonl.zst` through `scripts/profile/profile.sh` to measure realistic instructions/request, ByteProfile skip rate, and S3-FIFO cache hit rate.

---

## 3. Enabling Weekly Auto-Sync to Public HuggingFace

In the `wafi-datasets` GitHub repository settings:
1. **Settings → Secrets and variables → Actions → Secrets**: add `HF_TOKEN` (HuggingFace Write token).
2. **Settings → Secrets and variables → Actions → Variables**: set `HF_DATASET_REPO` (e.g. `huangyingting/wafi-datasets`).
3. `.github/workflows/weekly-sync.yml` runs automatically every **Monday 03:00 UTC** (and can be triggered manually via **Actions → Weekly Dataset Sync → Run workflow**):
   - Fetches latest upstream sources (including new Nuclei CVEs + CISA KEV),
   - Runs `wafi-ds build` + `wafi-ds verify` (fails fast if any leakage or shortcut check fails),
   - Publishes updated Parquet splits, HTTP `.jsonl.zst` splits, fuzz seeds, and HF Dataset Card to the public HuggingFace repo,
## 4. Triggering Free Multi-WAF Benchmarks from Private `wafi`

`huangyingting/wafi-datasets` provides two automated benchmark workflows using free public GitHub Actions runners:

1. **Competitor Matrix (`.github/workflows/benchmark-competitors.yml`)** — runs automatically **only when `weekly-sync.yml` produces a changed snapshot** (or via manual `workflow_dispatch`), evaluating `nginx-waf`, `caddy-waf`, `envoy-waf`, `openappsec-waf`, `safeline-waf`, and `libinjection` under identical baseline settings (`registry/benchmark_baseline.yaml` + `benchmarks/shared/waf.conf.in` + 5-check Fairness Gate).
2. **WaFi Reverse-Triggered Benchmark (`.github/workflows/benchmark-wafi.yml`)** — triggered exclusively via `repository_dispatch` (`eval-wafi`) or Owner `workflow_dispatch` (**never `pull_request`**).

### One-Time Setup on `huangyingting/wafi-datasets`
Configured automatically via a least-privilege **read-only SSH Deploy Key** (`WAFI_DEPLOY_KEY` secret paired with a read-only deploy key on `huangyingting/wafi`, zero write access and zero access to any other repo). Optionally add `WAFI_READ_TOKEN` if you want to pull private GHCR images or comment back onto private `wafi` PRs.

### Triggering from CLI or a 10-Line Workflow in `huangyingting/wafi`
```bash
# Trigger evaluation of branch/commit `dev` (merges against cached competitor baselines)
gh api repos/huangyingting/wafi-datasets/dispatches \
  -f event_type=eval-wafi \
  -f 'client_payload[wafi_ref]=dev' \
  -f 'client_payload[profiles]=wafi-waf,wafi-semantic,wafi-crs+semantic'

# Optional: pass a pre-built GHCR image (zero source checkout) and comment results back to a WaFi PR
gh api repos/huangyingting/wafi-datasets/dispatches \
  -f event_type=eval-wafi \
  -f 'client_payload[wafi_image]=ghcr.io/huangyingting/wafi:sha-abc1234' \
  -f 'client_payload[notify_repo]=huangyingting/wafi' \
  -f 'client_payload[notify_pr]=170'
```

### Where Results Are Published
- **Git Archive**: `baselines/snapshots/<snapshot_id>/<engine>__<suite>.json` + **`baselines/LEADERBOARD.md`**
- **Actions Summary**: rendered immediately in `$GITHUB_STEP_SUMMARY`
- **Pinned Tracking Issue**: appended as a single comment on the open `benchmark-report` Issue (zero issue spam), plus optional PR comment on `notify_repo#notify_pr`.


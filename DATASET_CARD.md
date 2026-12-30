# WaFi Datasets — Dataset Card

## 1. Purpose & Intended Use

`wafi-datasets` provides a single, deterministic, auditable data backbone serving three strictly separated workloads:

1. **External WAF Benchmarking (Track A — Air-Gapped)**: Unmodified external suites (`blazehttp`, `attackset_httpparams`, `attackset_csic2010`) evaluated verbatim and with protocol-split scoring (`400/413/414/431` protocol rejections separated from `403` WAF detections). **Never used for training or tuning.**
2. **Internal Evaluation, Regression & Profiling (Track B — Silver & Splits)**: Lossless Canonical HTTP v3 records split with mathematical zero-leakage guarantees (`train` ~70%, `val` ~10%, `locked_holdout` ~20%, `eval_temporal` 2025+ CVEs, plus `api_security`).
3. **ML Attack Detection Training (Track B — Gold ML Parquet)**: Value-level contextual records (`[SLOT:...] [METHOD:...] [KEY:...] <value>`) aligned with `wafi-inspect` and `wafi-guard` (DeBERTa-v3 CPU inference).

---

## 2. Anti-Leakage & Shortcut Mitigation Guarantees

Every build verified by `wafi-ds verify` enforces:

- **Zero Group Overlap**: Websites (`site:`), calendar days (`date:`), CVE IDs (`cve:`), endpoint skeletons (`wamm:`), and payload skeletons (`wt:`/`skel:`) never span splits.
- **Zero Exact Hash Overlap (Even Cross-Source)**: If an identical HTTP request (`raw_sha256`) appears in two sources, the highest-priority evaluation split (`eval_temporal > locked_holdout > val > train`) claims it exclusively.
- **Zero CVE Overlap**: No `CVE-ID` can exist in both `train` and `locked_holdout`/`eval_temporal`.
- **Cross-Track Dedup Gate**: Any `train` request or parameter value whose `raw_sha256`, `payload_skeleton`, or `value_skeleton` matches Track A external benchmarks is purged prior to Parquet export.
- **Zero Value-Hash Overlap**: No `value_sha256` present in `val`, `locked_holdout`, or `eval_temporal` is allowed in `train`.
- **Shortcut Sanitization**:
  - Anonymization hash tokens (`\b[a-z]_[0-9a-f]{8,}\b`) are replaced with `<ANON>` in ML views.
  - Shortcut headers (`Host`, `Connection`, `Sec-CH-UA*`) are excluded from value-level ML features.
  - Oversized binary uploads (`is_large_binary`) are excluded from text ML training while kept lossless in Silver HTTP.
  - Known noisy classes (`wamm` CWE-248/CWE-94 cross-labeled SQLi) and single-character `minimal_probe` rows are excluded from `semantic_cascade_v1` training while preserved for stratified evaluation in `locked_holdout`.
- **Train-Only Augmentation**: Evasion transforms (selective/double URL encoding, keyword case jitter, comment/whitespace substitution) run **only** on underrepresented `train` classes and never touch `val`, `locked_holdout`, or `eval_temporal`.

---

## 3. Holdout Immutability

`manifests/holdout_guard.json` pins `split_salt = "wafi-semantic-eval-v1"` and `temporal_cve_cutoff_year = 2025`. Core parity sources (`openappsec_legit`, `wamm`, `modsec30d`, `waftester`) preserve identical `locked_holdout` membership across rebuilds so snapshot baselines in `baselines/snapshots/` remain directly comparable over time.

# Multi-WAF Snapshot Trend (`eval_temporal_cves`)

Tracks genuine WAF detection (`403` TPR %) across weekly dataset snapshots (including newly disclosed 2025–2026+ CVEs).

![Multi-WAF Trend](./trend.svg)

| Engine | 20261230_v1.0 |
| --- | ---: |
| `caddy-waf` | **65.04%** |
| `envoy-waf` | **64.45%** |
| `libinjection` | **25.32%** |
| `nginx-waf` | **58.29%** |
| `openappsec-waf` | **72.99%** |
| `wafi-crs+semantic` | **72.49%** |
| `wafi-semantic` | **64.65%** |
| `wafi-waf` | **60.87%** |

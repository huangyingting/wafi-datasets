# Multi-WAF Snapshot Trend (`eval_temporal_cves`)

Tracks genuine WAF detection (`403` TPR %) across weekly dataset snapshots (including newly disclosed 2025–2026+ CVEs).

![Multi-WAF Trend](./trend.svg)

| Engine | 20261230_v1.0 | 20261230_v2.0 | 20261230_v2.1 |
| --- | ---: | ---: | ---: |
| `caddy-waf` | **65.04%** | **65.04%** | **65.04%** |
| `envoy-waf` | **64.45%** | **64.45%** | **64.45%** |
| `libinjection` | **25.32%** | **25.32%** | **25.32%** |
| `nginx-waf` | **58.29%** | **58.29%** | **58.29%** |
| `openappsec-waf` | **72.99%** | **72.89%** | **73.19%** |
| `wafi-crs+semantic` | **72.49%** | **66.83%** | - |
| `wafi-semantic` | **64.65%** | **61.97%** | - |
| `wafi-waf` | **60.87%** | **60.68%** | - |

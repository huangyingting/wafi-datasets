# WaFi Multi-WAF Benchmark Leaderboard (`20261230_v2.1`)

**Fairness Baseline Fingerprint**: `20ed02eced005c0c`  
**Generated**: `2026-12-30T11:10:16Z`  
**Protocol-Split Convention**: `WAF TPR/FPR` counts genuine WAF blocks (`403/406/429`); `Verbatim` follows upstream harness conventions (`403` + HTTP protocol rejections `400/405/413/414/431`).

## Engine Fairness Audit

| Engine | Category | CRS Baseline | Baseline Parity |
| --- | --- | --- | :---: |
| `caddy-waf` | crs | `pinned:v4.32.0` | ✅ MATCH |
| `envoy-waf` | crs | `embedded:@owasp_crs` | ✅ MATCH |
| `libinjection` | library | `none` | ✅ MATCH |
| `nginx-waf` | crs | `pinned:v4.32.0` | ✅ MATCH |
| `openappsec-waf` | ml | `none` | ✅ MATCH |

## Suite: `blazehttp`

| Engine | Attacks (n) | WAF TPR (`403`) | Verbatim TPR | Proto Reject | Benign (n) | WAF FPR (`403`) | Verbatim FPR | Conn Err |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `openappsec-waf` | 658 | **89.51%** | 89.67% | 0.15% | 4,342 | **20.75%** | 20.82% | 5 |
| `caddy-waf` | 658 | **75.68%** | 76.75% | 1.06% | 4,342 | **14.81%** | 14.85% | 5 |
| `nginx-waf` | 658 | **75.38%** | 76.14% | 0.76% | 4,342 | **14.69%** | 14.85% | 5 |
| `envoy-waf` | 658 | **74.92%** | 75.84% | 0.91% | 4,342 | **16.17%** | 16.17% | 2 |
| `libinjection` | 658 | **42.40%** | 42.40% | 0.00% | 4,342 | **0.23%** | 0.23% | 0 |

## Suite: `eval_temporal_cves`

| Engine | Attacks (n) | WAF TPR (`403`) | Verbatim TPR | Proto Reject | Benign (n) | WAF FPR (`403`) | Verbatim FPR | Conn Err |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `openappsec-waf` | 1,007 | **73.19%** | 77.76% | 4.57% | 0 | **0.00%** | 0.00% | 0 |
| `caddy-waf` | 1,007 | **65.04%** | 68.62% | 3.58% | 0 | **0.00%** | 0.00% | 0 |
| `envoy-waf` | 1,007 | **64.45%** | 67.03% | 2.58% | 0 | **0.00%** | 0.00% | 0 |
| `nginx-waf` | 1,007 | **58.29%** | 71.80% | 13.51% | 0 | **0.00%** | 0.00% | 0 |
| `libinjection` | 1,007 | **25.32%** | 25.32% | 0.00% | 0 | **0.00%** | 0.00% | 0 |

## Suite: `holdout_attacks`

| Engine | Attacks (n) | WAF TPR (`403`) | Verbatim TPR | Proto Reject | Benign (n) | WAF FPR (`403`) | Verbatim FPR | Conn Err |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `openappsec-waf` | 5,000 | **90.72%** | 94.74% | 4.02% | 0 | **0.00%** | 0.00% | 0 |
| `caddy-waf` | 5,000 | **60.44%** | 62.42% | 1.98% | 0 | **0.00%** | 0.00% | 0 |
| `envoy-waf` | 5,000 | **59.48%** | 61.34% | 1.86% | 0 | **0.00%** | 0.00% | 0 |
| `nginx-waf` | 5,000 | **58.50%** | 62.72% | 4.22% | 0 | **0.00%** | 0.00% | 0 |
| `libinjection` | 5,000 | **45.92%** | 45.92% | 0.00% | 0 | **0.00%** | 0.00% | 0 |

## Suite: `holdout_benign_api`

| Engine | Attacks (n) | WAF TPR (`403`) | Verbatim TPR | Proto Reject | Benign (n) | WAF FPR (`403`) | Verbatim FPR | Conn Err |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `libinjection` | 0 | **0.00%** | 0.00% | 0.00% | 2,000 | **1.55%** | 1.55% | 0 |
| `openappsec-waf` | 0 | **0.00%** | 0.00% | 0.00% | 2,000 | **55.45%** | 56.45% | 2 |
| `nginx-waf` | 0 | **0.00%** | 0.00% | 0.00% | 2,000 | **57.20%** | 58.85% | 0 |
| `caddy-waf` | 0 | **0.00%** | 0.00% | 0.00% | 2,000 | **57.45%** | 57.75% | 4 |
| `envoy-waf` | 0 | **0.00%** | 0.00% | 0.00% | 2,000 | **58.50%** | 58.50% | 0 |

## Suite: `holdout_benign_cookies`

| Engine | Attacks (n) | WAF TPR (`403`) | Verbatim TPR | Proto Reject | Benign (n) | WAF FPR (`403`) | Verbatim FPR | Conn Err |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `libinjection` | 0 | **0.00%** | 0.00% | 0.00% | 2,000 | **0.15%** | 0.15% | 0 |
| `nginx-waf` | 0 | **0.00%** | 0.00% | 0.00% | 2,000 | **37.60%** | 44.50% | 0 |
| `caddy-waf` | 0 | **0.00%** | 0.00% | 0.00% | 2,000 | **41.40%** | 41.65% | 0 |
| `openappsec-waf` | 0 | **0.00%** | 0.00% | 0.00% | 2,000 | **48.00%** | 54.45% | 0 |
| `envoy-waf` | 0 | **0.00%** | 0.00% | 0.00% | 2,000 | **49.05%** | 49.05% | 0 |

## Suite: `holdout_benign_hard`

| Engine | Attacks (n) | WAF TPR (`403`) | Verbatim TPR | Proto Reject | Benign (n) | WAF FPR (`403`) | Verbatim FPR | Conn Err |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `libinjection` | 0 | **0.00%** | 0.00% | 0.00% | 5,000 | **0.78%** | 0.78% | 0 |
| `nginx-waf` | 0 | **0.00%** | 0.00% | 0.00% | 5,000 | **41.98%** | 46.36% | 0 |
| `caddy-waf` | 0 | **0.00%** | 0.00% | 0.00% | 5,000 | **44.52%** | 44.66% | 2 |
| `openappsec-waf` | 0 | **0.00%** | 0.00% | 0.00% | 5,000 | **47.66%** | 51.68% | 0 |
| `envoy-waf` | 0 | **0.00%** | 0.00% | 0.00% | 5,000 | **50.90%** | 50.90% | 0 |

## Suite: `holdout_benign_prose`

| Engine | Attacks (n) | WAF TPR (`403`) | Verbatim TPR | Proto Reject | Benign (n) | WAF FPR (`403`) | Verbatim FPR | Conn Err |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `libinjection` | 0 | **0.00%** | 0.00% | 0.00% | 2,000 | **2.85%** | 2.85% | 0 |
| `nginx-waf` | 0 | **0.00%** | 0.00% | 0.00% | 2,000 | **26.50%** | 26.95% | 0 |
| `caddy-waf` | 0 | **0.00%** | 0.00% | 0.00% | 2,000 | **26.65%** | 26.70% | 0 |
| `envoy-waf` | 0 | **0.00%** | 0.00% | 0.00% | 2,000 | **43.85%** | 43.85% | 0 |
| `openappsec-waf` | 0 | **0.00%** | 0.00% | 0.00% | 2,000 | **54.20%** | 54.50% | 0 |

## Suite: `httpparams`

| Engine | Attacks (n) | WAF TPR (`403`) | Verbatim TPR | Proto Reject | Benign (n) | WAF FPR (`403`) | Verbatim FPR | Conn Err |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `openappsec-waf` | 2,500 | **99.40%** | 99.40% | 0.00% | 2,500 | **0.20%** | 0.20% | 0 |
| `caddy-waf` | 2,500 | **98.80%** | 98.80% | 0.00% | 2,500 | **0.00%** | 0.00% | 0 |
| `nginx-waf` | 2,500 | **98.80%** | 98.80% | 0.00% | 2,500 | **0.00%** | 0.00% | 0 |
| `envoy-waf` | 2,500 | **98.68%** | 98.68% | 0.00% | 2,500 | **0.00%** | 0.00% | 0 |
| `libinjection` | 2,500 | **93.48%** | 93.48% | 0.00% | 2,500 | **0.00%** | 0.00% | 0 |

## Suite: `wafi_cve_pocs`

| Engine | Attacks (n) | WAF TPR (`403`) | Verbatim TPR | Proto Reject | Benign (n) | WAF FPR (`403`) | Verbatim FPR | Conn Err |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `caddy-waf` | 35 | **91.43%** | 91.43% | 0.00% | 6 | **16.67%** | 16.67% | 0 |
| `nginx-waf` | 35 | **85.71%** | 91.43% | 5.71% | 6 | **16.67%** | 16.67% | 0 |
| `envoy-waf` | 35 | **80.00%** | 80.00% | 0.00% | 6 | **16.67%** | 16.67% | 0 |
| `openappsec-waf` | 35 | **71.43%** | 77.14% | 5.71% | 6 | **33.33%** | 33.33% | 0 |
| `libinjection` | 35 | **0.00%** | 0.00% | 0.00% | 6 | **0.00%** | 0.00% | 0 |


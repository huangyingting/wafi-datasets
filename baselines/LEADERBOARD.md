# WaFi Multi-WAF Benchmark Leaderboard (`20261230_v2.0`)

**Fairness Baseline Fingerprint**: `20ed02eced005c0c`  
**Generated**: `2026-12-30T08:55:25Z`  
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
| `openappsec-waf` | 658 | **89.36%** | 89.51% | 0.15% | 4,342 | **20.80%** | 20.87% | 5 |
| `caddy-waf` | 658 | **75.68%** | 76.75% | 1.06% | 4,342 | **14.81%** | 14.85% | 5 |
| `nginx-waf` | 658 | **75.38%** | 76.14% | 0.76% | 4,342 | **14.69%** | 14.85% | 5 |
| `envoy-waf` | 658 | **74.92%** | 75.84% | 0.91% | 4,342 | **16.17%** | 16.17% | 2 |
| `libinjection` | 658 | **42.40%** | 42.40% | 0.00% | 4,342 | **0.23%** | 0.23% | 0 |

## Suite: `eval_temporal_cves`

| Engine | Attacks (n) | WAF TPR (`403`) | Verbatim TPR | Proto Reject | Benign (n) | WAF FPR (`403`) | Verbatim FPR | Conn Err |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `openappsec-waf` | 1,007 | **72.89%** | 77.46% | 4.57% | 0 | **0.00%** | 0.00% | 0 |
| `caddy-waf` | 1,007 | **65.04%** | 68.62% | 3.58% | 0 | **0.00%** | 0.00% | 0 |
| `envoy-waf` | 1,007 | **64.45%** | 67.03% | 2.58% | 0 | **0.00%** | 0.00% | 0 |
| `nginx-waf` | 1,007 | **58.29%** | 71.80% | 13.51% | 0 | **0.00%** | 0.00% | 0 |
| `libinjection` | 1,007 | **25.32%** | 25.32% | 0.00% | 0 | **0.00%** | 0.00% | 0 |

## Suite: `holdout_attacks`

| Engine | Attacks (n) | WAF TPR (`403`) | Verbatim TPR | Proto Reject | Benign (n) | WAF FPR (`403`) | Verbatim FPR | Conn Err |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `openappsec-waf` | 5,000 | **91.28%** | 95.30% | 4.02% | 0 | **0.00%** | 0.00% | 0 |
| `caddy-waf` | 5,000 | **60.44%** | 62.42% | 1.98% | 0 | **0.00%** | 0.00% | 0 |
| `envoy-waf` | 5,000 | **59.48%** | 61.34% | 1.86% | 0 | **0.00%** | 0.00% | 0 |
| `nginx-waf` | 5,000 | **58.50%** | 62.72% | 4.22% | 0 | **0.00%** | 0.00% | 0 |
| `libinjection` | 5,000 | **45.92%** | 45.92% | 0.00% | 0 | **0.00%** | 0.00% | 0 |

## Suite: `holdout_benign_api`

| Engine | Attacks (n) | WAF TPR (`403`) | Verbatim TPR | Proto Reject | Benign (n) | WAF FPR (`403`) | Verbatim FPR | Conn Err |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `libinjection` | 0 | **0.00%** | 0.00% | 0.00% | 2,000 | **1.25%** | 1.25% | 0 |
| `openappsec-waf` | 0 | **0.00%** | 0.00% | 0.00% | 2,000 | **41.05%** | 41.90% | 3 |
| `nginx-waf` | 0 | **0.00%** | 0.00% | 0.00% | 2,000 | **56.90%** | 58.25% | 0 |
| `caddy-waf` | 0 | **0.00%** | 0.00% | 0.00% | 2,000 | **57.10%** | 57.35% | 4 |
| `envoy-waf` | 0 | **0.00%** | 0.00% | 0.00% | 2,000 | **57.85%** | 57.85% | 0 |

## Suite: `holdout_benign_cookies`

| Engine | Attacks (n) | WAF TPR (`403`) | Verbatim TPR | Proto Reject | Benign (n) | WAF FPR (`403`) | Verbatim FPR | Conn Err |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `libinjection` | 0 | **0.00%** | 0.00% | 0.00% | 2,000 | **0.30%** | 0.30% | 0 |
| `nginx-waf` | 0 | **0.00%** | 0.00% | 0.00% | 2,000 | **39.55%** | 45.45% | 0 |
| `caddy-waf` | 0 | **0.00%** | 0.00% | 0.00% | 2,000 | **42.80%** | 43.15% | 1 |
| `envoy-waf` | 0 | **0.00%** | 0.00% | 0.00% | 2,000 | **51.60%** | 51.60% | 0 |
| `openappsec-waf` | 0 | **0.00%** | 0.00% | 0.00% | 2,000 | **53.10%** | 58.45% | 0 |

## Suite: `holdout_benign_hard`

| Engine | Attacks (n) | WAF TPR (`403`) | Verbatim TPR | Proto Reject | Benign (n) | WAF FPR (`403`) | Verbatim FPR | Conn Err |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `libinjection` | 0 | **0.00%** | 0.00% | 0.00% | 5,000 | **0.92%** | 0.92% | 0 |
| `nginx-waf` | 0 | **0.00%** | 0.00% | 0.00% | 5,000 | **40.64%** | 45.22% | 0 |
| `caddy-waf` | 0 | **0.00%** | 0.00% | 0.00% | 5,000 | **43.16%** | 43.30% | 5 |
| `openappsec-waf` | 0 | **0.00%** | 0.00% | 0.00% | 5,000 | **46.44%** | 50.64% | 3 |
| `envoy-waf` | 0 | **0.00%** | 0.00% | 0.00% | 5,000 | **51.02%** | 51.02% | 0 |

## Suite: `holdout_benign_prose`

| Engine | Attacks (n) | WAF TPR (`403`) | Verbatim TPR | Proto Reject | Benign (n) | WAF FPR (`403`) | Verbatim FPR | Conn Err |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `libinjection` | 0 | **0.00%** | 0.00% | 0.00% | 2,000 | **2.35%** | 2.35% | 0 |
| `nginx-waf` | 0 | **0.00%** | 0.00% | 0.00% | 2,000 | **25.85%** | 26.45% | 0 |
| `caddy-waf` | 0 | **0.00%** | 0.00% | 0.00% | 2,000 | **26.00%** | 26.05% | 0 |
| `envoy-waf` | 0 | **0.00%** | 0.00% | 0.00% | 2,000 | **43.85%** | 43.85% | 0 |
| `openappsec-waf` | 0 | **0.00%** | 0.00% | 0.00% | 2,000 | **53.70%** | 54.10% | 0 |

## Suite: `httpparams`

| Engine | Attacks (n) | WAF TPR (`403`) | Verbatim TPR | Proto Reject | Benign (n) | WAF FPR (`403`) | Verbatim FPR | Conn Err |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `openappsec-waf` | 2,500 | **99.80%** | 99.80% | 0.00% | 2,500 | **0.20%** | 0.20% | 0 |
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
| `openappsec-waf` | 35 | **68.57%** | 74.29% | 5.71% | 6 | **33.33%** | 33.33% | 0 |
| `libinjection` | 35 | **0.00%** | 0.00% | 0.00% | 6 | **0.00%** | 0.00% | 0 |


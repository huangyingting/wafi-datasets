# WaFi Multi-WAF Benchmark Leaderboard (`20261230_v1.0`)

**Fairness Baseline Fingerprint**: `601d02ad9ed7d3ea`  
**Generated**: `2026-12-30T04:15:24Z`  
**Protocol-Split Convention**: `WAF TPR/FPR` counts genuine WAF blocks (`403/406/429`); `Verbatim` follows upstream harness conventions (`403` + HTTP protocol rejections `400/405/413/414/431`).

## Engine Fairness Audit

| Engine | Category | CRS Baseline | Baseline Parity |
| --- | --- | --- | :---: |
| `caddy-waf` | crs | `pinned:v4.32.0` | ✅ MATCH |
| `envoy-waf` | crs | `embedded:@owasp_crs` | ✅ MATCH |
| `libinjection` | library | `none` | ✅ MATCH |
| `nginx-waf` | crs | `pinned:v4.32.0` | ✅ MATCH |
| `openappsec-waf` | ml | `none` | ✅ MATCH |
| `wafi-crs+semantic` | hybrid | `pinned:v4.32.0` | ✅ MATCH |
| `wafi-semantic` | semantic | `none` | ✅ MATCH |
| `wafi-waf` | crs | `pinned:v4.32.0` | ✅ MATCH |

## Suite: `blazehttp`

| Engine | Attacks (n) | WAF TPR (`403`) | Verbatim TPR | Proto Reject | Benign (n) | WAF FPR (`403`) | Verbatim FPR | Conn Err |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `wafi-crs+semantic` | 658 | **94.38%** | 94.83% | 0.46% | 4,342 | **15.25%** | 15.36% | 5 |
| `wafi-semantic` | 658 | **89.82%** | 89.97% | 0.15% | 4,342 | **2.10%** | 2.10% | 5 |
| `openappsec-waf` | 658 | **89.21%** | 89.36% | 0.15% | 4,342 | **20.68%** | 20.75% | 5 |
| `caddy-waf` | 658 | **75.68%** | 76.75% | 1.06% | 4,342 | **14.81%** | 14.85% | 5 |
| `wafi-waf` | 658 | **75.53%** | 76.44% | 0.91% | 4,342 | **14.74%** | 14.85% | 5 |
| `nginx-waf` | 658 | **75.38%** | 76.14% | 0.76% | 4,342 | **14.69%** | 14.85% | 5 |
| `envoy-waf` | 658 | **74.92%** | 75.84% | 0.91% | 4,342 | **16.17%** | 16.17% | 2 |
| `libinjection` | 658 | **42.40%** | 42.40% | 0.00% | 4,342 | **0.23%** | 0.23% | 0 |

## Suite: `eval_temporal_cves`

| Engine | Attacks (n) | WAF TPR (`403`) | Verbatim TPR | Proto Reject | Benign (n) | WAF FPR (`403`) | Verbatim FPR | Conn Err |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `openappsec-waf` | 1,007 | **72.99%** | 77.56% | 4.57% | 0 | **0.00%** | 0.00% | 0 |
| `wafi-crs+semantic` | 1,007 | **72.49%** | 83.52% | 11.02% | 0 | **0.00%** | 0.00% | 0 |
| `caddy-waf` | 1,007 | **65.04%** | 68.62% | 3.58% | 0 | **0.00%** | 0.00% | 0 |
| `wafi-semantic` | 1,007 | **64.65%** | 66.73% | 2.09% | 0 | **0.00%** | 0.00% | 0 |
| `envoy-waf` | 1,007 | **64.45%** | 67.03% | 2.58% | 0 | **0.00%** | 0.00% | 0 |
| `wafi-waf` | 1,007 | **60.87%** | 72.10% | 11.22% | 0 | **0.00%** | 0.00% | 0 |
| `nginx-waf` | 1,007 | **58.29%** | 71.80% | 13.51% | 0 | **0.00%** | 0.00% | 0 |
| `libinjection` | 1,007 | **25.32%** | 25.32% | 0.00% | 0 | **0.00%** | 0.00% | 0 |

## Suite: `holdout_attacks`

| Engine | Attacks (n) | WAF TPR (`403`) | Verbatim TPR | Proto Reject | Benign (n) | WAF FPR (`403`) | Verbatim FPR | Conn Err |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `wafi-crs+semantic` | 5,000 | **94.64%** | 96.74% | 2.10% | 0 | **0.00%** | 0.00% | 0 |
| `openappsec-waf` | 5,000 | **90.94%** | 95.48% | 4.54% | 0 | **0.00%** | 0.00% | 0 |
| `wafi-semantic` | 5,000 | **86.40%** | 88.38% | 1.98% | 0 | **0.00%** | 0.00% | 0 |
| `wafi-waf` | 5,000 | **61.24%** | 63.34% | 2.10% | 0 | **0.00%** | 0.00% | 0 |
| `caddy-waf` | 5,000 | **60.96%** | 63.06% | 2.10% | 0 | **0.00%** | 0.00% | 0 |
| `envoy-waf` | 5,000 | **59.76%** | 61.82% | 2.06% | 0 | **0.00%** | 0.00% | 0 |
| `nginx-waf` | 5,000 | **58.30%** | 62.92% | 4.62% | 0 | **0.00%** | 0.00% | 0 |
| `libinjection` | 5,000 | **46.00%** | 46.00% | 0.00% | 0 | **0.00%** | 0.00% | 0 |

## Suite: `holdout_benign_hard`

| Engine | Attacks (n) | WAF TPR (`403`) | Verbatim TPR | Proto Reject | Benign (n) | WAF FPR (`403`) | Verbatim FPR | Conn Err |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `libinjection` | 0 | **0.00%** | 0.00% | 0.00% | 5,000 | **2.24%** | 2.24% | 0 |
| `wafi-semantic` | 0 | **0.00%** | 0.00% | 0.00% | 5,000 | **10.84%** | 10.84% | 0 |
| `openappsec-waf` | 0 | **0.00%** | 0.00% | 0.00% | 5,000 | **48.50%** | 54.16% | 0 |
| `nginx-waf` | 0 | **0.00%** | 0.00% | 0.00% | 5,000 | **51.00%** | 56.90% | 0 |
| `wafi-waf` | 0 | **0.00%** | 0.00% | 0.00% | 5,000 | **56.46%** | 56.72% | 0 |
| `caddy-waf` | 0 | **0.00%** | 0.00% | 0.00% | 5,000 | **56.52%** | 56.68% | 1 |
| `wafi-crs+semantic` | 0 | **0.00%** | 0.00% | 0.00% | 5,000 | **58.06%** | 58.32% | 0 |
| `envoy-waf` | 0 | **0.00%** | 0.00% | 0.00% | 5,000 | **62.80%** | 62.80% | 0 |

## Suite: `httpparams`

| Engine | Attacks (n) | WAF TPR (`403`) | Verbatim TPR | Proto Reject | Benign (n) | WAF FPR (`403`) | Verbatim FPR | Conn Err |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `openappsec-waf` | 2,500 | **99.36%** | 99.36% | 0.00% | 2,500 | **0.20%** | 0.20% | 0 |
| `wafi-crs+semantic` | 2,500 | **99.16%** | 99.16% | 0.00% | 2,500 | **0.00%** | 0.00% | 0 |
| `caddy-waf` | 2,500 | **98.80%** | 98.80% | 0.00% | 2,500 | **0.00%** | 0.00% | 0 |
| `nginx-waf` | 2,500 | **98.80%** | 98.80% | 0.00% | 2,500 | **0.00%** | 0.00% | 0 |
| `wafi-waf` | 2,500 | **98.80%** | 98.80% | 0.00% | 2,500 | **0.00%** | 0.00% | 0 |
| `envoy-waf` | 2,500 | **98.68%** | 98.68% | 0.00% | 2,500 | **0.00%** | 0.00% | 0 |
| `wafi-semantic` | 2,500 | **96.80%** | 96.80% | 0.00% | 2,500 | **0.00%** | 0.00% | 0 |
| `libinjection` | 2,500 | **93.48%** | 93.48% | 0.00% | 2,500 | **0.00%** | 0.00% | 0 |

## Suite: `wafi_cve_pocs`

| Engine | Attacks (n) | WAF TPR (`403`) | Verbatim TPR | Proto Reject | Benign (n) | WAF FPR (`403`) | Verbatim FPR | Conn Err |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `caddy-waf` | 35 | **91.43%** | 91.43% | 0.00% | 6 | **16.67%** | 16.67% | 0 |
| `wafi-crs+semantic` | 35 | **91.43%** | 91.43% | 0.00% | 6 | **16.67%** | 16.67% | 0 |
| `wafi-waf` | 35 | **91.43%** | 91.43% | 0.00% | 6 | **16.67%** | 16.67% | 0 |
| `wafi-semantic` | 35 | **85.71%** | 85.71% | 0.00% | 6 | **0.00%** | 0.00% | 0 |
| `nginx-waf` | 35 | **85.71%** | 91.43% | 5.71% | 6 | **16.67%** | 16.67% | 0 |
| `envoy-waf` | 35 | **80.00%** | 80.00% | 0.00% | 6 | **16.67%** | 16.67% | 0 |
| `openappsec-waf` | 35 | **71.43%** | 77.14% | 5.71% | 6 | **33.33%** | 33.33% | 0 |
| `libinjection` | 35 | **0.00%** | 0.00% | 0.00% | 6 | **0.00%** | 0.00% | 0 |


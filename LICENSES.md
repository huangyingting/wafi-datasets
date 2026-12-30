# Upstream Licenses & Redistribution Matrix

`wafi-datasets` tracks **only pipeline code, schemas, declarative registries, and SHA-256 lockfiles** in Git. Raw and generated binary corpora live outside Git (`artifacts/` and `$RAW_ROOT`) so every upstream license boundary is respected cleanly.

| Source ID | Track | Upstream Project | License | Redistribution Notes |
| --- | --- | --- | --- | --- |
| `openappsec_legit` | Lakehouse | `openappsec/waf-comparison-project` | Apache-2.0 | Real browser captures; keep private if site headers/cookies are unredacted |
| `openappsec_malicious` | Lakehouse | `openappsec` / `mgm-sp/WAF-Payload-Collection` | GPL-3.0 bundle (MIT payloads) | Keep internal or comply with GPL-3.0 if redistributing bundle |
| `wamm` | Lakehouse | CyShield WAMM 2026 | Academic / Public Research | Cite upstream; check terms before public redistribution |
| `modsec30d` | Lakehouse | Zenodo 17178461 (ModSecurity 30d) | CC-BY-4.0 | Attribution required |
| `waftester` | Lakehouse | waftester curated suites | MIT | Permissive with attribution |
| `nuclei_cves` | Lakehouse | `projectdiscovery/nuclei-templates` + CISA KEV | MIT + Public Domain (US Gov) | Permissive with attribution |
| `crs_regression` | Lakehouse | `coreruleset/coreruleset` | Apache-2.0 | Permissive with notice |
| `hf_aiwaf` | Lakehouse | `muneeburrahman/ai-waf-dataset` | Apache-2.0 | Permissive with notice |
| `payloads_curated` | Lakehouse | `PayloadsAllTheThings` + `SecLists` | MIT | Permissive with attribution |
| `blazehttp` | External (A) | `chaitin/blazehttp` | GPL-3.0 | Benchmark only; never redistributed in Git |
| `attackset_httpparams` | External (A) | `HttpParamsDataset` | MIT | Benchmark only |
| `attackset_csic2010` | External (A) | CSIC 2010 | Academic-Public | Benchmark only |

**Rule**: Keep `wafi-datasets` repository **private** whenever hosting or distributing pre-built `artifacts/` snapshots; only the code + declarative registry + lockfile structure should be opened publicly unless GPL/Academic sources are excluded from published bundles.

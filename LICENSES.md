# Upstream Licenses & Redistribution Matrix

`wafi-datasets` tracks **only pipeline code, schemas, declarative registries, and SHA-256 lockfiles** in Git. Raw and generated binary corpora live outside Git (`artifacts/` and `$RAW_ROOT`) so every upstream license boundary is respected cleanly.

| Source ID | Track | Upstream Project | License | Redistribution Notes |
| --- | --- | --- | --- | --- |
| `openappsec_legit` | Lakehouse | `openappsec/waf-comparison-project` | Apache-2.0 | Real browser captures; keep private if site headers/cookies are unredacted |
| `openappsec_malicious` | Lakehouse | `openappsec` / `mgm-sp/WAF-Payload-Collection` | GPL-3.0 bundle (MIT payloads) | Keep internal or comply with GPL-3.0 if redistributing bundle |
| `wamm` | Lakehouse | CyShield WAMM 2026 | Academic / Public Research | Cite upstream; check terms before public redistribution |
| `ghsa_advisories` | Lakehouse | `github/advisory-database` | CC-BY-4.0 | Attribution required |
| `github_docs` | Lakehouse | `github/docs` (content) | CC-BY-4.0 | Attribution required |
| `tldr_pages` | Lakehouse | `tldr-pages/tldr` (pages) | CC-BY-4.0 | Attribution required |
| `openapi_examples` | Lakehouse | `APIs-guru/openapi-directory` | CC0-1.0 | None |
| `text_to_sql` | Lakehouse | `gretelai/synthetic_text_to_sql` | Apache-2.0 | Permissive with notice |
| `aya_prompts` | Lakehouse | `CohereLabs/aya_dataset` | Apache-2.0 | Permissive with notice |
| `graphql_queries` | Lakehouse | `weaviate/WeaviateGraphQLGorilla` | MIT | Permissive with attribution |
| `database_queries` | Lakehouse | `robworks-software/database-query-logs-synthetic` | CC0-1.0 | None |
| `source_code` | Lakehouse | `bigcode/commitpackft` | MIT; rows MIT, Apache-2.0, BSD, ISC, CC0 or Unlicense | Rows with other licences are filtered out; `split_group` names the repository |
| `nemesida` | Lakehouse | `nemesida-waf/waf-bypass` | MIT | Permissive with attribution |
| `vps_honeypot` | Lakehouse | `masafykun/vps-attack-dataset` | CC-BY-4.0 | Attribution required |
| `finch_honeypot` | Fresh evaluation | `0x4D31/honeypot-data` | CC-BY-4.0 | Attribution required; source addresses are not kept |
| `flypaper_honeypot` | Fresh evaluation | `zer0contextlost/flypaper` | CC-BY-4.0 | Attribution required; source addresses are not kept |
| `afrog_pocs` | Fresh evaluation | `zan8in/afrog` | MIT | Permissive with attribution |
| `vulhub_pocs` | Fresh evaluation | `vulhub/vulhub` | MIT | Permissive with attribution |
| `oasst2_prompts` | Fresh evaluation | `OpenAssistant/oasst2` | Apache-2.0 | Permissive with notice |
| `kubernetes_docs` | Fresh evaluation | `kubernetes/website` | CC-BY-4.0 | Attribution required |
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

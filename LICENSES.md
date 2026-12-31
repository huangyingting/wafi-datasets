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
| `phpggc_objects` | Lakehouse | `ambionics/phpggc` (class and property names) | Apache-2.0 | Permissive with notice |
| `github_security_tests` | Lakehouse | Test suites and rules of about 540 GitHub repositories | MIT, Apache-2.0, BSD-3-Clause or ISC (see ATTRIBUTION.tsv) | Attribution required |
| `metasploit_requests` | Lakehouse | rapid7/metasploit-framework@1ec7a389df46 | BSD-3-Clause | Attribution required |
| `wstg_examples` | Lakehouse | OWASP/wstg@9a1d67e34ab8f8bfcea503699f0e603741e8cc77 | CC-BY-SA-4.0 | Attribution and share-alike: these values and anything derived from them stay CC-BY-SA-4.0 |
| `internet_noise` | Lakehouse | huggingface burpheart/Internet-background-noise@a92ffd4bb88d12a9c8860c375d4135fe24d0c4ce | Apache-2.0 | Attribution required |
| `indonesia_web_logs` | Lakehouse | Zenodo 10.5281/zenodo.20001206 | MIT | Attribution required |
| `http_tarpit` | Lakehouse | Zenodo 10.5281/zenodo.25794327 | CC-BY-4.0 | Attribution required |
| `sandbox_escape_snippets` | Lakehouse | huggingface justrunme/airlock-agent-security-corpus@a8a4af1901b3f1172e7ed15501e31da96267fc26; FINAL-Bench/Obfuscated-Shell-Gate@7ba07362b09a8d50b2bee1a7f94f3831c3e9984a | MIT and CC-BY-4.0 | Attribution required |
| `community_payloads` | Lakehouse | huggingface darkknight25/nosql_injection_dataset@1bbd2b2b2df18741021db1281b646f977c689715, polyglot_paylods_datasets@b6916c5434578867d718db795c921164d03f802b, Web_Application_Payloads_Dataset@e5d7e1e0fefc1ecae521eb296ab0d05bd3f021f7; sl4de/basilisk-webpentest@7baa8de211638fd339d89526c7111376c5c7bd5c | MIT | Attribution required |
| `wordpress_scans` | Lakehouse | Zenodo 10.5281/zenodo.21872151 | CC-BY-4.0 | Attribution required |
| `http_fixtures` | Lakehouse | Recorded requests in the tests of about 900 GitHub repositories | Permissive (see ATTRIBUTION.tsv) | Attribution required |
| `query_examples` | Lakehouse | Tests of XPath, LDAP, GraphQL, CouchDB and OpenSearch libraries | MIT or Apache-2.0 (see ATTRIBUTION.tsv) | Attribution required |
| `stackexchange_sql` | Lakehouse | Zenodo 10.5281/zenodo.24788306 (Stack Exchange Data Explorer) | CC-BY-SA-4.0 | Attribution and share-alike: these values and anything derived from them stay CC-BY-SA-4.0 |
| `mongodb_queries` | Lakehouse | huggingface MongoDB/AptMQL-Bench@06ba1f0f29b1947e67a343c204e6a9b5eede6b17 | CC-BY-SA-4.0 | Attribution and share-alike: these values and anything derived from them stay CC-BY-SA-4.0 |
| `search_queries` | Lakehouse | huggingface ethanning/deepresearchgym-agentic-search-logs@7ce5f63ec5d0c3bc58f93f673d3cd46b67b62f75 | CC-BY-4.0 | Attribution required |
| `citation_api_paths` | Lakehouse | Zenodo 10.5281/zenodo.20291127 (OpenCitations) | CC0-1.0 | Attribution required |
| `honeynet_2026` | Fresh evaluation | huggingface firstlightdog/bearbuilds-honeynet@bbde1f0cec93b9225a752474e2bf54b9e3300abd | CC-BY-4.0 | Attribution required |
| `mcp_honeypot_2026` | Fresh evaluation | huggingface browtastic1/freellms-honeypot@8eb33eaacec97ed4fc5f9614fa605fe7f4ae28c6; browtastic/freeagenticsandbox-logs@18125bb39a5a2a1153fee83e087074054a3956e4 | CC-BY-4.0 and CC0-1.0 | Attribution required |
| `agent_pentest_2026` | Fresh evaluation | huggingface kunalkushwaha/blackbox-web-pentest-sft@1cfb8834fc9e35a3adbe74829136c4ec48919fae | MIT | Attribution required |
| `waf_bench_2026` | Fresh evaluation | huggingface netgoat-ai/WAF-Bench@674f8bdcfc2d177beaf323cb80d3d889baaff063 | CC-BY-4.0 | Attribution required |
| `new_repo_attacks_2026` | Fresh evaluation | 50 GitHub repositories created after 2026-10-01 | MIT, Apache-2.0 or Unlicense (see ATTRIBUTION.tsv) | Attribution required |
| `web_apps_2026` | Fresh evaluation | huggingface earakely-scale/*Env-REA (50 datasets); Zenodo 10.5281/zenodo.25520108 | Apache-2.0 and CC-BY-4.0 | Attribution required |
| `new_repo_requests_2026` | Fresh evaluation | 60 GitHub repositories created after 2026-10-01 | Permissive (see ATTRIBUTION.tsv) | Attribution required |
| `vps_honeypot` | Lakehouse | `masafykun/vps-attack-dataset` | CC-BY-4.0 | Attribution required |
| `finch_honeypot` | Fresh evaluation | `0x4D31/honeypot-data` | CC-BY-4.0 | Attribution required; source addresses are not kept |
| `flypaper_honeypot` | Fresh evaluation | `zer0contextlost/flypaper` | CC-BY-4.0 | Attribution required; source addresses are not kept |
| `afrog_pocs` | Fresh evaluation | `zan8in/afrog` | MIT | Permissive with attribution |
| `vulhub_pocs` | Fresh evaluation | `vulhub/vulhub` | MIT | Permissive with attribution |
| `gotestwaf` | Fresh evaluation | `wallarm/gotestwaf` | MIT | Permissive with attribution |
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

## Values kept in this repository

`registry/mined/*.jsonl` holds single field values selected from the sources above, because extracting them again needs up to 1.5 GB of downloads per source. [`registry/mined/ATTRIBUTION.tsv`](registry/mined/ATTRIBUTION.tsv) lists every GitHub repository with its commit and licence. Changes made to the values: public IP addresses, host names and e-mail addresses are replaced by reserved example values, and near-duplicates are removed.

- `wstg_examples.jsonl`, `stackexchange_sql.jsonl` and `mongodb_queries.jsonl` are licensed under [CC-BY-SA-4.0](https://creativecommons.org/licenses/by-sa/4.0/). Keep them, and rows derived from them (`source` column), under that licence.
- Sources without a stated licence, with a non-commercial clause or under the GPL were not used, even when they were useful.

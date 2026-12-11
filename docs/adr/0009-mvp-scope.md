# ADR 0009: What v0.1 builds from the design notes, and what it defers

Status: accepted (v0.1.0)

Built: register schema; 11 premise kinds; Kleene evaluator; `check`, `diff`, `report` (Markdown, JSON, SARIF 2.1.0, OpenVEX 0.2), `enforce` (Rego), `explain`, `lint`, `init`, `kinds`, `schema`, `bench`; evidence receipts with SHA-256 digests; state-based grace; a GitHub composite action; a seeded benchmark gated in CI.

Changed on purpose:
- The demo PR breaks **two premises** that **three** exceptions rest on (one premise is shared by two exceptions). That shows the "one broken fact, many reopened risks" behaviour that a per-exception tool misses.
- `EXPIRED` is a fourth status (ADR 0002).
- `detect.rule_enabled` gained an optional `format` after the benchmark showed a name collision between a Sigma rule and a Splunk search.

Deferred: importers (DefectDojo, OpenVEX, Cloudflare `final.json`, Jira, Wiz), live collectors (AWS, Okta/Entra, K8s, SIEM APIs), `detect.rule_healthy` and `log.source_fresh`, EPSS and IAM-simulation kinds, signed receipts, model propose/adequacy commands, SCP/Kyverno output, the real-justification expressibility study (Excuse-200). The README's roadmap tracks these.

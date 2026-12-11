# Changelog

## v0.1.0 (2026-12-11)

First public release: a working MVP.

- Register format `caveat/v1alpha1` with a JSON Schema: sources, shared premises, exceptions with owner, finding, justification, expiry, grace, severity if broken, `require` expressions and optional VEX binding.
- 11 premise kinds: `tf.sg_no_public_ingress`, `tf.resource_private`, `tf.attr_equals`, `idp.group_members_subset`, `idp.group_max_members`, `sbom.version_not_in`, `sbom.component_absent`, `kev.not_listed`, `detect.rule_enabled`, `json.assert`, `attest.human`.
- Kleene three-valued evaluator with fail-closed evidence rules; statuses HOLDS, BROKEN, UNVERIFIED, EXPIRED; exit codes 0/1/2/3.
- Commands: `check`, `diff --tf-plan`, `report` (Markdown, JSON, SARIF 2.1.0, OpenVEX 0.2), `enforce --as rego`, `explain`, `lint`, `init`, `kinds`, `schema`, `bench`, `version`.
- Evidence receipts with SHA-256 digests of the register and each evidence file; deterministic output for a fixed `--now`.
- State file for grace periods.
- GitHub composite action for PR gating; CI with Go 1.22 and stable, OPA 1.0.0, loader fuzzing, demo and benchmark gates.
- Demo with real Terraform plans and the real CISA KEV catalog 2026.12.10.
- Lapse benchmark: 42 break scenarios, 24 benign controls; 0 false HOLDS, 0 false reopens.

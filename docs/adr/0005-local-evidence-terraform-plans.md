# ADR 0005: Local evidence files; Terraform plan JSON as the PR-time evidence

Status: accepted (v0.1.0)

## Decision
- Sources are local files or directories: Terraform `show -json` output (plan or state), IdP group exports (Caveat's normalised shape, Okta-style arrays, Microsoft Graph `value[]`), CycloneDX JSON, the CISA KEV feed, detection rules (Sigma YAML, Elastic rule JSON, Splunk `savedsearches.conf`), and any JSON for `json.assert`.
- For plans, the post-change values (`resource_changes[].change.after`) are evaluated and resources being deleted are ignored. `after_unknown` makes a value unknown. Configuration references (`configuration.root_module...expressions`) link standalone rules to their security group when the group's id is only known after apply.
- `caveat diff --tf-plan` evaluates the register twice, once with the current evidence and once with the plan in place of one Terraform source, and reports premises and exceptions whose value changes.
- The demo's two plans are real `terraform plan` output (Terraform 1.9.8, hashicorp/aws ~> 5.0), produced offline with mock credentials and `-refresh=false`. Nothing was applied.

## Consequences
In the demo the "current" evidence is the plan of `main` rather than state from a live account. In production, point the source at `terraform show -json` of state (or a fresh plan of the default branch) and let the nightly check run.

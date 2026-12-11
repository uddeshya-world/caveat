# Demo: one pull request, two dead excuses, three reopened risks

Run from the repo root: `make demo` (or `go build -o caveat ./cmd/caveat && ./scripts/demo.sh`).

| Exception | Excuse | Premises | After PR #214 |
|---|---|---|---|
| RA-101 Log4Shell on orders-api (VEX not_affected) | internal only | P-ORDERS-PRIVATE (shared) | BROKEN |
| RA-102 SSH open on bastion | behind the VPN, VPN has MFA | P-BASTION-VPN-ONLY, P-VPN-MFA (attestation) | BROKEN |
| RA-103 Missing authz on /admin/export (Cloudflare skill conditional finding) | internal only, four admins | P-ORDERS-PRIVATE (shared), P-ORDERS-ADMINS | BROKEN |
| RA-104 Text4Shell in billing-service (VEX not_affected) | fixed commons-text shipped | P-BILLING-COMMONS-TEXT-FIXED | HOLDS |
| RA-105 Suppressed encoded-PowerShell alerts | LSASS detection in Elastic or Splunk | P-LSASS-SIGMA or P-LSASS-SPLUNK | HOLDS |
| RA-106 libxml2 CVE-2025-32414 deferred | no known exploitation | P-LIBXML2-NOT-KEV | HOLDS |

## Evidence

- `evidence/terraform-main.plan.json`, `evidence/terraform-pr214.plan.json`: real `terraform show -json` output of `terraform/main` and `terraform/pr-partner-dashboard` (Terraform 1.9.8, hashicorp/aws ~> 5.0), planned offline with mock credentials and `-refresh=false`. Nothing was applied to any account.
- `evidence/kev.json`: the real CISA KEV catalog, version 2026.12.10 (1,825 entries), downloaded 11 Dec 2026.
- `evidence/okta-groups.json`, `evidence/sbom-billing.cdx.json`, `evidence/rules/`: hand-written demo data. The company, people and rule ids are fictional.

To regenerate the plans: `cd terraform/main && terraform init && terraform plan -refresh=false -out=tfplan && terraform show -json tfplan > ../../evidence/terraform-main.plan.json` (same for `pr-partner-dashboard`). New plans get a new timestamp and digest, so the golden files will change.

Try changing the evidence yourself: add a fifth member to `orders-admins` in `okta-groups.json`, set `enabled: false` in the Sigma rule, or change commons-text to `1.9` in the SBOM, and run `caveat check -r examples/demo/caveat.yaml --now 2026-12-11T06:00:00Z`.

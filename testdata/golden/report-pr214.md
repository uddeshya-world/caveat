# Caveat report: acme-payments risk register (demo)

Evaluated 2026-12-11T06:00:00Z by `caveat/dev`. Register `examples/demo/caveat.yaml` (`sha256:a11ac8f03871`).

**6 exception(s): 3 hold, 3 broken, 0 unverified, 0 expired. 3 must be reopened.**

| Status | Exception | Finding | Severity if broken | Why |
|---|---|---|---|---|
| ✘ BROKEN | **RA-101** Log4Shell on orders-api accepted until the Java 21 migration | CVE-2021-44228 on orders-api | critical | aws_lb.partner_dashboard is internet-facing (new in this plan): internal = false |
| ✘ BROKEN | **RA-102** SSH open on the bastion host | aws-ec2-sg-ssh-open on bastion | high | aws_security_group_rule.vendor_debug_ssh opens 22/tcp to 0.0.0.0/0 |
| ✘ BROKEN | **RA-103** Missing authorization check on /admin/export | security-audit-skill: missing authz on /admin/export (conditional) on orders-api | critical | aws_lb.partner_dashboard is internet-facing (new in this plan): internal = false |
| ✔ HOLDS | **RA-104** Text4Shell reported in billing-service image | CVE-2022-42889 on billing-service | high | excuse still holds |
| ✔ HOLDS | **RA-105** Suppressed "encoded PowerShell" alerts on build agents | win_powershell_encoded_cmd on build-agents | high | excuse still holds |
| ✔ HOLDS | **RA-106** libxml2 CVE-2025-32414 on report-worker deferred | CVE-2025-32414 on report-worker | medium | excuse still holds |

## Evidence

### ✘ RA-101: Log4Shell on orders-api accepted until the Java 21 migration

- Owner: orders-team@acme.example
- Excuse: "orders-api still ships log4j-core 2.14.1, but it is internal only. No internet traffic can reach it, so an attacker cannot send it a JNDI lookup string."
- Receipt: `sha256:7c2d717d54445adc8e25852308a31fd30f7823c4804e553279928b8fef394d2e`

| Premise | Kind | Value | Reason | Evidence |
|---|---|---|---|---|
| P-ORDERS-PRIVATE | `tf.resource_private` | ✘ false | aws_lb.partner_dashboard is internet-facing (new in this plan): internal = false | `examples/demo/evidence/terraform-pr214.plan.json sha256:3fb1deec6877 resource_changes["aws_lb.partner_dashboard"].change.after [internal = false]` |

### ✘ RA-102: SSH open on the bastion host

- Owner: platform@acme.example
- Excuse: "Port 22 is open on the bastion, but only to the corporate VPN range 10.8.0.0/16, and the VPN requires MFA."
- Receipt: `sha256:6f685b308837cb013a65cffc91300111c157c9e017060fbbc8085b8f08e2d429`

| Premise | Kind | Value | Reason | Evidence |
|---|---|---|---|---|
| P-BASTION-VPN-ONLY | `tf.sg_no_public_ingress` | ✘ false | aws_security_group_rule.vendor_debug_ssh opens 22/tcp to 0.0.0.0/0 | `examples/demo/evidence/terraform-pr214.plan.json sha256:3fb1deec6877 resource_changes["aws_security_group_rule.vendor_debug_ssh"].change.after [0.0.0.0/0]` |
| P-VPN-MFA | `attest.human` | ✔ true | attested by netsec-lead@acme.example on 2026-11-20 (valid until 2027-02-18): The corporate VPN enforces phishing-resistant MFA for every user. | `(register) [netsec-lead@acme.example @ 2026-11-20]` |

### ✘ RA-103: Missing authorization check on /admin/export

- Owner: orders-team@acme.example
- Excuse: "The audit marked this finding conditional ("Holds if: the admin API is reachable from outside the corporate network"). It is not: the admin API is internal only and only the four on-call SREs are in the orders-admins group."
- Receipt: `sha256:96e7ac68a5d640a63b432409da8ed0ff0519272857ffe46e93a9d60491d23847`

| Premise | Kind | Value | Reason | Evidence |
|---|---|---|---|---|
| P-ORDERS-PRIVATE | `tf.resource_private` | ✘ false | aws_lb.partner_dashboard is internet-facing (new in this plan): internal = false | `examples/demo/evidence/terraform-pr214.plan.json sha256:3fb1deec6877 resource_changes["aws_lb.partner_dashboard"].change.after [internal = false]` |
| P-ORDERS-ADMINS | `idp.group_members_subset` | ✔ true | all 4 member(s) of orders-admins are on the allow list | `examples/demo/evidence/okta-groups.json sha256:86b32a6669b4 groups[0].members [4 members]` |

### ✔ RA-104: Text4Shell reported in billing-service image

- Owner: billing-team@acme.example
- Excuse: "The scanner matched an old layer. The shipped image has commons-text 1.10.0, which is fixed, so the vulnerable code is not present."
- Receipt: `sha256:4af5503c9be82def8ca8d75ffebd1438f36e36052d187ea5302be754aaa907e6`

| Premise | Kind | Value | Reason | Evidence |
|---|---|---|---|---|
| P-BILLING-COMMONS-TEXT-FIXED | `sbom.version_not_in` | ✔ true | pkg:maven/org.apache.commons/commons-text: all 1 copy(ies) are outside >=1.5 <1.10.0 | `examples/demo/evidence/sbom-billing.cdx.json sha256:c5866107cb5e components[0] [commons-text@1.10.0]` |

### ✔ RA-105: Suppressed "encoded PowerShell" alerts on build agents

- Owner: soc@acme.example
- Excuse: "Build agents run encoded PowerShell all day, so the alert is noise. Credential theft on them is still caught by our LSASS-access detection, in Elastic (Sigma) or in Splunk."
- Receipt: `sha256:7329d4e4522a917c1401f5e31a3b5c9531ac27975d9e8fe7af9f737a33665d4e`

| Premise | Kind | Value | Reason | Evidence |
|---|---|---|---|---|
| P-LSASS-SIGMA | `detect.rule_enabled` | ✔ true | detection "7c3a1c5e-9b2f-4d0a-8e61-acme00000105" is present and enabled | `examples/demo/evidence/rules sha256:5f73de889a9e sigma/lsass_access_non_system.yml [sigma]` |
| P-LSASS-SPLUNK | `detect.rule_enabled` | ✔ true | detection "ACME - LSASS access by non-system process" is present and enabled | `examples/demo/evidence/rules sha256:5f73de889a9e splunk/savedsearches.conf:5 [splunk]` |

### ✔ RA-106: libxml2 CVE-2025-32414 on report-worker deferred

- Owner: reporting-team@acme.example
- Excuse: "Medium severity, no known exploitation in the wild. Deferred to the Q1 base-image refresh."
- Receipt: `sha256:b030602333c3d1bb8f0f58a206bb97de0f4d2e994e8ccd8101b358ef299b680b`

| Premise | Kind | Value | Reason | Evidence |
|---|---|---|---|---|
| P-LIBXML2-NOT-KEV | `kev.not_listed` | ✔ true | CVE-2025-32414 is not in CISA KEV catalog 2026.12.10 (1825 entries) | `examples/demo/evidence/kev.json sha256:3753f7a53e2c vulnerabilities [catalogVersion 2026.12.10]` |

## Sources

| Source | Type | Path | SHA-256 | Observed | Status |
|---|---|---|---|---|---|
| tf | terraform | `examples/demo/evidence/terraform-pr214.plan.json` | `sha256:3fb1deec6877` | 2026-12-11T05:44:12Z | ok |
| okta | idp-groups | `examples/demo/evidence/okta-groups.json` | `sha256:86b32a6669b4` | 2026-12-11T05:30:00Z | ok |
| sbom-billing | cyclonedx | `examples/demo/evidence/sbom-billing.cdx.json` | `sha256:c5866107cb5e` | 2026-12-10T22:15:00Z | ok |
| kev | kev | `examples/demo/evidence/kev.json` | `sha256:3753f7a53e2c` | 2026-12-10T20:48:33Z | ok |
| detections | detection-rules | `examples/demo/evidence/rules` | `sha256:5f73de889a9e` |  | ok |

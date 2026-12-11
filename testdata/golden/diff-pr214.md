## Caveat: does this change break an accepted risk?

**✘ Yes.** This change would silently invalidate accepted risks.

| | Exception | Before → After | Severity | Why |
|---|---|---|---|---|
| **blocks** | **RA-101** Log4Shell on orders-api accepted until the Java 21 migration | HOLDS → BROKEN | critical | aws_lb.partner_dashboard is internet-facing (new in this plan): internal = false |
| **blocks** | **RA-102** SSH open on the bastion host | HOLDS → BROKEN | high | aws_security_group_rule.vendor_debug_ssh opens 22/tcp to 0.0.0.0/0 |
| **blocks** | **RA-103** Missing authorization check on /admin/export | HOLDS → BROKEN | critical | aws_lb.partner_dashboard is internet-facing (new in this plan): internal = false |

| Premise | Kind | Before → After | Exceptions resting on it |
|---|---|---|---|
| P-BASTION-VPN-ONLY | `tf.sg_no_public_ingress` | true → false | RA-102 |
| P-ORDERS-PRIVATE | `tf.resource_private` | true → false | RA-101, RA-103 |

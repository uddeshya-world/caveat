# ADR 0003: Evidence rules

Status: accepted (v0.1.0)

Every premise kind follows these rules. They are enforced in code (`internal/premise`) and tested in `internal/premise/premise_test.go` and the Lapse benchmark.

1. **True only from evidence.** A premise is true only when its source file was read, parsed, and is fresh. Model output is never evidence.
2. **Failure is unknown.** A missing, unreadable, malformed or wrong-format file gives unknown. So does a source with `max_age` whose observation time is older than `max_age`, or that has no observation time at all. Observation time comes from the file (`timestamp` in Terraform JSON, `dateReleased` in KEV, `metadata.timestamp` in CycloneDX, `exported_at` in IdP exports) or from `observed_at` in the register.
3. **Closed world for negatives.** "Not reachable", "not present" and "only these" are checked over every path type the kind knows: IPv4 and IPv6 CIDRs; inline `ingress` blocks, `aws_security_group_rule` and `aws_vpc_security_group_ingress_rule`; new and existing resources. Paths the evidence cannot settle (prefix lists, values known only after apply, rules whose target group cannot be resolved, an instance whose public IP depends on the subnet) give unknown. Absence counts as evidence only when the source is declared complete (`complete: true`, or a CycloneDX composition with `aggregate: complete`).
4. **Already broken beats unknown.** If any known value breaks the premise, it is false even when other values are unknown.
5. **Human attestation is fenced.** `attest.human` needs a person, a date, a statement and a TTL of at most 90 days. It never yields false. Once it lapses it is unknown.
6. **Model drafts do not count.** A premise with `provenance: model` and no `ratified_by` is unknown, whatever the evidence says.
7. **Unknown past grace is reopened.** It counts in `summary.reopened` and makes `check` exit 2 (ADR 0004).

Deferred from the design notes: the two-independent-sources rule for high-severity premises and the model "adequacy checker". Both need live collectors or a model in the loop; v0.1 has neither (ADR 0006).

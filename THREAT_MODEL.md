# Caveat threat model (v0.1)

Caveat makes a security claim: "this accepted risk still rests on a true excuse". Anything that makes that claim wrong is in scope. The main failure to prevent is a **false HOLDS**: Caveat says an excuse holds when it does not.

## Assets

- The register: which risks are accepted, why, and which premises they rest on. It is a map of known weaknesses. Treat it like a vulnerability report.
- Evidence files: Terraform plans and state, group memberships, SBOMs, detection rules. Some are sensitive.
- Reports and receipts: what auditors and VEX consumers rely on.

## Trust boundary

Caveat trusts the evidence files you point it at. It does not authenticate them. A SHA-256 digest in every receipt shows which bytes produced a result, not who produced the bytes. Whoever can write the evidence can make a premise look true. Controls: produce evidence in CI from read-only roles, keep it in a protected location, review register changes like code, and use `max_age` so old files stop counting.

## Threats and mitigations

| # | Threat | Effect | Mitigation in v0.1 | Residual |
|---|---|---|---|---|
| T1 | Forged or edited evidence (e.g. a hand-edited plan) | false HOLDS | Digests in receipts; `max_age`; evidence produced by CI | No signatures or provenance attestation yet |
| T2 | Premise too narrow for the excuse (SG closed but IPv6, a standalone rule, a new LB) | false HOLDS | Closed-world checks over IPv4+IPv6, inline + standalone rules, new + existing resources; tag selectors; unknown for prefix lists, values known after apply, unresolved rule targets | Paths outside the kind (NACLs, peering, CDN origins, service mesh) are not modelled; documented per kind |
| T3 | Absence treated as proof (component not in a partial SBOM, rule missing from a partial export) | false HOLDS | Absence counts only with `complete: true` or a CycloneDX `complete` composition | Users can declare `complete` wrongly |
| T4 | Stale evidence | false HOLDS | `max_age` per source; observation time read from the file | Sources without `max_age` are trusted at any age; lint does not yet require it |
| T5 | Parser confusion (malformed JSON, wrong format, YAML tricks) | false HOLDS or crash | Unparseable evidence is unknown; register is schema-validated, unknown fields rejected, duplicate keys rejected; register loader fuzzed in CI | Evidence parsers are not fuzzed yet |
| T6 | Name collisions (two rules or groups with the same name) | wrong premise checked | Rule matching by id first; `format` scope on `detect.rule_enabled`; groups matched case-insensitively and merged | Merging same-named groups is conservative (more members can only break subset premises) |
| T7 | Model-drafted premises accepted unreviewed | wrong or weak premise | `provenance: model` without `ratified_by` is unknown; lint warns | A person can ratify a bad draft |
| T8 | Prompt injection via justification or ticket text into a drafting model | malicious premise | Drafting is outside the core; the skill treats text as data; output is YAML reviewed in a PR | Depends on the reviewer |
| T9 | Human attestation used to paper over checkable facts | false HOLDS | Max 90 days, never false, lint warns when an exception rests only on attestations | No enforcement that a collector-checkable fact uses a collector |
| T10 | Time-of-check gap: change applied out of band between checks | exposure window | `diff` before merge; nightly `check` | No event-driven trigger yet |
| T11 | Caveat as an attack target (register + evidence is a weakness map) | disclosure | No network, no writes outside `--out`, `--state`; no secrets needed | Protect the repo and CI artefacts |
| T12 | Generated Rego weaker than the premise | bypass of the guardrail | Rego tested against real plans in CI; deny messages cite the premise | Rego reads plan configuration only, same limits as T2 |
| T13 | Version comparison mistakes | false HOLDS for SBOM kinds | Documented simple ordering; unparseable versions are unknown; tests for pre-releases and build metadata | Ecosystem-specific orderings not modelled |
| T14 | Fail-open exit codes in CI (e.g. ignoring exit 2) | silent lapse | Distinct exit codes; the composite action propagates them | Pipeline owners can still `continue-on-error` |

## Out of scope for v0.1

Authentication, multi-tenant use, a server, signed releases, live API collectors (none exist), and anything that probes or attacks a host. Caveat never runs exploits or scans networks.

# Premise kinds (v0.1)

A premise is one checkable fact an excuse depends on. Each kind reads one type of evidence source, takes typed `params` (unknown params are rejected), and returns `true`, `false` or `unknown` with a reason and evidence pointers. The general rules are in [ADR 0003](adr/0003-evidence-rules.md). `caveat kinds` prints this list from the binary.

Common premise fields:

| Field | Meaning |
|---|---|
| `id` | Global id, unique across the register. Shared premises live in top-level `premises:` and are referenced with `- use: ID`. |
| `kind` | One of the kinds below. |
| `source` | Id of a source in `sources:` of the type the kind needs (none for `attest.human`). |
| `params` | Kind-specific, below. |
| `description` | Free text, copied into reports and Rego comments. |
| `provenance` | `human` (default) or `model`. A `model` premise without `ratified_by` is always unknown. |
| `ratified_by` | Who reviewed a model-drafted premise. |

Source fields: `id`, `type` (`terraform`, `idp-groups`, `cyclonedx`, `kev`, `detection-rules`, `json`), `path` (relative to the register), optional `max_age` (e.g. `7d`, `36h`), `observed_at` (overrides the time read from the file), `complete` (the export lists everything of its kind, so absence is evidence), `description`.

---

## `tf.sg_no_public_ingress` (source: `terraform`)

"Port 22 is only open to the VPN."

| Param | Required | Meaning |
|---|---|---|
| `security_group` | one of | Resource address, e.g. `aws_security_group.bastion` |
| `name` | one of | The group's `name` attribute |
| `ports` | no | Ports the excuse is about. Omitted = every port. |
| `allowed_cidrs` | no | Sources that are acceptable. Default: `10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, fc00::/7`. |

Collects ingress from inline `ingress` blocks, `aws_security_group_rule` (type `ingress`) and `aws_vpc_security_group_ingress_rule`, matched by known `security_group_id` or by a configuration reference to the group. Both `cidr_blocks` and `ipv6_cidr_blocks`. Protocol `-1`/`all` covers every port; ICMP never matches a port list. A CIDR that is not inside an allowed CIDR breaks the premise.

Unknown when: the group is not in the evidence; a matching rule uses a prefix list; a CIDR is known only after apply; a standalone rule's target group is unknown and unreferenced (it could be this group).

Not covered: NACLs, route tables, internet gateways, peering, CDN origins. A security group that admits the world on a private subnet still breaks the premise; that is deliberate.

## `tf.resource_private` (source: `terraform`)

"It's internal only."

| Param | Required | Meaning |
|---|---|---|
| `address` | one of | One resource address |
| `tags` | one of | Every *exposable* resource whose `tags` (or `tags_all`) include all these pairs |

Exposable types and the rule for each:

| Type | Private when | Unknown when |
|---|---|---|
| `aws_lb`, `aws_alb`, `aws_elb` | `internal = true` (unset counts as internet-facing, the AWS default) | `internal` known after apply |
| `aws_instance` | `associate_public_ip_address = false` | unset (the subnet decides) or known after apply |
| `aws_db_instance`, `aws_rds_cluster_instance` | `publicly_accessible = false` | unset or known after apply |
| `aws_eks_cluster` | `vpc_config[0].endpoint_public_access = false` | unset |
| `aws_s3_bucket_public_access_block` | all four flags `true` | a flag unset |
| `aws_lambda_function_url` | `authorization_type = AWS_IAM` | unset |
| `aws_api_gateway_rest_api` | endpoint type `PRIVATE` | |
| `aws_eip` | never (an Elastic IP is public) | |

With `tags`, matching zero exposable resources is unknown (absence of evidence). With `address`, a type not in the table is unknown. Resources being destroyed in a plan are ignored.

## `tf.attr_equals` (source: `terraform`)

"That setting is on." Params: `address`, `path` (dot path, `[n]` for list items, e.g. `vpc_config[0].endpoint_public_access`), `value` (any JSON value, compared canonically). Missing resource or attribute, or a value known after apply, is unknown.

## `idp.group_members_subset` (source: `idp-groups`)

"Only these people are admins." Params: `group`, `allowed` (list). Case-insensitive. Any member not in `allowed` breaks it; a group missing from the export is unknown.

Accepted export shapes:

```json
{"exported_at": "2026-12-11T05:30:00Z", "groups": [{"name": "orders-admins", "members": ["a@x", "b@x"]}]}
{"value": [{"displayName": "orders-admins", "members": [{"userPrincipalName": "a@x"}]}]}
[{"profile": {"name": "orders-admins"}, "members": [{"profile": {"login": "a@x"}}]}]
```

## `idp.group_max_members` (source: `idp-groups`)

"Only four people have it." Params: `group`, `max`.

## `sbom.version_not_in` (source: `cyclonedx`)

"We don't ship the vulnerable version." Params: `purl` (package URL **without** version, e.g. `pkg:maven/org.apache.commons/commons-text`) or `name` (+ optional `group`); `ranges`: list of ranges, any of which is vulnerable. A range is space- or comma-separated terms that must all hold: `">=2.0.0-beta9 <2.15.0"`. Ops: `= == != < <= > >=`.

Nested components are searched. Every copy is checked; any copy in range breaks it. A copy with no version, or one the comparator cannot tokenise, is unknown. If the component is absent: true for a complete SBOM, unknown otherwise.

Version comparison: numeric and alphabetic runs; numbers numerically; a pre-release after `-` sorts before its release (`2.0.0-beta9 < 2.0.0`); build metadata after `+` ignored; a leading `v` ignored. Ecosystem-specific rules (Maven qualifiers, Debian epochs and `~`) are not modelled.

## `sbom.component_absent` (source: `cyclonedx`)

"That library isn't in the image." Params: `purl` or `name` (+ `group`). Present anywhere = false. Absent = true only when the SBOM is complete.

## `kev.not_listed` (source: `kev`)

"No known exploitation in the wild." Param: `cve`. Source is the CISA KEV JSON feed (`https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`). Listed = false, with `dateAdded` and ransomware use in the reason. The catalog's `dateReleased` is the observation time, so `max_age` works.

## `detect.rule_enabled` (source: `detection-rules`)

"The EDR/SIEM rule will catch it." Params: `rule` (matches `id`, `rule_id`, `name`, `title` or a Splunk stanza name), optional `format` (`sigma`, `elastic`, `splunk`) to scope a name used in more than one tool.

Formats in the source directory: Sigma `.yml/.yaml` (`status: deprecated|unsupported` breaks it; enabled from a deployment field `enabled`, `x_enabled` or `disabled`; no field = unknown), Elastic rule `.json` (object or array; `enabled`), Splunk `savedsearches.conf` (`disabled = 1|true` breaks it; Splunk's default is enabled). A rule missing from a `complete: true` export is false (deleted or renamed); otherwise unknown. The directory digest covers every file.

Checks existence and enablement only, not that the rule still fires.

## `json.assert` (source: `json`)

Escape hatch for exports without a typed kind. Params: `path` (`$.a.b`, `[n]`, `[*]`, `.*`, `['key.with.dots']`), `op`, `value`, optional `quantifier` (`all`, default, or `any`).

Ops: `equals`, `not_equals`, `in`, `not_in`, `contains`, `not_contains`, `lt`, `lte`, `gt`, `gte`, `exists`, `absent`. A path matching nothing is unknown, except `absent` (true) and `exists` (false). Values that cannot be compared (a string with `gt`) are unknown.

## `attest.human` (no source)

A fact nothing can export yet. Params: `by`, `at` (date or RFC 3339), `ttl` (at most `90d`), `statement`. True from `at` until `at + ttl`; then unknown, never false. Dated in the future = unknown. `caveat lint` warns when an exception rests only on attestations.

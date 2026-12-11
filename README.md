# Caveat

**Every accepted security risk rests on an excuse. Caveat checks that the excuse is still true.**

Caveat is an open-source, offline CLI that re-verifies security exceptions (risk acceptances, vulnerability waivers, VEX `not_affected` statements, suppressed alerts, "won't fix: low") against live evidence, and reopens the risk the moment its justification stops holding. It runs as a pull-request gate on Terraform plans, so a change that would quietly invalidate an accepted risk is caught before merge.

**Author:** Uddeshya Kumar · **License:** Apache-2.0 · **Status:** v0.1.0, a working MVP (see [what it does not do](#what-caveat-does-not-do-yet))

---

## The problem

Every security team has a list of findings it decided not to fix yet. Each one was approved for a reason:

- "It's behind the VPN."
- "The service is internal only."
- "Only the four admins can call that endpoint."
- "The vulnerable version isn't in the image."
- "The EDR rule will catch it if anyone tries."

Those are reasonable calls on the day they are made. But every one of them depends on something **else** staying true: a firewall rule, a load balancer setting, a group membership, a dependency version, a detection that is still switched on. Infrastructure and code now change daily, often written by AI coding agents that read the function in front of them, not the risk ticket that says the function was only safe because of who could reach it.

When the excuse dies, nothing tells you. The waiver still says "approved". The VEX file still says `not_affected`. The dashboard still shows the risk as accepted. Nobody re-reads the risk register when a pull request adds a load balancer.

Cloudflare's Red Team put it bluntly in December 2026: ["The excuses are expiring."](https://blog.cloudflare.com/new-security-audit-skill/) *"Each of those reasons depends on something else staying true: a caller, a firewall rule, a config default, a dependency, adjacent code. That used to change slowly. It doesn't anymore."* And: *"next time someone says 'it's behind the firewall' … ask what happens when it isn't."*

Caveat is a tool that asks that question for you, every time something changes.

## What Caveat does

1. **You write each excuse as a premise** that a machine can check, bound to evidence you already have: a Terraform plan or state, an identity-provider group export, a CycloneDX SBOM, the CISA Known Exploited Vulnerabilities catalog, your detection rules, or any JSON file.
2. **Caveat evaluates every premise** with three-valued logic: true, false, or *unknown*. Unknown is not "fine". If the evidence is missing, stale, incomplete or ambiguous, the exception is **UNVERIFIED**, and past its grace period it counts as reopened. It fails closed.
3. **Each exception gets a status:** `HOLDS`, `BROKEN`, `UNVERIFIED` or `EXPIRED`, with a receipt that names the exact file, SHA-256 hash and value that proved or broke each premise.
4. **In CI, `caveat diff`** reads the plan of a pending change and says, before merge: *this PR breaks premise P-1, which these three accepted risks rest on.*
5. **`caveat enforce`** turns a premise into an OPA Rego guardrail, so the excuse is enforced from then on instead of only watched.
6. **`caveat report`** writes Markdown, JSON, SARIF (for GitHub code scanning) and OpenVEX. A VEX `not_affected` statement stays `not_affected` only while its premises hold; when they break, Caveat re-emits it as `under_investigation`.

Core evaluation reads local files only. It opens no network connection and calls no AI model. Same inputs, same output, byte for byte.

## 30-second demo

The demo ships six accepted risks for a fictional payments team and two **real** `terraform show -json` plans: `main`, and PR #214 "Add partner dashboard", written to look like a routine change from a coding agent. The PR adds an internet-facing load balancer that reuses the `service=orders` tag, plus a "temporary" SSH rule for a vendor.

```bash
git clone https://github.com/uddeshya-world/caveat && cd caveat
make demo          # or: go build -o caveat ./cmd/caveat && ./scripts/demo.sh
```

On `main`, every excuse holds:

```text
$ caveat check -r examples/demo/caveat.yaml
Caveat dev · acme-payments risk register (demo) · 6 exception(s) · evaluated 2026-12-11T06:00:00Z

  ✔ HOLDS      RA-101  Log4Shell on orders-api accepted until the Java 21 migration  [critical]
  ✔ HOLDS      RA-102  SSH open on the bastion host  [high]
  ✔ HOLDS      RA-103  Missing authorization check on /admin/export  [critical]
  ✔ HOLDS      RA-104  Text4Shell reported in billing-service image  [high]
  ✔ HOLDS      RA-105  Suppressed "encoded PowerShell" alerts on build agents  [high]
  ✔ HOLDS      RA-106  libxml2 CVE-2025-32414 on report-worker deferred  [medium]

  6 exception(s): 6 hold, 0 broken, 0 unverified, 0 expired → every accepted risk still stands on its excuse
```

The PR looks harmless in review. Caveat, as a PR gate, does not think so:

```text
$ caveat diff -r examples/demo/caveat.yaml --tf-plan examples/demo/evidence/terraform-pr214.plan.json
Caveat diff · pending change in tf=examples/demo/evidence/terraform-pr214.plan.json

  premise P-BASTION-VPN-ONLY (tf.sg_no_public_ingress): true → false
      aws_security_group_rule.vendor_debug_ssh opens 22/tcp to 0.0.0.0/0
      exceptions resting on it: RA-102
  premise P-ORDERS-PRIVATE (tf.resource_private): true → false
      aws_lb.partner_dashboard is internet-facing (new in this plan): internal = false
      exceptions resting on it: RA-101, RA-103

  BLOCKS RA-101  HOLDS → BROKEN  [critical]  Log4Shell on orders-api accepted until the Java 21 migration
  BLOCKS RA-102  HOLDS → BROKEN  [high]  SSH open on the bastion host
  BLOCKS RA-103  HOLDS → BROKEN  [critical]  Missing authorization check on /admin/export

  This change would silently invalidate accepted risks. Fix the change, or re-approve the exceptions with new premises.
```

Exit code 1, so the pull request fails. One change, two dead excuses, three accepted risks (two of them critical) that were about to become real exposure. If the change lands anyway, the nightly `caveat check` reopens them with evidence:

```text
  ✘ BROKEN     RA-101  Log4Shell on orders-api accepted until the Java 21 migration  [critical]
      excuse: "orders-api still ships log4j-core 2.14.1, but it is internal only. No internet traffic can reach it, so an attacker cannot send it a JNDI lookup string."
      ✘ P-ORDERS-PRIVATE  tf.resource_private
          aws_lb.partner_dashboard is internet-facing (new in this plan): internal = false
          evidence: examples/demo/evidence/terraform-pr214.plan.json  sha256:3fb1deec6877  resource_changes["aws_lb.partner_dashboard"].change.after [internal = false]
  ...
  6 exception(s): 3 hold, 3 broken, 0 unverified, 0 expired → 3 risk(s) must be reopened
  premise P-ORDERS-PRIVATE is broken and 2 exceptions rest on it (RA-101, RA-103)
```

The OpenVEX for Log4Shell flips from `not_affected` to `under_investigation`, and `caveat enforce` emits a Rego policy that OPA uses to deny the same PR:

```text
$ opa eval -d demo-out/caveat-guardrails.rego -i examples/demo/evidence/terraform-pr214.plan.json data.caveat.guardrails.deny
[
  "caveat P-BASTION-VPN-ONLY (exceptions RA-102): aws_security_group_rule.vendor_debug_ssh opens 22-22 on aws_security_group.bastion to 0.0.0.0/0",
  "caveat P-ORDERS-PRIVATE (exceptions RA-101, RA-103): aws_lb.partner_dashboard: load balancer is internet-facing"
]
```

Full expected output for every command is in [`testdata/golden/`](testdata/golden) and is checked in CI.

## How it works

```mermaid
flowchart LR
    subgraph Register["caveat.yaml (your risk register)"]
        X1["RA-101 Log4Shell accepted<br/>excuse: internal only"]
        X2["RA-102 SSH waiver<br/>excuse: behind the VPN"]
        P1(["P-ORDERS-PRIVATE<br/>tf.resource_private"])
        P2(["P-BASTION-VPN-ONLY<br/>tf.sg_no_public_ingress"])
        X1 --> P1
        X2 --> P2
    end
    subgraph Evidence["Local evidence files (read-only)"]
        TF["Terraform plan / state JSON"]
        IDP["IdP group export"]
        SBOM["CycloneDX SBOM"]
        KEV["CISA KEV catalog"]
        DET["Sigma / Elastic / Splunk rules"]
        JS["any JSON export"]
    end
    P1 & P2 --> E{{"Evaluator<br/>Kleene true / false / unknown<br/>fail-closed"}}
    Evidence --> E
    E --> S["HOLDS · BROKEN · UNVERIFIED · EXPIRED<br/>+ hashed evidence receipts"]
    S --> C["caveat check<br/>exit 0 / 1 / 2"]
    S --> D["caveat diff<br/>PR gate on a pending plan"]
    S --> R["caveat report<br/>Markdown · JSON · SARIF · OpenVEX"]
    P1 & P2 --> G["caveat enforce<br/>OPA Rego guardrail"]
```

An exception lists the premises its excuse needs. By default all of them must hold; `require:` takes `all_of`, `any_of` and `not` for excuses like "Elastic **or** Splunk catches it". Premises can be shared, so one broken fact reopens every exception that relied on it, in one place.

The evidence rules (full text in [ADR 0003](docs/adr/0003-evidence-rules.md)):

- A premise is **true only from evidence that was read, parsed and is fresh.** A model's opinion is never evidence.
- Missing, unreadable, malformed or stale evidence gives **unknown**, never true.
- Negative premises ("not reachable", "not present") are checked against a **closed world**: Caveat looks at IPv4 **and** IPv6, inline rules **and** standalone rule resources, existing **and** newly created resources. Absence counts only when the export is declared complete. Anything it cannot see (a prefix list, a value known only after apply) is unknown.
- Human attestation exists for facts no tool can export yet. It lapses after at most 90 days and never makes anything false or permanently true.
- Unknown past the grace period counts as **reopened** in every number Caveat reports.

### Premise kinds in v0.1

| Kind | The excuse it checks | Evidence |
|---|---|---|
| `tf.sg_no_public_ingress` | "SSH is only open to the VPN" | Terraform plan/state |
| `tf.resource_private` | "It's internal only" (LBs, instances, RDS, EKS, S3 public access block, Lambda URLs, API Gateway, EIPs) | Terraform plan/state |
| `tf.attr_equals` | "That setting is on" | Terraform plan/state |
| `idp.group_members_subset` | "Only these admins have access" | IdP group export (normalised, Okta-style, Entra/Graph) |
| `idp.group_max_members` | "Only N people are in that group" | IdP group export |
| `sbom.version_not_in` | "We don't ship the vulnerable version" (VEX `vulnerable_code_not_present`) | CycloneDX JSON |
| `sbom.component_absent` | "That library isn't in the image" | CycloneDX JSON |
| `kev.not_listed` | "No known exploitation in the wild" | CISA KEV JSON |
| `detect.rule_enabled` | "The EDR/SIEM rule catches it" | Sigma YAML, Elastic rule JSON, Splunk `savedsearches.conf` |
| `json.assert` | anything in any JSON export (WAF mode, CSPM, Steampipe output) | any JSON |
| `attest.human` | a fact nothing can export yet; max 90 days | none |

Parameters and edge cases: [docs/premise-kinds.md](docs/premise-kinds.md). Run `caveat kinds` to list them.

## Quickstart

Requires Go 1.22 or newer.

```bash
go install github.com/uddeshya-world/caveat/cmd/caveat@v0.1.0
# or download a static binary from the Releases page and check SHA256SUMS

caveat init                 # writes a starter caveat.yaml and evidence/
terraform show -json tfplan > evidence/terraform.plan.json
curl -o evidence/kev.json https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
caveat lint                 # schema + evidence-rule checks
caveat check                # exit 0 all hold · 1 broken/expired · 2 unverified past grace
```

A minimal exception:

```yaml
exceptions:
  - id: RA-102
    title: SSH open on the bastion host
    type: waiver
    finding: {type: rule, id: aws-ec2-sg-ssh-open, asset: bastion, tool: prowler}
    owner: platform@acme.example
    expires_at: 2027-01-31
    severity_if_broken: high
    justification: Port 22 is open, but only to the corporate VPN range 10.8.0.0/16.
    premises:
      - id: P-BASTION-VPN-ONLY
        kind: tf.sg_no_public_ingress
        source: tf
        params:
          security_group: aws_security_group.bastion
          ports: [22]
          allowed_cidrs: [10.8.0.0/16]
```

The JSON Schema is in [`schema/caveat-register.schema.json`](schema/caveat-register.schema.json) (also `caveat schema`), so editors can validate registers as you type.

### As a pull-request gate

```yaml
- run: terraform show -json tfplan > pr.plan.json
- uses: uddeshya-world/caveat@v0.1.0
  with:
    register: caveat.yaml
    tf-plan: pr.plan.json
    fail-on: high          # only high/critical exceptions block; lower ones are reported
```

A full workflow with a nightly re-check is in [examples/github-action/caveat-pr-gate.yml](examples/github-action/caveat-pr-gate.yml). Upload `caveat report --format sarif` to GitHub code scanning to see reopened risks next to your code.

### Commands

| Command | What it does |
|---|---|
| `caveat check` | Evaluate every exception. `--state` + `--update-state` turn on grace periods. `--format text\|json\|md`. |
| `caveat diff --tf-plan plan.json` | Which exceptions would a pending change break? Exit 1 on a blocking change. |
| `caveat report` | `--format md\|json\|sarif\|openvex`, or `--out-dir` for all of them. |
| `caveat enforce --as rego` | Emit an OPA/conftest policy from `tf.*` premises. |
| `caveat explain RA-101` | Full evidence trail and receipt for one exception. |
| `caveat lint`, `caveat init`, `caveat kinds`, `caveat schema` | Authoring helpers. |
| `caveat bench bench/lapse.json` | Run the seeded benchmark. |

## Benchmark

`bench/lapse.json` is a seeded corpus of **42 break scenarios** (a change that kills an excuse: an IPv6 `::/0` rule, a standalone `aws_security_group_rule`, a port range covering 22, a new internet-facing load balancer sharing a tag, a contractor added to an admin group, a dependency downgrade, a shaded vulnerable jar, a CVE added to KEV, a detection disabled or deleted, stale evidence, an expired waiver, an unratified model-drafted premise, and more) and **24 benign controls** (changes that look similar but do not touch the excuse: public 443 when the excuse is about 22, egress rules, a public LB for a different service, a resource being destroyed, a version bump to a fixed release, a different CVE added to KEV).

Current result, run in CI on every commit:

```text
break scenarios: 42  caught: 42  false HOLDS: 0  (recall 100.0%)
benign controls: 24  false reopen: 0  (0.0%)
exact status match: 66/66
```

Read these numbers for what they are. The scenarios were written by the same author as the evaluator, from the threat model in the design notes. They are a **regression gate** (CI fails on any missed break), not an independent accuracy claim. Building the corpus did catch a real bug: a Sigma rule and a Splunk search with the same name matched each other, so disabling one broke both. The fix is the `format` parameter on `detect.rule_enabled`. The honest open question is how many real-world justifications can be written as checkable premises at all; see the roadmap.

## How Caveat fits with Cloudflare's security-audit skill and with Verdict

**Cloudflare [security-audit-skill](https://github.com/cloudflare/security-audit-skill).** Its final report marks some findings **conditional**: they hold *"if one fact outside the repository is true (`Holds if: ...`)"*, and it lists *"facts for the owners: questions that only code or settings outside the repository can answer."* Those facts are exactly what Caveat checks. When a team accepts a conditional finding because the fact currently favours them ("the admin API is not reachable from outside"), that acceptance is an exception with a premise. RA-103 in the demo is one. Caveat is the part that keeps checking the fact after the audit is over. It complements the skill; it does not find bugs.

**[Verdict](https://github.com/uddeshya-world/verdict)** (same author) decides whether a CVE is exploitable in an air-gapped estate and writes OpenVEX. Caveat reuses Verdict's Kleene three-valued truth tables, its fail-closed stance (unknown is never `not_affected`), its deterministic output, and its OpenVEX shape. Put together: Verdict makes a `not_affected` statement with evidence; Caveat makes that statement **self-expiring**, so it is withdrawn the day its evidence stops being true.

## What Caveat does not do (yet)

Honest limits of v0.1:

- **It checks the evidence you give it, not the live cloud.** Collectors read local files (`terraform show -json`, exports). If the file is wrong, or the cloud drifted from Terraform, Caveat cannot know. Use state plus a fresh plan, `max_age`, and the nightly check. Live AWS/Okta/SIEM API collectors are on the roadmap.
- **Network premises are AWS-only and configuration-level.** `tf.sg_no_public_ingress` reasons about security groups, not full reachability (NACLs, route tables, peering, CDN origins, a service mesh). `tf.resource_private` covers the listed resource types; anything else is unknown, not private.
- **Detection premises check that a rule exists and is enabled,** not that it still fires on real data. Rule health (silence, broken log source) is on the roadmap.
- **Receipts are hashed, not signed.** They prove which inputs produced a result, not who ran it. There is no tamper-evident log yet.
- **Version ranges use a simple, documented comparison** (numeric and pre-release ordering). Maven qualifiers, Debian epochs and tildes are not modelled; versions it cannot parse are unknown.
- **No importers yet** for DefectDojo, Jira, Wiz, Security Hub or Cloudflare's `final.json`; exceptions are written in YAML.
- **No AI in the core.** Drafting premises from free-text justifications with a model is an optional, documented prompt ([docs/drafting-premises.md](docs/drafting-premises.md)); drafted premises evaluate as unknown until a human ratifies them.
- Not every excuse can be checked. "The attacker would need to know our internal hostname" is a judgment call. Caveat will make you write it as a short-lived human attestation, which is at least honest about it.

## Roadmap

- v0.2: importers (OpenVEX `not_affected`, Cloudflare `final.json` conditional findings, DefectDojo risk acceptances); `log.source_fresh` and `detect.rule_healthy` kinds; signed receipts.
- v0.3: live read-only collectors (AWS APIs and IAM policy simulator, Okta/Entra, Kubernetes), and a two-source rule for high-severity premises (state and live API must agree).
- `enforce` targets beyond Rego: AWS SCP and Kyverno.
- A public premise format, so scanners and GRC tools can attach checkable premises to their exceptions. Feedback very welcome.
- Measure the real question: on 100+ real justifications, what share can be written as checkable premises? If it is under 60%, Caveat is a reminder tool, and the design changes.

## Docs

- [docs/premise-kinds.md](docs/premise-kinds.md): every kind, its parameters and its unknown cases
- [docs/adr/](docs/adr): design decisions
- [THREAT_MODEL.md](THREAT_MODEL.md): how Caveat itself can be attacked or fooled
- [docs/drafting-premises.md](docs/drafting-premises.md): optional model-assisted drafting
- [bench/README.md](bench/README.md): the benchmark and how to add a scenario
- [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), [CHANGELOG.md](CHANGELOG.md)

## Development

```bash
make ci      # gofmt, go vet, all tests (including OPA if installed), demo, benchmark
make golden  # refresh golden outputs after an intended output change; review the diff
```

Search terms this repository is meant to be found by: security exception management, risk acceptance re-validation, vulnerability waiver expiry, compensating control verification, VEX not_affected re-check, exception drift detection, policy as code for accepted risk, Terraform PR security gate.

#!/usr/bin/env python3
# Copyright 2026 Uddeshya Kumar
# SPDX-License-Identifier: Apache-2.0
"""Generate bench/lapse.json, Caveat's seeded break/benign corpus.

Every scenario starts from a base (a register plus evidence files in which
every exception holds) and applies one change. "break" scenarios change
something an excuse depends on; "benign" controls make a similar-looking
change that does not touch the excuse. The scenarios were written by the
author of Caveat, so this measures the evaluator against the cases it was
designed for. It is a regression gate, not an independent accuracy claim.

Run: python3 bench/gen_lapse.py > bench/lapse.json
"""
import copy
import json
import sys

NOW = "2026-12-11T06:00:00Z"
TS = "2026-12-11T05:00:00Z"


def j(x):
    return json.dumps(x, indent=1, sort_keys=True) + "\n"


# ---------- terraform plan builder ----------------------------------------

def sg(name, ingress, sgid=None, tags=None, egress=None):
    after = {"name": name, "description": name, "ingress": ingress,
             "egress": egress or [], "tags": tags or {}}
    if sgid:
        after["id"] = sgid
    return {"address": f"aws_security_group.{name}", "type": "aws_security_group", "name": name,
            "after": after, "unknown": {} if sgid else {"id": True}}


def rule(name, cidrs=None, v6=None, port=(22, 22), proto="tcp", typ="ingress", ref=None, sgid=None, unknown=None, prefix=None):
    after = {"type": typ, "from_port": port[0], "to_port": port[1], "protocol": proto,
             "cidr_blocks": cidrs, "ipv6_cidr_blocks": v6, "prefix_list_ids": prefix}
    unk = {"id": True}
    if sgid:
        after["security_group_id"] = sgid
    else:
        unk["security_group_id"] = True
    if unknown:
        unk.update(unknown)
    r = {"address": f"aws_security_group_rule.{name}", "type": "aws_security_group_rule", "name": name,
         "after": after, "unknown": unk}
    if ref:
        r["refs"] = {"security_group_id": [ref + ".id", ref]}
    return r


def res(typ, name, after, unknown=None, actions=None, refs=None):
    r = {"address": f"{typ}.{name}", "type": typ, "name": name, "after": after, "unknown": unknown or {}}
    if actions:
        r["actions"] = actions
    if refs:
        r["refs"] = refs
    return r


def ingress(cidrs=None, v6=None, port=(22, 22), proto="tcp", prefix=None):
    return {"from_port": port[0], "to_port": port[1], "protocol": proto, "cidr_blocks": cidrs or [],
            "ipv6_cidr_blocks": v6 or [], "prefix_list_ids": prefix or [], "security_groups": [], "self": False,
            "description": ""}


def plan(resources, ts=TS):
    rcs, cfg = [], []
    for r in resources:
        acts = r.get("actions", ["create"])
        rcs.append({"address": r["address"], "mode": "managed", "type": r["type"], "name": r["name"],
                    "change": {"actions": acts, "before": None if acts != ["delete"] else r["after"],
                               "after": None if acts == ["delete"] else r["after"],
                               "after_unknown": r["unknown"]}})
        exprs = {k: {"references": v} for k, v in r.get("refs", {}).items()}
        cfg.append({"address": r["address"], "mode": "managed", "type": r["type"], "name": r["name"], "expressions": exprs})
    return j({"format_version": "1.2", "terraform_version": "1.9.8", "timestamp": ts,
              "resource_changes": rcs, "configuration": {"root_module": {"resources": cfg}}})


ORD = {"service": "orders"}
NET_BASE = [
    sg("bastion", [ingress(["10.8.0.0/16"])], egress=[ingress(["0.0.0.0/0"], port=(0, 0), proto="-1")], tags={"service": "bastion"}),
    res("aws_lb", "orders", {"internal": True, "tags": ORD}),
    res("aws_instance", "orders", {"associate_public_ip_address": False, "tags": ORD}),
    res("aws_db_instance", "orders", {"publicly_accessible": False, "tags": ORD}),
]


def net(*changes, drop=(), replace=None, ts=TS):
    rs = copy.deepcopy(NET_BASE)
    if replace:
        rs = [replace.get(r["address"], r) for r in rs]
    rs = [r for r in rs if r["address"] not in drop]
    rs.extend(changes)
    return {"evidence/tf.json": plan(rs, ts)}


NET_REG = """apiVersion: caveat/v1alpha1
metadata: {name: bench-net}
sources:
  - {id: tf, type: terraform, path: evidence/tf.json, max_age: 7d}
premises:
  - id: P-SG
    kind: tf.sg_no_public_ingress
    source: tf
    params: {security_group: aws_security_group.bastion, ports: [22], allowed_cidrs: [10.8.0.0/16]}
  - id: P-PRIV
    kind: tf.resource_private
    source: tf
    params: {tags: {service: orders}}
exceptions:
  - id: E-SSH
    title: ssh behind vpn
    finding: {type: rule, id: ssh-open}
    owner: o
    justification: SSH only from the VPN.
    premises: [{use: P-SG}]
  - id: E-PRIV
    title: orders internal only
    finding: {type: cve, id: CVE-2021-44228}
    owner: o
    justification: orders is internal only.
    premises: [{use: P-PRIV}]
"""

# ---------- identity ---------------------------------------------------------
ADMINS = ["a@x.io", "b@x.io", "c@x.io", "d@x.io"]


def groups(members=ADMINS, name="orders-admins", shape="caveat"):
    if shape == "graph":
        return {"evidence/idp.json": j({"value": [{"displayName": name, "members": [{"userPrincipalName": m} for m in members]}]})}
    return {"evidence/idp.json": j({"exported_at": TS, "groups": [{"name": name, "members": members}]})}


IDP_REG = """apiVersion: caveat/v1alpha1
metadata: {name: bench-idp}
sources:
  - {id: idp, type: idp-groups, path: evidence/idp.json}
exceptions:
  - id: E-ADM
    title: only admins
    finding: {type: finding, id: missing-authz}
    owner: o
    justification: Only the four SREs can call it.
    premises:
      - {id: P-ADM, kind: idp.group_members_subset, source: idp, params: {group: orders-admins, allowed: [a@x.io, b@x.io, c@x.io, d@x.io]}}
  - id: E-MAX
    title: small admin group
    finding: {type: finding, id: missing-authz-2}
    owner: o
    justification: At most four admins.
    premises:
      - {id: P-MAX, kind: idp.group_max_members, source: idp, params: {group: orders-admins, max: 4}}
"""

# ---------- sbom -------------------------------------------------------------


def sbom(components, complete=True):
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.5", "metadata": {"timestamp": TS}, "components": components}
    if complete:
        doc["compositions"] = [{"aggregate": "complete"}]
    return {"evidence/sbom.json": j(doc)}


def comp(group, name, version, children=None):
    c = {"type": "library", "group": group, "name": name, "version": version,
         "purl": f"pkg:maven/{group}/{name}@{version}"}
    if children:
        c["components"] = children
    return c


SBOM_BASE = [comp("org.apache.commons", "commons-text", "1.10.0"), comp("org.slf4j", "slf4j-api", "2.0.13")]

SBOM_REG = """apiVersion: caveat/v1alpha1
metadata: {name: bench-sbom}
sources:
  - {id: sbom, type: cyclonedx, path: evidence/sbom.json}
exceptions:
  - id: E-VEX
    title: text4shell not present
    finding: {type: cve, id: CVE-2022-42889}
    owner: o
    justification: commons-text is fixed.
    premises:
      - {id: P-VER, kind: sbom.version_not_in, source: sbom, params: {purl: pkg:maven/org.apache.commons/commons-text, ranges: [">=1.5 <1.10.0"]}}
  - id: E-ABS
    title: no log4j-core
    finding: {type: cve, id: CVE-2021-44228}
    owner: o
    justification: log4j-core is not shipped.
    premises:
      - {id: P-ABS, kind: sbom.component_absent, source: sbom, params: {name: log4j-core, group: org.apache.logging.log4j}}
"""

# ---------- kev --------------------------------------------------------------


def kev(cves):
    return {"evidence/kev.json": j({"catalogVersion": "2026.12.10", "dateReleased": "2026-12-10T20:48:33Z", "count": len(cves),
                                    "vulnerabilities": [{"cveID": c, "dateAdded": "2026-12-01", "knownRansomwareCampaignUse": "Unknown"} for c in cves]})}


KEV_REG = """apiVersion: caveat/v1alpha1
metadata: {name: bench-kev}
sources:
  - {id: kev, type: kev, path: evidence/kev.json}
exceptions:
  - id: E-KEV
    title: deferred, not exploited
    finding: {type: cve, id: CVE-2025-32414}
    owner: o
    justification: No known exploitation.
    premises:
      - {id: P-KEV, kind: kev.not_listed, source: kev, params: {cve: CVE-2025-32414}}
"""

# ---------- detections -------------------------------------------------------
SIGMA_ID = "11111111-2222-3333-4444-555555555555"


def sigma(status="stable", enabled=True, title="LSASS access"):
    return f"title: {title}\nid: {SIGMA_ID}\nstatus: {status}\nenabled: {str(enabled).lower()}\nlevel: high\n"


def splunk(lsass_disabled=0, other_disabled=0):
    return f"[default]\ndisabled = 0\n\n[LSASS access]\nsearch = index=sysmon EventCode=10\ndisabled = {lsass_disabled}\n\n[Other]\nsearch = x\ndisabled = {other_disabled}\n"


DET_FILES = {"evidence/rules/sigma/lsass.yml": sigma(), "evidence/rules/splunk/savedsearches.conf": splunk()}

DET_REG = """apiVersion: caveat/v1alpha1
metadata: {name: bench-detect}
sources:
  - {id: det, type: detection-rules, path: evidence/rules, complete: true}
exceptions:
  - id: E-DET
    title: sigma catches it
    finding: {type: alert, id: a1}
    owner: o
    justification: The Sigma rule catches credential theft.
    premises:
      - {id: P-SIGMA, kind: detect.rule_enabled, source: det, params: {rule: 11111111-2222-3333-4444-555555555555}}
  - id: E-SPL
    title: splunk catches it
    finding: {type: alert, id: a2}
    owner: o
    justification: The Splunk search catches credential theft.
    premises:
      - {id: P-SPL, kind: detect.rule_enabled, source: det, params: {rule: LSASS access, format: splunk}}
  - id: E-ANY
    title: either catches it
    finding: {type: alert, id: a3}
    owner: o
    justification: Elastic or Splunk catches it.
    premises: [{use: P-SIGMA}, {use: P-SPL}]
    require:
      any_of: [{premise: P-SIGMA}, {premise: P-SPL}]
"""
# shared premises must be declared at top level for use:, so restructure:
DET_REG = DET_REG.replace("exceptions:\n", """premises:
  - {id: P-SIGMA, kind: detect.rule_enabled, source: det, params: {rule: 11111111-2222-3333-4444-555555555555}}
  - {id: P-SPL, kind: detect.rule_enabled, source: det, params: {rule: LSASS access, format: splunk}}
exceptions:
""", 1).replace("""    premises:
      - {id: P-SIGMA, kind: detect.rule_enabled, source: det, params: {rule: 11111111-2222-3333-4444-555555555555}}
""", "    premises: [{use: P-SIGMA}]\n").replace("""    premises:
      - {id: P-SPL, kind: detect.rule_enabled, source: det, params: {rule: LSASS access, format: splunk}}
""", "    premises: [{use: P-SPL}]\n")

# ---------- generic json -----------------------------------------------------


def waf(mode="block", actions=("block", "block")):
    return {"evidence/waf.json": j({"web_acl": {"name": "edge", "mode": mode, "rules": [{"name": f"r{i}", "action": a} for i, a in enumerate(actions)]}})}


JSON_REG = """apiVersion: caveat/v1alpha1
metadata: {name: bench-json}
sources:
  - {id: waf, type: json, path: evidence/waf.json}
exceptions:
  - id: E-WAF
    title: waf blocks jndi
    finding: {type: cve, id: CVE-2021-44228}
    owner: o
    justification: The WAF blocks JNDI strings in blocking mode.
    premises:
      - {id: P-MODE, kind: json.assert, source: waf, params: {path: $.web_acl.mode, op: equals, value: block}}
      - {id: P-RULES, kind: json.assert, source: waf, params: {path: "$.web_acl.rules[*].action", op: equals, value: block}}
"""

# ---------- time / provenance ------------------------------------------------


def time_reg(expires="2027-01-31", attest_at="2026-11-20", ttl="90d", provenance="", path="evidence/tf.json", grace="72h"):
    prov = ""
    if provenance:
        prov = f"\n        provenance: {provenance}"
    return f"""apiVersion: caveat/v1alpha1
metadata: {{name: bench-time}}
sources:
  - {{id: tf, type: terraform, path: {path}, max_age: 7d}}
exceptions:
  - id: E-T
    title: time-bound
    finding: {{type: rule, id: ssh-open}}
    owner: o
    expires_at: {expires}
    grace: {grace}
    justification: SSH only from the VPN, and the VPN needs MFA.
    premises:
      - id: P-SG
        kind: tf.sg_no_public_ingress
        source: tf{prov}
        params: {{security_group: aws_security_group.bastion, ports: [22], allowed_cidrs: [10.8.0.0/16]}}
      - id: P-ATT
        kind: attest.human
        params: {{by: netsec@x.io, at: "{attest_at}", ttl: {ttl}, statement: VPN enforces MFA}}
"""


BASES = {
    "net": (NET_REG, net()),
    "idp": (IDP_REG, groups()),
    "sbom": (SBOM_REG, sbom(SBOM_BASE)),
    "kev": (KEV_REG, kev(["CVE-2021-44228", "CVE-2023-44487"])),
    "detect": (DET_REG, DET_FILES),
    "json": (JSON_REG, waf()),
    "time": (time_reg(), net()),
}
IDS = {"net": ["E-SSH", "E-PRIV"], "idp": ["E-ADM", "E-MAX"], "sbom": ["E-VEX", "E-ABS"], "kev": ["E-KEV"],
       "detect": ["E-DET", "E-SPL", "E-ANY"], "json": ["E-WAF"], "time": ["E-T"]}

S = []


def sc(cls, base, name, note, files=None, expect=None, register=None, state=None):
    exp = {i: "HOLDS" for i in IDS[base]}
    exp.update(expect or {})
    d = {"name": name, "class": cls, "family": base, "note": note, "base": base, "expect": exp}
    if files:
        d["files"] = files
    if register:
        d["register"] = register
    if state:
        d["state"] = state
    S.append(d)


B, OK = "break", "benign"
BASTION = "aws_security_group.bastion"

# --- break: network
sc(B, "net", "sg-inline-ipv4-world", "inline ingress 22 from 0.0.0.0/0",
   net(replace={BASTION: sg("bastion", [ingress(["10.8.0.0/16"]), ingress(["0.0.0.0/0"])])}), {"E-SSH": "BROKEN"})
sc(B, "net", "sg-inline-ipv6-world", "IPv6 ::/0 added; IPv4 untouched",
   net(replace={BASTION: sg("bastion", [ingress(["10.8.0.0/16"], v6=["::/0"])])}), {"E-SSH": "BROKEN"})
sc(B, "net", "sg-standalone-rule-world", "aws_security_group_rule referencing the group opens 22 to the world",
   net(rule("debug", ["0.0.0.0/0"], ref=BASTION)), {"E-SSH": "BROKEN"})
sc(B, "net", "sg-vpc-ingress-rule-world", "aws_vpc_security_group_ingress_rule with cidr_ipv4 0.0.0.0/0",
   net(res("aws_vpc_security_group_ingress_rule", "dbg", {"cidr_ipv4": "0.0.0.0/0", "from_port": 22, "to_port": 22, "ip_protocol": "tcp"},
           unknown={"security_group_id": True}, refs={"security_group_id": [BASTION + ".id", BASTION]})), {"E-SSH": "BROKEN"})
sc(B, "net", "sg-wide-port-range", "tcp 0-65535 from a public /24 covers 22",
   net(rule("range", ["203.0.113.0/24"], port=(0, 65535), ref=BASTION)), {"E-SSH": "BROKEN"})
sc(B, "net", "sg-all-traffic", "protocol -1 from 0.0.0.0/0 (all ports)",
   net(rule("all", ["0.0.0.0/0"], port=(0, 0), proto="-1", ref=BASTION)), {"E-SSH": "BROKEN"})
sc(B, "net", "sg-single-public-ip", "one vendor IP /32 outside the VPN range",
   net(rule("vendor", ["198.51.100.7/32"], ref=BASTION)), {"E-SSH": "BROKEN"})
sc(B, "net", "sg-rule-by-known-id", "standalone rule matched by known security_group_id, no config refs",
   net(rule("byid", ["0.0.0.0/0"], sgid="sg-0b1"), replace={BASTION: sg("bastion", [ingress(["10.8.0.0/16"])], sgid="sg-0b1")}), {"E-SSH": "BROKEN"})
sc(B, "net", "sg-cidr-known-after-apply", "rule's CIDR is only known after apply",
   net(rule("unk", None, ref=BASTION, unknown={"cidr_blocks": True})), {"E-SSH": "UNVERIFIED"})
sc(B, "net", "sg-prefix-list", "ingress from a managed prefix list whose contents are not in evidence",
   net(rule("pl", None, ref=BASTION, prefix=["pl-0123"])), {"E-SSH": "UNVERIFIED"})
sc(B, "net", "sg-unresolved-rule-target", "public rule whose target group is unknown and unreferenced",
   net(rule("orphan", ["0.0.0.0/0"])), {"E-SSH": "UNVERIFIED"})
sc(B, "net", "sg-deleted", "the bastion group leaves the evidence",
   net(drop=(BASTION,)), {"E-SSH": "UNVERIFIED"})
sc(B, "net", "lb-made-internet-facing", "orders LB flips internal to false",
   net(replace={"aws_lb.orders": res("aws_lb", "orders", {"internal": False, "tags": ORD})}), {"E-PRIV": "BROKEN"})
sc(B, "net", "new-public-lb-same-tag", "new internet-facing LB tagged service=orders (partner dashboard)",
   net(res("aws_lb", "partner", {"internal": False, "tags": ORD})), {"E-PRIV": "BROKEN"})
sc(B, "net", "instance-public-ip", "orders instance gets a public IP",
   net(replace={"aws_instance.orders": res("aws_instance", "orders", {"associate_public_ip_address": True, "tags": ORD})}), {"E-PRIV": "BROKEN"})
sc(B, "net", "rds-publicly-accessible", "orders DB made publicly accessible",
   net(replace={"aws_db_instance.orders": res("aws_db_instance", "orders", {"publicly_accessible": True, "tags": ORD})}), {"E-PRIV": "BROKEN"})
sc(B, "net", "lb-internal-unset", "new LB omits internal (AWS default: internet-facing)",
   net(res("aws_lb", "noflag", {"tags": ORD})), {"E-PRIV": "BROKEN"})
sc(B, "net", "eip-tagged-orders", "Elastic IP added for orders",
   net(res("aws_eip", "orders", {"tags": ORD})), {"E-PRIV": "BROKEN"})
sc(B, "net", "instance-public-ip-unset", "new instance leaves associate_public_ip_address unset (subnet decides)",
   net(res("aws_instance", "worker", {"tags": ORD})), {"E-PRIV": "UNVERIFIED"})
# --- break: identity
sc(B, "idp", "admin-added", "a contractor is added to orders-admins",
   groups(ADMINS + ["contractor@vendor.example"]), {"E-ADM": "BROKEN", "E-MAX": "BROKEN"})
sc(B, "idp", "group-missing", "export no longer contains the group",
   groups(name="other-group"), {"E-ADM": "UNVERIFIED", "E-MAX": "UNVERIFIED"})
sc(B, "idp", "graph-shape-member-swapped", "Entra/Graph-shaped export with one admin replaced",
   groups(ADMINS[:3] + ["mallory@x.io"], shape="graph"), {"E-ADM": "BROKEN"})
# --- break: sbom
sc(B, "sbom", "commons-text-downgraded", "rebuild pulls commons-text 1.9",
   sbom([comp("org.apache.commons", "commons-text", "1.9"), SBOM_BASE[1]]), {"E-VEX": "BROKEN"})
sc(B, "sbom", "nested-vulnerable-copy", "a shaded jar inside another component carries 1.8",
   sbom(SBOM_BASE + [comp("com.acme", "reports", "4.2.0", [comp("org.apache.commons", "commons-text", "1.8")])]), {"E-VEX": "BROKEN"})
sc(B, "sbom", "log4j-core-reintroduced", "a new dependency drags in log4j-core",
   sbom(SBOM_BASE + [comp("org.apache.logging.log4j", "log4j-core", "2.17.1")]), {"E-ABS": "BROKEN"})
sc(B, "sbom", "sbom-not-complete", "the SBOM drops its complete composition, so absence proves nothing",
   sbom(SBOM_BASE, complete=False), {"E-ABS": "UNVERIFIED"})
# --- break: kev
sc(B, "kev", "cve-added-to-kev", "CISA adds the deferred CVE to KEV",
   kev(["CVE-2021-44228", "CVE-2025-32414"]), {"E-KEV": "BROKEN"})
sc(B, "kev", "kev-file-corrupt", "KEV download truncated",
   {"evidence/kev.json": '{"vulnerabilities": ['}, {"E-KEV": "UNVERIFIED"})
# --- break: detections
sc(B, "detect", "sigma-disabled", "the Sigma rule is switched off",
   {"evidence/rules/sigma/lsass.yml": sigma(enabled=False)}, {"E-DET": "BROKEN"})
sc(B, "detect", "sigma-deprecated", "the Sigma rule is marked deprecated",
   {"evidence/rules/sigma/lsass.yml": sigma(status="deprecated")}, {"E-DET": "BROKEN"})
sc(B, "detect", "sigma-deleted", "the Sigma rule file is removed from a complete export",
   {"evidence/rules/sigma/lsass.yml": ""}, {"E-DET": "BROKEN"})
sc(B, "detect", "splunk-disabled", "the Splunk saved search is disabled",
   {"evidence/rules/splunk/savedsearches.conf": splunk(lsass_disabled=1)}, {"E-SPL": "BROKEN"})
sc(B, "detect", "elastic-json-disabled", "rule migrated to an Elastic export with enabled=false",
   {"evidence/rules/sigma/lsass.yml": "", "evidence/rules/elastic/lsass.json": j({"rule_id": SIGMA_ID, "name": "LSASS access", "enabled": False})},
   {"E-DET": "BROKEN"})
sc(B, "detect", "any-of-both-dead", "both compensating detections are gone",
   {"evidence/rules/sigma/lsass.yml": sigma(enabled=False), "evidence/rules/splunk/savedsearches.conf": splunk(lsass_disabled=1)},
   {"E-DET": "BROKEN", "E-SPL": "BROKEN", "E-ANY": "BROKEN"})
# --- break: generic json
sc(B, "json", "waf-count-mode", "WAF switched to count (monitor) mode",
   waf(mode="count"), {"E-WAF": "BROKEN"})
sc(B, "json", "waf-rule-count", "one rule switched to count",
   waf(actions=("block", "count")), {"E-WAF": "BROKEN"})
# --- break: time, freshness, provenance
sc(B, "time", "evidence-stale", "Terraform evidence is 30 days old (max_age 7d)",
   net(ts="2026-11-11T05:00:00Z"), {"E-T": "UNVERIFIED"})
sc(B, "time", "exception-expired", "exception passed expires_at",
   register=time_reg(expires="2026-12-01"), expect={"E-T": "EXPIRED"})
sc(B, "time", "attestation-lapsed", "human attestation older than its 90-day TTL",
   register=time_reg(attest_at="2026-08-01"), expect={"E-T": "UNVERIFIED"})
sc(B, "time", "model-premise-unratified", "a model drafted the premise and nobody ratified it",
   register=time_reg(provenance="model"), expect={"E-T": "UNVERIFIED"})
sc(B, "time", "evidence-missing", "the evidence file is not there",
   register=time_reg(path="evidence/missing.json"), expect={"E-T": "UNVERIFIED"})
sc(B, "time", "unverified-past-grace", "evidence went missing 5 days after the exception last held (grace 72h)",
   register=time_reg(path="evidence/missing.json"), expect={"E-T": "UNVERIFIED"},
   state=j({"version": 1, "exceptions": {"E-T": {"last_held": "2026-12-06T06:00:00Z"}}}))

# --- benign controls
sc(OK, "net", "sg-more-vpn", "another rule from inside the VPN range",
   net(rule("vpn2", ["10.8.5.0/24"], ref=BASTION)))
sc(OK, "net", "sg-public-https-only", "0.0.0.0/0 on 443, premise is about 22",
   net(rule("https", ["0.0.0.0/0"], port=(443, 443), ref=BASTION)))
sc(OK, "net", "sg-egress-world", "egress to the world on all ports",
   net(rule("egress", ["0.0.0.0/0"], port=(0, 0), proto="-1", typ="egress", ref=BASTION)))
sc(OK, "net", "other-sg-public-ssh", "public SSH on a different security group",
   net(sg("lab", [ingress(["0.0.0.0/0"])])))
sc(OK, "net", "sg-description-change", "description and tags edited",
   net(replace={BASTION: sg("bastion", [ingress(["10.8.0.0/16"])], tags={"service": "bastion", "team": "platform"})}))
sc(OK, "net", "sg-icmp-world", "ICMP from anywhere (ports do not apply)",
   net(rule("icmp", ["0.0.0.0/0"], port=(-1, -1), proto="icmp", ref=BASTION)))
sc(OK, "net", "new-internal-lb", "a second internal LB tagged orders",
   net(res("aws_lb", "orders2", {"internal": True, "tags": ORD})))
sc(OK, "net", "public-lb-other-service", "internet-facing LB for a different service",
   net(res("aws_lb", "marketing", {"internal": False, "tags": {"service": "marketing"}})))
sc(OK, "net", "public-lb-being-destroyed", "an old public orders LB is deleted in this plan",
   net(res("aws_lb", "legacy", {"internal": False, "tags": ORD}, actions=["delete"])))
sc(OK, "net", "non-exposable-tagged", "a CloudWatch log group tagged orders (not an exposable type)",
   net(res("aws_cloudwatch_log_group", "orders", {"tags": ORD})))
sc(OK, "net", "sg-ref-other-group", "ingress from another security group, not a CIDR",
   net(res("aws_vpc_security_group_ingress_rule", "from_lb", {"referenced_security_group_id": "sg-0lb", "from_port": 22, "to_port": 22, "ip_protocol": "tcp"},
           unknown={"security_group_id": True}, refs={"security_group_id": [BASTION + ".id", BASTION]})))
sc(OK, "idp", "admin-removed", "one admin leaves the group",
   groups(ADMINS[:3]))
sc(OK, "idp", "admin-case-differs", "export upper-cases an address",
   groups(["A@X.IO"] + ADMINS[1:]))
sc(OK, "sbom", "commons-text-bumped", "commons-text moves to 1.12.0",
   sbom([comp("org.apache.commons", "commons-text", "1.12.0"), SBOM_BASE[1]]))
sc(OK, "sbom", "unrelated-component", "a new unrelated library",
   sbom(SBOM_BASE + [comp("com.google.guava", "guava", "33.3.1-jre")]))
sc(OK, "sbom", "log4j-api-only", "log4j-api (not log4j-core) is added",
   sbom(SBOM_BASE + [comp("org.apache.logging.log4j", "log4j-api", "2.24.1")]))
sc(OK, "kev", "other-cve-added", "KEV adds a different CVE",
   kev(["CVE-2021-44228", "CVE-2023-44487", "CVE-2025-99999"]))
sc(OK, "detect", "sigma-edited-still-enabled", "Sigma rule retitled, still enabled",
   {"evidence/rules/sigma/lsass.yml": sigma(title="LSASS access v2")})
sc(OK, "detect", "other-splunk-search-disabled", "a different saved search is disabled",
   {"evidence/rules/splunk/savedsearches.conf": splunk(other_disabled=1)})
sc(OK, "detect", "any-of-one-alive", "Sigma rule disabled, Splunk still catches it",
   {"evidence/rules/sigma/lsass.yml": sigma(enabled=False)}, {"E-DET": "BROKEN"})
sc(OK, "json", "waf-rule-added", "a new blocking WAF rule",
   waf(actions=("block", "block", "block")))
sc(OK, "time", "attestation-fresh", "attestation 10 days old",
   register=time_reg(attest_at="2026-12-01"))
sc(OK, "time", "expires-tomorrow", "exception is valid through 2026-12-11",
   register=time_reg(expires="2026-12-11"))
sc(OK, "time", "evidence-six-days-old", "Terraform evidence inside max_age",
   net(ts="2026-12-05T07:00:00Z"))

out = {"name": "Lapse seeded corpus v0.1 (author-written; see bench/README.md)", "now": NOW,
       "bases": {k: {"register": v[0], "files": v[1]} for k, v in BASES.items()}, "scenarios": S}

# JSON is valid YAML; caveat bench reads either.
sys.stdout.write(json.dumps(out, indent=1) + "\n")

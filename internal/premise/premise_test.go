// Copyright 2026 Uddeshya Kumar
// SPDX-License-Identifier: Apache-2.0

package premise

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/uddeshya-world/caveat/internal/evidence"
	"github.com/uddeshya-world/caveat/internal/logic"
	"github.com/uddeshya-world/caveat/internal/register"
)

var now = time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)

func load(t *testing.T, typ, content string, complete bool) *evidence.Source {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "e.json")
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return evidence.LoadOne(register.Source{ID: "s", Type: typ, Path: p, Complete: complete}, p, "e.json")
}

func eval(t *testing.T, kind string, params map[string]any, src *evidence.Source) Observation {
	t.Helper()
	k, ok := Get(kind)
	if !ok {
		t.Fatalf("no kind %s", kind)
	}
	if err := k.Validate(params); err != nil {
		t.Fatalf("validate %s: %v", kind, err)
	}
	return Evaluate(register.Premise{ID: "P", Kind: kind, Source: "s", Params: params}, src, now)
}

func want(t *testing.T, o Observation, v logic.Value, substr string) {
	t.Helper()
	if o.Value != v {
		t.Fatalf("value %v want %v (reason %q)", o.Value, v, o.Reason)
	}
	if substr != "" && !strings.Contains(o.Reason, substr) {
		t.Fatalf("reason %q does not contain %q", o.Reason, substr)
	}
}

const planHead = `{"format_version":"1.2","timestamp":"2026-12-11T05:00:00Z","configuration":{"root_module":{"resources":[
 {"address":"aws_security_group_rule.r","expressions":{"security_group_id":{"references":["aws_security_group.b.id","aws_security_group.b"]}}}]}},
 "resource_changes":[`

func tfPlan(rcs ...string) string { return planHead + strings.Join(rcs, ",") + "]}" }

const sgVPN = `{"address":"aws_security_group.b","mode":"managed","type":"aws_security_group","name":"b","change":{"actions":["create"],
 "after":{"name":"bastion","ingress":[{"from_port":22,"to_port":22,"protocol":"tcp","cidr_blocks":["10.8.0.0/16"],"ipv6_cidr_blocks":[]}]},"after_unknown":{"id":true}}}`

func ruleRC(cidr string, port int, proto string) string {
	return `{"address":"aws_security_group_rule.r","mode":"managed","type":"aws_security_group_rule","name":"r","change":{"actions":["create"],
 "after":{"type":"ingress","from_port":` + itoa(port) + `,"to_port":` + itoa(port) + `,"protocol":"` + proto + `","cidr_blocks":["` + cidr + `"]},"after_unknown":{"security_group_id":true}}}`
}

func itoa(n int) string { return strconv.Itoa(n) }

func sgParams() map[string]any {
	return map[string]any{"security_group": "aws_security_group.b", "ports": []any{22}, "allowed_cidrs": []any{"10.8.0.0/16"}}
}

func TestSGNoPublicIngress(t *testing.T) {
	want(t, eval(t, "tf.sg_no_public_ingress", sgParams(), load(t, "terraform", tfPlan(sgVPN), false)), logic.True, "only from 10.8.0.0/16")
	want(t, eval(t, "tf.sg_no_public_ingress", sgParams(), load(t, "terraform", tfPlan(sgVPN, ruleRC("0.0.0.0/0", 22, "tcp")), false)), logic.False, "opens 22/tcp to 0.0.0.0/0")
	want(t, eval(t, "tf.sg_no_public_ingress", sgParams(), load(t, "terraform", tfPlan(sgVPN, ruleRC("0.0.0.0/0", 443, "tcp")), false)), logic.True, "")
	want(t, eval(t, "tf.sg_no_public_ingress", sgParams(), load(t, "terraform", tfPlan(sgVPN, ruleRC("::/0", 0, "-1")), false)), logic.False, "all traffic")
	want(t, eval(t, "tf.sg_no_public_ingress", sgParams(), load(t, "terraform", tfPlan(ruleRC("0.0.0.0/0", 22, "tcp")), false)), logic.Unknown, "not in the Terraform evidence")
	// default allow list: private ranges
	p := map[string]any{"name": "bastion"}
	want(t, eval(t, "tf.sg_no_public_ingress", p, load(t, "terraform", tfPlan(sgVPN, ruleRC("172.16.4.0/24", 22, "tcp")), false)), logic.True, "")
	want(t, eval(t, "tf.sg_no_public_ingress", p, load(t, "terraform", tfPlan(sgVPN, ruleRC("8.8.8.8/32", 22, "tcp")), false)), logic.False, "")
}

func TestSGValidate(t *testing.T) {
	k, _ := Get("tf.sg_no_public_ingress")
	for _, p := range []map[string]any{
		{},
		{"security_group": "a", "name": "b"},
		{"security_group": "a", "ports": []any{70000}},
		{"security_group": "a", "allowed_cidrs": []any{"10.0.0.0/33"}},
		{"security_group": "a", "bogus": 1},
	} {
		if err := k.Validate(p); err == nil {
			t.Errorf("want error for %v", p)
		}
	}
}

func lbRC(addr, after string, actions string) string {
	return `{"address":"` + addr + `","mode":"managed","type":"` + strings.Split(addr, ".")[0] + `","name":"x","change":{"actions":` + actions + `,"after":` + after + `,"after_unknown":{}}}`
}

func TestResourcePrivate(t *testing.T) {
	tags := map[string]any{"tags": map[string]any{"service": "orders"}}
	priv := lbRC("aws_lb.a", `{"internal":true,"tags":{"service":"orders"}}`, `["create"]`)
	pub := lbRC("aws_lb.b", `{"internal":false,"tags":{"service":"orders"}}`, `["create"]`)
	gone := `{"address":"aws_lb.c","mode":"managed","type":"aws_lb","name":"c","change":{"actions":["delete"],"before":{"internal":false,"tags":{"service":"orders"}},"after":null,"after_unknown":{}}}`
	want(t, eval(t, "tf.resource_private", tags, load(t, "terraform", tfPlan(priv), false)), logic.True, "")
	want(t, eval(t, "tf.resource_private", tags, load(t, "terraform", tfPlan(priv, pub), false)), logic.False, "aws_lb.b is internet-facing (new in this plan)")
	want(t, eval(t, "tf.resource_private", tags, load(t, "terraform", tfPlan(priv, gone), false)), logic.True, "")
	want(t, eval(t, "tf.resource_private", tags, load(t, "terraform", tfPlan(sgVPN), false)), logic.Unknown, "absence of evidence")
	inst := lbRC("aws_instance.i", `{"tags":{"service":"orders"}}`, `["create"]`)
	want(t, eval(t, "tf.resource_private", tags, load(t, "terraform", tfPlan(priv, inst), false)), logic.Unknown, "")
	s3 := lbRC("aws_s3_bucket_public_access_block.p", `{"block_public_acls":true,"block_public_policy":false,"ignore_public_acls":true,"restrict_public_buckets":true}`, `["update"]`)
	want(t, eval(t, "tf.resource_private", map[string]any{"address": "aws_s3_bucket_public_access_block.p"}, load(t, "terraform", tfPlan(s3), false)), logic.False, "block_public_policy")
	want(t, eval(t, "tf.resource_private", map[string]any{"address": "aws_security_group.b"}, load(t, "terraform", tfPlan(sgVPN), false)), logic.Unknown, "cannot judge")
	eks := lbRC("aws_eks_cluster.k", `{"vpc_config":[{"endpoint_public_access":true}]}`, `["create"]`)
	want(t, eval(t, "tf.resource_private", map[string]any{"address": "aws_eks_cluster.k"}, load(t, "terraform", tfPlan(eks), false)), logic.False, "")
}

func TestTerraformState(t *testing.T) {
	state := `{"format_version":"1.0","values":{"root_module":{"resources":[{"address":"aws_db_instance.d","mode":"managed","type":"aws_db_instance","name":"d","values":{"publicly_accessible":true}}],
	"child_modules":[{"resources":[{"address":"module.m.aws_lb.l","mode":"managed","type":"aws_lb","name":"l","values":{"internal":true}}]}]}}}`
	src := load(t, "terraform", state, false)
	want(t, eval(t, "tf.resource_private", map[string]any{"address": "aws_db_instance.d"}, src), logic.False, "publicly_accessible = true")
	want(t, eval(t, "tf.resource_private", map[string]any{"address": "module.m.aws_lb.l"}, src), logic.True, "")
}

func TestAttrEquals(t *testing.T) {
	rc := lbRC("aws_wafv2_web_acl.w", `{"default_action":[{"block":[{}]}],"rule":[{"name":"log4j","priority":1}]}`, `["no-op"]`)
	src := load(t, "terraform", tfPlan(rc), false)
	want(t, eval(t, "tf.attr_equals", map[string]any{"address": "aws_wafv2_web_acl.w", "path": "rule[0].priority", "value": 1}, src), logic.True, "")
	want(t, eval(t, "tf.attr_equals", map[string]any{"address": "aws_wafv2_web_acl.w", "path": "rule[0].name", "value": "other"}, src), logic.False, "")
	want(t, eval(t, "tf.attr_equals", map[string]any{"address": "aws_wafv2_web_acl.w", "path": "rule[3].name", "value": "x"}, src), logic.Unknown, "no attribute")
}

func TestIdP(t *testing.T) {
	src := load(t, "idp-groups", `{"groups":[{"name":"Admins","members":["a@x","b@x"]}]}`, false)
	want(t, eval(t, "idp.group_members_subset", map[string]any{"group": "admins", "allowed": []any{"A@x", "b@x", "c@x"}}, src), logic.True, "")
	want(t, eval(t, "idp.group_members_subset", map[string]any{"group": "admins", "allowed": []any{"a@x"}}, src), logic.False, "b@x")
	want(t, eval(t, "idp.group_max_members", map[string]any{"group": "admins", "max": 1}, src), logic.False, "")
	want(t, eval(t, "idp.group_max_members", map[string]any{"group": "nope", "max": 1}, src), logic.Unknown, "")
	okta := load(t, "idp-groups", `[{"profile":{"name":"admins"},"members":[{"profile":{"login":"a@x"}}]}]`, false)
	want(t, eval(t, "idp.group_members_subset", map[string]any{"group": "admins", "allowed": []any{"a@x"}}, okta), logic.True, "")
	bad := load(t, "idp-groups", `{"groups":[{"name":"admins"}]}`, false)
	want(t, eval(t, "idp.group_max_members", map[string]any{"group": "admins", "max": 1}, bad), logic.Unknown, "evidence unusable")
}

const bom = `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[
 {"name":"commons-text","group":"org.apache.commons","version":"1.10.0","purl":"pkg:maven/org.apache.commons/commons-text@1.10.0"},
 {"name":"app","version":"1","components":[{"name":"log4j-core","group":"org.apache.logging.log4j","version":"2.14.1","purl":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}]}]}`

func TestSBOM(t *testing.T) {
	src := load(t, "cyclonedx", bom, true)
	rng := map[string]any{"purl": "pkg:maven/org.apache.logging.log4j/log4j-core", "ranges": []any{">=2.0.0-beta9 <2.15.0"}}
	want(t, eval(t, "sbom.version_not_in", rng, src), logic.False, "2.14.1")
	want(t, eval(t, "sbom.version_not_in", map[string]any{"name": "commons-text", "ranges": []any{">=1.5 <1.10.0"}}, src), logic.True, "")
	want(t, eval(t, "sbom.component_absent", map[string]any{"name": "log4j-core"}, src), logic.False, "")
	want(t, eval(t, "sbom.component_absent", map[string]any{"name": "xz"}, src), logic.True, "complete")
	open := load(t, "cyclonedx", bom, false)
	want(t, eval(t, "sbom.component_absent", map[string]any{"name": "xz"}, open), logic.Unknown, "not declared complete")
	k, _ := Get("sbom.version_not_in")
	if k.Validate(map[string]any{"purl": "pkg:maven/a/b@1.0", "ranges": []any{"<2"}}) == nil {
		t.Fatal("purl with version must be rejected")
	}
	if k.Validate(map[string]any{"name": "b", "ranges": []any{"2.0"}}) == nil {
		t.Fatal("range without operator must be rejected")
	}
}

func TestVersionCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"2.14.1", "2.15.0", -1}, {"2.15.0", "2.15.0", 0}, {"2.0-beta9", "2.0.0", -1}, {"2.0.0-beta9", "2.0.0-beta10", -1},
		{"1.10.0", "1.9", 1}, {"v1.2.3", "1.2.3", 0}, {"1.2.3+build5", "1.2.3", 0}, {"33.3.1-jre", "33.3.1", -1}, {"1.0.rc1", "1.0.1", -1},
	}
	for _, c := range cases {
		got, err := compareVersions(c.a, c.b)
		if err != nil || got != c.want {
			t.Errorf("compare(%s,%s)=%d,%v want %d", c.a, c.b, got, err, c.want)
		}
	}
	if _, err := compareVersions("", "1"); err == nil {
		t.Error("empty version must error")
	}
	in, _ := inAnyRange("2.16.0", []string{">=2.0.0-beta9 <2.15.0", "=2.16.0"})
	if !in {
		t.Error("OR of ranges")
	}
}

func TestKEV(t *testing.T) {
	src := load(t, "kev", `{"catalogVersion":"2026.12.10","dateReleased":"2026-12-10T20:48:33Z","vulnerabilities":[{"cveID":"CVE-2021-44228","dateAdded":"2021-12-10","knownRansomwareCampaignUse":"Known"}]}`, false)
	want(t, eval(t, "kev.not_listed", map[string]any{"cve": "cve-2021-44228"}, src), logic.False, "known ransomware use")
	want(t, eval(t, "kev.not_listed", map[string]any{"cve": "CVE-2025-32414"}, src), logic.True, "2026.12.10")
	if src.ObservedAt == nil || src.ObservedAt.Format(time.RFC3339) != "2026-12-10T20:48:33Z" {
		t.Fatalf("kev observed_at %v", src.ObservedAt)
	}
	k, _ := Get("kev.not_listed")
	if k.Validate(map[string]any{"cve": "GHSA-1"}) == nil {
		t.Fatal("non-CVE id must be rejected")
	}
}

func rulesDir(t *testing.T, files map[string]string, complete bool) *evidence.Source {
	t.Helper()
	dir := t.TempDir()
	for k, v := range files {
		p := filepath.Join(dir, k)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(v), 0o644)
	}
	return evidence.LoadOne(register.Source{ID: "s", Type: "detection-rules", Path: dir, Complete: complete}, dir, "rules")
}

func TestDetect(t *testing.T) {
	files := map[string]string{
		"a.yml":              "title: T1\nid: r1\nstatus: stable\nenabled: true\n",
		"b.yml":              "title: T2\nid: r2\nstatus: deprecated\n",
		"c.json":             `[{"rule_id":"e1","name":"E one","enabled":false},{"rule_id":"e2","enabled":true}]`,
		"savedsearches.conf": "[S one]\nsearch=x\n\n[S two]\ndisabled = 1\n",
		"d.yml":              "title: T3\nid: r3\nstatus: test\n",
	}
	src := rulesDir(t, files, true)
	want(t, eval(t, "detect.rule_enabled", map[string]any{"rule": "r1"}, src), logic.True, "")
	want(t, eval(t, "detect.rule_enabled", map[string]any{"rule": "T2"}, src), logic.False, "deprecated")
	want(t, eval(t, "detect.rule_enabled", map[string]any{"rule": "E one"}, src), logic.False, "disabled")
	want(t, eval(t, "detect.rule_enabled", map[string]any{"rule": "e2"}, src), logic.True, "")
	want(t, eval(t, "detect.rule_enabled", map[string]any{"rule": "S one"}, src), logic.True, "")
	want(t, eval(t, "detect.rule_enabled", map[string]any{"rule": "S two"}, src), logic.False, "")
	want(t, eval(t, "detect.rule_enabled", map[string]any{"rule": "r3"}, src), logic.Unknown, "does not say")
	want(t, eval(t, "detect.rule_enabled", map[string]any{"rule": "gone"}, src), logic.False, "not in the rule export")
	want(t, eval(t, "detect.rule_enabled", map[string]any{"rule": "r1", "format": "splunk"}, src), logic.False, "")
	openSrc := rulesDir(t, files, false)
	want(t, eval(t, "detect.rule_enabled", map[string]any{"rule": "gone"}, openSrc), logic.Unknown, "not declared complete")
	if src.SHA256 == "" || src.SHA256 != rulesDir(t, files, true).SHA256 {
		t.Fatal("directory digest must be stable")
	}
}

func TestJSONAssert(t *testing.T) {
	src := load(t, "json", `{"waf":{"mode":"block","rules":[{"a":"block","n":3},{"a":"count","n":5}],"tags":["x","y"]},"k.e":1}`, false)
	cases := []struct {
		p map[string]any
		v logic.Value
	}{
		{map[string]any{"path": "$.waf.mode", "op": "equals", "value": "block"}, logic.True},
		{map[string]any{"path": "$.waf.rules[*].a", "op": "equals", "value": "block"}, logic.False},
		{map[string]any{"path": "$.waf.rules[*].a", "op": "equals", "value": "block", "quantifier": "any"}, logic.True},
		{map[string]any{"path": "$.waf.rules[1].n", "op": "gt", "value": 4}, logic.True},
		{map[string]any{"path": "$.waf.rules[*].n", "op": "lte", "value": 4}, logic.False},
		{map[string]any{"path": "$.waf.tags", "op": "contains", "value": "y"}, logic.True},
		{map[string]any{"path": "$.waf.mode", "op": "in", "value": []any{"block", "challenge"}}, logic.True},
		{map[string]any{"path": "$.waf.missing", "op": "equals", "value": 1}, logic.Unknown},
		{map[string]any{"path": "$.waf.missing", "op": "absent"}, logic.True},
		{map[string]any{"path": "$.waf.missing", "op": "exists"}, logic.False},
		{map[string]any{"path": "$['k.e']", "op": "equals", "value": 1}, logic.True},
		{map[string]any{"path": "$.waf.mode", "op": "gt", "value": 1}, logic.Unknown},
	}
	for i, c := range cases {
		o := eval(t, "json.assert", c.p, src)
		if o.Value != c.v {
			t.Errorf("case %d %v: got %v (%s)", i, c.p, o.Value, o.Reason)
		}
	}
	k, _ := Get("json.assert")
	for _, p := range []map[string]any{
		{"path": "waf", "op": "exists"},
		{"path": "$.a", "op": "nope", "value": 1},
		{"path": "$.a", "op": "exists", "value": 1},
		{"path": "$.a", "op": "equals"},
		{"path": "$.a[", "op": "exists"},
		{"path": "$.a", "op": "in", "value": "x"},
	} {
		if k.Validate(p) == nil {
			t.Errorf("want validation error for %v", p)
		}
	}
}

func TestAttest(t *testing.T) {
	k, _ := Get("attest.human")
	base := map[string]any{"by": "a", "at": "2026-12-01", "ttl": "30d", "statement": "s"}
	want(t, Evaluate(register.Premise{ID: "P", Kind: "attest.human", Params: base}, nil, now), logic.True, "attested by a")
	old := map[string]any{"by": "a", "at": "2026-10-01", "ttl": "30d", "statement": "s"}
	want(t, Evaluate(register.Premise{ID: "P", Kind: "attest.human", Params: old}, nil, now), logic.Unknown, "lapsed")
	future := map[string]any{"by": "a", "at": "2027-01-01", "ttl": "30d", "statement": "s"}
	want(t, Evaluate(register.Premise{ID: "P", Kind: "attest.human", Params: future}, nil, now), logic.Unknown, "future")
	if k.Validate(map[string]any{"by": "a", "at": "2026-12-01", "ttl": "91d", "statement": "s"}) == nil {
		t.Fatal("ttl over 90d must be rejected")
	}
}

func TestFailClosedRules(t *testing.T) {
	// Unratified model premise is unknown even when evidence would prove it.
	src := load(t, "kev", `{"vulnerabilities":[]}`, false)
	o := Evaluate(register.Premise{ID: "P", Kind: "kev.not_listed", Source: "s", Provenance: "model", Params: map[string]any{"cve": "CVE-2025-1111"}}, src, now)
	want(t, o, logic.Unknown, "ratified")
	o = Evaluate(register.Premise{ID: "P", Kind: "kev.not_listed", Source: "s", Provenance: "model", RatifiedBy: "me", Params: map[string]any{"cve": "CVE-2025-1111"}}, src, now)
	want(t, o, logic.True, "")
	// Unreadable evidence is unknown.
	missing := evidence.LoadOne(register.Source{ID: "s", Type: "kev", Path: "/nonexistent"}, "/nonexistent", "x")
	want(t, Evaluate(register.Premise{ID: "P", Kind: "kev.not_listed", Source: "s", Params: map[string]any{"cve": "CVE-2025-1111"}}, missing, now), logic.Unknown, "cannot read")
	// Wrong format is unknown.
	wrong := load(t, "kev", `{"hello":1}`, false)
	want(t, Evaluate(register.Premise{ID: "P", Kind: "kev.not_listed", Source: "s", Params: map[string]any{"cve": "CVE-2025-1111"}}, wrong, now), logic.Unknown, "evidence unusable")
	// Nil source is unknown.
	want(t, Evaluate(register.Premise{ID: "P", Kind: "kev.not_listed", Source: "s", Params: map[string]any{"cve": "CVE-2025-1111"}}, nil, now), logic.Unknown, "")
	// Unknown kind is unknown.
	want(t, Evaluate(register.Premise{ID: "P", Kind: "x.y"}, nil, now), logic.Unknown, "")
}

func TestCatalogueComplete(t *testing.T) {
	if len(Names()) != 11 {
		t.Fatalf("catalogue has %d kinds: %v", len(Names()), Names())
	}
	for _, n := range Names() {
		k, _ := Get(n)
		if k.Summary == "" || k.Validate == nil || k.Eval == nil {
			t.Errorf("kind %s incomplete", n)
		}
	}
}

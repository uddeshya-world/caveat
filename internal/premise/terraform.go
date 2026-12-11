// Copyright 2026 Uddeshya Kumar
// SPDX-License-Identifier: Apache-2.0

package premise

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/uddeshya-world/caveat/internal/evidence"
)

// DefaultAllowedCIDRs are private address space: RFC 1918, CGNAT (often
// VPN pools), IPv6 unique-local. Anything outside counts as the internet.
var DefaultAllowedCIDRs = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"}

func init() {
	add(Kind{
		Name:       "tf.sg_no_public_ingress",
		SourceType: "terraform",
		Summary:    "An AWS security group admits ingress (on the given ports) only from allowed CIDRs. Covers inline ingress blocks, aws_security_group_rule and aws_vpc_security_group_ingress_rule, IPv4 and IPv6.",
		Validate: func(p map[string]any) error {
			if err := (spec{optional: []string{"security_group", "name", "ports", "allowed_cidrs"}}).check(p); err != nil {
				return err
			}
			if (pstr(p, "security_group") == "") == (pstr(p, "name") == "") {
				return fmt.Errorf("set exactly one of security_group (resource address) or name")
			}
			if err := needStr(p, "security_group", "name"); err != nil {
				return err
			}
			if _, err := pints(p, "ports"); err != nil {
				return err
			}
			cidrs, err := pstrs(p, "allowed_cidrs")
			if err != nil {
				return err
			}
			for _, c := range cidrs {
				if _, err := netip.ParsePrefix(c); err != nil {
					return fmt.Errorf("allowed_cidrs: %v", err)
				}
			}
			return nil
		},
		Eval: evalSGNoPublic,
	})
	add(Kind{
		Name:       "tf.resource_private",
		SourceType: "terraform",
		Summary:    "A resource (by address) or every exposable resource carrying the given tags is not internet-facing: load balancers internal, no public IP, RDS not publicly accessible, EKS endpoint private, S3 public access fully blocked, Lambda URLs IAM-only, API Gateway private.",
		Validate: func(p map[string]any) error {
			if err := (spec{optional: []string{"address", "tags"}}).check(p); err != nil {
				return err
			}
			_, hasA := p["address"]
			_, hasT := p["tags"]
			if hasA == hasT {
				return fmt.Errorf("set exactly one of address or tags")
			}
			if err := needStr(p, "address"); err != nil {
				return err
			}
			_, err := pmap(p, "tags")
			return err
		},
		Eval: evalResourcePrivate,
	})
	add(Kind{
		Name:       "tf.attr_equals",
		SourceType: "terraform",
		Summary:    "A resource attribute (dot path, [n] for list index) equals a value after the planned change.",
		Validate: func(p map[string]any) error {
			if err := (spec{required: []string{"address", "path", "value"}}).check(p); err != nil {
				return err
			}
			if err := needStr(p, "address", "path"); err != nil {
				return err
			}
			_, err := splitPath(pstr(p, "path"))
			return err
		},
		Eval: evalAttrEquals,
	})
}

// ---- security groups ----------------------------------------------------

type ingress struct {
	from, to int
	proto    string
	cidrs    []string
	prefix   []string // prefix lists: contents not in evidence
	where    string   // pointer
	owner    string   // resource address
	unknown  bool     // some field only known after apply
}

func evalSGNoPublic(p map[string]any, src *evidence.Source, _ time.Time) Observation {
	tf := src.TF
	sg := findSG(tf, p)
	label := pstr(p, "security_group")
	if label == "" {
		label = "security group named " + strconv.Quote(pstr(p, "name"))
	}
	if sg == nil {
		return unknown(label+" is not in the Terraform evidence; cannot show it is closed", fileRef(src, "", ""))
	}
	ports, _ := pints(p, "ports")
	allowed, _ := pstrs(p, "allowed_cidrs")
	if len(allowed) == 0 {
		allowed = DefaultAllowedCIDRs
	}
	rules, openQuestions := collectIngress(tf, sg)
	var bad []Ref
	var unk []Ref
	var reasons []string
	for _, rule := range rules {
		if !portHit(rule, ports) {
			continue
		}
		for _, c := range rule.cidrs {
			ok, err := cidrAllowed(c, allowed)
			if err != nil {
				unk = append(unk, fileRef(src, rule.where, c))
				continue
			}
			if !ok {
				bad = append(bad, fileRef(src, rule.where, c))
				reasons = append(reasons, fmt.Sprintf("%s opens %s to %s", rule.owner, portText(rule), c))
			}
		}
		if len(rule.prefix) > 0 {
			unk = append(unk, fileRef(src, rule.where, "prefix_list "+strings.Join(rule.prefix, ",")))
		}
		if rule.unknown {
			unk = append(unk, fileRef(src, rule.where, "(known after apply)"))
		}
	}
	if len(bad) > 0 {
		return broken(strings.Join(dedupe(reasons), "; "), bad...)
	}
	for _, q := range openQuestions {
		unk = append(unk, fileRef(src, q, "rule target known only after apply"))
	}
	if len(unk) > 0 {
		return unknown(fmt.Sprintf("%s: %d ingress source(s) cannot be checked from this evidence (prefix lists, values known only after apply, or rules whose target group is unresolved)", label, len(unk)), unk...)
	}
	return holds(fmt.Sprintf("%s admits %s only from %s (checked %d ingress rule(s), IPv4 and IPv6)", sg.Address, portsText(ports), strings.Join(allowed, ", "), len(rules)),
		fileRef(src, sg.Pointer, sg.Address))
}

func findSG(tf *evidence.Terraform, p map[string]any) *evidence.Resource {
	if a := pstr(p, "security_group"); a != "" {
		r := tf.Get(a)
		if r == nil || r.Type != "aws_security_group" {
			return nil
		}
		return r
	}
	name := pstr(p, "name")
	for i := range tf.Resources {
		r := &tf.Resources[i]
		if r.Type == "aws_security_group" && r.Values["name"] == name {
			return r
		}
	}
	return nil
}

// collectIngress returns every ingress rule that targets sg, plus pointers
// to standalone rules whose target cannot be resolved (closed world: those
// could be attached to sg).
func collectIngress(tf *evidence.Terraform, sg *evidence.Resource) ([]ingress, []string) {
	var out []ingress
	var open []string
	sgID, _ := sg.Values["id"].(string)
	inlineUnknown := sg.IsUnknown("ingress")
	for i, x := range anyList(sg.Values["ingress"]) {
		m, _ := x.(map[string]any)
		if m == nil {
			continue
		}
		out = append(out, ingress{
			from: intOf(m["from_port"]), to: intOf(m["to_port"]), proto: protoOf(m["protocol"]),
			cidrs:  append(strList(m["cidr_blocks"]), strList(m["ipv6_cidr_blocks"])...),
			prefix: strList(m["prefix_list_ids"]),
			where:  fmt.Sprintf("%s.ingress[%d]", sg.Pointer, i),
			owner:  sg.Address,
		})
	}
	if inlineUnknown {
		out = append(out, ingress{proto: "-1", where: sg.Pointer + ".ingress", owner: sg.Address, unknown: true})
	}
	for i := range tf.Resources {
		r := &tf.Resources[i]
		switch r.Type {
		case "aws_security_group_rule":
			if t, _ := r.Values["type"].(string); t != "ingress" {
				continue
			}
			if !targets(r, "security_group_id", sg, sgID) {
				if r.IsUnknown("security_group_id") && len(r.Refs["security_group_id"]) == 0 {
					open = append(open, r.Pointer)
				}
				continue
			}
			out = append(out, ingress{
				from: intOf(r.Values["from_port"]), to: intOf(r.Values["to_port"]), proto: protoOf(r.Values["protocol"]),
				cidrs:   append(strList(r.Values["cidr_blocks"]), strList(r.Values["ipv6_cidr_blocks"])...),
				prefix:  strList(r.Values["prefix_list_ids"]),
				where:   r.Pointer,
				owner:   r.Address,
				unknown: r.IsUnknown("cidr_blocks") || r.IsUnknown("ipv6_cidr_blocks"),
			})
		case "aws_vpc_security_group_ingress_rule":
			if !targets(r, "security_group_id", sg, sgID) {
				if r.IsUnknown("security_group_id") && len(r.Refs["security_group_id"]) == 0 {
					open = append(open, r.Pointer)
				}
				continue
			}
			var cidrs, pl []string
			if c, ok := r.Values["cidr_ipv4"].(string); ok && c != "" {
				cidrs = append(cidrs, c)
			}
			if c, ok := r.Values["cidr_ipv6"].(string); ok && c != "" {
				cidrs = append(cidrs, c)
			}
			if c, ok := r.Values["prefix_list_id"].(string); ok && c != "" {
				pl = append(pl, c)
			}
			out = append(out, ingress{
				from: intOf(r.Values["from_port"]), to: intOf(r.Values["to_port"]), proto: protoOf(r.Values["ip_protocol"]),
				cidrs: cidrs, prefix: pl, where: r.Pointer, owner: r.Address,
				unknown: r.IsUnknown("cidr_ipv4") || r.IsUnknown("cidr_ipv6"),
			})
		}
	}
	return out, open
}

func targets(r *evidence.Resource, attr string, sg *evidence.Resource, sgID string) bool {
	if r.RefersTo(attr, sg.Address) {
		return true
	}
	v, ok := r.Values[attr].(string)
	return ok && sgID != "" && v == sgID
}

func protoOf(v any) string {
	s := strings.ToLower(fmt.Sprint(v))
	switch s {
	case "-1", "all", "<nil>":
		return "-1"
	case "6":
		return "tcp"
	case "17":
		return "udp"
	}
	return s
}

func portHit(r ingress, ports []int) bool {
	if len(ports) == 0 || r.proto == "-1" {
		return true
	}
	if r.proto == "icmp" || r.proto == "icmpv6" || r.proto == "1" || r.proto == "58" {
		return false
	}
	for _, p := range ports {
		if r.from <= p && p <= r.to {
			return true
		}
	}
	return false
}

func portText(r ingress) string {
	if r.proto == "-1" {
		return "all traffic"
	}
	if r.from == r.to {
		return fmt.Sprintf("%d/%s", r.from, r.proto)
	}
	return fmt.Sprintf("%d-%d/%s", r.from, r.to, r.proto)
}

func portsText(ports []int) string {
	if len(ports) == 0 {
		return "all ports"
	}
	ss := make([]string, len(ports))
	for i, p := range ports {
		ss[i] = strconv.Itoa(p)
	}
	return "port " + strings.Join(ss, ",")
}

func cidrAllowed(c string, allowed []string) (bool, error) {
	pc, err := netip.ParsePrefix(strings.TrimSpace(c))
	if err != nil {
		if a, err2 := netip.ParseAddr(strings.TrimSpace(c)); err2 == nil {
			pc = netip.PrefixFrom(a, a.BitLen())
		} else {
			return false, err
		}
	}
	pc = pc.Masked()
	for _, a := range allowed {
		pa, err := netip.ParsePrefix(a)
		if err != nil {
			continue
		}
		pa = pa.Masked()
		if pa.Addr().Is4() != pc.Addr().Is4() {
			continue
		}
		if pa.Bits() <= pc.Bits() && pa.Contains(pc.Addr()) {
			return true, nil
		}
	}
	return false, nil
}

// ---- resource exposure --------------------------------------------------

// exposable lists the types tf.resource_private understands. Each returns
// true (private), false (internet-facing) or nil (cannot tell).
var exposable = map[string]func(r *evidence.Resource) (*bool, string){
	"aws_lb":  lbPrivate,
	"aws_alb": lbPrivate,
	"aws_elb": lbPrivate,
	"aws_instance": func(r *evidence.Resource) (*bool, string) {
		if r.IsUnknown("associate_public_ip_address") {
			return nil, "associate_public_ip_address is known only after apply"
		}
		switch v := r.Values["associate_public_ip_address"].(type) {
		case bool:
			if v {
				return bp(false), "associate_public_ip_address = true"
			}
			return bp(true), "associate_public_ip_address = false"
		}
		return nil, "associate_public_ip_address is unset, so it depends on the subnet's map_public_ip_on_launch"
	},
	"aws_db_instance":          boolAttr("publicly_accessible", false),
	"aws_rds_cluster_instance": boolAttr("publicly_accessible", false),
	"aws_eks_cluster": func(r *evidence.Resource) (*bool, string) {
		vc := anyList(r.Values["vpc_config"])
		if len(vc) == 0 {
			return nil, "vpc_config missing"
		}
		m, _ := vc[0].(map[string]any)
		v, ok := m["endpoint_public_access"].(bool)
		if !ok {
			return nil, "vpc_config.endpoint_public_access unset (AWS default is public)"
		}
		if v {
			return bp(false), "vpc_config.endpoint_public_access = true"
		}
		return bp(true), "vpc_config.endpoint_public_access = false"
	},
	"aws_s3_bucket_public_access_block": func(r *evidence.Resource) (*bool, string) {
		for _, k := range []string{"block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"} {
			v, ok := r.Values[k].(bool)
			if !ok {
				return nil, k + " unset"
			}
			if !v {
				return bp(false), k + " = false"
			}
		}
		return bp(true), "all four public access blocks = true"
	},
	"aws_lambda_function_url": func(r *evidence.Resource) (*bool, string) {
		v, _ := r.Values["authorization_type"].(string)
		switch v {
		case "AWS_IAM":
			return bp(true), "authorization_type = AWS_IAM"
		case "NONE":
			return bp(false), "authorization_type = NONE (public URL)"
		}
		return nil, "authorization_type unset"
	},
	"aws_api_gateway_rest_api": func(r *evidence.Resource) (*bool, string) {
		ec := anyList(r.Values["endpoint_configuration"])
		if len(ec) == 0 {
			return bp(false), "no endpoint_configuration (EDGE, public)"
		}
		m, _ := ec[0].(map[string]any)
		for _, t := range strList(m["types"]) {
			if t != "PRIVATE" {
				return bp(false), "endpoint type " + t
			}
		}
		return bp(true), "endpoint type PRIVATE"
	},
	"aws_eip": func(r *evidence.Resource) (*bool, string) {
		return bp(false), "an Elastic IP is a public address"
	},
}

// ExposableTypes lists the resource types tf.resource_private can judge.
func ExposableTypes() []string {
	out := make([]string, 0, len(exposable))
	for k := range exposable {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func lbPrivate(r *evidence.Resource) (*bool, string) {
	if r.IsUnknown("internal") {
		return nil, "internal is known only after apply"
	}
	v, ok := r.Values["internal"].(bool)
	if !ok {
		return bp(false), "internal unset (AWS default is internet-facing)"
	}
	if v {
		return bp(true), "internal = true"
	}
	return bp(false), "internal = false"
}

func boolAttr(attr string, privateWhen bool) func(r *evidence.Resource) (*bool, string) {
	return func(r *evidence.Resource) (*bool, string) {
		if r.IsUnknown(attr) {
			return nil, attr + " is known only after apply"
		}
		v, ok := r.Values[attr].(bool)
		if !ok {
			return nil, attr + " unset"
		}
		return bp(v == privateWhen), fmt.Sprintf("%s = %v", attr, v)
	}
}

func bp(b bool) *bool { return &b }

func evalResourcePrivate(p map[string]any, src *evidence.Source, _ time.Time) Observation {
	tf := src.TF
	var targets []*evidence.Resource
	what := ""
	if a := pstr(p, "address"); a != "" {
		r := tf.Get(a)
		what = a
		if r == nil {
			return unknown(a+" is not in the Terraform evidence", fileRef(src, "", ""))
		}
		if _, ok := exposable[r.Type]; !ok {
			return unknown(fmt.Sprintf("%s is a %s; Caveat v0.1 cannot judge its exposure (supported: %s)", a, r.Type, strings.Join(ExposableTypes(), ", ")), fileRef(src, r.Pointer, ""))
		}
		targets = append(targets, r)
	} else {
		tags, _ := pmap(p, "tags")
		what = "resources tagged " + tagText(tags)
		for i := range tf.Resources {
			r := &tf.Resources[i]
			if _, ok := exposable[r.Type]; !ok {
				continue
			}
			if hasTags(r, tags) {
				targets = append(targets, r)
			}
		}
		if len(targets) == 0 {
			return unknown("no exposable resource is "+what+"; absence of evidence is not evidence of absence", fileRef(src, "", ""))
		}
	}
	var bad, unk, good []Ref
	var reasons []string
	for _, r := range targets {
		v, why := exposable[r.Type](r)
		ref := fileRef(src, r.Pointer, why)
		switch {
		case v == nil:
			unk = append(unk, ref)
		case !*v:
			bad = append(bad, ref)
			action := ""
			if r.Action == "create" {
				action = " (new in this plan)"
			}
			reasons = append(reasons, fmt.Sprintf("%s is internet-facing%s: %s", r.Address, action, why))
		default:
			good = append(good, ref)
		}
	}
	if len(bad) > 0 {
		return broken(strings.Join(reasons, "; "), bad...)
	}
	if len(unk) > 0 {
		return unknown(fmt.Sprintf("%s: exposure of %d resource(s) cannot be decided from this evidence", what, len(unk)), unk...)
	}
	return holds(fmt.Sprintf("%s: all %d exposable resource(s) are private", what, len(good)), good...)
}

func hasTags(r *evidence.Resource, want map[string]string) bool {
	tags, _ := r.Values["tags"].(map[string]any)
	if len(tags) == 0 {
		tags, _ = r.Values["tags_all"].(map[string]any)
	}
	for k, v := range want {
		if s, _ := tags[k].(string); s != v {
			return false
		}
	}
	return true
}

func tagText(m map[string]string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = k + "=" + m[k]
	}
	return strings.Join(parts, ",")
}

// ---- generic attribute ---------------------------------------------------

func evalAttrEquals(p map[string]any, src *evidence.Source, _ time.Time) Observation {
	addr := pstr(p, "address")
	r := src.TF.Get(addr)
	if r == nil {
		return unknown(addr+" is not in the Terraform evidence", fileRef(src, "", ""))
	}
	segs, _ := splitPath(pstr(p, "path"))
	ptr := r.Pointer + "." + pstr(p, "path")
	if len(segs) > 0 && r.IsUnknown(fmt.Sprint(segs[0])) {
		return unknown(fmt.Sprintf("%s.%s is known only after apply", addr, pstr(p, "path")), fileRef(src, ptr, "(known after apply)"))
	}
	got, ok := walk(r.Values, segs)
	if !ok {
		return unknown(fmt.Sprintf("%s has no attribute %s", addr, pstr(p, "path")), fileRef(src, ptr, ""))
	}
	want := p["value"]
	gs, ws := canon(got), canon(want)
	if gs == ws {
		return holds(fmt.Sprintf("%s.%s = %s", addr, pstr(p, "path"), gs), fileRef(src, ptr, gs))
	}
	return broken(fmt.Sprintf("%s.%s is %s, premise needs %s", addr, pstr(p, "path"), gs, ws), fileRef(src, ptr, gs))
}

func splitPath(path string) ([]any, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("empty path")
	}
	var out []any
	for _, part := range strings.Split(path, ".") {
		name := part
		var idx []int
		for {
			i := strings.Index(name, "[")
			if i < 0 {
				break
			}
			j := strings.Index(name[i:], "]")
			if j < 0 {
				return nil, fmt.Errorf("bad path %q", path)
			}
			n, err := strconv.Atoi(name[i+1 : i+j])
			if err != nil {
				return nil, fmt.Errorf("bad index in %q", path)
			}
			idx = append(idx, n)
			name = name[:i] + name[i+j+1:]
		}
		if name == "" {
			return nil, fmt.Errorf("bad path %q", path)
		}
		out = append(out, name)
		for _, n := range idx {
			out = append(out, n)
		}
	}
	return out, nil
}

func walk(v any, segs []any) (any, bool) {
	cur := v
	for _, s := range segs {
		switch k := s.(type) {
		case string:
			m, ok := cur.(map[string]any)
			if !ok {
				return nil, false
			}
			cur, ok = m[k]
			if !ok {
				return nil, false
			}
		case int:
			a, ok := cur.([]any)
			if !ok || k < 0 || k >= len(a) {
				return nil, false
			}
			cur = a[k]
		}
	}
	return cur, true
}

// canon renders a value as canonical JSON so YAML ints and JSON floats compare equal.
func canon(v any) string {
	b, err := json.Marshal(normalize(v))
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(b)
}

func normalize(v any) any {
	switch x := v.(type) {
	case int:
		return float64(x)
	case int64:
		return float64(x)
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = normalize(e)
		}
		return out
	case map[string]any:
		out := map[string]any{}
		for k, e := range x {
			out[k] = normalize(e)
		}
		return out
	}
	return v
}

// ---- helpers ------------------------------------------------------------

func anyList(v any) []any {
	a, _ := v.([]any)
	return a
}

func strList(v any) []string {
	var out []string
	for _, x := range anyList(v) {
		if s, ok := x.(string); ok && s != "" {
			out = append(out, s)
		}
	}
	return out
}

func intOf(v any) int {
	n, _ := toInt(v)
	return n
}

func dedupe(ss []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range ss {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

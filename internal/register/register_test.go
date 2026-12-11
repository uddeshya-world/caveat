// Copyright 2026 Uddeshya Kumar
// SPDX-License-Identifier: Apache-2.0

package register_test

import (
	"strings"
	"testing"

	_ "github.com/uddeshya-world/caveat/internal/premise" // installs kind checks
	"github.com/uddeshya-world/caveat/internal/register"
)

const good = `apiVersion: caveat/v1alpha1
metadata: {name: t}
sources:
  - {id: kev, type: kev, path: kev.json}
premises:
  - {id: P-S, kind: kev.not_listed, source: kev, params: {cve: CVE-2025-0001}}
exceptions:
  - id: E-1
    title: t
    finding: {type: cve, id: CVE-2025-0001}
    owner: o
    justification: no known exploitation
    expires_at: 2027-01-01
    premises:
      - use: P-S
      - {id: P-A, kind: attest.human, params: {by: x, at: 2026-12-01, ttl: 30d, statement: s}}
    require:
      any_of: [{premise: P-S}, {not: {premise: P-A}}]
`

func TestParseGood(t *testing.T) {
	r, err := register.Parse([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if r.Exceptions[0].Line != 8 {
		t.Fatalf("line %d", r.Exceptions[0].Line)
	}
	if got := r.Exceptions[0].Premises[1].Params["at"]; got != "2026-12-01" {
		t.Fatalf("unquoted date must stay a date string, got %#v", got)
	}
	if !strings.HasPrefix(r.Digest, "sha256:") {
		t.Fatal("digest")
	}
	tree, err := r.Exceptions[0].Tree()
	if err != nil || len(tree.Refs()) != 2 {
		t.Fatalf("tree %v %v", tree, err)
	}
}

func TestParseRejects(t *testing.T) {
	cases := map[string]struct{ from, to, msg string }{
		"unknown field":        {"owner: o\n", "owner: o\n    ownr: x\n", "schema"},
		"bad apiVersion":       {"caveat/v1alpha1", "caveat/v9", "schema"},
		"unknown kind":         {"kind: attest.human", "kind: attest.robot", "schema"},
		"missing source":       {"source: kev, params: {cve", "source: nope, params: {cve", "needs a source of type kev"},
		"bad params":           {"cve: CVE-2025-0001}", "cve: CVE-2025-0001, extra: 1}", "unknown params: extra"},
		"ttl too long":         {"ttl: 30d", "ttl: 120d", "between 1s and 90d"},
		"dangling use":         {"- use: P-S", "- use: P-NOPE", "names no premise"},
		"require outside":      {"{premise: P-S}, {not", "{premise: P-Z}, {not", "not in this exception's premises"},
		"empty justify":        {"justification: no known exploitation", "justification: \" \"", "justification is empty"},
		"bad expiry":           {"expires_at: 2027-01-01", "expires_at: 2027-13-01", "expires_at"},
		"dup premise id":       {"{id: P-A,", "{id: P-S,", "duplicate premise id"},
		"two-key expr":         {"any_of: [{premise: P-S}, {not: {premise: P-A}}]", "any_of: [{premise: P-S, not: {premise: P-A}}]", "schema"},
		"severity":             {"owner: o\n", "owner: o\n    severity_if_broken: huge\n", "schema"},
		"source of wrong type": {"type: kev, path", "type: json, path", "is type json"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			src := strings.Replace(good, c.from, c.to, 1)
			if src == good {
				t.Fatalf("replacement %q did not apply", c.from)
			}
			_, err := register.Parse([]byte(src))
			if err == nil || !strings.Contains(err.Error(), c.msg) {
				t.Fatalf("want error containing %q, got %v", c.msg, err)
			}
		})
	}
}

func TestDurationsAndTimes(t *testing.T) {
	if d, err := register.ParseDuration("7d"); err != nil || d.Hours() != 168 {
		t.Fatal(d, err)
	}
	if _, err := register.ParseDuration("-1h"); err == nil {
		t.Fatal("negative")
	}
	if _, err := register.ParseTime("2026-12-11T06:00:00+05:30"); err != nil {
		t.Fatal(err)
	}
	if !register.IsDateOnly("2026-12-11") || register.IsDateOnly("2026-12-11T00:00:00Z") {
		t.Fatal("IsDateOnly")
	}
}

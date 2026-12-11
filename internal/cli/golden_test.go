// Copyright 2026 Uddeshya Kumar
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/uddeshya-world/caveat/schema"
)

var update = flag.Bool("update", false, "rewrite golden files")

// Golden tests run from the repo root so paths in output match what a
// user sees after `make demo`.
func chdirRoot(t *testing.T) {
	t.Helper()
	wd, _ := os.Getwd()
	if err := os.Chdir("../.."); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(wd) })
}

func run(t *testing.T, args ...string) (string, int) {
	t.Helper()
	var out, errb bytes.Buffer
	err := Execute(args, &out, &errb)
	code := 0
	if err != nil {
		var ee *ExitError
		if errors.As(err, &ee) {
			code = ee.Code
		} else {
			code = 3
		}
	}
	return out.String(), code
}

func golden(t *testing.T, name, got string) {
	t.Helper()
	p := filepath.Join("testdata", "golden", name)
	if *update {
		if err := os.WriteFile(p, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("%v (run go test ./internal/cli -update)", err)
	}
	if string(want) != got {
		t.Errorf("%s differs from golden; run go test ./internal/cli -update and review the diff\n--- got ---\n%s", name, got)
	}
}

const (
	reg = "examples/demo/caveat.yaml"
	at  = "2026-12-11T06:00:00Z"
	pr  = "examples/demo/evidence/terraform-pr214.plan.json"
)

func TestGolden(t *testing.T) {
	chdirRoot(t)
	cases := []struct {
		name string
		args []string
		code int
	}{
		{"check-main.txt", []string{"check", "-r", reg, "--now", at, "--color", "never"}, 0},
		{"check-pr214.txt", []string{"check", "-r", reg, "--now", at, "--color", "never", "--source", "tf=" + pr}, 1},
		{"diff-pr214.txt", []string{"diff", "-r", reg, "--now", at, "--color", "never", "--tf-plan", pr}, 1},
		{"diff-pr214.md", []string{"diff", "-r", reg, "--now", at, "--tf-plan", pr, "--format", "md"}, 1},
		{"diff-main.txt", []string{"diff", "-r", reg, "--now", at, "--color", "never", "--tf-plan", "examples/demo/evidence/terraform-main.plan.json"}, 0},
		{"report-pr214.json", []string{"report", "-r", reg, "--now", at, "--source", "tf=" + pr, "--format", "json"}, 0},
		{"report-pr214.md", []string{"report", "-r", reg, "--now", at, "--source", "tf=" + pr, "--format", "md"}, 0},
		{"report-pr214.sarif", []string{"report", "-r", reg, "--now", at, "--source", "tf=" + pr, "--format", "sarif"}, 0},
		{"report-pr214.openvex.json", []string{"report", "-r", reg, "--now", at, "--source", "tf=" + pr, "--format", "openvex"}, 0},
		{"guardrails.rego", []string{"enforce", "-r", reg, "--as", "rego"}, 0},
		{"lint.txt", []string{"lint", reg}, 0},
		{"kinds.txt", []string{"kinds"}, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out, code := run(t, c.args...)
			if code != c.code {
				t.Fatalf("exit %d want %d\n%s", code, c.code, out)
			}
			golden(t, c.name, out)
		})
	}
}

func TestOpenVEXValidates(t *testing.T) {
	chdirRoot(t)
	out, code := run(t, "report", "-r", reg, "--now", at, "--source", "tf="+pr, "--format", "openvex")
	if code != 0 {
		t.Fatal(code)
	}
	if err := schema.ValidateOpenVEX([]byte(out)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `"under_investigation"`) || !strings.Contains(out, `"not_affected"`) {
		t.Fatal("RA-101 must flip to under_investigation and RA-104 stay not_affected")
	}
}

func TestUsageErrors(t *testing.T) {
	chdirRoot(t)
	for _, args := range [][]string{
		{"check", "-r", "nope.yaml"},
		{"check", "-r", reg, "--now", "yesterday"},
		{"check", "-r", reg, "--source", "tf"},
		{"check", "-r", reg, "--source", "zz=x.json"},
		{"check", "-r", reg, "--fail-on", "huge"},
		{"diff", "-r", reg},
		{"enforce", "-r", reg, "--as", "kyverno"},
		{"enforce", "-r", reg, "--premise", "P-VPN-MFA"},
		{"explain", "-r", reg, "NOPE"},
		{"lint", "testdata/bad-register.yaml"},
	} {
		if _, code := run(t, args...); code != 3 {
			t.Errorf("%v: exit %d want 3", args, code)
		}
	}
}

func TestInitLintCheck(t *testing.T) {
	dir := t.TempDir()
	if out, code := run(t, "init", dir); code != 0 {
		t.Fatal(out)
	}
	if _, code := run(t, "init", dir); code != 3 {
		t.Fatal("init must not overwrite")
	}
	out, code := run(t, "lint", filepath.Join(dir, "caveat.yaml"))
	if code != 0 || !strings.Contains(out, "does not exist yet") {
		t.Fatalf("%d %s", code, out)
	}
	// No evidence yet: fail closed with exit 2.
	if _, code := run(t, "check", "-r", filepath.Join(dir, "caveat.yaml"), "--color", "never"); code != 2 {
		t.Fatalf("exit %d want 2", code)
	}
	if _, code := run(t, "lint", "--strict", filepath.Join(dir, "caveat.yaml")); code != 3 {
		t.Fatal("strict lint must fail on warnings")
	}
}

func TestFailOnSeverity(t *testing.T) {
	chdirRoot(t)
	// Only RA-106 (medium) is broken when KEV lists its CVE; --fail-on high ignores it.
	dir := t.TempDir()
	kev := filepath.Join(dir, "kev.json")
	os.WriteFile(kev, []byte(`{"catalogVersion":"x","dateReleased":"2026-12-11T00:00:00Z","vulnerabilities":[{"cveID":"CVE-2025-32414","dateAdded":"2026-12-11"}]}`), 0o644)
	if _, code := run(t, "check", "-r", reg, "--now", at, "--source", "kev="+kev, "--color", "never"); code != 1 {
		t.Fatal("medium break must fail at --fail-on low")
	}
	if _, code := run(t, "check", "-r", reg, "--now", at, "--source", "kev="+kev, "--fail-on", "high", "--color", "never"); code != 0 {
		t.Fatal("medium break must pass at --fail-on high")
	}
}

func TestStateFlow(t *testing.T) {
	chdirRoot(t)
	st := filepath.Join(t.TempDir(), "state.json")
	if _, code := run(t, "check", "-r", reg, "--now", at, "--state", st, "--update-state", "--color", "never"); code != 0 {
		t.Fatal("baseline")
	}
	gone := filepath.Join(t.TempDir(), "gone.json")
	// One hour later the IdP export is missing: within grace -> 0.
	if out, code := run(t, "check", "-r", reg, "--now", "2026-12-11T07:00:00Z", "--state", st, "--source", "okta="+gone, "--color", "never"); code != 0 || !strings.Contains(out, "within grace") {
		t.Fatalf("%d %s", code, out)
	}
	// Four days later: past grace -> 2. (tf evidence still fresh: max_age 7d.)
	if _, code := run(t, "check", "-r", reg, "--now", "2026-12-15T07:00:00Z", "--state", st, "--source", "okta="+gone, "--color", "never"); code != 2 {
		t.Fatal("past grace must exit 2")
	}
}

func TestExplain(t *testing.T) {
	chdirRoot(t)
	out, code := run(t, "explain", "-r", reg, "--now", at, "--source", "tf="+pr, "RA-102")
	if code != 0 || !strings.Contains(out, "vendor_debug_ssh") || !strings.Contains(out, `"receipt"`) {
		t.Fatalf("%d %s", code, out)
	}
}

func TestBenchCommand(t *testing.T) {
	chdirRoot(t)
	out, code := run(t, "bench", "--strict", "bench/lapse.json")
	if code != 0 || !strings.Contains(out, "false HOLDS: 0") {
		t.Fatalf("%d\n%s", code, out)
	}
}

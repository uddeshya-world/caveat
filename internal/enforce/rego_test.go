// Copyright 2026 Uddeshya Kumar
// SPDX-License-Identifier: Apache-2.0

package enforce

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	_ "github.com/uddeshya-world/caveat/internal/premise"
	"github.com/uddeshya-world/caveat/internal/register"
)

func demo(t *testing.T) *register.Register {
	t.Helper()
	r, err := register.Load("../../examples/demo/caveat.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRegoSelection(t *testing.T) {
	r := demo(t)
	res, err := Rego(r, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(res.Emitted, ",") != "P-BASTION-VPN-ONLY,P-ORDERS-PRIVATE" || len(res.Skipped) != 6 {
		t.Fatalf("emitted %v skipped %v", res.Emitted, res.Skipped)
	}
	if _, err := Rego(r, []string{"P-VPN-MFA"}, "test"); err == nil {
		t.Fatal("attest premise cannot be enforced")
	}
	if _, err := Rego(r, []string{"NOPE"}, "test"); err == nil {
		t.Fatal("unknown premise")
	}
	if p, _ := regoPath("a.b[0].c"); p != `["a", "b", 0, "c"]` {
		t.Fatal(p)
	}
}

// TestRegoWithOPA evaluates the generated policy against the two real
// Terraform plans. It needs the opa binary (CI installs it); it is skipped
// otherwise so `go test` works offline.
func TestRegoWithOPA(t *testing.T) {
	opa, err := exec.LookPath("opa")
	if err != nil {
		t.Skip("opa not on PATH")
	}
	res, err := Rego(demo(t), nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	pol := filepath.Join(t.TempDir(), "g.rego")
	os.WriteFile(pol, []byte(res.Rego), 0o644)
	if out, err := exec.Command(opa, "check", pol).CombinedOutput(); err != nil {
		t.Fatalf("opa check: %v\n%s", err, out)
	}
	deny := func(plan string) []string {
		out, err := exec.Command(opa, "eval", "-f", "json", "-d", pol, "-i", plan, "data.caveat.guardrails.deny").Output()
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Result []struct {
				Expressions []struct {
					Value []string `json:"value"`
				} `json:"expressions"`
			} `json:"result"`
		}
		if err := json.Unmarshal(out, &doc); err != nil {
			t.Fatal(err)
		}
		return doc.Result[0].Expressions[0].Value
	}
	if d := deny("../../examples/demo/evidence/terraform-main.plan.json"); len(d) != 0 {
		t.Fatalf("main plan must pass, got %v", d)
	}
	d := deny("../../examples/demo/evidence/terraform-pr214.plan.json")
	if len(d) != 2 || !strings.Contains(strings.Join(d, "\n"), "vendor_debug_ssh") || !strings.Contains(strings.Join(d, "\n"), "partner_dashboard") {
		t.Fatalf("PR plan must be denied twice, got %v", d)
	}
}

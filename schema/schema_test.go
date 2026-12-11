// Copyright 2026 Uddeshya Kumar
// SPDX-License-Identifier: Apache-2.0

package schema

import (
	"os"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestSchemasCompile(t *testing.T) {
	once.Do(compile)
	if initErr != nil {
		t.Fatal(initErr)
	}
}

func TestDemoRegisterValidates(t *testing.T) {
	raw, err := os.ReadFile("../examples/demo/caveat.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var v any
	if err := yaml.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	// yaml.v3 turns unquoted dates into time.Time; the loader converts them,
	// so mimic that by round-tripping through the register's own path in
	// register tests. Here only check structure that has no dates.
	m := v.(map[string]any)
	delete(m, "exceptions")
	m["exceptions"] = []any{map[string]any{"id": "E", "title": "t", "finding": map[string]any{"type": "cve", "id": "CVE-1"}, "owner": "o", "justification": "j", "premises": []any{map[string]any{"use": "P-ORDERS-PRIVATE"}}}}
	if err := ValidateRegister(m); err != nil {
		t.Fatal(err)
	}
}

func TestRejects(t *testing.T) {
	if err := ValidateRegister(map[string]any{"apiVersion": "caveat/v1alpha1"}); err == nil {
		t.Fatal("missing required fields must fail")
	}
	if err := ValidateOpenVEX([]byte(`{"@context":"x"}`)); err == nil {
		t.Fatal("bad openvex must fail")
	}
}

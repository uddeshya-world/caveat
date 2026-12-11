// Copyright 2026 Uddeshya Kumar
// SPDX-License-Identifier: Apache-2.0

package bench

import (
	"testing"

	_ "github.com/uddeshya-world/caveat/internal/premise"
)

// TestLapseCorpus is the CI gate: zero false HOLDS, and the corpus keeps
// at least 20 break scenarios and 20 benign controls.
func TestLapseCorpus(t *testing.T) {
	c, err := Load("../../bench/lapse.json")
	if err != nil {
		t.Fatal(err)
	}
	res, err := Run(c, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Log("\n" + res.Format())
	if res.Breaks < 20 || res.Benign < 20 {
		t.Fatalf("corpus too small: %d break, %d benign", res.Breaks, res.Benign)
	}
	if res.FalseHolds != 0 {
		t.Fatalf("%d false HOLDS", res.FalseHolds)
	}
	if res.FalseReopn != 0 || res.Exact != len(res.Outcomes) {
		t.Fatalf("false reopen %d, exact %d/%d", res.FalseReopn, res.Exact, len(res.Outcomes))
	}
}

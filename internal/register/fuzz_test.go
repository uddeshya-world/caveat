// Copyright 2026 Uddeshya Kumar
// SPDX-License-Identifier: Apache-2.0

package register_test

import (
	"os"
	"testing"

	"github.com/uddeshya-world/caveat/internal/register"
)

// FuzzParse checks the loader never panics and never accepts a register
// that fails its own semantic check.
func FuzzParse(f *testing.F) {
	f.Add([]byte(good))
	if raw, err := os.ReadFile("../../examples/demo/caveat.yaml"); err == nil {
		f.Add(raw)
	}
	f.Add([]byte("apiVersion: caveat/v1alpha1\n"))
	f.Add([]byte("{}"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		r, err := register.Parse(raw)
		if err != nil {
			return
		}
		if errs := r.Check(); len(errs) != 0 {
			t.Fatalf("accepted register fails Check: %v", errs)
		}
		for _, x := range r.Exceptions {
			if _, err := x.Tree(); err != nil {
				t.Fatalf("accepted exception without a tree: %v", err)
			}
		}
	})
}

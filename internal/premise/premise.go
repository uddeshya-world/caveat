// Copyright 2026 Uddeshya Kumar
// SPDX-License-Identifier: Apache-2.0

// Package premise holds the closed catalogue of premise kinds. Each kind
// validates its params and evaluates against one loaded evidence source.
//
// Evidence rules every kind follows (docs/adr/0003-evidence-rules.md):
//  1. True only from evidence that was read, parsed and is fresh.
//  2. A missing, unreadable, unparseable or stale source gives unknown.
//  3. Absence counts as evidence only when the source is declared complete
//     (closed world); otherwise absence gives unknown.
//  4. A value Terraform only knows after apply gives unknown, unless the
//     premise is already broken by a known value.
//  5. Human attestation is a separate kind with a TTL of at most 90 days
//     and never yields false; when it lapses it gives unknown.
package premise

import (
	"fmt"
	"sort"
	"time"

	"github.com/uddeshya-world/caveat/internal/evidence"
	"github.com/uddeshya-world/caveat/internal/logic"
	"github.com/uddeshya-world/caveat/internal/register"
)

// Ref is one piece of evidence that proved, broke or left a premise open.
type Ref struct {
	Source  string `json:"source"`
	Path    string `json:"path"`
	SHA256  string `json:"sha256"`
	Pointer string `json:"pointer,omitempty"`
	Value   string `json:"value,omitempty"`
}

// Observation is a premise result.
type Observation struct {
	Value    logic.Value
	Reason   string
	Evidence []Ref
}

// Kind is one premise type in the catalogue.
type Kind struct {
	Name       string
	SourceType string // "" when the kind reads no source
	Summary    string
	Validate   func(p map[string]any) error
	Eval       func(p map[string]any, src *evidence.Source, now time.Time) Observation
}

var catalogue = map[string]Kind{}

func add(k Kind) { catalogue[k.Name] = k }

// Get returns a kind.
func Get(name string) (Kind, bool) {
	k, ok := catalogue[name]
	return k, ok
}

// Names returns all kind names, sorted.
func Names() []string {
	out := make([]string, 0, len(catalogue))
	for n := range catalogue {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func init() {
	register.SourceTypeFor = func(kind string) (string, bool) {
		k, ok := catalogue[kind]
		return k.SourceType, ok
	}
	register.KindChecker = func(kind, _ string, params map[string]any) error {
		k, ok := catalogue[kind]
		if !ok {
			return fmt.Errorf("unknown kind")
		}
		return k.Validate(params)
	}
}

// Evaluate runs one premise. src is nil for kinds that read no source.
func Evaluate(p register.Premise, src *evidence.Source, now time.Time) Observation {
	k, ok := catalogue[p.Kind]
	if !ok {
		return Observation{Value: logic.Unknown, Reason: "unknown premise kind " + p.Kind}
	}
	if p.Provenance == "model" && p.RatifiedBy == "" {
		return Observation{Value: logic.Unknown, Reason: "model-drafted premise has not been ratified by a human; a model never decides truth"}
	}
	if err := k.Validate(p.Params); err != nil {
		return Observation{Value: logic.Unknown, Reason: "invalid params: " + err.Error()}
	}
	if k.SourceType != "" {
		if src == nil {
			return Observation{Value: logic.Unknown, Reason: "source " + p.Source + " is not loaded"}
		}
		if src.Err != "" {
			return Observation{Value: logic.Unknown, Reason: "evidence unusable (" + src.ID + "): " + src.Err, Evidence: []Ref{fileRef(src, "", "")}}
		}
	}
	return k.Eval(p.Params, src, now)
}

func fileRef(src *evidence.Source, ptr, val string) Ref {
	return Ref{Source: src.ID, Path: src.Path, SHA256: src.SHA256, Pointer: ptr, Value: val}
}

func unknown(reason string, refs ...Ref) Observation {
	return Observation{Value: logic.Unknown, Reason: reason, Evidence: refs}
}

func holds(reason string, refs ...Ref) Observation {
	return Observation{Value: logic.True, Reason: reason, Evidence: refs}
}

func broken(reason string, refs ...Ref) Observation {
	return Observation{Value: logic.False, Reason: reason, Evidence: refs}
}

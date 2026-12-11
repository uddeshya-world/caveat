// Copyright 2026 Uddeshya Kumar
// SPDX-License-Identifier: Apache-2.0

package engine

import "github.com/uddeshya-world/caveat/internal/register"

// Diff compares a baseline evaluation with one where a pending change
// (for example a Terraform plan from a pull request) replaces some evidence.
type Diff struct {
	Tool        string         `json:"tool"`
	EvaluatedAt string         `json:"evaluated_at"`
	Changed     []string       `json:"changed_sources"`
	Premises    []PremiseDelta `json:"premises"`
	Exceptions  []ExcDelta     `json:"exceptions"`
	// Blocking is true when a change newly breaks (or makes unverifiable)
	// an exception at or above the fail-on severity.
	Blocking bool `json:"blocking"`
}

// PremiseDelta is a premise whose value changes.
type PremiseDelta struct {
	ID         string   `json:"id"`
	Kind       string   `json:"kind"`
	Before     string   `json:"before"`
	After      string   `json:"after"`
	Reason     string   `json:"reason"`
	Exceptions []string `json:"exceptions"`
}

// ExcDelta is an exception whose status changes.
type ExcDelta struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Severity string `json:"severity_if_broken"`
	Before   Status `json:"before"`
	After    Status `json:"after"`
	Worse    bool   `json:"worse"`
	Headline string `json:"headline"`
	Blocking bool   `json:"blocking"`
}

func rank(s Status) int {
	switch s {
	case Holds:
		return 0
	case Unverified:
		return 1
	default:
		return 2
	}
}

// Compare builds a Diff. failOn is the minimum severity that blocks.
func Compare(base, cand *Report, changed []string, failOn string) *Diff {
	d := &Diff{Tool: cand.Tool, EvaluatedAt: cand.EvaluatedAt, Changed: changed}
	bp := map[string]PremiseImpact{}
	for _, p := range base.Premises {
		bp[p.ID] = p
	}
	for _, p := range cand.Premises {
		b := bp[p.ID]
		if b.Value != p.Value {
			d.Premises = append(d.Premises, PremiseDelta{ID: p.ID, Kind: p.Kind, Before: b.Value, After: p.Value, Reason: p.Reason, Exceptions: p.Exceptions})
		}
	}
	be := map[string]ExceptionResult{}
	for _, x := range base.Exceptions {
		be[x.ID] = x
	}
	min := register.SeverityRank(failOn)
	for _, x := range cand.Exceptions {
		b := be[x.ID]
		if b.Status == x.Status {
			continue
		}
		e := ExcDelta{ID: x.ID, Title: x.Title, Severity: x.SeverityIfBroken, Before: b.Status, After: x.Status, Headline: x.Headline}
		e.Worse = rank(x.Status) > rank(b.Status)
		e.Blocking = e.Worse && register.SeverityRank(x.SeverityIfBroken) >= min
		if e.Blocking {
			d.Blocking = true
		}
		d.Exceptions = append(d.Exceptions, e)
	}
	return d
}

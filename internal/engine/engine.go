// Copyright 2026 Uddeshya Kumar
// SPDX-License-Identifier: Apache-2.0

// Package engine evaluates every exception in a register against loaded
// evidence and produces a deterministic report with evidence receipts.
// The evaluation time is an explicit input; the engine does not read the
// clock or the network.
package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"github.com/uddeshya-world/caveat/internal/buildinfo"
	"github.com/uddeshya-world/caveat/internal/evidence"
	"github.com/uddeshya-world/caveat/internal/logic"
	"github.com/uddeshya-world/caveat/internal/premise"
	"github.com/uddeshya-world/caveat/internal/register"
)

// Status of an exception.
type Status string

const (
	// Holds: every premise the exception needs is proven true by fresh evidence.
	Holds Status = "HOLDS"
	// Broken: evidence shows the excuse is no longer true. Reopen the risk.
	Broken Status = "BROKEN"
	// Unverified: the excuse cannot be shown true or false from the evidence.
	Unverified Status = "UNVERIFIED"
	// Expired: the exception passed its expiry date. Reopen or renew.
	Expired Status = "EXPIRED"
)

// DefaultGrace applies when neither the exception nor defaults set one.
const DefaultGrace = 72 * time.Hour

// Options control one evaluation.
type Options struct {
	Now       time.Time
	Overrides map[string]string
	State     *State
}

// Report is the full, deterministic result.
type Report struct {
	Tool        string            `json:"tool"`
	EvaluatedAt string            `json:"evaluated_at"`
	Register    RegisterInfo      `json:"register"`
	Summary     Summary           `json:"summary"`
	Sources     []SourceInfo      `json:"sources"`
	Exceptions  []ExceptionResult `json:"exceptions"`
	Premises    []PremiseImpact   `json:"premises"`
	InputDigest string            `json:"input_digest"`
}

// RegisterInfo identifies the register file.
type RegisterInfo struct {
	Name   string `json:"name"`
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// Summary counts statuses.
type Summary struct {
	Total      int `json:"total"`
	Holds      int `json:"holds"`
	Broken     int `json:"broken"`
	Unverified int `json:"unverified"`
	Expired    int `json:"expired"`
	// Reopened counts exceptions that no longer stand: broken, expired,
	// or unverified past grace. Fail-closed posture metric.
	Reopened int `json:"reopened"`
}

// SourceInfo is the provenance of one evidence source.
type SourceInfo struct {
	ID         string `json:"id"`
	Type       string `json:"type"`
	Path       string `json:"path"`
	SHA256     string `json:"sha256,omitempty"`
	ObservedAt string `json:"observed_at,omitempty"`
	Complete   bool   `json:"complete"`
	Status     string `json:"status"`
	Error      string `json:"error,omitempty"`
}

// ExceptionResult is one exception's verdict and receipt.
type ExceptionResult struct {
	ID               string           `json:"id"`
	Title            string           `json:"title"`
	Type             string           `json:"type,omitempty"`
	Finding          register.Finding `json:"finding"`
	Owner            string           `json:"owner"`
	Justification    string           `json:"justification"`
	SeverityIfBroken string           `json:"severity_if_broken"`
	ExpiresAt        string           `json:"expires_at,omitempty"`
	Status           Status           `json:"status"`
	Value            string           `json:"value"`
	PastGrace        bool             `json:"past_grace"`
	GraceUntil       string           `json:"grace_until,omitempty"`
	LastHeld         string           `json:"last_held,omitempty"`
	Reopen           bool             `json:"reopen"`
	Headline         string           `json:"headline"`
	Premises         []PremiseResult  `json:"premises"`
	Receipt          Receipt          `json:"receipt"`
	VEX              *register.VEX    `json:"vex,omitempty"`
	Line             int              `json:"line"`
}

// PremiseResult is one premise's value and the evidence behind it.
type PremiseResult struct {
	ID          string        `json:"id"`
	Kind        string        `json:"kind"`
	Source      string        `json:"source,omitempty"`
	Description string        `json:"description,omitempty"`
	Provenance  string        `json:"provenance,omitempty"`
	Value       string        `json:"value"`
	Reason      string        `json:"reason"`
	Evidence    []premise.Ref `json:"evidence"`
	Shared      bool          `json:"shared"`
}

// Receipt makes an evaluation replayable: the same inputs give the same digest.
type Receipt struct {
	Engine       string            `json:"engine"`
	EvaluatedAt  string            `json:"evaluated_at"`
	RegisterHash string            `json:"register_sha256"`
	SourceHashes map[string]string `json:"source_sha256"`
	Digest       string            `json:"digest"`
}

// PremiseImpact lists which exceptions depend on a premise.
type PremiseImpact struct {
	ID         string   `json:"id"`
	Kind       string   `json:"kind"`
	Value      string   `json:"value"`
	Reason     string   `json:"reason"`
	Exceptions []string `json:"exceptions"`
}

// Evaluate runs the whole register.
func Evaluate(r *register.Register, opt Options) (*Report, error) {
	if opt.Now.IsZero() {
		return nil, fmt.Errorf("engine: evaluation time is required")
	}
	now := opt.Now.UTC()
	srcs, err := evidence.Load(r, opt.Overrides, now)
	if err != nil {
		return nil, err
	}
	defs := r.PremiseByID()
	shared := map[string]bool{}
	for _, p := range r.Premises {
		shared[p.ID] = true
	}
	// Evaluate each premise once.
	obs := map[string]premise.Observation{}
	ids := make([]string, 0, len(defs))
	for id := range defs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		p := defs[id]
		var src *evidence.Source
		if p.Source != "" {
			src = srcs[p.Source]
		}
		obs[id] = premise.Evaluate(p, src, now)
	}

	rep := &Report{
		Tool:        buildinfo.Tool(),
		EvaluatedAt: now.Format(time.RFC3339),
		Register:    RegisterInfo{Name: r.Metadata.Name, Path: displayPath(r.Path), SHA256: r.Digest},
	}
	srcHashes := map[string]string{}
	for _, s := range r.Sources {
		ls := srcs[s.ID]
		si := SourceInfo{ID: s.ID, Type: s.Type, Path: ls.Path, SHA256: ls.SHA256, Complete: ls.Complete, Status: "ok"}
		if ls.ObservedAt != nil {
			si.ObservedAt = ls.ObservedAt.Format(time.RFC3339)
		}
		if ls.Err != "" {
			si.Status, si.Error = "error", ls.Err
			if ls.Stale {
				si.Status = "stale"
			}
		}
		rep.Sources = append(rep.Sources, si)
		srcHashes[s.ID] = ls.SHA256
	}

	users := map[string][]string{}
	for _, x := range r.Exceptions {
		res, err := evalException(r, x, defs, obs, shared, opt, now, srcHashes)
		if err != nil {
			return nil, err
		}
		for _, p := range res.Premises {
			users[p.ID] = append(users[p.ID], x.ID)
		}
		rep.Exceptions = append(rep.Exceptions, res)
		rep.Summary.Total++
		switch res.Status {
		case Holds:
			rep.Summary.Holds++
		case Broken:
			rep.Summary.Broken++
		case Unverified:
			rep.Summary.Unverified++
		case Expired:
			rep.Summary.Expired++
		}
		if res.Reopen {
			rep.Summary.Reopened++
		}
	}
	for _, id := range ids {
		o := obs[id]
		rep.Premises = append(rep.Premises, PremiseImpact{ID: id, Kind: defs[id].Kind, Value: o.Value.String(), Reason: o.Reason, Exceptions: users[id]})
	}
	rep.InputDigest = digestOf(map[string]any{"register": r.Digest, "sources": srcHashes, "now": rep.EvaluatedAt, "engine": buildinfo.Tool(), "state": opt.State.digestInput()})
	return rep, nil
}

func evalException(r *register.Register, x register.Exception, defs map[string]register.Premise, obs map[string]premise.Observation,
	shared map[string]bool, opt Options, now time.Time, srcHashes map[string]string) (ExceptionResult, error) {
	tree, err := x.Tree()
	if err != nil {
		return ExceptionResult{}, err
	}
	leaves := map[string]logic.Value{}
	var prs []PremiseResult
	used := map[string]string{}
	for _, entry := range x.Premises {
		id := entry.RefID()
		def := defs[id]
		o := obs[id]
		leaves[id] = o.Value
		if def.Source != "" {
			used[def.Source] = srcHashes[def.Source]
		}
		ev := o.Evidence
		if ev == nil {
			ev = []premise.Ref{}
		}
		prs = append(prs, PremiseResult{
			ID: id, Kind: def.Kind, Source: def.Source, Description: def.Description, Provenance: def.Provenance,
			Value: o.Value.String(), Reason: o.Reason, Evidence: ev, Shared: shared[id],
		})
	}
	v, err := logic.Evaluate(tree, leaves)
	if err != nil {
		return ExceptionResult{}, fmt.Errorf("exception %s: %w", x.ID, err)
	}
	sev := x.SeverityIfBroken
	if sev == "" {
		sev = r.Defaults.SeverityIfBroken
	}
	if sev == "" {
		sev = "high"
	}
	grace := DefaultGrace
	if g := firstNonEmpty(x.Grace, r.Defaults.Grace); g != "" {
		grace, _ = register.ParseDuration(g)
	}
	res := ExceptionResult{
		ID: x.ID, Title: x.Title, Type: x.Type, Finding: x.Finding, Owner: x.Owner, Justification: x.Justification,
		SeverityIfBroken: sev, ExpiresAt: x.ExpiresAt, Value: v.String(), Premises: prs, VEX: x.VEX, Line: x.Line,
	}
	expired := false
	if x.ExpiresAt != "" {
		t, _ := register.ParseTime(x.ExpiresAt)
		if register.IsDateOnly(x.ExpiresAt) {
			t = t.Add(24 * time.Hour) // valid through the whole day (UTC)
		}
		expired = !now.Before(t)
	}
	switch {
	case expired:
		res.Status = Expired
	case v == logic.True:
		res.Status = Holds
	case v == logic.False:
		res.Status = Broken
	default:
		res.Status = Unverified
	}
	if last, ok := opt.State.lastHeld(x.ID); ok {
		res.LastHeld = last.Format(time.RFC3339)
		if res.Status == Unverified {
			until := last.Add(grace)
			res.GraceUntil = until.Format(time.RFC3339)
			res.PastGrace = now.After(until)
		}
	} else if res.Status == Unverified {
		// Never verified: fail closed, there is no grace to be inside.
		res.PastGrace = true
	}
	res.Reopen = res.Status == Broken || res.Status == Expired || (res.Status == Unverified && res.PastGrace)
	res.Headline = headline(res)
	res.Receipt = Receipt{
		Engine: buildinfo.Tool(), EvaluatedAt: now.Format(time.RFC3339), RegisterHash: r.Digest, SourceHashes: used,
	}
	res.Receipt.Digest = digestOf(map[string]any{"receipt": res.Receipt, "status": res.Status, "premises": prs, "last_held": res.LastHeld})
	return res, nil
}

func headline(r ExceptionResult) string {
	switch r.Status {
	case Holds:
		return "excuse still holds"
	case Expired:
		return "exception expired on " + r.ExpiresAt
	case Broken:
		for _, p := range r.Premises {
			if p.Value == "false" {
				return p.Reason
			}
		}
		return "premise expression is false"
	default:
		for _, p := range r.Premises {
			if p.Value == "unknown" {
				if r.PastGrace {
					return "cannot verify (past grace): " + p.Reason
				}
				return "cannot verify (within grace until " + r.GraceUntil + "): " + p.Reason
			}
		}
		return "cannot verify"
	}
}

func digestOf(v any) string {
	b, _ := json.Marshal(v) // map keys are sorted by encoding/json
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func displayPath(p string) string {
	return filepathToSlash(p)
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}

// ExitCode maps a report to the CLI contract: 0 all stand, 1 a premise is
// broken or an exception expired, 2 unverified past grace. Only exceptions
// at or above minSeverity count.
func (r *Report) ExitCode(minSeverity string) int {
	min := register.SeverityRank(minSeverity)
	code := 0
	for _, x := range r.Exceptions {
		if register.SeverityRank(x.SeverityIfBroken) < min {
			continue
		}
		switch {
		case x.Status == Broken || x.Status == Expired:
			return 1
		case x.Status == Unverified && x.PastGrace:
			code = 2
		}
	}
	return code
}

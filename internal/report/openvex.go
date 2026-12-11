// Copyright 2026 Uddeshya Kumar
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"fmt"
	"strings"

	"github.com/uddeshya-world/caveat/internal/engine"
)

// OpenVEX 0.2 document; field order follows Verdict's writer.
type vexDoc struct {
	Context    string         `json:"@context"`
	ID         string         `json:"@id"`
	Author     string         `json:"author"`
	Role       string         `json:"role"`
	Timestamp  string         `json:"timestamp"`
	Version    int            `json:"version"`
	Tooling    string         `json:"tooling"`
	Statements []vexStatement `json:"statements"`
}

type vexStatement struct {
	Vulnerability   map[string]string `json:"vulnerability"`
	Timestamp       string            `json:"timestamp"`
	Products        []map[string]any  `json:"products"`
	Status          string            `json:"status"`
	StatusNotes     string            `json:"status_notes,omitempty"`
	Justification   string            `json:"justification,omitempty"`
	ImpactStatement string            `json:"impact_statement,omitempty"`
}

// HasVEX reports whether any exception carries a vex block.
func HasVEX(rep *engine.Report) bool {
	for _, x := range rep.Exceptions {
		if x.VEX != nil {
			return true
		}
	}
	return false
}

// OpenVEX re-emits each VEX-backed exception. A statement stays
// not_affected only while its premises hold; otherwise it becomes
// under_investigation with the broken premise in status_notes. Caveat
// never writes "affected": a broken excuse means "re-triage", not "exploitable".
func OpenVEX(rep *engine.Report, author string) ([]byte, error) {
	if strings.TrimSpace(author) == "" {
		return nil, fmt.Errorf("openvex: --author is required (it is a label, not an authenticated identity)")
	}
	doc := vexDoc{
		Context:   "https://openvex.dev/ns/v0.2.0",
		ID:        "https://github.com/uddeshya-world/caveat/openvex/" + strings.TrimPrefix(rep.InputDigest, "sha256:")[:32],
		Author:    author,
		Role:      "caveat re-check of accepted not_affected statements",
		Timestamp: rep.EvaluatedAt,
		Version:   1,
		Tooling:   rep.Tool,
	}
	for _, x := range rep.Exceptions {
		if x.VEX == nil {
			continue
		}
		st := vexStatement{
			Vulnerability: map[string]string{"name": x.VEX.Vulnerability},
			Timestamp:     rep.EvaluatedAt,
			Products:      []map[string]any{{"@id": x.VEX.Product}},
		}
		if x.Status == engine.Holds {
			st.Status = "not_affected"
			st.Justification = x.VEX.Justification
			st.ImpactStatement = x.VEX.ImpactStatement
			st.StatusNotes = fmt.Sprintf("Caveat %s: premises hold (receipt %s)", x.ID, x.Receipt.Digest)
		} else {
			st.Status = "under_investigation"
			st.StatusNotes = fmt.Sprintf("Caveat %s %s: the not_affected justification (%s) no longer stands: %s (receipt %s)", x.ID, x.Status, x.VEX.Justification, x.Headline, x.Receipt.Digest)
		}
		doc.Statements = append(doc.Statements, st)
	}
	if len(doc.Statements) == 0 {
		return nil, fmt.Errorf("openvex: no exception has a vex block")
	}
	return JSON(doc)
}

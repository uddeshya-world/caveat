// Copyright 2026 Uddeshya Kumar
// SPDX-License-Identifier: Apache-2.0

// Package report renders engine results as terminal text, Markdown, JSON,
// SARIF 2.1.0 and OpenVEX 0.2.
package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/uddeshya-world/caveat/internal/engine"
	"github.com/uddeshya-world/caveat/internal/premise"
)

// Style controls terminal rendering.
type Style struct {
	Color   bool
	Verbose bool
}

func (s Style) c(code, text string) string {
	if !s.Color {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

func mark(st engine.Status) string {
	switch st {
	case engine.Holds:
		return "✔"
	case engine.Broken:
		return "✘"
	case engine.Expired:
		return "⌛"
	default:
		return "?"
	}
}

func (s Style) status(st engine.Status) string {
	label := fmt.Sprintf("%s %-10s", mark(st), st)
	switch st {
	case engine.Holds:
		return s.c("32", label)
	case engine.Broken, engine.Expired:
		return s.c("1;31", label)
	default:
		return s.c("33", label)
	}
}

func valueMark(v string) string {
	switch v {
	case "true":
		return "✔"
	case "false":
		return "✘"
	default:
		return "?"
	}
}

// Text writes the human summary of a check.
func Text(w io.Writer, rep *engine.Report, st Style) {
	fmt.Fprintf(w, "Caveat %s · %s · %d exception(s) · evaluated %s\n\n", strings.TrimPrefix(rep.Tool, "caveat/"), rep.Register.Name, rep.Summary.Total, rep.EvaluatedAt)
	for _, s := range rep.Sources {
		if s.Status != "ok" {
			fmt.Fprintf(w, "  %s source %s (%s): %s\n", st.c("33", "!"), s.ID, s.Path, s.Error)
		}
	}
	idw := 0
	for _, x := range rep.Exceptions {
		if len(x.ID) > idw {
			idw = len(x.ID)
		}
	}
	for _, x := range rep.Exceptions {
		fmt.Fprintf(w, "  %s %-*s  %s  [%s]\n", st.status(x.Status), idw, x.ID, x.Title, x.SeverityIfBroken)
		if x.Status == engine.Holds && !st.Verbose {
			continue
		}
		fmt.Fprintf(w, "      excuse: %q\n", oneLine(x.Justification))
		if x.Status == engine.Expired {
			fmt.Fprintf(w, "      expired: %s (renew with fresh premises or fix the finding)\n", x.ExpiresAt)
		}
		if x.Status == engine.Unverified {
			if x.PastGrace {
				fmt.Fprintf(w, "      %s\n", st.c("33", "past grace: treated as reopened (fail-closed)"))
			} else {
				fmt.Fprintf(w, "      within grace until %s\n", x.GraceUntil)
			}
		}
		for _, p := range x.Premises {
			if p.Value == "true" && !st.Verbose {
				continue
			}
			fmt.Fprintf(w, "      %s %s  %s\n", valueMark(p.Value), p.ID, p.Kind)
			fmt.Fprintf(w, "          %s\n", p.Reason)
			for i, e := range p.Evidence {
				if i == 3 {
					fmt.Fprintf(w, "          (+%d more)\n", len(p.Evidence)-3)
					break
				}
				fmt.Fprintf(w, "          evidence: %s\n", refText(e))
			}
		}
	}
	s := rep.Summary
	fmt.Fprintf(w, "\n  %d exception(s): %d hold, %d broken, %d unverified, %d expired", s.Total, s.Holds, s.Broken, s.Unverified, s.Expired)
	if s.Reopened > 0 {
		fmt.Fprintf(w, " → %s\n", st.c("1;31", fmt.Sprintf("%d risk(s) must be reopened", s.Reopened)))
	} else {
		fmt.Fprintf(w, " → %s\n", st.c("32", "every accepted risk still stands on its excuse"))
	}
	shared := sharedBroken(rep)
	if shared != "" {
		fmt.Fprintf(w, "  %s\n", shared)
	}
}

func sharedBroken(rep *engine.Report) string {
	var parts []string
	for _, p := range rep.Premises {
		if p.Value == "false" && len(p.Exceptions) > 1 {
			parts = append(parts, fmt.Sprintf("premise %s is broken and %d exceptions rest on it (%s)", p.ID, len(p.Exceptions), strings.Join(p.Exceptions, ", ")))
		}
	}
	return strings.Join(parts, "\n  ")
}

func refText(e premise.Ref) string {
	parts := []string{e.Path}
	if e.SHA256 != "" {
		parts = append(parts, shortHash(e.SHA256))
	}
	loc := e.Pointer
	if e.Value != "" {
		if loc != "" {
			loc += " [" + e.Value + "]"
		} else {
			loc = "[" + e.Value + "]"
		}
	}
	if loc != "" {
		parts = append(parts, loc)
	}
	return strings.Join(parts, "  ")
}

func shortHash(h string) string {
	h = strings.TrimPrefix(h, "sha256:")
	if len(h) > 12 {
		h = h[:12]
	}
	return "sha256:" + h
}

func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// DiffText writes the PR-gate view.
func DiffText(w io.Writer, d *engine.Diff, st Style) {
	fmt.Fprintf(w, "Caveat diff · pending change in %s\n\n", strings.Join(d.Changed, ", "))
	if len(d.Exceptions) == 0 && len(d.Premises) == 0 {
		fmt.Fprintf(w, "  %s this change does not affect any premise an accepted risk rests on\n", st.c("32", "✔"))
		return
	}
	for _, p := range d.Premises {
		fmt.Fprintf(w, "  premise %s (%s): %s → %s\n", p.ID, p.Kind, p.Before, st.c(colorFor(p.After), p.After))
		fmt.Fprintf(w, "      %s\n", p.Reason)
		fmt.Fprintf(w, "      exceptions resting on it: %s\n", strings.Join(p.Exceptions, ", "))
	}
	fmt.Fprintln(w)
	for _, e := range d.Exceptions {
		tag := "info"
		if e.Blocking {
			tag = st.c("1;31", "BLOCKS")
		} else if e.Worse {
			tag = st.c("33", "warn")
		}
		fmt.Fprintf(w, "  %-6s %s  %s → %s  [%s]  %s\n", tag, e.ID, e.Before, e.After, e.Severity, e.Title)
	}
	fmt.Fprintln(w)
	if d.Blocking {
		fmt.Fprintf(w, "  %s\n", st.c("1;31", "This change would silently invalidate accepted risks. Fix the change, or re-approve the exceptions with new premises."))
	} else {
		fmt.Fprintf(w, "  no blocking changes\n")
	}
}

func colorFor(v string) string {
	switch v {
	case "true":
		return "32"
	case "false":
		return "1;31"
	}
	return "33"
}

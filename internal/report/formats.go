// Copyright 2026 Uddeshya Kumar
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/uddeshya-world/caveat/internal/buildinfo"
	"github.com/uddeshya-world/caveat/internal/engine"
)

// JSON encodes v with two-space indent, no HTML escaping, trailing newline.
func JSON(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func mdEsc(s string) string {
	s = strings.ReplaceAll(oneLine(s), "|", "\\|")
	return s
}

// Markdown writes a report suitable for a PR comment, wiki or audit file.
func Markdown(w io.Writer, rep *engine.Report) {
	s := rep.Summary
	fmt.Fprintf(w, "# Caveat report: %s\n\n", rep.Register.Name)
	fmt.Fprintf(w, "Evaluated %s by `%s`. Register `%s` (`%s`).\n\n", rep.EvaluatedAt, rep.Tool, rep.Register.Path, shortHash(rep.Register.SHA256))
	fmt.Fprintf(w, "**%d exception(s): %d hold, %d broken, %d unverified, %d expired. %d must be reopened.**\n\n", s.Total, s.Holds, s.Broken, s.Unverified, s.Expired, s.Reopened)
	fmt.Fprintf(w, "| Status | Exception | Finding | Severity if broken | Why |\n|---|---|---|---|---|\n")
	for _, x := range rep.Exceptions {
		f := x.Finding.ID
		if x.Finding.Asset != "" {
			f += " on " + x.Finding.Asset
		}
		fmt.Fprintf(w, "| %s %s | **%s** %s | %s | %s | %s |\n", mark(x.Status), x.Status, x.ID, mdEsc(x.Title), mdEsc(f), x.SeverityIfBroken, mdEsc(x.Headline))
	}
	fmt.Fprintf(w, "\n## Evidence\n\n")
	for _, x := range rep.Exceptions {
		fmt.Fprintf(w, "### %s %s: %s\n\n", mark(x.Status), x.ID, x.Title)
		fmt.Fprintf(w, "- Owner: %s\n- Excuse: \"%s\"\n- Receipt: `%s`\n\n", x.Owner, oneLine(x.Justification), x.Receipt.Digest)
		fmt.Fprintf(w, "| Premise | Kind | Value | Reason | Evidence |\n|---|---|---|---|---|\n")
		for _, p := range x.Premises {
			var ev []string
			for _, e := range p.Evidence {
				ev = append(ev, "`"+mdEsc(refText(e))+"`")
			}
			fmt.Fprintf(w, "| %s | `%s` | %s %s | %s | %s |\n", p.ID, p.Kind, valueMark(p.Value), p.Value, mdEsc(p.Reason), strings.Join(ev, "<br>"))
		}
		fmt.Fprintln(w)
	}
	fmt.Fprintf(w, "## Sources\n\n| Source | Type | Path | SHA-256 | Observed | Status |\n|---|---|---|---|---|---|\n")
	for _, src := range rep.Sources {
		st := src.Status
		if src.Error != "" {
			st += ": " + src.Error
		}
		fmt.Fprintf(w, "| %s | %s | `%s` | `%s` | %s | %s |\n", src.ID, src.Type, src.Path, shortHash(src.SHA256), src.ObservedAt, mdEsc(st))
	}
}

// DiffMarkdown writes a PR comment for a diff.
func DiffMarkdown(w io.Writer, d *engine.Diff) {
	fmt.Fprintf(w, "## Caveat: does this change break an accepted risk?\n\n")
	if len(d.Exceptions) == 0 && len(d.Premises) == 0 {
		fmt.Fprintf(w, "✔ No premise that an accepted risk rests on changes.\n")
		return
	}
	if d.Blocking {
		fmt.Fprintf(w, "**✘ Yes.** This change would silently invalidate accepted risks.\n\n")
	} else {
		fmt.Fprintf(w, "Premises change, but nothing at the blocking severity.\n\n")
	}
	fmt.Fprintf(w, "| | Exception | Before → After | Severity | Why |\n|---|---|---|---|---|\n")
	for _, e := range d.Exceptions {
		tag := "info"
		if e.Blocking {
			tag = "**blocks**"
		} else if e.Worse {
			tag = "warn"
		}
		fmt.Fprintf(w, "| %s | **%s** %s | %s → %s | %s | %s |\n", tag, e.ID, mdEsc(e.Title), e.Before, e.After, e.Severity, mdEsc(e.Headline))
	}
	fmt.Fprintf(w, "\n| Premise | Kind | Before → After | Exceptions resting on it |\n|---|---|---|---|\n")
	for _, p := range d.Premises {
		fmt.Fprintf(w, "| %s | `%s` | %s → %s | %s |\n", p.ID, p.Kind, p.Before, p.After, strings.Join(p.Exceptions, ", "))
	}
}

// ---- SARIF 2.1.0 --------------------------------------------------------

type sarifRule struct {
	ID               string            `json:"id"`
	Name             string            `json:"name"`
	ShortDescription map[string]string `json:"shortDescription"`
	FullDescription  map[string]string `json:"fullDescription"`
	HelpURI          string            `json:"helpUri"`
	DefaultConfig    map[string]string `json:"defaultConfiguration"`
}

var sarifRules = []sarifRule{
	{ID: "CAVEAT001", Name: "ExceptionPremiseBroken", ShortDescription: map[string]string{"text": "An accepted risk's excuse is no longer true"}, FullDescription: map[string]string{"text": "Evidence shows a premise this security exception rests on is false. The exception no longer stands; reopen the underlying finding."}, HelpURI: "https://github.com/uddeshya-world/caveat/blob/main/docs/premise-kinds.md", DefaultConfig: map[string]string{"level": "error"}},
	{ID: "CAVEAT002", Name: "ExceptionUnverifiable", ShortDescription: map[string]string{"text": "An accepted risk's excuse cannot be verified"}, FullDescription: map[string]string{"text": "Evidence for a premise is missing, stale, incomplete or ambiguous past the grace period. Caveat fails closed: treat the exception as reopened until evidence proves the premise."}, HelpURI: "https://github.com/uddeshya-world/caveat/blob/main/docs/adr/0003-evidence-rules.md", DefaultConfig: map[string]string{"level": "error"}},
	{ID: "CAVEAT003", Name: "ExceptionExpired", ShortDescription: map[string]string{"text": "A security exception has expired"}, FullDescription: map[string]string{"text": "The exception passed its expiry date. Renew it with fresh premises or fix the finding."}, HelpURI: "https://github.com/uddeshya-world/caveat#how-it-works", DefaultConfig: map[string]string{"level": "error"}},
	{ID: "CAVEAT004", Name: "ExceptionUnverifiedInGrace", ShortDescription: map[string]string{"text": "An accepted risk's excuse is temporarily unverifiable"}, FullDescription: map[string]string{"text": "Evidence for a premise is missing or ambiguous, but the exception held recently and is inside its grace period."}, HelpURI: "https://github.com/uddeshya-world/caveat/blob/main/docs/adr/0003-evidence-rules.md", DefaultConfig: map[string]string{"level": "warning"}},
}

// SARIF writes results for every exception that does not hold.
func SARIF(rep *engine.Report) ([]byte, error) {
	var results []map[string]any
	for _, x := range rep.Exceptions {
		var rule, level string
		switch {
		case x.Status == engine.Broken:
			rule, level = "CAVEAT001", "error"
		case x.Status == engine.Expired:
			rule, level = "CAVEAT003", "error"
		case x.Status == engine.Unverified && x.PastGrace:
			rule, level = "CAVEAT002", "error"
		case x.Status == engine.Unverified:
			rule, level = "CAVEAT004", "warning"
		default:
			continue
		}
		line := x.Line
		if line < 1 {
			line = 1
		}
		var related []map[string]any
		for _, p := range x.Premises {
			if p.Value == "true" {
				continue
			}
			for _, e := range p.Evidence {
				if e.Path == "" || e.Path == "(register)" {
					continue
				}
				related = append(related, map[string]any{
					"id":               len(related),
					"physicalLocation": map[string]any{"artifactLocation": map[string]any{"uri": e.Path}},
					"message":          map[string]any{"text": p.ID + ": " + strings.TrimSpace(e.Pointer+" "+e.Value)},
				})
			}
		}
		res := map[string]any{
			"ruleId":  rule,
			"level":   level,
			"message": map[string]any{"text": fmt.Sprintf("%s %s (%s): %s. Excuse was: %q", x.ID, x.Status, x.Title, x.Headline, oneLine(x.Justification))},
			"locations": []map[string]any{{
				"physicalLocation": map[string]any{
					"artifactLocation": map[string]any{"uri": rep.Register.Path},
					"region":           map[string]any{"startLine": line},
				},
			}},
			"partialFingerprints": map[string]string{"caveatException/v1": x.ID + ":" + string(x.Status)},
			"properties":          map[string]any{"severity_if_broken": x.SeverityIfBroken, "finding": x.Finding, "receipt": x.Receipt.Digest},
		}
		if len(related) > 0 {
			res["relatedLocations"] = related
		}
		results = append(results, res)
	}
	if results == nil {
		results = []map[string]any{}
	}
	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{{
			"tool": map[string]any{"driver": map[string]any{
				"name": "caveat", "version": buildinfo.Version, "informationUri": "https://github.com/uddeshya-world/caveat", "rules": sarifRules,
			}},
			"results": results,
		}},
	}
	return JSON(doc)
}

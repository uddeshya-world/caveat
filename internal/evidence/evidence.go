// Copyright 2026 Uddeshya Kumar
// SPDX-License-Identifier: Apache-2.0

// Package evidence reads local evidence files (Terraform plan/state JSON,
// identity-provider group exports, CycloneDX SBOMs, the CISA KEV catalog,
// detection rule exports, any JSON) into typed, hashed views. It never
// opens a network connection. A file that cannot be read or parsed is
// recorded as an error so every premise that depends on it evaluates to
// unknown, never to true.
package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/uddeshya-world/caveat/internal/register"
)

// Source is one loaded evidence source.
type Source struct {
	ID       string
	Type     string
	Path     string // as written in the register (or override), slash form
	SHA256   string // "sha256:<hex>"; for directories a digest over sorted entries
	Complete bool

	ObservedAt *time.Time
	// Err is set when the source could not be read, parsed, or is stale.
	Err string
	// Stale is true when max_age was exceeded or no observation time exists.
	Stale bool

	JSON  any
	TF    *Terraform
	IdP   *Groups
	SBOM  *SBOM
	KEV   *KEV
	Rules *Rules
}

// Load reads every source in the register relative to its directory.
// overrides maps a source id to a replacement path (relative to the
// working directory, as typed on the command line).
func Load(r *register.Register, overrides map[string]string, now time.Time) (map[string]*Source, error) {
	out := map[string]*Source{}
	for id := range overrides {
		if _, ok := r.SourceByID()[id]; !ok {
			return nil, fmt.Errorf("--source %s: no such source in the register", id)
		}
	}
	for _, rs := range r.Sources {
		// Paths are shown relative to the working directory, like the
		// register path, so SARIF locations resolve from the repo root.
		display := filepath.ToSlash(rs.Path)
		full := rs.Path
		if !filepath.IsAbs(full) {
			full = filepath.Join(r.Dir, full)
			display = filepath.ToSlash(filepath.Join(filepath.Dir(r.Path), rs.Path))
		}
		if ov, ok := overrides[rs.ID]; ok {
			display = filepath.ToSlash(ov)
			full = ov
		}
		s := LoadOne(rs, full, display)
		applyFreshness(s, rs, now)
		out[rs.ID] = s
	}
	return out, nil
}

// LoadOne reads a single source file or directory.
func LoadOne(rs register.Source, full, display string) *Source {
	s := &Source{ID: rs.ID, Type: rs.Type, Path: display, Complete: rs.Complete}
	if rs.Type == "detection-rules" {
		s.loadRules(full)
		return s
	}
	raw, err := os.ReadFile(full)
	if err != nil {
		s.Err = "cannot read: " + errText(err)
		return s
	}
	s.SHA256 = digest(raw)
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		s.Err = "not valid JSON: " + err.Error()
		return s
	}
	s.JSON = doc
	var perr error
	switch rs.Type {
	case "terraform":
		s.TF, perr = parseTerraform(doc)
		if s.TF != nil && s.TF.Timestamp != nil {
			s.ObservedAt = s.TF.Timestamp
		}
	case "idp-groups":
		s.IdP, perr = parseGroups(doc)
		if s.IdP != nil && s.IdP.ExportedAt != nil {
			s.ObservedAt = s.IdP.ExportedAt
		}
	case "cyclonedx":
		s.SBOM, perr = parseSBOM(doc)
		if s.SBOM != nil {
			if s.SBOM.Timestamp != nil {
				s.ObservedAt = s.SBOM.Timestamp
			}
			if s.SBOM.DeclaredComplete {
				s.Complete = true
			}
		}
	case "kev":
		s.KEV, perr = parseKEV(doc)
		if s.KEV != nil && s.KEV.Released != nil {
			s.ObservedAt = s.KEV.Released
		}
	case "json":
	default:
		perr = fmt.Errorf("unsupported source type %q", rs.Type)
	}
	if perr != nil {
		s.Err = perr.Error()
	}
	return s
}

func applyFreshness(s *Source, rs register.Source, now time.Time) {
	if rs.ObservedAt != "" {
		if t, err := register.ParseTime(rs.ObservedAt); err == nil {
			s.ObservedAt = &t
		}
	}
	if rs.MaxAge == "" || s.Err != "" {
		return
	}
	max, err := register.ParseDuration(rs.MaxAge)
	if err != nil {
		return
	}
	if s.ObservedAt == nil {
		s.Stale = true
		s.Err = "max_age is set but the evidence has no observation time"
		return
	}
	if now.Sub(*s.ObservedAt) > max {
		s.Stale = true
		s.Err = fmt.Sprintf("stale: observed %s, older than max_age %s", s.ObservedAt.Format(time.RFC3339), rs.MaxAge)
	}
}

func digest(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func errText(err error) string {
	if pe, ok := err.(*fs.PathError); ok {
		return pe.Err.Error()
	}
	return err.Error()
}

// DirDigest hashes a directory as sorted "relpath\x00sha256\n" lines.
func dirDigest(entries map[string]string) string {
	keys := make([]string, 0, len(entries))
	for k := range entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, k := range keys {
		fmt.Fprintf(h, "%s\x00%s\n", k, entries[k])
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

func parseTimePtr(v any) *time.Time {
	s, ok := v.(string)
	if !ok || s == "" {
		return nil
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			u := t.UTC()
			return &u
		}
	}
	return nil
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

func obj(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func arr(v any) []any {
	a, _ := v.([]any)
	return a
}

// Lower trims and lower-cases an identity for comparison.
func Lower(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

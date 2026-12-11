// Copyright 2026 Uddeshya Kumar
// SPDX-License-Identifier: Apache-2.0

package premise

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/uddeshya-world/caveat/internal/evidence"
	"github.com/uddeshya-world/caveat/internal/register"
)

// MaxAttestTTL caps human attestations (design doc, evidence rule 4).
const MaxAttestTTL = 90 * 24 * time.Hour

var cveRe = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

func init() {
	add(Kind{
		Name:       "idp.group_members_subset",
		SourceType: "idp-groups",
		Summary:    "Every member of an identity-provider group is on an allow list (\"only these admins\").",
		Validate: func(p map[string]any) error {
			if err := (spec{required: []string{"group", "allowed"}}).check(p); err != nil {
				return err
			}
			if err := needStr(p, "group"); err != nil {
				return err
			}
			l, err := pstrs(p, "allowed")
			if err == nil && len(l) == 0 {
				err = fmt.Errorf("allowed must not be empty")
			}
			return err
		},
		Eval: func(p map[string]any, src *evidence.Source, _ time.Time) Observation {
			group := pstr(p, "group")
			members, ptr, ok := lookupGroup(src, group)
			if !ok {
				return groupMissing(src, group)
			}
			allowed, _ := pstrs(p, "allowed")
			allow := map[string]bool{}
			for _, a := range allowed {
				allow[evidence.Lower(a)] = true
			}
			var extra []string
			for _, m := range members {
				if !allow[evidence.Lower(m)] {
					extra = append(extra, m)
				}
			}
			sort.Strings(extra)
			if len(extra) > 0 {
				return broken(fmt.Sprintf("group %s has %d member(s) not on the allow list: %s", group, len(extra), strings.Join(extra, ", ")), fileRef(src, ptr, strings.Join(extra, ",")))
			}
			return holds(fmt.Sprintf("all %d member(s) of %s are on the allow list", len(members), group), fileRef(src, ptr, fmt.Sprintf("%d members", len(members))))
		},
	})
	add(Kind{
		Name:       "idp.group_max_members",
		SourceType: "idp-groups",
		Summary:    "An identity-provider group has at most N members.",
		Validate: func(p map[string]any) error {
			if err := (spec{required: []string{"group", "max"}}).check(p); err != nil {
				return err
			}
			if err := needStr(p, "group"); err != nil {
				return err
			}
			if n, ok := pint(p, "max"); !ok || n < 0 {
				return fmt.Errorf("max must be a non-negative integer")
			}
			return nil
		},
		Eval: func(p map[string]any, src *evidence.Source, _ time.Time) Observation {
			group := pstr(p, "group")
			members, ptr, ok := lookupGroup(src, group)
			if !ok {
				return groupMissing(src, group)
			}
			max, _ := pint(p, "max")
			ref := fileRef(src, ptr, fmt.Sprintf("%d members", len(members)))
			if len(members) > max {
				return broken(fmt.Sprintf("group %s has %d members, premise allows at most %d", group, len(members), max), ref)
			}
			return holds(fmt.Sprintf("group %s has %d member(s) (max %d)", group, len(members), max), ref)
		},
	})
	add(Kind{
		Name:       "sbom.component_absent",
		SourceType: "cyclonedx",
		Summary:    "A component (by purl without version, or name and optional group) is not in the SBOM. Needs a complete SBOM.",
		Validate:   validateComponent(nil),
		Eval: func(p map[string]any, src *evidence.Source, _ time.Time) Observation {
			hits := matchComponents(src.SBOM, p)
			label := componentLabel(p)
			if len(hits) > 0 {
				refs := make([]Ref, len(hits))
				for i, c := range hits {
					refs[i] = fileRef(src, c.Pointer, firstNonEmpty(c.PURL, c.Name+"@"+c.Version))
				}
				return broken(fmt.Sprintf("%s is present in the SBOM (%d match(es), e.g. %s %s)", label, len(hits), hits[0].Name, hits[0].Version), refs...)
			}
			if !src.Complete {
				return unknown(label+" is not listed, but the SBOM is not declared complete (set complete: true or a CycloneDX composition with aggregate complete)", fileRef(src, "components", ""))
			}
			return holds(label+" is absent from a complete SBOM", fileRef(src, "components", fmt.Sprintf("%d components", len(src.SBOM.Components))))
		},
	})
	add(Kind{
		Name:       "sbom.version_not_in",
		SourceType: "cyclonedx",
		Summary:    "No copy of a component in the SBOM has a version inside a vulnerable range (e.g. \">=2.0.0-beta9 <2.15.0\").",
		Validate: validateComponent(func(p map[string]any) error {
			rs, err := pstrs(p, "ranges")
			if err != nil {
				return err
			}
			if len(rs) == 0 {
				return fmt.Errorf("missing param \"ranges\"")
			}
			for _, r := range rs {
				if _, err := parseRange(r); err != nil {
					return err
				}
			}
			return nil
		}, "ranges"),
		Eval: func(p map[string]any, src *evidence.Source, _ time.Time) Observation {
			hits := matchComponents(src.SBOM, p)
			label := componentLabel(p)
			rs, _ := pstrs(p, "ranges")
			if len(hits) == 0 {
				if !src.Complete {
					return unknown(label+" is not listed, but the SBOM is not declared complete", fileRef(src, "components", ""))
				}
				return holds(label+" is not in the (complete) SBOM at any version", fileRef(src, "components", ""))
			}
			var bad, unk, good []Ref
			var badV []string
			for _, c := range hits {
				ref := fileRef(src, c.Pointer, c.Name+"@"+c.Version)
				if strings.TrimSpace(c.Version) == "" {
					unk = append(unk, ref)
					continue
				}
				in, err := inAnyRange(c.Version, rs)
				switch {
				case err != nil:
					unk = append(unk, ref)
				case in:
					bad = append(bad, ref)
					badV = append(badV, c.Version)
				default:
					good = append(good, ref)
				}
			}
			if len(bad) > 0 {
				return broken(fmt.Sprintf("%s %s is inside the vulnerable range %s", label, strings.Join(dedupe(badV), ", "), strings.Join(rs, " || ")), bad...)
			}
			if len(unk) > 0 {
				return unknown(fmt.Sprintf("%s: %d copy(ies) have no comparable version", label, len(unk)), unk...)
			}
			return holds(fmt.Sprintf("%s: all %d copy(ies) are outside %s", label, len(good), strings.Join(rs, " || ")), good...)
		},
	})
	add(Kind{
		Name:       "kev.not_listed",
		SourceType: "kev",
		Summary:    "A CVE is not in CISA's Known Exploited Vulnerabilities catalog (\"no known exploitation\").",
		Validate: func(p map[string]any) error {
			if err := (spec{required: []string{"cve"}}).check(p); err != nil {
				return err
			}
			if !cveRe.MatchString(strings.ToUpper(pstr(p, "cve"))) {
				return fmt.Errorf("cve %q is not a CVE id", pstr(p, "cve"))
			}
			return nil
		},
		Eval: func(p map[string]any, src *evidence.Source, _ time.Time) Observation {
			cve := strings.ToUpper(pstr(p, "cve"))
			if e, ok := src.KEV.Entries[cve]; ok {
				extra := ""
				if e.Ransomware == "Known" {
					extra = "; known ransomware use"
				}
				return broken(fmt.Sprintf("%s was added to CISA KEV on %s (known exploited in the wild%s)", cve, e.DateAdded, extra), fileRef(src, fmt.Sprintf("vulnerabilities[%d]", e.Index), cve+" dateAdded "+e.DateAdded))
			}
			return holds(fmt.Sprintf("%s is not in CISA KEV catalog %s (%d entries)", cve, firstNonEmpty(src.KEV.Version, "?"), len(src.KEV.Entries)), fileRef(src, "vulnerabilities", "catalogVersion "+src.KEV.Version))
		},
	})
	add(Kind{
		Name:       "detect.rule_enabled",
		SourceType: "detection-rules",
		Summary:    "A detection rule (Sigma YAML, Elastic rule JSON, or Splunk savedsearches.conf stanza) exists, is enabled and is not deprecated. Matches id, rule_id, name, title or stanza; set format to scope a name shared across tools.",
		Validate: func(p map[string]any) error {
			if err := (spec{required: []string{"rule"}, optional: []string{"format"}}).check(p); err != nil {
				return err
			}
			if f := pstr(p, "format"); f != "" && f != "sigma" && f != "elastic" && f != "splunk" {
				return fmt.Errorf("format must be sigma, elastic or splunk")
			}
			return needStr(p, "rule", "format")
		},
		Eval: func(p map[string]any, src *evidence.Source, _ time.Time) Observation {
			want := pstr(p, "rule")
			var hits []evidence.Rule
			format := pstr(p, "format")
			for _, r := range src.Rules.Rules {
				if format != "" && r.Format != format {
					continue
				}
				for _, id := range r.IDs {
					if id == want {
						hits = append(hits, r)
						break
					}
				}
			}
			if len(hits) == 0 {
				if src.Complete {
					return broken(fmt.Sprintf("detection rule %q is not in the rule export (deleted or renamed)", want), fileRef(src, "", ""))
				}
				return unknown(fmt.Sprintf("detection rule %q not found and the export is not declared complete", want), fileRef(src, "", ""))
			}
			var bad, unk, good []Ref
			var why []string
			for _, r := range hits {
				ptr := r.File
				if r.Line > 0 {
					ptr = fmt.Sprintf("%s:%d", r.File, r.Line)
				}
				ref := fileRef(src, ptr, r.Format)
				switch {
				case r.Status == "deprecated" || r.Status == "unsupported":
					bad = append(bad, ref)
					why = append(why, fmt.Sprintf("%s rule status is %s", r.Format, r.Status))
				case r.Enabled == nil:
					unk = append(unk, ref)
				case !*r.Enabled:
					bad = append(bad, ref)
					why = append(why, fmt.Sprintf("%s rule is disabled (%s)", r.Format, ptr))
				default:
					good = append(good, ref)
				}
			}
			if len(bad) > 0 {
				return broken(fmt.Sprintf("detection %q: %s", want, strings.Join(why, "; ")), bad...)
			}
			if len(unk) > 0 {
				return unknown(fmt.Sprintf("detection %q found but the export does not say whether it is enabled", want), unk...)
			}
			return holds(fmt.Sprintf("detection %q is present and enabled", want), good...)
		},
	})
	add(Kind{
		Name:       "attest.human",
		SourceType: "",
		Summary:    "A named person attests to a fact no collector can check. Valid for at most 90 days; when it lapses the premise is unknown, never true.",
		Validate: func(p map[string]any) error {
			if err := (spec{required: []string{"by", "at", "ttl", "statement"}}).check(p); err != nil {
				return err
			}
			if err := needStr(p, "by", "at", "ttl", "statement"); err != nil {
				return err
			}
			if _, err := register.ParseTime(pstr(p, "at")); err != nil {
				return err
			}
			d, err := register.ParseDuration(pstr(p, "ttl"))
			if err != nil {
				return err
			}
			if d > MaxAttestTTL || d == 0 {
				return fmt.Errorf("ttl %s must be between 1s and 90d", pstr(p, "ttl"))
			}
			return nil
		},
		Eval: func(p map[string]any, _ *evidence.Source, now time.Time) Observation {
			at, _ := register.ParseTime(pstr(p, "at"))
			ttl, _ := register.ParseDuration(pstr(p, "ttl"))
			ref := Ref{Source: "attestation", Path: "(register)", Value: pstr(p, "by") + " @ " + pstr(p, "at")}
			if now.Before(at) {
				return unknown("attestation is dated in the future", ref)
			}
			if now.Sub(at) > ttl {
				return unknown(fmt.Sprintf("attestation by %s lapsed on %s; re-attest or replace with a checkable premise", pstr(p, "by"), at.Add(ttl).Format("2006-01-02")), ref)
			}
			return holds(fmt.Sprintf("attested by %s on %s (valid until %s): %s", pstr(p, "by"), at.Format("2006-01-02"), at.Add(ttl).Format("2006-01-02"), short(pstr(p, "statement"))), ref)
		},
	})
}

func lookupGroup(src *evidence.Source, group string) ([]string, string, bool) {
	key := evidence.Lower(group)
	m, ok := src.IdP.Groups[key]
	return m, src.IdP.Pointers[key], ok
}

func groupMissing(src *evidence.Source, group string) Observation {
	return unknown(fmt.Sprintf("group %s is not in the export", group), fileRef(src, "", ""))
}

func validateComponent(extra func(map[string]any) error, extraKeys ...string) func(map[string]any) error {
	return func(p map[string]any) error {
		if err := (spec{optional: append([]string{"purl", "name", "group"}, extraKeys...)}).check(p); err != nil {
			return err
		}
		if err := needStr(p, "purl", "name", "group"); err != nil {
			return err
		}
		if pstr(p, "purl") == "" && pstr(p, "name") == "" {
			return fmt.Errorf("set purl or name")
		}
		if pstr(p, "purl") != "" && pstr(p, "name") != "" {
			return fmt.Errorf("set purl or name, not both")
		}
		if pu := pstr(p, "purl"); pu != "" && (!strings.HasPrefix(pu, "pkg:") || strings.Contains(pu, "@")) {
			return fmt.Errorf("purl %q must be a package URL without a version", pu)
		}
		if extra != nil {
			return extra(p)
		}
		return nil
	}
}

func componentLabel(p map[string]any) string {
	if pu := pstr(p, "purl"); pu != "" {
		return pu
	}
	if g := pstr(p, "group"); g != "" {
		return g + ":" + pstr(p, "name")
	}
	return pstr(p, "name")
}

func matchComponents(s *evidence.SBOM, p map[string]any) []evidence.Component {
	var out []evidence.Component
	want := strings.ToLower(pstr(p, "purl"))
	for _, c := range s.Components {
		if want != "" {
			base := strings.ToLower(c.PURL)
			if i := strings.IndexAny(base, "@?#"); i >= 0 {
				base = base[:i]
			}
			if base == want {
				out = append(out, c)
			}
			continue
		}
		if !strings.EqualFold(c.Name, pstr(p, "name")) {
			continue
		}
		if g := pstr(p, "group"); g != "" && !strings.EqualFold(c.Group, g) {
			continue
		}
		out = append(out, c)
	}
	return out
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}

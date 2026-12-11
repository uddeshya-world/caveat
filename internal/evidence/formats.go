// Copyright 2026 Uddeshya Kumar
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Groups is an identity-provider group export.
type Groups struct {
	ExportedAt *time.Time
	Groups     map[string][]string // lower-cased group name -> members as written
	Pointers   map[string]string
}

// parseGroups accepts three shapes:
//
//	{"exported_at": "...", "groups": [{"name": "x", "members": ["a@b"]}]}   (Caveat normalised)
//	{"value": [{"displayName": "x", "members": [{"userPrincipalName": "a@b"}]}]}   (Microsoft Graph / Entra)
//	[{"profile": {"name": "x"}, "members": [{"profile": {"login": "a@b"}}]}]   (Okta-style)
func parseGroups(doc any) (*Groups, error) {
	g := &Groups{Groups: map[string][]string{}, Pointers: map[string]string{}}
	var list []any
	nameKey := ""
	switch d := doc.(type) {
	case map[string]any:
		g.ExportedAt = parseTimePtr(d["exported_at"])
		if l, ok := d["groups"].([]any); ok {
			list, nameKey = l, "groups"
		} else if l, ok := d["value"].([]any); ok {
			list, nameKey = l, "value"
		}
	case []any:
		list, nameKey = d, ""
	}
	if list == nil {
		return nil, fmt.Errorf("idp-groups: expected groups[], value[] or a top-level array")
	}
	for i, x := range list {
		m := obj(x)
		if m == nil {
			continue
		}
		name := str(m["name"])
		if name == "" {
			name = str(m["displayName"])
		}
		if name == "" {
			name = str(obj(m["profile"])["name"])
		}
		if name == "" {
			return nil, fmt.Errorf("idp-groups: group %d has no name", i)
		}
		members, ok := m["members"].([]any)
		if !ok {
			return nil, fmt.Errorf("idp-groups: group %q has no members list", name)
		}
		var ms []string
		for _, mm := range members {
			switch v := mm.(type) {
			case string:
				ms = append(ms, v)
			case map[string]any:
				id := firstNonEmpty(str(v["userPrincipalName"]), str(v["mail"]), str(v["login"]), str(obj(v["profile"])["login"]), str(v["email"]), str(v["id"]))
				if id == "" {
					return nil, fmt.Errorf("idp-groups: group %q has a member with no identity", name)
				}
				ms = append(ms, id)
			}
		}
		key := Lower(name)
		g.Groups[key] = append(g.Groups[key], ms...)
		if nameKey == "" {
			g.Pointers[key] = fmt.Sprintf("[%d].members", i)
		} else {
			g.Pointers[key] = fmt.Sprintf("%s[%d].members", nameKey, i)
		}
	}
	return g, nil
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}

// Component is one SBOM component.
type Component struct {
	Name, Group, Version, PURL string
	Pointer                    string
}

// SBOM is a CycloneDX JSON document.
type SBOM struct {
	Timestamp        *time.Time
	DeclaredComplete bool
	Components       []Component
}

func parseSBOM(doc any) (*SBOM, error) {
	root := obj(doc)
	if root == nil || str(root["bomFormat"]) != "CycloneDX" {
		return nil, fmt.Errorf("cyclonedx: bomFormat is not CycloneDX")
	}
	s := &SBOM{Timestamp: parseTimePtr(obj(root["metadata"])["timestamp"])}
	for _, c := range arr(root["compositions"]) {
		if str(obj(c)["aggregate"]) == "complete" {
			s.DeclaredComplete = true
		}
	}
	var walk func(list []any, ptr string)
	walk = func(list []any, ptr string) {
		for i, x := range list {
			c := obj(x)
			if c == nil {
				continue
			}
			p := fmt.Sprintf("%s[%d]", ptr, i)
			s.Components = append(s.Components, Component{
				Name: str(c["name"]), Group: str(c["group"]), Version: str(c["version"]), PURL: str(c["purl"]), Pointer: p,
			})
			walk(arr(c["components"]), p+".components")
		}
	}
	walk(arr(root["components"]), "components")
	return s, nil
}

// KEV is the CISA Known Exploited Vulnerabilities catalog JSON.
type KEV struct {
	Version  string
	Released *time.Time
	Entries  map[string]KEVEntry
}

// KEVEntry is one listed CVE.
type KEVEntry struct {
	CVE, DateAdded, Ransomware, Name string
	Index                            int
}

func parseKEV(doc any) (*KEV, error) {
	root := obj(doc)
	vulns, ok := root["vulnerabilities"].([]any)
	if root == nil || !ok {
		return nil, fmt.Errorf("kev: no vulnerabilities[]; expected known_exploited_vulnerabilities.json")
	}
	k := &KEV{Version: str(root["catalogVersion"]), Released: parseTimePtr(root["dateReleased"]), Entries: map[string]KEVEntry{}}
	for i, v := range vulns {
		m := obj(v)
		id := strings.ToUpper(str(m["cveID"]))
		if id == "" {
			continue
		}
		k.Entries[id] = KEVEntry{CVE: id, DateAdded: str(m["dateAdded"]), Ransomware: str(m["knownRansomwareCampaignUse"]), Name: str(m["vulnerabilityName"]), Index: i}
	}
	return k, nil
}

// Rule is one detection rule from an export.
type Rule struct {
	IDs     []string // every name the rule answers to
	Enabled *bool    // nil when the export does not say
	Status  string   // Sigma status, if any
	File    string   // slash path relative to the source root
	Line    int
	Format  string // sigma, elastic, splunk
}

// Rules is a directory (or single file) of detection rules.
type Rules struct {
	Rules []Rule
}

func (s *Source) loadRules(full string) {
	info, err := os.Stat(full)
	if err != nil {
		s.Err = "cannot read: " + errText(err)
		return
	}
	hashes := map[string]string{}
	rs := &Rules{}
	visit := func(path, rel string) error {
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		hashes[rel] = digest(raw)
		got, err := parseRuleFile(raw, rel)
		if err != nil {
			return fmt.Errorf("%s: %w", rel, err)
		}
		rs.Rules = append(rs.Rules, got...)
		return nil
	}
	if info.IsDir() {
		err = filepath.WalkDir(full, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			switch strings.ToLower(filepath.Ext(p)) {
			case ".yml", ".yaml", ".json", ".conf":
			default:
				return nil
			}
			rel, _ := filepath.Rel(full, p)
			return visit(p, filepath.ToSlash(rel))
		})
		s.SHA256 = dirDigest(hashes)
	} else {
		err = visit(full, filepath.Base(full))
		s.SHA256 = hashes[filepath.Base(full)]
	}
	if err != nil {
		s.Err = err.Error()
		return
	}
	s.Rules = rs
}

func parseRuleFile(raw []byte, rel string) ([]Rule, error) {
	switch strings.ToLower(filepath.Ext(rel)) {
	case ".conf":
		return parseSplunk(raw, rel), nil
	case ".json":
		var doc any
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, err
		}
		var list []any
		if a, ok := doc.([]any); ok {
			list = a
		} else {
			list = []any{doc}
		}
		var out []Rule
		for _, x := range list {
			m := obj(x)
			if m == nil {
				continue
			}
			r := Rule{File: rel, Format: "elastic"}
			for _, k := range []string{"rule_id", "id", "name"} {
				if v := str(m[k]); v != "" {
					r.IDs = append(r.IDs, v)
				}
			}
			if b, ok := m["enabled"].(bool); ok {
				r.Enabled = &b
			}
			out = append(out, r)
		}
		return out, nil
	default:
		var m map[string]any
		if err := yaml.Unmarshal(raw, &m); err != nil {
			return nil, err
		}
		r := Rule{File: rel, Format: "sigma", Status: str(m["status"])}
		for _, k := range []string{"id", "title", "name"} {
			if v := str(m[k]); v != "" {
				r.IDs = append(r.IDs, v)
			}
		}
		// Sigma has no enabled flag; deployments often add one.
		for _, k := range []string{"enabled", "x_enabled"} {
			if b, ok := m[k].(bool); ok {
				r.Enabled = &b
			}
		}
		if b, ok := m["disabled"].(bool); ok {
			nb := !b
			r.Enabled = &nb
		}
		return []Rule{r}, nil
	}
}

// parseSplunk reads savedsearches.conf stanzas. A stanza is enabled unless
// disabled = 1|true; Splunk's default is enabled.
func parseSplunk(raw []byte, rel string) []Rule {
	var out []Rule
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	line := 0
	cur := -1
	for sc.Scan() {
		line++
		t := strings.TrimSpace(sc.Text())
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
			name := strings.TrimSpace(t[1 : len(t)-1])
			if name == "default" {
				cur = -1
				continue
			}
			en := true
			out = append(out, Rule{IDs: []string{name}, Enabled: &en, File: rel, Line: line, Format: "splunk"})
			cur = len(out) - 1
			continue
		}
		if cur < 0 {
			continue
		}
		k, v, ok := strings.Cut(t, "=")
		if !ok {
			continue
		}
		if strings.TrimSpace(k) == "disabled" {
			v = strings.ToLower(strings.TrimSpace(v))
			en := !(v == "1" || v == "true")
			out[cur].Enabled = &en
		}
	}
	return out
}

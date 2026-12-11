// Copyright 2026 Uddeshya Kumar
// SPDX-License-Identifier: Apache-2.0

// Package bench runs a seeded corpus of accepted-risk scenarios. Each
// "break" scenario contains a change that kills an excuse; each "benign"
// control contains a similar-looking change that does not. The headline
// metric is false HOLDS: a break scenario where Caveat still says the
// excuse holds. CI fails on any false HOLDS.
package bench

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/uddeshya-world/caveat/internal/engine"
	"github.com/uddeshya-world/caveat/internal/register"
)

// Corpus is the YAML file.
type Corpus struct {
	Name      string          `yaml:"name"`
	Now       string          `yaml:"now"`
	Bases     map[string]Base `yaml:"bases"`
	Scenarios []Scenario      `yaml:"scenarios"`
}

// Base is a shared register plus evidence files.
type Base struct {
	Register string            `yaml:"register"`
	Files    map[string]string `yaml:"files"`
}

// Scenario is one case.
type Scenario struct {
	Name     string            `yaml:"name"`
	Class    string            `yaml:"class"` // break | benign
	Family   string            `yaml:"family"`
	Note     string            `yaml:"note"`
	Base     string            `yaml:"base"`
	Register string            `yaml:"register"`
	Files    map[string]string `yaml:"files"`
	State    string            `yaml:"state"`
	Expect   map[string]string `yaml:"expect"`
}

// Outcome is one scenario's result.
type Outcome struct {
	Name, Class, Family string
	Got, Want           map[string]string
	FalseHolds          bool // break case judged HOLDS
	FalseReopen         bool // benign case judged not HOLDS
	Mismatch            bool
	Err                 string
}

// Result aggregates a run.
type Result struct {
	Outcomes                       []Outcome
	Breaks, Benign                 int
	Caught, FalseHolds, FalseReopn int
	Exact                          int
}

// Load reads a corpus.
func Load(path string) (*Corpus, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Corpus
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

// Run evaluates every scenario in a fresh temp directory.
func Run(c *Corpus, tmp string) (*Result, error) {
	now, err := register.ParseTime(c.Now)
	if err != nil {
		return nil, fmt.Errorf("corpus now: %w", err)
	}
	res := &Result{}
	for i, s := range c.Scenarios {
		o := Outcome{Name: s.Name, Class: s.Class, Family: s.Family, Want: s.Expect, Got: map[string]string{}}
		dir := filepath.Join(tmp, fmt.Sprintf("%03d", i))
		regText, files := s.Register, map[string]string{}
		if s.Base != "" {
			b, ok := c.Bases[s.Base]
			if !ok {
				return nil, fmt.Errorf("scenario %s: no base %q", s.Name, s.Base)
			}
			if regText == "" {
				regText = b.Register
			}
			for k, v := range b.Files {
				files[k] = v
			}
		}
		for k, v := range s.Files {
			if v == "" {
				delete(files, k) // empty string removes a base file
				continue
			}
			files[k] = v
		}
		files["caveat.yaml"] = regText
		if s.State != "" {
			files["state.json"] = s.State
		}
		for k, v := range files {
			p := filepath.Join(dir, filepath.FromSlash(k))
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				return nil, err
			}
			if err := os.WriteFile(p, []byte(v), 0o644); err != nil {
				return nil, err
			}
		}
		if s.Class != "break" && s.Class != "benign" {
			return nil, fmt.Errorf("scenario %s: class must be break or benign", s.Name)
		}
		if len(s.Expect) == 0 {
			return nil, fmt.Errorf("scenario %s: no expectations", s.Name)
		}
		r, err := register.Load(filepath.Join(dir, "caveat.yaml"))
		var rep *engine.Report
		if err == nil {
			var st *engine.State
			if s.State != "" {
				st, err = engine.LoadState(filepath.Join(dir, "state.json"))
			}
			if err == nil {
				rep, err = engine.Evaluate(r, engine.Options{Now: now, State: st})
			}
		}
		if err != nil {
			o.Err = err.Error()
			o.Mismatch = true
		} else {
			for _, x := range rep.Exceptions {
				o.Got[x.ID] = string(x.Status)
			}
		}
		for id, want := range s.Expect {
			got := o.Got[id]
			if got != want {
				o.Mismatch = true
			}
			if s.Class == "break" && want != "HOLDS" && got == "HOLDS" {
				o.FalseHolds = true
			}
			if s.Class == "benign" && want == "HOLDS" && got != "HOLDS" {
				o.FalseReopen = true
			}
		}
		if s.Class == "break" {
			res.Breaks++
			if o.FalseHolds || o.Err != "" {
				res.FalseHolds++
			} else {
				res.Caught++
			}
		} else {
			res.Benign++
			if o.FalseReopen || o.Err != "" {
				res.FalseReopn++
			}
		}
		if !o.Mismatch {
			res.Exact++
		}
		res.Outcomes = append(res.Outcomes, o)
	}
	return res, nil
}

// Format renders a table and the metrics.
func (r *Result) Format() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%-4s %-7s %-10s %-44s %s\n", "#", "class", "family", "scenario", "result")
	for i, o := range r.Outcomes {
		verdict := "ok"
		switch {
		case o.Err != "":
			verdict = "ERROR " + o.Err
		case o.FalseHolds:
			verdict = "FALSE HOLDS"
		case o.FalseReopen:
			verdict = "FALSE REOPEN"
		case o.Mismatch:
			verdict = "status mismatch"
		}
		fmt.Fprintf(&b, "%-4d %-7s %-10s %-44s %s  %s\n", i+1, o.Class, o.Family, o.Name, verdict, statusText(o.Got))
	}
	recall := 0.0
	if r.Breaks > 0 {
		recall = 100 * float64(r.Caught) / float64(r.Breaks)
	}
	fro := 0.0
	if r.Benign > 0 {
		fro = 100 * float64(r.FalseReopn) / float64(r.Benign)
	}
	fmt.Fprintf(&b, "\nbreak scenarios: %d  caught: %d  false HOLDS: %d  (recall %.1f%%)\n", r.Breaks, r.Caught, r.FalseHolds, recall)
	fmt.Fprintf(&b, "benign controls: %d  false reopen: %d  (%.1f%%)\n", r.Benign, r.FalseReopn, fro)
	fmt.Fprintf(&b, "exact status match: %d/%d\n", r.Exact, len(r.Outcomes))
	return b.String()
}

func statusText(m map[string]string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = k + "=" + m[k]
	}
	return strings.Join(parts, " ")
}

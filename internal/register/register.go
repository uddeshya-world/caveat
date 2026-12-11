// Copyright 2026 Uddeshya Kumar
// SPDX-License-Identifier: Apache-2.0

// Package register loads and checks a Caveat register: the YAML file that
// lists evidence sources, shared premises and security exceptions.
package register

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/uddeshya-world/caveat/internal/logic"
	"github.com/uddeshya-world/caveat/schema"
)

// APIVersion is the only register version this build reads.
const APIVersion = "caveat/v1alpha1"

// Register is the parsed file.
type Register struct {
	APIVersion string      `yaml:"apiVersion" json:"apiVersion"`
	Metadata   Metadata    `yaml:"metadata" json:"metadata"`
	Defaults   Defaults    `yaml:"defaults" json:"defaults"`
	Sources    []Source    `yaml:"sources" json:"sources"`
	Premises   []Premise   `yaml:"premises" json:"premises,omitempty"`
	Exceptions []Exception `yaml:"exceptions" json:"exceptions"`

	// Path is the file the register was read from; Dir resolves relative
	// source paths. Digest is the SHA-256 of the raw bytes.
	Path   string `yaml:"-" json:"-"`
	Dir    string `yaml:"-" json:"-"`
	Digest string `yaml:"-" json:"-"`
}

// Metadata names the register.
type Metadata struct {
	Name  string `yaml:"name" json:"name"`
	Owner string `yaml:"owner" json:"owner,omitempty"`
}

// Defaults apply to exceptions that leave a field empty.
type Defaults struct {
	Grace            string `yaml:"grace" json:"grace,omitempty"`
	SeverityIfBroken string `yaml:"severity_if_broken" json:"severity_if_broken,omitempty"`
}

// Source is one local evidence file or directory.
type Source struct {
	ID          string `yaml:"id" json:"id"`
	Type        string `yaml:"type" json:"type"`
	Path        string `yaml:"path" json:"path"`
	MaxAge      string `yaml:"max_age" json:"max_age,omitempty"`
	ObservedAt  string `yaml:"observed_at" json:"observed_at,omitempty"`
	Complete    bool   `yaml:"complete" json:"complete,omitempty"`
	Description string `yaml:"description" json:"description,omitempty"`
}

// Premise is one typed, checkable condition.
type Premise struct {
	ID          string         `yaml:"id" json:"id"`
	Use         string         `yaml:"use" json:"use,omitempty"`
	Kind        string         `yaml:"kind" json:"kind"`
	Source      string         `yaml:"source" json:"source,omitempty"`
	Params      map[string]any `yaml:"params" json:"params,omitempty"`
	Description string         `yaml:"description" json:"description,omitempty"`
	Provenance  string         `yaml:"provenance" json:"provenance,omitempty"`
	RatifiedBy  string         `yaml:"ratified_by" json:"ratified_by,omitempty"`
}

// Finding is what the exception accepts.
type Finding struct {
	Type  string `yaml:"type" json:"type"`
	ID    string `yaml:"id" json:"id"`
	Asset string `yaml:"asset" json:"asset,omitempty"`
	Tool  string `yaml:"tool" json:"tool,omitempty"`
}

// VEX ties an exception to an OpenVEX not_affected statement.
type VEX struct {
	Product         string `yaml:"product" json:"product"`
	Vulnerability   string `yaml:"vulnerability" json:"vulnerability"`
	Justification   string `yaml:"justification" json:"justification"`
	ImpactStatement string `yaml:"impact_statement" json:"impact_statement,omitempty"`
}

// Exception is one accepted risk and the premises it rests on.
type Exception struct {
	ID               string    `yaml:"id" json:"id"`
	Title            string    `yaml:"title" json:"title"`
	Type             string    `yaml:"type" json:"type,omitempty"`
	Finding          Finding   `yaml:"finding" json:"finding"`
	Owner            string    `yaml:"owner" json:"owner"`
	ApprovedBy       string    `yaml:"approved_by" json:"approved_by,omitempty"`
	ApprovedAt       string    `yaml:"approved_at" json:"approved_at,omitempty"`
	ExpiresAt        string    `yaml:"expires_at" json:"expires_at,omitempty"`
	Grace            string    `yaml:"grace" json:"grace,omitempty"`
	SeverityIfBroken string    `yaml:"severity_if_broken" json:"severity_if_broken,omitempty"`
	Justification    string    `yaml:"justification" json:"justification"`
	Premises         []Premise `yaml:"premises" json:"premises"`
	Require          *Expr     `yaml:"require" json:"require,omitempty"`
	VEX              *VEX      `yaml:"vex" json:"vex,omitempty"`

	// Line is the 1-based line of the exception in the register file.
	Line int `yaml:"-" json:"-"`
}

// Expr is a premise expression: exactly one of Ref, AllOf, AnyOf, Not.
type Expr struct {
	Ref   string `yaml:"premise" json:"premise,omitempty"`
	AllOf []Expr `yaml:"all_of" json:"all_of,omitempty"`
	AnyOf []Expr `yaml:"any_of" json:"any_of,omitempty"`
	Not   *Expr  `yaml:"not" json:"not,omitempty"`
}

// Node converts the expression to a logic tree.
func (e Expr) Node() (logic.Node, error) {
	set := 0
	if e.Ref != "" {
		set++
	}
	if e.AllOf != nil {
		set++
	}
	if e.AnyOf != nil {
		set++
	}
	if e.Not != nil {
		set++
	}
	if set != 1 {
		return logic.Node{}, fmt.Errorf("expression needs exactly one of premise, all_of, any_of, not")
	}
	switch {
	case e.Ref != "":
		return logic.Node{Kind: logic.KindRef, Ref: e.Ref}, nil
	case e.Not != nil:
		k, err := e.Not.Node()
		return logic.Node{Kind: logic.KindNot, Kids: []logic.Node{k}}, err
	default:
		list, kind := e.AllOf, logic.KindAll
		if e.AnyOf != nil {
			list, kind = e.AnyOf, logic.KindAny
		}
		if len(list) == 0 {
			return logic.Node{}, fmt.Errorf("empty all_of/any_of")
		}
		n := logic.Node{Kind: kind}
		for _, x := range list {
			k, err := x.Node()
			if err != nil {
				return logic.Node{}, err
			}
			n.Kids = append(n.Kids, k)
		}
		return n, nil
	}
}

// Tree returns the exception's expression; with no require block every
// listed premise must hold.
func (x Exception) Tree() (logic.Node, error) {
	if x.Require != nil {
		return x.Require.Node()
	}
	if len(x.Premises) == 0 {
		return logic.Node{}, fmt.Errorf("exception %s has no premises", x.ID)
	}
	n := logic.Node{Kind: logic.KindAll}
	for _, p := range x.Premises {
		n.Kids = append(n.Kids, logic.Node{Kind: logic.KindRef, Ref: p.RefID()})
	}
	return n, nil
}

// RefID is the premise id an exception entry points at.
func (p Premise) RefID() string {
	if p.Use != "" {
		return p.Use
	}
	return p.ID
}

// Load reads, schema-validates and semantically checks a register.
func Load(path string) (*Register, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	r, err := Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	r.Path = path
	r.Dir = filepath.Dir(abs)
	return r, nil
}

// Parse decodes and checks register bytes. Source paths stay relative.
func Parse(raw []byte) (*Register, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("yaml: %w", err)
	}
	if len(doc.Content) == 0 {
		return nil, fmt.Errorf("empty register")
	}
	generic, err := toJSONish(doc.Content[0])
	if err != nil {
		return nil, err
	}
	if err := schema.ValidateRegister(generic); err != nil {
		return nil, err
	}
	var r Register
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	for i := range r.Premises {
		r.Premises[i].Params = normParams(r.Premises[i].Params)
	}
	for i := range r.Exceptions {
		for j := range r.Exceptions[i].Premises {
			r.Exceptions[i].Premises[j].Params = normParams(r.Exceptions[i].Premises[j].Params)
		}
	}
	lines := exceptionLines(doc.Content[0])
	for i := range r.Exceptions {
		if i < len(lines) {
			r.Exceptions[i].Line = lines[i]
		}
	}
	sum := sha256.Sum256(raw)
	r.Digest = "sha256:" + hex.EncodeToString(sum[:])
	if errs := r.Check(); len(errs) > 0 {
		return nil, joinErrs(errs)
	}
	return &r, nil
}

func exceptionLines(root *yaml.Node) []int {
	if root.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == "exceptions" && root.Content[i+1].Kind == yaml.SequenceNode {
			var out []int
			for _, n := range root.Content[i+1].Content {
				out = append(out, n.Line)
			}
			return out
		}
	}
	return nil
}

// normParams turns YAML timestamps back into strings so params compare
// and validate the same whether a date was quoted or not.
func normParams(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = normValue(v)
	}
	return out
}

func normValue(v any) any {
	switch x := v.(type) {
	case time.Time:
		if x.Hour() == 0 && x.Minute() == 0 && x.Second() == 0 && x.Nanosecond() == 0 {
			return x.UTC().Format("2006-01-02")
		}
		return x.UTC().Format(time.RFC3339)
	case map[string]any:
		return normParams(x)
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = normValue(e)
		}
		return out
	}
	return v
}

// toJSONish converts a YAML node to JSON-compatible values for schema
// validation. Scalars keep YAML's typing except timestamps, which stay strings.
func toJSONish(n *yaml.Node) (any, error) {
	switch n.Kind {
	case yaml.DocumentNode:
		if len(n.Content) == 0 {
			return nil, nil
		}
		return toJSONish(n.Content[0])
	case yaml.AliasNode:
		return toJSONish(n.Alias)
	case yaml.MappingNode:
		m := map[string]any{}
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i].Value
			if _, dup := m[k]; dup {
				return nil, fmt.Errorf("line %d: duplicate key %q", n.Content[i].Line, k)
			}
			v, err := toJSONish(n.Content[i+1])
			if err != nil {
				return nil, err
			}
			m[k] = v
		}
		return m, nil
	case yaml.SequenceNode:
		out := make([]any, 0, len(n.Content))
		for _, c := range n.Content {
			v, err := toJSONish(c)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	default:
		switch n.Tag {
		case "!!int":
			if i, err := strconv.ParseInt(n.Value, 0, 64); err == nil {
				return float64(i), nil
			}
		case "!!float":
			if f, err := strconv.ParseFloat(n.Value, 64); err == nil {
				return f, nil
			}
		case "!!bool":
			var b bool
			if err := n.Decode(&b); err == nil {
				return b, nil
			}
		case "!!null":
			return nil, nil
		}
		return n.Value, nil
	}
}

var idRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`)

// Severities from lowest to highest.
var Severities = []string{"low", "medium", "high", "critical"}

// SeverityRank returns 0..3, or -1 for an unknown label.
func SeverityRank(s string) int {
	for i, v := range Severities {
		if v == s {
			return i
		}
	}
	return -1
}

// KindChecker validates premise params; the premise package installs it
// so register stays free of evaluator code.
var KindChecker func(kind string, sourceType string, params map[string]any) error

// SourceTypeFor reports which source type a premise kind reads ("" = none).
var SourceTypeFor func(kind string) (string, bool)

// Check runs semantic rules the JSON Schema cannot express.
func (r *Register) Check() []error {
	var errs []error
	add := func(f string, a ...any) { errs = append(errs, fmt.Errorf(f, a...)) }
	if r.APIVersion != APIVersion {
		add("apiVersion %q is not %q", r.APIVersion, APIVersion)
	}
	if r.Defaults.Grace != "" {
		if _, err := ParseDuration(r.Defaults.Grace); err != nil {
			add("defaults.grace: %v", err)
		}
	}
	sources := map[string]Source{}
	for _, s := range r.Sources {
		if !idRe.MatchString(s.ID) {
			add("source id %q is not a valid id", s.ID)
		}
		if _, dup := sources[s.ID]; dup {
			add("duplicate source id %q", s.ID)
		}
		sources[s.ID] = s
		if s.MaxAge != "" {
			if _, err := ParseDuration(s.MaxAge); err != nil {
				add("source %s max_age: %v", s.ID, err)
			}
		}
		if s.ObservedAt != "" {
			if _, err := ParseTime(s.ObservedAt); err != nil {
				add("source %s observed_at: %v", s.ID, err)
			}
		}
	}
	premises := map[string]Premise{}
	checkPremise := func(where string, p Premise) {
		if !idRe.MatchString(p.ID) {
			add("%s: premise id %q is not a valid id", where, p.ID)
			return
		}
		if _, dup := premises[p.ID]; dup {
			add("%s: duplicate premise id %q (premise ids are global)", where, p.ID)
		}
		premises[p.ID] = p
		want, known := "", false
		if SourceTypeFor != nil {
			want, known = SourceTypeFor(p.Kind)
			if !known {
				add("%s: premise %s: unknown kind %q", where, p.ID, p.Kind)
				return
			}
		}
		st := ""
		if want != "" {
			s, ok := sources[p.Source]
			if p.Source == "" || !ok {
				add("%s: premise %s: kind %s needs a source of type %s", where, p.ID, p.Kind, want)
				return
			}
			if s.Type != want {
				add("%s: premise %s: source %s is type %s, kind %s needs %s", where, p.ID, p.Source, s.Type, p.Kind, want)
				return
			}
			st = s.Type
		} else if p.Source != "" {
			add("%s: premise %s: kind %s takes no source", where, p.ID, p.Kind)
		}
		if KindChecker != nil {
			if err := KindChecker(p.Kind, st, p.Params); err != nil {
				add("%s: premise %s (%s): %v", where, p.ID, p.Kind, err)
			}
		}
	}
	for _, p := range r.Premises {
		if p.Use != "" {
			add("premises: shared premise %q cannot use another premise", p.ID)
			continue
		}
		checkPremise("premises", p)
	}
	for _, x := range r.Exceptions {
		for _, p := range x.Premises {
			if p.Use != "" {
				continue
			}
			checkPremise("exception "+x.ID, p)
		}
	}
	excIDs := map[string]bool{}
	for _, x := range r.Exceptions {
		where := "exception " + x.ID
		if !idRe.MatchString(x.ID) {
			add("exception id %q is not a valid id", x.ID)
		}
		if excIDs[x.ID] {
			add("duplicate exception id %q", x.ID)
		}
		excIDs[x.ID] = true
		if strings.TrimSpace(x.Justification) == "" {
			add("%s: justification is empty", where)
		}
		if x.Grace != "" {
			if _, err := ParseDuration(x.Grace); err != nil {
				add("%s: grace: %v", where, err)
			}
		}
		for _, f := range []struct{ n, v string }{{"approved_at", x.ApprovedAt}, {"expires_at", x.ExpiresAt}} {
			if f.v != "" {
				if _, err := ParseTime(f.v); err != nil {
					add("%s: %s: %v", where, f.n, err)
				}
			}
		}
		if x.SeverityIfBroken != "" && SeverityRank(x.SeverityIfBroken) < 0 {
			add("%s: severity_if_broken %q", where, x.SeverityIfBroken)
		}
		listed := map[string]bool{}
		for _, p := range x.Premises {
			id := p.RefID()
			if p.Use != "" {
				if p.ID != "" || p.Kind != "" || p.Params != nil || p.Source != "" {
					add("%s: an entry with use: %s must not set other fields", where, p.Use)
				}
				if _, ok := premises[p.Use]; !ok {
					add("%s: use: %s names no premise", where, p.Use)
				}
			}
			if listed[id] {
				add("%s: premise %s listed twice", where, id)
			}
			listed[id] = true
		}
		tree, err := x.Tree()
		if err != nil {
			add("%s: require: %v", where, err)
			continue
		}
		for _, ref := range tree.Refs() {
			if !listed[ref] {
				add("%s: require names %s, which is not in this exception's premises", where, ref)
			}
		}
		if x.VEX != nil && x.VEX.Justification == "" {
			add("%s: vex.justification is required", where)
		}
	}
	return errs
}

// PremiseByID returns every premise definition (shared and inline).
func (r *Register) PremiseByID() map[string]Premise {
	out := map[string]Premise{}
	for _, p := range r.Premises {
		out[p.ID] = p
	}
	for _, x := range r.Exceptions {
		for _, p := range x.Premises {
			if p.Use == "" {
				out[p.ID] = p
			}
		}
	}
	return out
}

// SourceByID indexes sources.
func (r *Register) SourceByID() map[string]Source {
	out := map[string]Source{}
	for _, s := range r.Sources {
		out[s.ID] = s
	}
	return out
}

// ParseDuration accepts Go durations plus a whole-day suffix, e.g. 7d.
func ParseDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if strings.HasSuffix(s, "d") {
		n, err := strconv.Atoi(strings.TrimSuffix(s, "d"))
		if err != nil || n < 0 {
			return 0, fmt.Errorf("bad duration %q", s)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("bad duration %q", s)
	}
	return d, nil
}

// ParseTime accepts RFC 3339 or a date (YYYY-MM-DD, midnight UTC).
// An expiry date means the exception is valid through that whole day.
func ParseTime(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC(), nil
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		return t.UTC(), nil
	}
	return time.Time{}, fmt.Errorf("bad time %q (use RFC 3339 or YYYY-MM-DD)", s)
}

// IsDateOnly reports whether s is a bare date.
func IsDateOnly(s string) bool {
	_, err := time.Parse("2006-01-02", strings.TrimSpace(s))
	return err == nil
}

type multiErr []error

func (m multiErr) Error() string {
	parts := make([]string, len(m))
	for i, e := range m {
		parts[i] = e.Error()
	}
	return strings.Join(parts, "\n")
}

func joinErrs(errs []error) error { return multiErr(errs) }

// Errors unpacks a Check failure into its parts.
func Errors(err error) []error {
	if m, ok := err.(multiErr); ok {
		return m
	}
	if err == nil {
		return nil
	}
	return []error{err}
}

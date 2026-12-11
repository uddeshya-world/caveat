// Copyright 2026 Uddeshya Kumar
// SPDX-License-Identifier: Apache-2.0

package premise

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/uddeshya-world/caveat/internal/evidence"
)

var jsonOps = []string{"equals", "not_equals", "in", "not_in", "exists", "absent", "contains", "not_contains", "lt", "lte", "gt", "gte"}

func init() {
	add(Kind{
		Name:       "json.assert",
		SourceType: "json",
		Summary:    "A JSONPath-style query over any JSON file satisfies an operator, for all (default) or any matched values. Escape hatch for exports Caveat has no typed kind for yet (WAF mode, MFA policy, CSPM export, Steampipe output).",
		Validate: func(p map[string]any) error {
			if err := (spec{required: []string{"path", "op"}, optional: []string{"value", "quantifier"}}).check(p); err != nil {
				return err
			}
			if _, err := parseJSONPath(pstr(p, "path")); err != nil {
				return err
			}
			op := pstr(p, "op")
			okOp := false
			for _, o := range jsonOps {
				if o == op {
					okOp = true
				}
			}
			if !okOp {
				return fmt.Errorf("op %q is not one of %s", op, strings.Join(jsonOps, ", "))
			}
			_, hasV := p["value"]
			if (op == "exists" || op == "absent") == hasV {
				if hasV {
					return fmt.Errorf("op %s takes no value", op)
				}
				return fmt.Errorf("op %s needs a value", op)
			}
			if op == "in" || op == "not_in" {
				if _, ok := p["value"].([]any); !ok {
					return fmt.Errorf("op %s needs a list value", op)
				}
			}
			if q := pstr(p, "quantifier"); q != "" && q != "all" && q != "any" {
				return fmt.Errorf("quantifier must be all or any")
			}
			return nil
		},
		Eval: evalJSONAssert,
	})
}

type pathSeg struct {
	key  string
	idx  int
	kind int // 0 key, 1 index, 2 wildcard
}

// parseJSONPath accepts $.a.b, $.a[0], $.a[*], $['key with.dots'], $.a.*.
func parseJSONPath(s string) ([]pathSeg, error) {
	if !strings.HasPrefix(s, "$") {
		return nil, fmt.Errorf("path %q must start with $", s)
	}
	rest := s[1:]
	var out []pathSeg
	for rest != "" {
		switch {
		case strings.HasPrefix(rest, "["):
			end := strings.Index(rest, "]")
			if end < 0 {
				return nil, fmt.Errorf("path %q: unclosed [", s)
			}
			in := rest[1:end]
			rest = rest[end+1:]
			switch {
			case in == "*":
				out = append(out, pathSeg{kind: 2})
			case len(in) >= 2 && (in[0] == '\'' || in[0] == '"') && in[len(in)-1] == in[0]:
				out = append(out, pathSeg{key: in[1 : len(in)-1]})
			default:
				n, err := strconv.Atoi(in)
				if err != nil || n < 0 {
					return nil, fmt.Errorf("path %q: bad index [%s]", s, in)
				}
				out = append(out, pathSeg{idx: n, kind: 1})
			}
		case strings.HasPrefix(rest, "."):
			rest = rest[1:]
			end := strings.IndexAny(rest, ".[")
			if end < 0 {
				end = len(rest)
			}
			name := rest[:end]
			rest = rest[end:]
			if name == "" {
				return nil, fmt.Errorf("path %q: empty segment", s)
			}
			if name == "*" {
				out = append(out, pathSeg{kind: 2})
			} else {
				out = append(out, pathSeg{key: name})
			}
		default:
			return nil, fmt.Errorf("path %q: unexpected %q", s, rest)
		}
	}
	return out, nil
}

type match struct {
	ptr string
	v   any
}

func queryJSON(doc any, segs []pathSeg) []match {
	cur := []match{{"$", doc}}
	for _, s := range segs {
		var next []match
		for _, m := range cur {
			switch s.kind {
			case 0:
				if o, ok := m.v.(map[string]any); ok {
					if v, ok := o[s.key]; ok {
						next = append(next, match{m.ptr + "." + s.key, v})
					}
				}
			case 1:
				if a, ok := m.v.([]any); ok && s.idx < len(a) {
					next = append(next, match{fmt.Sprintf("%s[%d]", m.ptr, s.idx), a[s.idx]})
				}
			case 2:
				switch x := m.v.(type) {
				case []any:
					for i, v := range x {
						next = append(next, match{fmt.Sprintf("%s[%d]", m.ptr, i), v})
					}
				case map[string]any:
					keys := make([]string, 0, len(x))
					for k := range x {
						keys = append(keys, k)
					}
					sort.Strings(keys)
					for _, k := range keys {
						next = append(next, match{m.ptr + "." + k, x[k]})
					}
				}
			}
		}
		cur = next
	}
	return cur
}

func evalJSONAssert(p map[string]any, src *evidence.Source, _ time.Time) Observation {
	path := pstr(p, "path")
	segs, _ := parseJSONPath(path)
	ms := queryJSON(src.JSON, segs)
	op := pstr(p, "op")
	want := p["value"]
	if op == "absent" {
		if len(ms) == 0 {
			return holds(path+" is absent", fileRef(src, path, ""))
		}
		return broken(fmt.Sprintf("%s is present (%d match(es))", path, len(ms)), fileRef(src, ms[0].ptr, canon(ms[0].v)))
	}
	if len(ms) == 0 {
		if op == "exists" {
			return broken(path+" matches nothing", fileRef(src, path, ""))
		}
		return unknown(path+" matches nothing in the evidence; cannot evaluate "+op, fileRef(src, path, ""))
	}
	if op == "exists" {
		return holds(fmt.Sprintf("%s exists (%d match(es))", path, len(ms)), fileRef(src, ms[0].ptr, canon(ms[0].v)))
	}
	anyQ := pstr(p, "quantifier") == "any"
	var pass, fail, unk []match
	for _, m := range ms {
		ok, decidable := applyOp(op, m.v, want)
		switch {
		case !decidable:
			unk = append(unk, m)
		case ok:
			pass = append(pass, m)
		default:
			fail = append(fail, m)
		}
	}
	desc := fmt.Sprintf("%s %s %s", path, op, canon(want))
	switch {
	case anyQ && len(pass) > 0:
		return holds(fmt.Sprintf("%s: %d of %d match(es) satisfy it", desc, len(pass), len(ms)), fileRef(src, pass[0].ptr, canon(pass[0].v)))
	case !anyQ && len(fail) > 0:
		return broken(fmt.Sprintf("%s fails: %s is %s", desc, fail[0].ptr, canon(fail[0].v)), fileRef(src, fail[0].ptr, canon(fail[0].v)))
	case len(unk) > 0:
		return unknown(fmt.Sprintf("%s: %d value(s) cannot be compared", desc, len(unk)), fileRef(src, unk[0].ptr, canon(unk[0].v)))
	case anyQ:
		return broken(fmt.Sprintf("%s: none of %d match(es) satisfy it", desc, len(ms)), fileRef(src, ms[0].ptr, canon(ms[0].v)))
	default:
		return holds(fmt.Sprintf("%s holds for all %d match(es)", desc, len(ms)), fileRef(src, ms[0].ptr, canon(ms[0].v)))
	}
}

// applyOp returns (result, decidable).
func applyOp(op string, got, want any) (bool, bool) {
	switch op {
	case "equals":
		return canon(got) == canon(want), true
	case "not_equals":
		return canon(got) != canon(want), true
	case "in", "not_in":
		found := false
		for _, w := range want.([]any) {
			if canon(w) == canon(got) {
				found = true
			}
		}
		return found == (op == "in"), true
	case "contains", "not_contains":
		var found bool
		switch g := got.(type) {
		case string:
			ws, ok := want.(string)
			if !ok {
				return false, false
			}
			found = strings.Contains(g, ws)
		case []any:
			for _, e := range g {
				if canon(e) == canon(want) {
					found = true
				}
			}
		default:
			return false, false
		}
		return found == (op == "contains"), true
	case "lt", "lte", "gt", "gte":
		g, ok1 := num(got)
		w, ok2 := num(want)
		if !ok1 || !ok2 {
			return false, false
		}
		switch op {
		case "lt":
			return g < w, true
		case "lte":
			return g <= w, true
		case "gt":
			return g > w, true
		default:
			return g >= w, true
		}
	}
	return false, false
}

func num(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	}
	return 0, false
}

// Copyright 2026 Uddeshya Kumar
// SPDX-License-Identifier: Apache-2.0

package premise

import (
	"fmt"
	"sort"
	"strings"
)

type spec struct {
	required []string
	optional []string
}

func (s spec) check(p map[string]any) error {
	allowed := map[string]bool{}
	for _, k := range append(append([]string{}, s.required...), s.optional...) {
		allowed[k] = true
	}
	var extra []string
	for k := range p {
		if !allowed[k] {
			extra = append(extra, k)
		}
	}
	sort.Strings(extra)
	if len(extra) > 0 {
		return fmt.Errorf("unknown params: %s", strings.Join(extra, ", "))
	}
	for _, k := range s.required {
		if _, ok := p[k]; !ok {
			return fmt.Errorf("missing param %q", k)
		}
	}
	return nil
}

func pstr(p map[string]any, k string) string {
	s, _ := p[k].(string)
	return s
}

func needStr(p map[string]any, keys ...string) error {
	for _, k := range keys {
		if v, ok := p[k]; ok {
			if s, ok := v.(string); !ok || strings.TrimSpace(s) == "" {
				return fmt.Errorf("param %q must be a non-empty string", k)
			}
		}
	}
	return nil
}

func pstrs(p map[string]any, k string) ([]string, error) {
	v, ok := p[k]
	if !ok {
		return nil, nil
	}
	list, ok := v.([]any)
	if !ok {
		if ss, ok2 := v.([]string); ok2 {
			return ss, nil
		}
		return nil, fmt.Errorf("param %q must be a list of strings", k)
	}
	out := make([]string, 0, len(list))
	for _, x := range list {
		s, ok := x.(string)
		if !ok {
			return nil, fmt.Errorf("param %q must be a list of strings", k)
		}
		out = append(out, s)
	}
	return out, nil
}

func pints(p map[string]any, k string) ([]int, error) {
	v, ok := p[k]
	if !ok {
		return nil, nil
	}
	list, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("param %q must be a list of port numbers", k)
	}
	var out []int
	for _, x := range list {
		n, ok := toInt(x)
		if !ok || n < 0 || n > 65535 {
			return nil, fmt.Errorf("param %q: %v is not a port number", k, x)
		}
		out = append(out, n)
	}
	return out, nil
}

func pint(p map[string]any, k string) (int, bool) {
	return toInt(p[k])
}

func toInt(x any) (int, bool) {
	switch n := x.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case float64:
		if n == float64(int(n)) {
			return int(n), true
		}
	}
	return 0, false
}

func pmap(p map[string]any, k string) (map[string]string, error) {
	v, ok := p[k]
	if !ok {
		return nil, nil
	}
	m, ok := v.(map[string]any)
	if !ok || len(m) == 0 {
		return nil, fmt.Errorf("param %q must be a non-empty map of strings", k)
	}
	out := map[string]string{}
	for kk, vv := range m {
		s, ok := vv.(string)
		if !ok {
			return nil, fmt.Errorf("param %q.%s must be a string", k, kk)
		}
		out[kk] = s
	}
	return out, nil
}

func short(s string) string {
	if len(s) > 80 {
		return s[:77] + "..."
	}
	return s
}

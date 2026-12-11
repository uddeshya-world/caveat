// Copyright 2026 Uddeshya Kumar
// SPDX-License-Identifier: Apache-2.0

package premise

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

// Version comparison is deliberately simple and documented
// (docs/premise-kinds.md): split into numeric and alphabetic runs; numbers
// compare numerically; a version with a pre-release tag after "-" sorts
// before the same release (2.0.0-beta9 < 2.0.0). Ecosystem-exact rules
// (Maven qualifiers, epochs, Debian tildes) are out of scope for v0.1; a
// version this cannot tokenise yields unknown, not a guess.

type constraint struct {
	op string
	v  string
}

// parseRange parses "op version" terms separated by spaces or commas, all
// of which must hold (AND). Ops: = == != < <= > >=.
func parseRange(s string) ([]constraint, error) {
	fields := strings.FieldsFunc(s, func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
	if len(fields) == 0 {
		return nil, fmt.Errorf("empty range %q", s)
	}
	var out []constraint
	for _, f := range fields {
		op := ""
		for _, cand := range []string{">=", "<=", "==", "!=", ">", "<", "="} {
			if strings.HasPrefix(f, cand) {
				op = cand
				break
			}
		}
		if op == "" {
			return nil, fmt.Errorf("range %q: term %q has no operator", s, f)
		}
		v := strings.TrimPrefix(f, op)
		if _, _, err := tokens(v); err != nil {
			return nil, fmt.Errorf("range %q: %v", s, err)
		}
		out = append(out, constraint{op, v})
	}
	return out, nil
}

func inAnyRange(v string, ranges []string) (bool, error) {
	if _, _, err := tokens(v); err != nil {
		return false, err
	}
	for _, r := range ranges {
		cs, err := parseRange(r)
		if err != nil {
			return false, err
		}
		all := true
		for _, c := range cs {
			cmp, _ := compareVersions(v, c.v)
			ok := false
			switch c.op {
			case "=", "==":
				ok = cmp == 0
			case "!=":
				ok = cmp != 0
			case "<":
				ok = cmp < 0
			case "<=":
				ok = cmp <= 0
			case ">":
				ok = cmp > 0
			case ">=":
				ok = cmp >= 0
			}
			if !ok {
				all = false
				break
			}
		}
		if all {
			return true, nil
		}
	}
	return false, nil
}

type tok struct {
	num   int
	str   string
	isNum bool
}

func tokens(v string) (rel, pre []tok, err error) {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if v == "" {
		return nil, nil, fmt.Errorf("empty version")
	}
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i]
	}
	main, preS, hasPre := strings.Cut(v, "-")
	rel, err = split(main)
	if err != nil {
		return nil, nil, err
	}
	if len(rel) == 0 || !rel[0].isNum {
		return nil, nil, fmt.Errorf("version %q does not start with a number", v)
	}
	if hasPre {
		pre, err = split(preS)
		if err != nil {
			return nil, nil, err
		}
	}
	return rel, pre, nil
}

func split(s string) ([]tok, error) {
	var out []tok
	cur := ""
	curNum := false
	flush := func() error {
		if cur == "" {
			return nil
		}
		if curNum {
			n, err := strconv.Atoi(cur)
			if err != nil {
				return err
			}
			out = append(out, tok{num: n, isNum: true})
		} else {
			out = append(out, tok{str: strings.ToLower(cur)})
		}
		cur = ""
		return nil
	}
	for _, r := range s {
		switch {
		case r == '.' || r == '_' || r == '-':
			if err := flush(); err != nil {
				return nil, err
			}
		case unicode.IsDigit(r):
			if cur != "" && !curNum {
				if err := flush(); err != nil {
					return nil, err
				}
			}
			curNum = true
			cur += string(r)
		case unicode.IsLetter(r):
			if cur != "" && curNum {
				if err := flush(); err != nil {
					return nil, err
				}
			}
			curNum = false
			cur += string(r)
		default:
			return nil, fmt.Errorf("version %q has unsupported character %q", s, r)
		}
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return out, nil
}

func cmpToks(a, b []tok) int {
	n := len(a)
	if len(b) > n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		var x, y tok
		if i < len(a) {
			x = a[i]
		} else {
			x = tok{isNum: true}
		}
		if i < len(b) {
			y = b[i]
		} else {
			y = tok{isNum: true}
		}
		switch {
		case x.isNum && y.isNum:
			if x.num != y.num {
				if x.num < y.num {
					return -1
				}
				return 1
			}
		case x.isNum != y.isNum:
			// number sorts after a word (1.0.rc1 < 1.0.1)
			if x.isNum {
				return 1
			}
			return -1
		default:
			if x.str != y.str {
				if x.str < y.str {
					return -1
				}
				return 1
			}
		}
	}
	return 0
}

// compareVersions returns -1, 0, 1.
func compareVersions(a, b string) (int, error) {
	ar, ap, err := tokens(a)
	if err != nil {
		return 0, err
	}
	br, bpre, err := tokens(b)
	if err != nil {
		return 0, err
	}
	if c := cmpToks(ar, br); c != 0 {
		return c, nil
	}
	switch {
	case len(ap) == 0 && len(bpre) == 0:
		return 0, nil
	case len(ap) == 0:
		return 1, nil
	case len(bpre) == 0:
		return -1, nil
	}
	return cmpToks(ap, bpre), nil
}

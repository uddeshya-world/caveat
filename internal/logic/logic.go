// Copyright 2026 Uddeshya Kumar
// SPDX-License-Identifier: Apache-2.0

// Package logic is Kleene's strong three-valued logic over premise trees.
//
// The truth tables match Verdict's internal/logic
// (github.com/uddeshya-world/verdict, same author, Apache-2.0). Caveat does
// not need Verdict's not_affected proof selection, so only the value
// algebra and the tree walk are carried over. The package performs no I/O
// and does not read the clock.
package logic

import "fmt"

// Value is a Kleene truth value. The zero value is Unknown so that a
// forgotten assignment fails closed.
type Value uint8

const (
	// Unknown means the premise could not be decided from the evidence.
	Unknown Value = iota
	// True means the evidence shows the premise holds.
	True
	// False means the evidence shows the premise is broken.
	False
)

// String returns true, false or unknown.
func (v Value) String() string {
	switch v {
	case True:
		return "true"
	case False:
		return "false"
	default:
		return "unknown"
	}
}

// Not is Kleene negation: unknown stays unknown.
func Not(v Value) Value {
	switch v {
	case True:
		return False
	case False:
		return True
	default:
		return Unknown
	}
}

// And is Kleene conjunction: any false wins, then any unknown, else true.
// And of nothing is true (the identity), but trees reject empty groups.
func And(vs ...Value) Value {
	out := True
	for _, v := range vs {
		switch v {
		case False:
			return False
		case Unknown:
			out = Unknown
		}
	}
	return out
}

// Or is Kleene disjunction: any true wins, then any unknown, else false.
func Or(vs ...Value) Value {
	out := False
	for _, v := range vs {
		switch v {
		case True:
			return True
		case Unknown:
			out = Unknown
		}
	}
	return out
}

// Kind discriminates a node.
type Kind uint8

const (
	// KindRef names a premise.
	KindRef Kind = iota
	// KindNot negates one child.
	KindNot
	// KindAll is a conjunction.
	KindAll
	// KindAny is a disjunction.
	KindAny
)

// Node is a premise expression tree.
type Node struct {
	Kind Kind
	Ref  string
	Kids []Node
}

// Refs returns every premise id the tree names, in walk order, with duplicates.
func (n Node) Refs() []string {
	if n.Kind == KindRef {
		return []string{n.Ref}
	}
	var out []string
	for _, k := range n.Kids {
		out = append(out, k.Refs()...)
	}
	return out
}

// Evaluate walks the tree. A missing ref, an empty group, or a not with
// other than one child is an error, never a silent default.
func Evaluate(n Node, leaves map[string]Value) (Value, error) {
	switch n.Kind {
	case KindRef:
		if n.Ref == "" {
			return Unknown, fmt.Errorf("logic: empty ref")
		}
		v, ok := leaves[n.Ref]
		if !ok {
			return Unknown, fmt.Errorf("logic: missing premise %q", n.Ref)
		}
		return v, nil
	case KindNot:
		if len(n.Kids) != 1 {
			return Unknown, fmt.Errorf("logic: not needs exactly one child, got %d", len(n.Kids))
		}
		v, err := Evaluate(n.Kids[0], leaves)
		return Not(v), err
	case KindAll, KindAny:
		if len(n.Kids) == 0 {
			return Unknown, fmt.Errorf("logic: empty group")
		}
		vs := make([]Value, len(n.Kids))
		for i, k := range n.Kids {
			v, err := Evaluate(k, leaves)
			if err != nil {
				return Unknown, err
			}
			vs[i] = v
		}
		if n.Kind == KindAll {
			return And(vs...), nil
		}
		return Or(vs...), nil
	default:
		return Unknown, fmt.Errorf("logic: unknown node kind %d", n.Kind)
	}
}

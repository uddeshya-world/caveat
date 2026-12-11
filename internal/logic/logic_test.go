// Copyright 2026 Uddeshya Kumar
// SPDX-License-Identifier: Apache-2.0

package logic

import "testing"

var all = []Value{True, False, Unknown}

func TestTruthTables(t *testing.T) {
	and := map[[2]Value]Value{
		{True, True}: True, {True, False}: False, {True, Unknown}: Unknown,
		{False, True}: False, {False, False}: False, {False, Unknown}: False,
		{Unknown, True}: Unknown, {Unknown, False}: False, {Unknown, Unknown}: Unknown,
	}
	or := map[[2]Value]Value{
		{True, True}: True, {True, False}: True, {True, Unknown}: True,
		{False, True}: True, {False, False}: False, {False, Unknown}: Unknown,
		{Unknown, True}: True, {Unknown, False}: Unknown, {Unknown, Unknown}: Unknown,
	}
	for k, want := range and {
		if got := And(k[0], k[1]); got != want {
			t.Errorf("And(%v,%v)=%v want %v", k[0], k[1], got, want)
		}
	}
	for k, want := range or {
		if got := Or(k[0], k[1]); got != want {
			t.Errorf("Or(%v,%v)=%v want %v", k[0], k[1], got, want)
		}
	}
	if Not(True) != False || Not(False) != True || Not(Unknown) != Unknown {
		t.Fatal("Not table")
	}
}

// De Morgan and double negation hold in strong Kleene logic.
func TestLaws(t *testing.T) {
	for _, a := range all {
		if Not(Not(a)) != a {
			t.Errorf("double negation %v", a)
		}
		for _, b := range all {
			if Not(And(a, b)) != Or(Not(a), Not(b)) {
				t.Errorf("de morgan and %v %v", a, b)
			}
			if Not(Or(a, b)) != And(Not(a), Not(b)) {
				t.Errorf("de morgan or %v %v", a, b)
			}
			if And(a, b) != And(b, a) || Or(a, b) != Or(b, a) {
				t.Errorf("commutativity %v %v", a, b)
			}
		}
	}
}

func TestZeroValueIsUnknown(t *testing.T) {
	var v Value
	if v != Unknown {
		t.Fatal("zero value must be Unknown so missing assignments fail closed")
	}
}

func TestEvaluateTree(t *testing.T) {
	leaves := map[string]Value{"a": True, "b": Unknown, "c": False}
	cases := []struct {
		n    Node
		want Value
	}{
		{Node{Kind: KindRef, Ref: "a"}, True},
		{Node{Kind: KindAll, Kids: []Node{{Ref: "a"}, {Ref: "b"}}}, Unknown},
		{Node{Kind: KindAll, Kids: []Node{{Ref: "b"}, {Ref: "c"}}}, False},
		{Node{Kind: KindAny, Kids: []Node{{Ref: "b"}, {Ref: "a"}}}, True},
		{Node{Kind: KindAny, Kids: []Node{{Ref: "b"}, {Ref: "c"}}}, Unknown},
		{Node{Kind: KindNot, Kids: []Node{{Ref: "c"}}}, True},
	}
	for i, c := range cases {
		got, err := Evaluate(c.n, leaves)
		if err != nil || got != c.want {
			t.Errorf("case %d: got %v err %v want %v", i, got, err, c.want)
		}
	}
}

func TestEvaluateErrors(t *testing.T) {
	bad := []Node{
		{Kind: KindRef, Ref: "missing"},
		{Kind: KindRef},
		{Kind: KindAll},
		{Kind: KindAny},
		{Kind: KindNot},
		{Kind: KindNot, Kids: []Node{{Ref: "a"}, {Ref: "a"}}},
		{Kind: 9},
	}
	for i, n := range bad {
		if _, err := Evaluate(n, map[string]Value{"a": True}); err == nil {
			t.Errorf("case %d: want error", i)
		}
	}
}

func TestRefs(t *testing.T) {
	n := Node{Kind: KindAll, Kids: []Node{{Ref: "a"}, {Kind: KindNot, Kids: []Node{{Ref: "b"}}}}}
	got := n.Refs()
	if len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("refs %v", got)
	}
}

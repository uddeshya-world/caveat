// Copyright 2026 Uddeshya Kumar
// SPDX-License-Identifier: Apache-2.0

package engine_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/uddeshya-world/caveat/internal/engine"
	_ "github.com/uddeshya-world/caveat/internal/premise"
	"github.com/uddeshya-world/caveat/internal/register"
)

var now = time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)

const demo = "../../examples/demo/caveat.yaml"
const pr = "../../examples/demo/evidence/terraform-pr214.plan.json"

func eval(t *testing.T, ov map[string]string, st *engine.State, at time.Time) *engine.Report {
	t.Helper()
	r, err := register.Load(demo)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := engine.Evaluate(r, engine.Options{Now: at, Overrides: ov, State: st})
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func statuses(rep *engine.Report) map[string]engine.Status {
	m := map[string]engine.Status{}
	for _, x := range rep.Exceptions {
		m[x.ID] = x.Status
	}
	return m
}

func TestDemoBaselineHolds(t *testing.T) {
	rep := eval(t, nil, nil, now)
	for id, s := range statuses(rep) {
		if s != engine.Holds {
			t.Errorf("%s = %s", id, s)
		}
	}
	if rep.ExitCode("low") != 0 {
		t.Fatal("exit code")
	}
}

func TestDemoPRBreaksTwoPremisesThreeExceptions(t *testing.T) {
	rep := eval(t, map[string]string{"tf": pr}, nil, now)
	want := map[string]engine.Status{"RA-101": engine.Broken, "RA-102": engine.Broken, "RA-103": engine.Broken, "RA-104": engine.Holds, "RA-105": engine.Holds, "RA-106": engine.Holds}
	got := statuses(rep)
	for id, s := range want {
		if got[id] != s {
			t.Errorf("%s = %s want %s", id, got[id], s)
		}
	}
	broken := 0
	for _, p := range rep.Premises {
		if p.Value == "false" {
			broken++
		}
	}
	if broken != 2 || rep.Summary.Reopened != 3 || rep.ExitCode("low") != 1 {
		t.Fatalf("broken premises %d reopened %d", broken, rep.Summary.Reopened)
	}
	// RA-102 is high, RA-101/103 critical: still blocks at critical.
	if rep.ExitCode("critical") != 1 {
		t.Fatal("critical gate")
	}
}

func TestDeterministic(t *testing.T) {
	a, _ := json.Marshal(eval(t, map[string]string{"tf": pr}, nil, now))
	b, _ := json.Marshal(eval(t, map[string]string{"tf": pr}, nil, now))
	if !bytes.Equal(a, b) {
		t.Fatal("same inputs must give byte-identical reports")
	}
	c, _ := json.Marshal(eval(t, map[string]string{"tf": pr}, nil, now.Add(time.Second)))
	if bytes.Equal(a, c) {
		t.Fatal("evaluation time is an input and must change the digest")
	}
}

func TestExpiryAndStaleness(t *testing.T) {
	// 2027-02-01: RA-102 (expires 2027-01-31) expired; tf/kev/okta evidence stale (max_age 7d).
	rep := eval(t, nil, nil, time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC))
	got := statuses(rep)
	if got["RA-102"] != engine.Expired {
		t.Fatalf("RA-102 %s", got["RA-102"])
	}
	if got["RA-101"] != engine.Unverified || got["RA-106"] != engine.Expired {
		t.Fatalf("got %v", got)
	}
	// Valid through the whole expiry day.
	rep = eval(t, nil, nil, time.Date(2027, 1, 31, 23, 59, 0, 0, time.UTC))
	if statuses(rep)["RA-102"] == engine.Expired {
		t.Fatal("expiry date is inclusive")
	}
}

func TestGrace(t *testing.T) {
	missing := map[string]string{"okta": filepath.Join(t.TempDir(), "gone.json")}
	// No state: never verified, so unverified is past grace (fail closed).
	rep := eval(t, missing, nil, now)
	var ra103 engine.ExceptionResult
	for _, x := range rep.Exceptions {
		if x.ID == "RA-103" {
			ra103 = x
		}
	}
	if ra103.Status != engine.Unverified || !ra103.PastGrace || rep.ExitCode("low") != 2 {
		t.Fatalf("no-state: %+v code %d", ra103.Status, rep.ExitCode("low"))
	}
	// Held one hour ago, grace 72h: within grace, exit 0.
	st := &engine.State{Version: 1, Exceptions: map[string]engine.StateEntry{"RA-103": {LastHeld: now.Add(-time.Hour).Format(time.RFC3339)}}}
	rep = eval(t, missing, st, now)
	if rep.ExitCode("low") != 0 {
		t.Fatal("within grace must not fail")
	}
	// Held five days ago: past grace.
	st.Exceptions["RA-103"] = engine.StateEntry{LastHeld: now.Add(-120 * time.Hour).Format(time.RFC3339)}
	if eval(t, missing, st, now).ExitCode("low") != 2 {
		t.Fatal("past grace must exit 2")
	}
}

func TestStateRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s", "state.json")
	st, err := engine.LoadState(p)
	if err != nil {
		t.Fatal(err)
	}
	st.Update(eval(t, nil, nil, now))
	if err := st.Save(p); err != nil {
		t.Fatal(err)
	}
	st2, err := engine.LoadState(p)
	if err != nil || len(st2.Exceptions) != 6 {
		t.Fatalf("%v %v", st2, err)
	}
	os.WriteFile(p, []byte("{"), 0o644)
	if _, err := engine.LoadState(p); err == nil {
		t.Fatal("corrupt state must error")
	}
}

func TestDiff(t *testing.T) {
	base := eval(t, nil, nil, now)
	cand := eval(t, map[string]string{"tf": pr}, nil, now)
	d := engine.Compare(base, cand, []string{"tf"}, "high")
	if !d.Blocking || len(d.Exceptions) != 3 || len(d.Premises) != 2 {
		t.Fatalf("%+v", d)
	}
	d = engine.Compare(base, base, nil, "high")
	if d.Blocking || len(d.Exceptions) != 0 {
		t.Fatal("no-op diff")
	}
}

func TestNowRequired(t *testing.T) {
	r, _ := register.Load(demo)
	if _, err := engine.Evaluate(r, engine.Options{}); err == nil {
		t.Fatal("zero time must be rejected; the engine does not read the clock")
	}
}

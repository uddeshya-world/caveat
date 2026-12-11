// Copyright 2026 Uddeshya Kumar
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// State remembers when each exception last held, so an UNVERIFIED result
// can be judged against its grace period. Without state there is no grace:
// an exception that was never verified is unverified past grace.
type State struct {
	Version    int                   `json:"version"`
	Exceptions map[string]StateEntry `json:"exceptions"`
}

// StateEntry is one exception's history.
type StateEntry struct {
	LastHeld string `json:"last_held"`
	Receipt  string `json:"receipt,omitempty"`
}

// LoadState reads a state file; a missing file is an empty state.
func LoadState(path string) (*State, error) {
	st := &State{Version: 1, Exceptions: map[string]StateEntry{}}
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return st, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, st); err != nil {
		return nil, fmt.Errorf("state %s: %w", path, err)
	}
	if st.Exceptions == nil {
		st.Exceptions = map[string]StateEntry{}
	}
	return st, nil
}

func (s *State) lastHeld(id string) (time.Time, bool) {
	if s == nil {
		return time.Time{}, false
	}
	e, ok := s.Exceptions[id]
	if !ok {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, e.LastHeld)
	return t.UTC(), err == nil
}

func (s *State) digestInput() any {
	if s == nil {
		return nil
	}
	return s.Exceptions
}

// Update records every exception that holds in rep.
func (s *State) Update(rep *Report) {
	for _, x := range rep.Exceptions {
		if x.Status == Holds {
			s.Exceptions[x.ID] = StateEntry{LastHeld: rep.EvaluatedAt, Receipt: x.Receipt.Digest}
		}
	}
}

// Save writes the state file.
func (s *State) Save(path string) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

func filepathToSlash(p string) string { return filepath.ToSlash(p) }

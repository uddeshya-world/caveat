// Copyright 2026 Uddeshya Kumar
// SPDX-License-Identifier: Apache-2.0

// Package schema embeds the register JSON Schema and the upstream OpenVEX
// schema so validation never depends on the working directory or network.
package schema

import (
	"bytes"
	_ "embed"
	"fmt"
	"strings"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

//go:embed caveat-register.schema.json
var RegisterJSON []byte

//go:embed openvex.schema.json
var OpenVEXJSON []byte

var (
	once     sync.Once
	register *jsonschema.Schema
	openvex  *jsonschema.Schema
	initErr  error
)

func compile() {
	c := jsonschema.NewCompiler()
	for name, raw := range map[string][]byte{"caveat-register.schema.json": RegisterJSON, "openvex.schema.json": OpenVEXJSON} {
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if err != nil {
			initErr = err
			return
		}
		if err := c.AddResource("mem:///"+name, doc); err != nil {
			initErr = err
			return
		}
	}
	register, initErr = c.Compile("mem:///caveat-register.schema.json")
	if initErr != nil {
		return
	}
	openvex, initErr = c.Compile("mem:///openvex.schema.json")
}

// ValidateRegister checks a JSON-compatible value against the register schema.
func ValidateRegister(v any) error {
	once.Do(compile)
	if initErr != nil {
		return initErr
	}
	if err := register.Validate(v); err != nil {
		return fmt.Errorf("schema: %s", flatten(err))
	}
	return nil
}

// ValidateOpenVEX checks OpenVEX JSON bytes against the embedded schema.
func ValidateOpenVEX(raw []byte) error {
	once.Do(compile)
	if initErr != nil {
		return initErr
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return err
	}
	if err := openvex.Validate(doc); err != nil {
		return fmt.Errorf("openvex schema: %s", flatten(err))
	}
	return nil
}

func flatten(err error) string {
	ve, ok := err.(*jsonschema.ValidationError)
	if !ok {
		return err.Error()
	}
	var b strings.Builder
	out := ve.DetailedOutput()
	var walk func(u jsonschema.OutputUnit)
	walk = func(u jsonschema.OutputUnit) {
		if u.Error != nil && len(u.Errors) == 0 {
			fmt.Fprintf(&b, "\n  at %q: %s", u.InstanceLocation, u.Error.String())
		}
		for _, e := range u.Errors {
			walk(e)
		}
	}
	walk(*out)
	if b.Len() == 0 {
		return err.Error()
	}
	return b.String()
}

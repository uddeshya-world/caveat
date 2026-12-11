// Copyright 2026 Uddeshya Kumar
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"fmt"
	"time"
)

// Terraform is the resource view of `terraform show -json` output, either
// a saved plan (resource_changes, post-change values) or state.
type Terraform struct {
	IsPlan    bool
	Timestamp *time.Time
	Resources []Resource
	byAddr    map[string]*Resource
}

// Resource is one managed resource after the planned change.
type Resource struct {
	Address string
	Type    string
	Name    string
	Action  string // create, update, no-op, replace, read; "" for state
	// Values are the attribute values after the change (plan) or now (state).
	Values map[string]any
	// Unknown mirrors after_unknown: true where a value is only known after apply.
	Unknown map[string]any
	// Refs maps a top-level attribute to the configuration references it was
	// built from (for example security_group_id -> aws_security_group.bastion).
	Refs map[string][]string
	// Pointer is a human-readable locator inside the evidence file.
	Pointer string
}

// Get returns a resource by address.
func (t *Terraform) Get(addr string) *Resource { return t.byAddr[addr] }

func parseTerraform(doc any) (*Terraform, error) {
	root := obj(doc)
	if root == nil {
		return nil, fmt.Errorf("terraform: top level is not an object")
	}
	if _, ok := root["format_version"]; !ok {
		return nil, fmt.Errorf("terraform: no format_version; expected `terraform show -json` output")
	}
	t := &Terraform{byAddr: map[string]*Resource{}, Timestamp: parseTimePtr(root["timestamp"])}
	refs := map[string]map[string][]string{}
	if cfg := obj(root["configuration"]); cfg != nil {
		collectRefs(obj(cfg["root_module"]), "", refs)
	}
	if rcs, ok := root["resource_changes"].([]any); ok {
		t.IsPlan = true
		for _, x := range rcs {
			rc := obj(x)
			if rc == nil || str(rc["mode"]) == "data" {
				continue
			}
			ch := obj(rc["change"])
			action := actionOf(arr(ch["actions"]))
			if action == "delete" {
				continue
			}
			addr := str(rc["address"])
			r := Resource{
				Address: addr,
				Type:    str(rc["type"]),
				Name:    str(rc["name"]),
				Action:  action,
				Values:  obj(ch["after"]),
				Unknown: obj(ch["after_unknown"]),
				Refs:    refs[configAddr(rc)],
				Pointer: fmt.Sprintf("resource_changes[%q].change.after", addr),
			}
			if r.Values == nil {
				r.Values = map[string]any{}
			}
			t.Resources = append(t.Resources, r)
		}
	} else if vals := obj(root["values"]); vals != nil {
		collectState(obj(vals["root_module"]), t, refs)
	} else {
		return nil, fmt.Errorf("terraform: neither resource_changes (plan) nor values (state) present")
	}
	for i := range t.Resources {
		t.byAddr[t.Resources[i].Address] = &t.Resources[i]
	}
	return t, nil
}

func configAddr(rc map[string]any) string {
	// Configuration addresses have no instance keys; module_address prefix
	// plus type.name identifies the block.
	a := str(rc["type"]) + "." + str(rc["name"])
	if m := str(rc["module_address"]); m != "" {
		a = m + "." + a
	}
	return a
}

func actionOf(acts []any) string {
	if len(acts) == 0 {
		return ""
	}
	if len(acts) == 2 {
		return "replace"
	}
	return str(acts[0])
}

func collectState(mod map[string]any, t *Terraform, refs map[string]map[string][]string) {
	if mod == nil {
		return
	}
	for _, x := range arr(mod["resources"]) {
		r := obj(x)
		if r == nil || str(r["mode"]) == "data" {
			continue
		}
		addr := str(r["address"])
		vals := obj(r["values"])
		if vals == nil {
			vals = map[string]any{}
		}
		t.Resources = append(t.Resources, Resource{
			Address: addr,
			Type:    str(r["type"]),
			Name:    str(r["name"]),
			Values:  vals,
			Refs:    refs[str(r["type"])+"."+str(r["name"])],
			Pointer: fmt.Sprintf("values.root_module.resources[%q].values", addr),
		})
	}
	for _, c := range arr(mod["child_modules"]) {
		collectState(obj(c), t, refs)
	}
}

func collectRefs(mod map[string]any, prefix string, out map[string]map[string][]string) {
	if mod == nil {
		return
	}
	for _, x := range arr(mod["resources"]) {
		r := obj(x)
		if r == nil {
			continue
		}
		addr := str(r["address"])
		if prefix != "" {
			addr = prefix + "." + addr
		}
		m := map[string][]string{}
		for attr, e := range obj(r["expressions"]) {
			for _, ref := range arr(obj(e)["references"]) {
				if s := str(ref); s != "" {
					m[attr] = append(m[attr], s)
				}
			}
		}
		out[addr] = m
	}
	for name, mc := range obj(mod["module_calls"]) {
		p := "module." + name
		if prefix != "" {
			p = prefix + "." + p
		}
		collectRefs(obj(obj(mc)["module"]), p, out)
	}
}

// IsUnknown reports whether a top-level attribute is only known after apply.
func (r *Resource) IsUnknown(attr string) bool {
	if r.Unknown == nil {
		return false
	}
	switch v := r.Unknown[attr].(type) {
	case bool:
		return v
	case nil:
		return false
	default:
		return containsTrue(v)
	}
}

func containsTrue(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case []any:
		for _, e := range x {
			if containsTrue(e) {
				return true
			}
		}
	case map[string]any:
		for _, e := range x {
			if containsTrue(e) {
				return true
			}
		}
	}
	return false
}

// RefersTo reports whether attr was configured from a reference to addr.
func (r *Resource) RefersTo(attr, addr string) bool {
	for _, ref := range r.Refs[attr] {
		if ref == addr || ref == addr+".id" {
			return true
		}
	}
	return false
}

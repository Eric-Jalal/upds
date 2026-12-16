// Package redact reduces a plan document (terraform show -json) to what permission derivation
// needs, so it can leave the pipeline: resource changes with every value the provider marks
// sensitive removed, and the configuration's attribute names without their expressions.
//
// Terraform's JSON plan carries sensitive values in clear text and only marks them in
// before_sensitive and after_sensitive. A removed value is recorded as unknown, so a condition
// that depends on it is kept in the permission set rather than decided on a guess.
package redact

import (
	"encoding/json"
	"fmt"
)

// Plan returns the reduced plan document.
func Plan(raw []byte) ([]byte, error) {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("not a plan JSON document: %w", err)
	}
	if _, ok := doc["format_version"]; !ok {
		return nil, fmt.Errorf("not a plan JSON document: no format_version")
	}
	out := map[string]any{
		"format_version":    doc["format_version"],
		"terraform_version": doc["terraform_version"],
	}
	if changes, ok := doc["resource_changes"].([]any); ok {
		reduced := make([]any, 0, len(changes))
		for _, c := range changes {
			if rc, ok := c.(map[string]any); ok {
				reduced = append(reduced, resourceChange(rc))
			}
		}
		out["resource_changes"] = reduced
	}
	if cfg, ok := doc["configuration"].(map[string]any); ok {
		if root, ok := cfg["root_module"].(map[string]any); ok {
			out["configuration"] = map[string]any{"root_module": module(root)}
		}
	}
	return json.Marshal(out)
}

var keepChange = []string{"address", "module_address", "mode", "type", "name", "index", "provider_name", "action_reason"}

func resourceChange(rc map[string]any) map[string]any {
	out := map[string]any{}
	for _, k := range keepChange {
		if v, ok := rc[k]; ok {
			out[k] = v
		}
	}
	ch, _ := rc["change"].(map[string]any)
	if ch == nil {
		return out
	}
	before, _ := Value(ch["before"], ch["before_sensitive"])
	after, unknown := Value(ch["after"], ch["after_sensitive"])
	out["change"] = map[string]any{
		"actions":       ch["actions"],
		"before":        before,
		"after":         after,
		"after_unknown": mergeUnknown(ch["after_unknown"], unknown),
	}
	return out
}

// Value removes the parts of v marked true in the sensitive mask, and returns a mask of what it
// removed in the after_unknown shape.
func Value(v, mask any) (any, any) {
	if b, ok := mask.(bool); ok && b {
		if v == nil {
			return nil, nil
		}
		return nil, true
	}
	switch x := v.(type) {
	case map[string]any:
		m, _ := mask.(map[string]any)
		out := make(map[string]any, len(x))
		removed := map[string]any{}
		for k, child := range x {
			var cm any
			if m != nil {
				cm = m[k]
			}
			out[k], removed[k] = Value(child, cm)
			if removed[k] == nil {
				delete(removed, k)
			}
		}
		if len(removed) == 0 {
			return out, nil
		}
		return out, removed
	case []any:
		l, _ := mask.([]any)
		out := make([]any, len(x))
		removed := make([]any, len(x))
		found := false
		for i, child := range x {
			var cm any
			if i < len(l) {
				cm = l[i]
			}
			out[i], removed[i] = Value(child, cm)
			if removed[i] != nil {
				found = true
			} else {
				removed[i] = false
			}
		}
		if !found {
			return out, nil
		}
		return out, removed
	}
	return v, nil
}

// mergeUnknown marks removed values as unknown in an after_unknown structure.
func mergeUnknown(known, removed any) any {
	if removed == nil {
		return known
	}
	if b, ok := removed.(bool); ok {
		if b {
			return true
		}
		return known
	}
	if b, ok := known.(bool); ok && b {
		return true
	}
	switch r := removed.(type) {
	case map[string]any:
		k, _ := known.(map[string]any)
		out := map[string]any{}
		for key, v := range k {
			out[key] = v
		}
		for key, v := range r {
			out[key] = mergeUnknown(out[key], v)
		}
		return out
	case []any:
		k, _ := known.([]any)
		n := len(r)
		if len(k) > n {
			n = len(k)
		}
		out := make([]any, n)
		for i := range out {
			var kv, rv any = false, nil
			if i < len(k) {
				kv = k[i]
			}
			if i < len(r) {
				rv = r[i]
			}
			out[i] = mergeUnknown(kv, rv)
		}
		return out
	}
	return known
}

// module keeps resource addresses and attribute names; every expression becomes a null constant.
func module(m map[string]any) map[string]any {
	out := map[string]any{}
	if rs, ok := m["resources"].([]any); ok {
		resources := make([]any, 0, len(rs))
		for _, r := range rs {
			rm, ok := r.(map[string]any)
			if !ok {
				continue
			}
			exprs, _ := rm["expressions"].(map[string]any)
			resources = append(resources, map[string]any{
				"address":     rm["address"],
				"expressions": expressions(exprs),
			})
		}
		out["resources"] = resources
	}
	if calls, ok := m["module_calls"].(map[string]any); ok {
		reduced := map[string]any{}
		for name, c := range calls {
			cm, _ := c.(map[string]any)
			sub, _ := cm["module"].(map[string]any)
			if sub == nil {
				continue
			}
			reduced[name] = map[string]any{"module": module(sub)}
		}
		out["module_calls"] = reduced
	}
	return out
}

// expressions keeps the shape the parser reads: a nested block is a list of expression maps, an
// attribute an object with constant_value or references.
func expressions(exprs map[string]any) map[string]any {
	out := make(map[string]any, len(exprs))
	for key, raw := range exprs {
		switch x := raw.(type) {
		case []any:
			blocks := make([]any, 0, len(x))
			for _, b := range x {
				if bm, ok := b.(map[string]any); ok {
					blocks = append(blocks, expressions(bm))
				}
			}
			out[key] = blocks
		case map[string]any:
			_, constant := x["constant_value"]
			_, refs := x["references"]
			if constant || refs {
				out[key] = map[string]any{"constant_value": nil}
			} else {
				out[key] = expressions(x)
			}
		}
	}
	return out
}

// Package cond evaluates UPDS `when` conditions against a planned configuration.
//
// A condition evaluates to Yes (the operation runs), No (it does not) or Unknown (it cannot be
// decided at plan time because the attribute is known only after apply). Unknown operations are
// kept in the permission set and shown to the reviewer, never hidden.
package cond

import (
	"fmt"
	"reflect"
	"strings"

	"github.com/Eric-Jalal/upds/internal/manifest"
)

// Result is a three-valued truth.
type Result int

// Results.
const (
	No Result = iota
	Yes
	Unknown
)

func (r Result) String() string {
	switch r {
	case Yes:
		return "yes"
	case No:
		return "no"
	}
	return "unknown"
}

// Input is what a condition sees: planned values, prior values, what is unknown until apply and
// which attributes the author wrote in source.
type Input struct {
	After        any
	Before       any
	AfterUnknown any
	// Configured is nil when the plan carries no configuration for the resource.
	Configured map[string]bool
}

// Evaluate decides a condition. A nil condition always holds.
func Evaluate(c *manifest.Condition, in Input) (Result, error) {
	if c == nil {
		return Yes, nil
	}
	switch {
	case len(c.All) > 0:
		result := Yes
		for _, sub := range c.All {
			r, err := Evaluate(sub, in)
			if err != nil {
				return No, err
			}
			if r == No {
				return No, nil
			}
			if r == Unknown {
				result = Unknown
			}
		}
		return result, nil
	case len(c.Any) > 0:
		result := No
		for _, sub := range c.Any {
			r, err := Evaluate(sub, in)
			if err != nil {
				return No, err
			}
			if r == Yes {
				return Yes, nil
			}
			if r == Unknown {
				result = Unknown
			}
		}
		return result, nil
	case c.Not != nil:
		r, err := Evaluate(c.Not, in)
		if err != nil || r == Unknown {
			return r, err
		}
		if r == Yes {
			return No, nil
		}
		return Yes, nil
	}
	return leaf(c, in)
}

func leaf(c *manifest.Condition, in Input) (Result, error) {
	if c.Attr == "" {
		return No, fmt.Errorf("condition without attr")
	}
	values := Resolve(in.After, c.Attr)
	configured := isConfigured(in.Configured, c.Attr)
	unknown := in.AfterUnknown != nil && isUnknown(in.AfterUnknown, c.Attr)
	if configured == No {
		unknown = false // not written by the author: computed only, never a trigger
	}
	if c.Op == manifest.OpExists && configured == Yes {
		return Yes, nil // written in source, even if its value resolves only at apply
	}
	if c.Op == manifest.OpAbsent && configured == Yes {
		return No, nil
	}
	orUnknown := func(fallback Result) Result {
		if unknown {
			return Unknown
		}
		return fallback
	}
	switch c.Op {
	case manifest.OpExists:
		if present(values) {
			return Yes, nil
		}
		return orUnknown(No), nil
	case manifest.OpAbsent:
		if present(values) {
			return No, nil
		}
		return orUnknown(Yes), nil
	case manifest.OpTruthy:
		for _, v := range values {
			if truthy(v) {
				return Yes, nil
			}
		}
		return orUnknown(No), nil
	case manifest.OpFalsy:
		if len(values) > 0 && allFalsy(values) {
			return Yes, nil
		}
		if unknown {
			return Unknown, nil
		}
		if len(values) > 0 {
			return No, nil
		}
		return Yes, nil
	case manifest.OpEq:
		for _, v := range values {
			if equal(v, c.Value) {
				return Yes, nil
			}
		}
		return orUnknown(No), nil
	case manifest.OpNe:
		if len(values) > 0 {
			all := true
			for _, v := range values {
				if equal(v, c.Value) {
					all = false
				}
			}
			if all {
				return Yes, nil
			}
		}
		return orUnknown(No), nil
	case manifest.OpIn:
		allowed, _ := c.Value.([]any)
		for _, v := range values {
			for _, a := range allowed {
				if equal(v, a) {
					return Yes, nil
				}
			}
		}
		return orUnknown(No), nil
	case manifest.OpChanged:
		if unknown {
			return Unknown, nil
		}
		if !reflect.DeepEqual(normalise(Resolve(in.Before, c.Attr)), normalise(values)) {
			return Yes, nil
		}
		return No, nil
	}
	return No, fmt.Errorf("unknown condition operator %q", c.Op)
}

// Resolve returns the non-null values at a dotted path. Lists are walked element by element,
// because IaC blocks are lists.
func Resolve(v any, path string) []any {
	var out []any
	for _, x := range walk(v, strings.Split(path, ".")) {
		if x != nil {
			out = append(out, x)
		}
	}
	return out
}

func walk(v any, parts []string) []any {
	if len(parts) == 0 {
		return []any{v}
	}
	switch t := v.(type) {
	case nil:
		return nil
	case []any:
		var out []any
		for _, el := range t {
			out = append(out, walk(el, parts)...)
		}
		return out
	case map[string]any:
		if next, ok := t[parts[0]]; ok {
			return walk(next, parts[1:])
		}
	}
	return nil
}

// isUnknown reports whether the plan marks the attribute as known only after apply.
func isUnknown(afterUnknown any, path string) bool {
	for _, v := range walk(afterUnknown, strings.Split(path, ".")) {
		switch t := v.(type) {
		case bool:
			if t {
				return true
			}
		case map[string]any:
			if len(t) > 0 {
				return true
			}
		case []any:
			if len(t) > 0 {
				return true
			}
		}
	}
	return false
}

// isConfigured: Yes when the author wrote the attribute (or a prefix or child of it), No when
// not, Unknown when the plan carries no configuration.
func isConfigured(configured map[string]bool, path string) Result {
	if configured == nil {
		return Unknown
	}
	if configured[path] {
		return Yes
	}
	for c := range configured {
		if strings.HasPrefix(c, path+".") || strings.HasPrefix(path, c+".") {
			return Yes
		}
	}
	return No
}

func present(values []any) bool {
	for _, v := range values {
		switch t := v.(type) {
		case string:
			if t == "" {
				continue
			}
		case []any:
			if len(t) == 0 {
				continue
			}
		case map[string]any:
			if len(t) == 0 {
				continue
			}
		}
		return true
	}
	return false
}

func truthy(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case bool:
		return t
	case float64:
		return t != 0
	case string:
		return t != "" && t != "false" && t != "False"
	case []any:
		return len(t) > 0
	case map[string]any:
		return len(t) > 0
	}
	return true
}

func allFalsy(values []any) bool {
	for _, v := range values {
		if truthy(v) {
			return false
		}
	}
	return true
}

// equal compares a plan value with a condition value; YAML integers and JSON numbers agree.
func equal(a, b any) bool {
	return reflect.DeepEqual(normaliseOne(a), normaliseOne(b))
}

func normalise(vs []any) []any {
	out := make([]any, len(vs))
	for i, v := range vs {
		out[i] = normaliseOne(v)
	}
	return out
}

func normaliseOne(v any) any {
	switch t := v.(type) {
	case int:
		return float64(t)
	case int64:
		return float64(t)
	case uint64:
		return float64(t)
	}
	return v
}

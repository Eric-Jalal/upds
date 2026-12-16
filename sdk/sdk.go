// Package sdk is what a Terraform or OpenTofu provider uses to adopt UPDS: it ships its own
// permission declarations inside its binary (see Pack) and, during plan, says for every
// planned change which permissions the apply will need, why, and whether the identity running
// the plan holds them (see Check). Like an app's manifest, the declaration travels with the code
// that makes the calls, so it is versioned with it and cannot drift from it.
package sdk

import (
	"errors"
	"fmt"
	"reflect"
	"sort"

	"github.com/Eric-Jalal/upds/internal/cond"
	"github.com/Eric-Jalal/upds/internal/derive"
	"github.com/Eric-Jalal/upds/internal/plan"
	"github.com/Eric-Jalal/upds/internal/registry"
	"github.com/Eric-Jalal/upds/internal/risk"
)

// Declarations are a provider's UPDS manifests.
type Declarations struct {
	reg  *registry.Registry
	tool string
}

// Load reads the bundle a provider embeds (made by `upds bundle` or Pack). tool is terraform
// or opentofu.
func Load(bundle []byte) (*Declarations, error) {
	ms, _, err := parseAt(bundle)
	if err != nil {
		return nil, err
	}
	return &Declarations{reg: registry.FromManifests(ms), tool: "terraform"}, nil
}

// MustLoad is Load for an embedded bundle, which is known good at build time.
func MustLoad(bundle []byte) *Declarations {
	d, err := Load(bundle)
	if err != nil {
		panic("upds: embedded bundle: " + err.Error())
	}
	return d
}

// Change is one planned change to a resource, in Terraform's JSON plan terms.
type Change struct {
	// Actions are Terraform's: ["create"], ["update"], ["delete"], ["delete","create"],
	// ["create","delete"], ["no-op"] or ["read"].
	Actions []string
	// Before and After are the prior and planned values (objects as map[string]any, lists as
	// []any); After is nil when the resource is destroyed.
	Before, After any
	// AfterUnknown marks values known only after apply, in the shape of After (true leaves).
	AfterUnknown any
	// Configured holds the attribute paths written in the configuration ("labels",
	// "network_interface.access_config"), or nil if not known.
	Configured map[string]bool
}

// Need is one permission a planned change needs, with the reason.
type Need struct {
	Permission string `json:"permission"`
	// Action is the lifecycle step (create, read, update, delete) and Call the API operation.
	Action  string `json:"action"`
	Call    string `json:"call"`
	Purpose string `json:"purpose,omitempty"`
	// Undecided is true when whether the call happens depends on values known only at apply.
	Undecided bool `json:"undecided,omitempty"`
	// Risk names a permission that can widen access or act as another identity, or
	// "sensitive" when the provider's declaration marks it so.
	Risk string `json:"risk,omitempty"`
}

// ErrUndeclared is returned for a resource type the declarations do not cover.
var ErrUndeclared = errors.New("resource type not declared")

// Platform returns the platform (gcp, aws, azure, ...) a resource type's permissions belong to.
func (d *Declarations) Platform(resourceType string) string {
	if m := d.reg.Lookup(d.tool, resourceType); m != nil {
		return m.Platform
	}
	return ""
}

// Types lists the declared resource types.
func (d *Declarations) Types() []string {
	var out []string
	for _, m := range d.reg.Manifests() {
		out = append(out, m.TypeNames(d.tool)...)
	}
	sort.Strings(out)
	return out
}

// Needs evaluates the declaration of a resource type against a planned change.
func (d *Declarations) Needs(resourceType, address string, ch Change) ([]Need, error) {
	m := d.reg.Lookup(d.tool, resourceType)
	if m == nil {
		return nil, fmt.Errorf("%w: %s", ErrUndeclared, resourceType)
	}
	actions, replace := plan.Classify(ch.Actions, false)
	p := &plan.Plan{Tool: d.tool, Changes: []*plan.Change{{
		Address: address, Type: resourceType, Actions: actions, RawActions: ch.Actions, Replace: replace,
		Before: ch.Before, After: ch.After, AfterUnknown: ch.AfterUnknown, Configured: ch.Configured,
	}}}
	rep := derive.Derive(p, d.reg)
	seen := map[string]bool{}
	var out []Need
	for _, rec := range rep.Records {
		for _, perm := range rec.Permissions {
			key := perm + "|" + rec.Action + "|" + rec.Call
			if seen[key] {
				continue
			}
			seen[key] = true
			r := risk.Classify(m.Platform, perm)
			if r == "" && m.Sensitive(perm) {
				r = "sensitive"
			}
			out = append(out, Need{Permission: perm, Action: rec.Action, Call: rec.Call, Purpose: rec.Purpose,
				Undecided: rec.Condition == "unknown", Risk: r})
		}
	}
	return out, nil
}

// ReplaceTriggers returns the attributes whose change replaces a resource of this type, as the
// declaration lists them under lifecycle.replace_triggers.
func (d *Declarations) ReplaceTriggers(resourceType string) []string {
	m := d.reg.Lookup(d.tool, resourceType)
	if m == nil || m.Lifecycle == nil {
		return nil
	}
	return m.Lifecycle.ReplaceTriggers
}

// Replaces reports whether a planned in-place change of a resource is in fact a replacement: a
// declared replace trigger changes, or its new value is known only at apply. Plugin frameworks do
// not always tell the resource's plan hook about replacements, so the declaration says it.
func (d *Declarations) Replaces(resourceType string, before, after, afterUnknown any) bool {
	for _, attr := range d.ReplaceTriggers(resourceType) {
		for _, u := range cond.Resolve(afterUnknown, attr) {
			if b, ok := u.(bool); ok && b {
				return true
			}
		}
		if !reflect.DeepEqual(cond.Resolve(before, attr), cond.Resolve(after, attr)) {
			return true
		}
	}
	return false
}

// Permissions returns the distinct permissions of a list of needs, sorted.
func Permissions(needs []Need) []string {
	set := map[string]bool{}
	for _, n := range needs {
		set[n.Permission] = true
	}
	out := make([]string, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

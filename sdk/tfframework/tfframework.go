// Package tfframework adopts UPDS in a provider built on terraform-plugin-framework: one call in
// a resource's ModifyPlan, and `terraform plan` says what the apply will need, why, and whether
// the identity running the plan holds it.
//
//	//go:embed upds.bundle
//	var bundle []byte
//	var permissions = &tfframework.Plan{Declarations: sdk.MustLoad(bundle)}
//
//	func (r *topicResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
//		permissions.Modify(ctx, "example_topic", req, resp)
//	}
//
// The provider sets Plan.Checker in Configure, with its own credentials.
package tfframework

import (
	"context"
	"errors"
	"math/big"
	"sync"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/Eric-Jalal/upds/sdk"
)

// Plan reports a provider's declared permissions during plan.
type Plan struct {
	Declarations *sdk.Declarations
	// Mode is off, report, warn or enforce; empty means UPDS_CHECK, then warn.
	Mode sdk.Mode

	mu      sync.Mutex
	checker sdk.Checker
}

// SetChecker installs the identity check, usually in the provider's Configure. Answers are
// cached for the life of the provider process.
func (p *Plan) SetChecker(c sdk.Checker) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if c == nil {
		p.checker = nil
		return
	}
	p.checker = sdk.Cached(c)
}

func (p *Plan) currentChecker() sdk.Checker {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.checker
}

// Modify adds the UPDS diagnostic for one planned resource change.
func (p *Plan) Modify(ctx context.Context, typeName string, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	mode := p.Mode
	if mode == "" {
		mode = sdk.ModeFromEnv()
	}
	if mode == sdk.ModeOff || p.Declarations == nil {
		return
	}
	ch, ok := change(req, resp, func(before, after, unknown any) bool {
		return p.Declarations.Replaces(typeName, before, after, unknown)
	})
	if !ok {
		return // nothing changes
	}
	r, err := sdk.Check(ctx, p.Declarations, p.currentChecker(), mode, typeName, "this "+typeName, ch)
	if errors.Is(err, sdk.ErrUndeclared) {
		return
	}
	if err != nil {
		resp.Diagnostics.AddWarning("UPDS: could not evaluate the permission declaration", err.Error())
		return
	}
	switch {
	case r.Fails() && mode == sdk.ModeEnforce:
		resp.Diagnostics.AddError(r.Summary(), r.Detail())
	case r.Fails(), r.CheckErr != nil, mode == sdk.ModeReport:
		resp.Diagnostics.AddWarning(r.Summary(), r.Detail())
	}
}

// change describes the planned change in Terraform's JSON plan terms. The framework calls a
// resource's ModifyPlan with an empty RequiresReplace, whatever its attribute plan modifiers
// decide, so replaces (from the declaration's replace triggers) says whether an update replaces.
func change(req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse, replaces func(before, after, unknown any) bool) (sdk.Change, bool) {
	state, planned := req.State.Raw, req.Plan.Raw
	before, _ := value(state)
	after, unknown := value(planned)
	var actions []string
	switch {
	case planned.IsNull():
		actions = []string{"delete"}
	case state.IsNull():
		actions = []string{"create"}
	case len(resp.RequiresReplace) > 0 || replaces != nil && replaces(before, after, unknown):
		actions = []string{"delete", "create"}
	case planned.Equal(state):
		return sdk.Change{}, false
	default:
		actions = []string{"update"}
	}
	configured := map[string]bool{}
	paths(req.Config.Raw, "", configured)
	return sdk.Change{Actions: actions, Before: before, After: after, AfterUnknown: unknown, Configured: configured}, true
}

// value converts a Terraform value to plain Go values and returns the unknown marks in the shape
// of Terraform's after_unknown.
func value(v tftypes.Value) (any, any) {
	if v.IsNull() {
		return nil, nil
	}
	if !v.IsKnown() {
		return nil, true
	}
	t := v.Type()
	switch {
	case t.Is(tftypes.Object{}) || t.Is(tftypes.Map{}):
		var m map[string]tftypes.Value
		if v.As(&m) != nil {
			return nil, nil
		}
		out, unk := map[string]any{}, map[string]any{}
		for k, child := range m {
			out[k], unk[k] = value(child)
			if unk[k] == nil {
				delete(unk, k)
			}
		}
		if len(unk) == 0 {
			return out, nil
		}
		return out, unk
	case t.Is(tftypes.List{}) || t.Is(tftypes.Set{}) || t.Is(tftypes.Tuple{}):
		var l []tftypes.Value
		if v.As(&l) != nil {
			return nil, nil
		}
		out, unk := make([]any, len(l)), make([]any, len(l))
		anyUnknown := false
		for i, child := range l {
			out[i], unk[i] = value(child)
			if unk[i] == nil {
				unk[i] = false
			} else {
				anyUnknown = true
			}
		}
		if !anyUnknown {
			return out, nil
		}
		return out, unk
	case t.Is(tftypes.String):
		var s string
		v.As(&s)
		return s, nil
	case t.Is(tftypes.Bool):
		var b bool
		v.As(&b)
		return b, nil
	case t.Is(tftypes.Number):
		var f big.Float
		if v.As(&f) == nil {
			x, _ := f.Float64()
			return x, nil
		}
	}
	return nil, nil
}

// paths collects the attribute paths written in the configuration (non-null values), with nested
// blocks walked element by element and indexes left out, as UPDS conditions name them.
func paths(v tftypes.Value, prefix string, out map[string]bool) {
	if v.IsNull() {
		return
	}
	if prefix != "" {
		out[prefix] = true
	}
	if !v.IsKnown() {
		return
	}
	t := v.Type()
	switch {
	case t.Is(tftypes.Object{}):
		var m map[string]tftypes.Value
		if v.As(&m) == nil {
			for k, child := range m {
				p := k
				if prefix != "" {
					p = prefix + "." + k
				}
				paths(child, p, out)
			}
		}
	case t.Is(tftypes.List{}) || t.Is(tftypes.Set{}) || t.Is(tftypes.Tuple{}):
		var l []tftypes.Value
		if v.As(&l) == nil {
			for _, child := range l {
				if child.Type().Is(tftypes.Object{}) {
					paths(child, prefix, out)
				}
			}
		}
	}
}

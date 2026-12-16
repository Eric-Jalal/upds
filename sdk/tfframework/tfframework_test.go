package tfframework

import (
	"math/big"
	"reflect"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

var topicType = tftypes.Object{AttributeTypes: map[string]tftypes.Type{
	"name":   tftypes.String,
	"size":   tftypes.Number,
	"labels": tftypes.Map{ElementType: tftypes.String},
	"rule":   tftypes.List{ElementType: tftypes.Object{AttributeTypes: map[string]tftypes.Type{"action": tftypes.String}}},
}}

func topic(name string, labels map[string]tftypes.Value, size tftypes.Value) tftypes.Value {
	lt := tftypes.Map{ElementType: tftypes.String}
	l := tftypes.NewValue(lt, nil)
	if labels != nil {
		l = tftypes.NewValue(lt, labels)
	}
	rt := tftypes.List{ElementType: tftypes.Object{AttributeTypes: map[string]tftypes.Type{"action": tftypes.String}}}
	rule := tftypes.NewValue(rt, []tftypes.Value{tftypes.NewValue(rt.ElementType, map[string]tftypes.Value{"action": tftypes.NewValue(tftypes.String, "allow")})})
	return tftypes.NewValue(topicType, map[string]tftypes.Value{
		"name": tftypes.NewValue(tftypes.String, name), "size": size, "labels": l, "rule": rule,
	})
}

func TestChange(t *testing.T) {
	null := tftypes.NewValue(topicType, nil)
	planned := topic("events", map[string]tftypes.Value{"team": tftypes.NewValue(tftypes.String, "a")},
		tftypes.NewValue(tftypes.Number, tftypes.UnknownValue))
	req := resource.ModifyPlanRequest{
		State:  tfsdk.State{Raw: null},
		Plan:   tfsdk.Plan{Raw: planned},
		Config: tfsdk.Config{Raw: topic("events", map[string]tftypes.Value{"team": tftypes.NewValue(tftypes.String, "a")}, tftypes.NewValue(tftypes.Number, nil))},
	}
	ch, ok := change(req, &resource.ModifyPlanResponse{}, nil)
	if !ok || !reflect.DeepEqual(ch.Actions, []string{"create"}) {
		t.Fatalf("create: %v %v", ok, ch.Actions)
	}
	after := ch.After.(map[string]any)
	if after["name"] != "events" || after["labels"].(map[string]any)["team"] != "a" {
		t.Fatalf("after: %v", after)
	}
	if ch.AfterUnknown.(map[string]any)["size"] != true {
		t.Fatalf("unknown size not marked: %v", ch.AfterUnknown)
	}
	for _, p := range []string{"name", "labels", "rule", "rule.action"} {
		if !ch.Configured[p] {
			t.Errorf("%s not configured: %v", p, ch.Configured)
		}
	}
	if ch.Configured["size"] {
		t.Error("size is null in the configuration, so not configured")
	}

	// Same state and plan: nothing to report.
	same := topic("events", nil, tftypes.NewValue(tftypes.Number, big.NewFloat(3)))
	if _, ok := change(resource.ModifyPlanRequest{State: tfsdk.State{Raw: same}, Plan: tfsdk.Plan{Raw: same}, Config: tfsdk.Config{Raw: same}}, &resource.ModifyPlanResponse{}, nil); ok {
		t.Fatal("no-op reported")
	}
	// A replacement, as decided by an attribute plan modifier.
	ch, _ = change(resource.ModifyPlanRequest{State: tfsdk.State{Raw: same}, Plan: tfsdk.Plan{Raw: topic("other", nil, tftypes.NewValue(tftypes.Number, big.NewFloat(3)))}, Config: tfsdk.Config{Raw: same}},
		&resource.ModifyPlanResponse{RequiresReplace: path.Paths{path.Root("name")}}, nil)
	if !reflect.DeepEqual(ch.Actions, []string{"delete", "create"}) {
		t.Fatalf("replace: %v", ch.Actions)
	}
	if ch.Before.(map[string]any)["size"] != 3.0 {
		t.Fatalf("number: %v", ch.Before)
	}
	// A rename the declaration lists as a replace trigger: the framework says nothing, the
	// declaration does.
	byName := func(before, after, _ any) bool {
		return before.(map[string]any)["name"] != after.(map[string]any)["name"]
	}
	ch, _ = change(resource.ModifyPlanRequest{State: tfsdk.State{Raw: same}, Plan: tfsdk.Plan{Raw: topic("renamed", nil, tftypes.NewValue(tftypes.Number, big.NewFloat(3)))}, Config: tfsdk.Config{Raw: same}},
		&resource.ModifyPlanResponse{}, byName)
	if !reflect.DeepEqual(ch.Actions, []string{"delete", "create"}) {
		t.Fatalf("rename with a replace trigger: %v", ch.Actions)
	}
	// Destroy.
	ch, _ = change(resource.ModifyPlanRequest{State: tfsdk.State{Raw: same}, Plan: tfsdk.Plan{Raw: null}, Config: tfsdk.Config{Raw: null}}, &resource.ModifyPlanResponse{}, nil)
	if !reflect.DeepEqual(ch.Actions, []string{"delete"}) || ch.After != nil {
		t.Fatalf("delete: %v %v", ch.Actions, ch.After)
	}
}

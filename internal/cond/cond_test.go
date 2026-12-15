package cond

import (
	"testing"

	"github.com/Eric-Jalal/upds/internal/manifest"
)

var (
	after = map[string]any{
		"bucket": "b", "tags": map[string]any{"env": "demo"}, "force_destroy": true,
		"versioning": []any{map[string]any{"enabled": true}}, "server_side_encryption_configuration": []any{}, "policy": nil,
	}
	unknown = map[string]any{"arn": true, "kms_key_id": true, "logging": []any{map[string]any{"target_bucket": true}}}
	before  = map[string]any{"bucket": "b", "tags": map[string]any{"env": "old"}, "force_destroy": true, "versioning": []any{}, "policy": nil}
)

func cnd(attr, op string) *manifest.Condition { return &manifest.Condition{Attr: attr, Op: op} }

func check(t *testing.T, name string, c *manifest.Condition, in Input, want Result) {
	t.Helper()
	got, err := Evaluate(c, in)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if got != want {
		t.Errorf("%s: got %s, want %s", name, got, want)
	}
}

func TestExistsAbsent(t *testing.T) {
	in := Input{After: after}
	check(t, "tags exists", cnd("tags", "exists"), in, Yes)
	check(t, "policy exists", cnd("policy", "exists"), in, No)
	check(t, "empty block exists", cnd("server_side_encryption_configuration", "exists"), in, No)
	check(t, "policy absent", cnd("policy", "absent"), in, Yes)
}

func TestNestedBlockPath(t *testing.T) {
	check(t, "versioning.enabled", cnd("versioning.enabled", "truthy"), Input{After: after}, Yes)
}

func TestUnknownUntilApply(t *testing.T) {
	in := Input{After: after, AfterUnknown: unknown}
	check(t, "kms_key_id", cnd("kms_key_id", "exists"), in, Unknown)
	check(t, "logging.target_bucket", cnd("logging.target_bucket", "exists"), in, Unknown)
	check(t, "missing", cnd("missing", "exists"), in, No)
}

func TestConfiguredDecidesComputedAttributes(t *testing.T) {
	// Optional+computed attributes are "known after apply" even when the author never set them.
	in := Input{After: after, AfterUnknown: unknown, Configured: map[string]bool{"bucket": true, "tags": true}}
	check(t, "unset computed attr", cnd("kms_key_id", "exists"), in, No)
	in.Configured["kms_key_id"] = true
	check(t, "configured reference", cnd("kms_key_id", "exists"), in, Yes)
}

func TestCombinators(t *testing.T) {
	check(t, "all", &manifest.Condition{All: []*manifest.Condition{cnd("force_destroy", "truthy"), cnd("policy", "absent")}}, Input{After: after}, Yes)
	check(t, "any unknown", &manifest.Condition{Any: []*manifest.Condition{cnd("policy", "exists"), cnd("kms_key_id", "exists")}}, Input{After: after, AfterUnknown: unknown}, Unknown)
	check(t, "not", &manifest.Condition{Not: cnd("tags", "exists")}, Input{After: after}, No)
}

func TestChanged(t *testing.T) {
	in := Input{After: after, Before: before}
	check(t, "tags changed", cnd("tags", "changed"), in, Yes)
	check(t, "bucket unchanged", cnd("bucket", "changed"), in, No)
	check(t, "versioning changed", cnd("versioning", "changed"), in, Yes)
	check(t, "create: set from nothing", cnd("tags", "changed"), Input{After: after}, Yes)
}

func TestEqInNe(t *testing.T) {
	in := Input{After: map[string]any{"mode": "PROVISIONED", "size": float64(3)}}
	check(t, "eq", &manifest.Condition{Attr: "mode", Op: "eq", Value: "PROVISIONED"}, in, Yes)
	check(t, "eq yaml int vs json number", &manifest.Condition{Attr: "size", Op: "eq", Value: 3}, in, Yes)
	check(t, "ne", &manifest.Condition{Attr: "mode", Op: "ne", Value: "PAY_PER_REQUEST"}, in, Yes)
	check(t, "in", &manifest.Condition{Attr: "mode", Op: "in", Value: []any{"A", "PROVISIONED"}}, in, Yes)
}

func TestUnknownOperatorIsAnError(t *testing.T) {
	if _, err := Evaluate(cnd("x", "bogus"), Input{After: after}); err == nil {
		t.Error("expected an error for an unknown operator")
	}
}

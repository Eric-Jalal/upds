package redact

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/Eric-Jalal/upds/internal/derive"
	"github.com/Eric-Jalal/upds/internal/plan"
	"github.com/Eric-Jalal/upds/internal/registry"
)

const sensitivePlan = `{
  "format_version": "1.2",
  "terraform_version": "1.9.0",
  "variables": {"db_password": {"value": "hunter2"}},
  "prior_state": {"values": {"secret": "hunter2"}},
  "planned_values": {"root_module": {"resources": [{"values": {"secret_data": "hunter2"}}]}},
  "resource_changes": [{
    "address": "google_secret_manager_secret_version.db",
    "mode": "managed",
    "type": "google_secret_manager_secret_version",
    "name": "db",
    "provider_name": "registry.terraform.io/hashicorp/google",
    "change": {
      "actions": ["update"],
      "before": {"secret_data": "old-secret", "enabled": true, "nested": [{"token": "t0", "name": "a"}]},
      "after": {"secret_data": "hunter2", "enabled": true, "nested": [{"token": "t1", "name": "a"}]},
      "after_unknown": {"version": true},
      "before_sensitive": {"secret_data": true, "nested": [{"token": true}]},
      "after_sensitive": {"secret_data": true, "nested": [{"token": true}]}
    }
  }],
  "configuration": {"root_module": {"resources": [{
    "address": "google_secret_manager_secret_version.db",
    "expressions": {
      "secret_data": {"references": ["var.db_password"]},
      "enabled": {"constant_value": true},
      "nested": [{"token": {"constant_value": "t1"}, "name": {"constant_value": "a"}}]
    }
  }]}}
}`

func TestNoSensitiveValueSurvives(t *testing.T) {
	out, err := Plan([]byte(sensitivePlan))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"hunter2", "old-secret", `"t0"`, `"t1"`, "var.db_password"} {
		if bytes.Contains(out, []byte(secret)) {
			t.Errorf("%s survived redaction: %s", secret, out)
		}
	}
	var doc map[string]any
	json.Unmarshal(out, &doc)
	ch := doc["resource_changes"].([]any)[0].(map[string]any)["change"].(map[string]any)
	unknown := ch["after_unknown"].(map[string]any)
	if unknown["secret_data"] != true || unknown["version"] != true {
		t.Errorf("removed values not marked unknown: %v", unknown)
	}
	if ch["after"].(map[string]any)["enabled"] != true {
		t.Errorf("non-sensitive value lost: %v", ch["after"])
	}
	p, err := plan.Parse(bytes.NewReader(out), "terraform", true)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Changes[0].Configured["secret_data"] || !p.Changes[0].Configured["nested.token"] {
		t.Errorf("configured attributes lost: %v", p.Changes[0].Configured)
	}
}

// Redaction must never shrink the derived permission set.
func TestSameDerivation(t *testing.T) {
	reg, err := registry.Load(registry.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"../../examples/gcp-app/plan-create.json", "../../examples/aws-localstack/plan-update.json", "../../examples/aws-localstack/plan-destroy.json"} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		red, err := Plan(raw)
		if err != nil {
			t.Fatal(err)
		}
		if len(red) >= len(raw) {
			t.Errorf("%s: redacted plan not smaller (%d >= %d)", path, len(red), len(raw))
		}
		full, _ := plan.Parse(bytes.NewReader(raw), "terraform", true)
		reduced, _ := plan.Parse(bytes.NewReader(red), "terraform", true)
		a := derive.Derive(full, reg).Permissions(false)
		b := derive.Derive(reduced, reg).Permissions(false)
		for platform, perms := range a {
			have := map[string]bool{}
			for _, p := range b[platform] {
				have[p] = true
			}
			var lost []string
			for _, p := range perms {
				if !have[p] {
					lost = append(lost, p)
				}
			}
			if len(lost) > 0 {
				t.Errorf("%s: redaction lost %s", path, strings.Join(lost, ", "))
			}
		}
		if !reflect.DeepEqual(a, b) {
			t.Logf("%s: redacted derivation differs (superset expected where values were sensitive)", path)
		}
	}
}

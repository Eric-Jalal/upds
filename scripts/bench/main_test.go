package main

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/Eric-Jalal/upds/internal/plan"
)

func TestRepeatGivesEveryCopyItsOwnAddress(t *testing.T) {
	raw := []byte(`{
		"resource_changes": [
			{"address": "aws_sqs_queue.events", "type": "aws_sqs_queue", "name": "events", "change": {"actions": ["create"]}},
			{"address": "aws_kms_key.data", "type": "aws_kms_key", "name": "data", "change": {"actions": ["create"]}}
		],
		"configuration": {"root_module": {"resources": [
			{"address": "aws_sqs_queue.events", "type": "aws_sqs_queue", "name": "events"}
		]}},
		"planned_values": {"root_module": {"resources": [
			{"address": "aws_kms_key.data", "type": "aws_kms_key", "name": "data"}
		]}}
	}`)
	out, changes, err := repeat(raw, 3)
	if err != nil {
		t.Fatal(err)
	}
	if changes != 6 {
		t.Fatalf("changes = %d, want 6", changes)
	}
	var plan struct {
		ResourceChanges []struct {
			Address string         `json:"address"`
			Name    string         `json:"name"`
			Change  map[string]any `json:"change"`
		} `json:"resource_changes"`
		Configuration struct {
			RootModule struct {
				Resources []struct {
					Address string `json:"address"`
				} `json:"resources"`
			} `json:"root_module"`
		} `json:"configuration"`
	}
	if err := json.Unmarshal(out, &plan); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, r := range plan.ResourceChanges {
		if seen[r.Address] {
			t.Errorf("address %s appears twice", r.Address)
		}
		seen[r.Address] = true
		if r.Change == nil {
			t.Errorf("%s lost its change", r.Address)
		}
	}
	if len(seen) != 6 || !seen["aws_sqs_queue.events_0"] || !seen["aws_kms_key.data_2"] {
		t.Errorf("addresses = %v", seen)
	}
	if n := len(plan.Configuration.RootModule.Resources); n != 3 {
		t.Errorf("configuration resources = %d, want 3", n)
	}
}

func TestRepeatRefusesAPlanWithoutChanges(t *testing.T) {
	if _, _, err := repeat([]byte(`{"resource_changes": []}`), 2); err == nil {
		t.Fatal("want an error for a plan with no resource changes")
	}
}

func TestRenamedKeepsModulePathDataPrefixAndIndex(t *testing.T) {
	for _, c := range []struct{ address, kind, name, want string }{
		{"aws_sqs_queue.events", "aws_sqs_queue", "events", "aws_sqs_queue.events_4"},
		{"aws_subnet.a[1]", "aws_subnet", "a", "aws_subnet.a_4[1]"},
		{`aws_subnet.a["eu"]`, "aws_subnet", "a", `aws_subnet.a_4["eu"]`},
		{"module.net.aws_subnet.a[0]", "aws_subnet", "a", "module.net.aws_subnet.a_4[0]"},
		{`module.net["x"].module.in.aws_subnet.a`, "aws_subnet", "a", `module.net["x"].module.in.aws_subnet.a_4`},
		{"data.aws_ami.base", "aws_ami", "base", "data.aws_ami.base_4"},
		{"aws_subnet.a.aws_subnet.ab", "aws_subnet", "ab", "aws_subnet.a.aws_subnet.ab_4"},
	} {
		if got := renamed(c.address, c.kind, c.name, 4); got != c.want {
			t.Errorf("renamed(%s) = %s, want %s", c.address, got, c.want)
		}
	}
}

// A repeated plan must still be the plan upds would see: every copy of a resource inside a
// module, with an index, keeps its own address and finds the attributes written for it.
func TestRepeatedModuleResourcesFindTheirConfiguration(t *testing.T) {
	raw := []byte(`{
		"format_version": "1.2",
		"resource_changes": [
			{"address": "module.net.aws_subnet.a[0]", "module_address": "module.net", "mode": "managed",
			 "type": "aws_subnet", "name": "a", "index": 0,
			 "change": {"actions": ["create"], "after": {"cidr_block": "10.0.0.0/24"}}},
			{"address": "module.net.aws_subnet.a[1]", "module_address": "module.net", "mode": "managed",
			 "type": "aws_subnet", "name": "a", "index": 1,
			 "change": {"actions": ["create"], "after": {"cidr_block": "10.0.1.0/24"}}},
			{"address": "aws_sqs_queue.events", "mode": "managed", "type": "aws_sqs_queue", "name": "events",
			 "change": {"actions": ["create"], "after": {"name": "events"}}}
		],
		"configuration": {"root_module": {
			"resources": [
				{"address": "aws_sqs_queue.events", "type": "aws_sqs_queue", "name": "events",
				 "expressions": {"name": {"constant_value": "events"}}}
			],
			"module_calls": {"net": {"module": {"resources": [
				{"address": "aws_subnet.a", "type": "aws_subnet", "name": "a",
				 "expressions": {"cidr_block": {"references": ["var.cidrs"]}}}
			]}}}
		}},
		"planned_values": {"root_module": {
			"resources": [{"address": "aws_sqs_queue.events", "type": "aws_sqs_queue", "name": "events"}],
			"child_modules": [{"address": "module.net", "resources": [
				{"address": "module.net.aws_subnet.a[0]", "type": "aws_subnet", "name": "a", "index": 0},
				{"address": "module.net.aws_subnet.a[1]", "type": "aws_subnet", "name": "a", "index": 1}
			]}]
		}}
	}`)
	out, changes, err := repeat(raw, 2)
	if err != nil {
		t.Fatal(err)
	}
	if changes != 6 {
		t.Fatalf("changes = %d, want 6", changes)
	}
	parsed, err := plan.Parse(bytes.NewReader(out), "terraform", false)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, c := range parsed.Changes {
		if seen[c.Address] {
			t.Errorf("address %s appears twice", c.Address)
		}
		seen[c.Address] = true
		if c.Configured == nil {
			t.Errorf("%s lost its configuration", c.Address)
		}
	}
	for _, want := range []string{
		"module.net.aws_subnet.a_0[0]", "module.net.aws_subnet.a_0[1]",
		"module.net.aws_subnet.a_1[0]", "module.net.aws_subnet.a_1[1]",
		"aws_sqs_queue.events_0", "aws_sqs_queue.events_1",
	} {
		if !seen[want] {
			t.Errorf("no change at %s (have %v)", want, seen)
		}
	}

	var doc struct {
		PlannedValues struct {
			RootModule struct {
				ChildModules []struct {
					Resources []struct {
						Address string `json:"address"`
					} `json:"resources"`
				} `json:"child_modules"`
			} `json:"root_module"`
		} `json:"planned_values"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	if n := len(doc.PlannedValues.RootModule.ChildModules[0].Resources); n != 4 {
		t.Errorf("planned values of the module hold %d resources, want 4", n)
	}
}

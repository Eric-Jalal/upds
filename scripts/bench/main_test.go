package main

import (
	"encoding/json"
	"testing"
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

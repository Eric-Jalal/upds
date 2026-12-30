package plan

import (
	"os"
	"strings"
	"testing"
)

func TestParseCreatePlan(t *testing.T) {
	f, err := os.Open("../../examples/aws-localstack/plan-create.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	p, err := Parse(f, "terraform", true)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Changes) != 7 {
		t.Fatalf("want 7 changes, got %d", len(p.Changes))
	}
	for _, c := range p.Changes {
		if strings.Join(c.Actions, ",") != "create,read" {
			t.Errorf("%s: actions %v", c.Address, c.Actions)
		}
		if c.Configured == nil {
			t.Errorf("%s: no configured attributes", c.Address)
		}
	}
}

func TestClassify(t *testing.T) {
	cases := map[string]string{
		"create":        "create,read",
		"delete":        "read,delete",
		"update":        "read,update",
		"delete,create": "read,delete,create",
		"create,delete": "read,delete,create",
		"no-op":         "read",
	}
	for in, want := range cases {
		got, replace := Classify(strings.Split(in, ","), true)
		if strings.Join(got, ",") != want {
			t.Errorf("%s: got %v want %s", in, got, want)
		}
		if replace != strings.Contains(in, ",") {
			t.Errorf("%s: replace=%v", in, replace)
		}
	}
	if got, _ := Classify([]string{"no-op"}, false); len(got) != 0 {
		t.Errorf("no-op without refresh: %v", got)
	}
}

func TestRejectsNonPlan(t *testing.T) {
	if _, err := Parse(strings.NewReader(`{"resources": []}`), "terraform", true); err == nil {
		t.Error("expected an error for a document without format_version")
	}
	if _, err := Parse(strings.NewReader(`not json`), "terraform", true); err == nil {
		t.Error("expected an error for invalid JSON")
	}
}

// A data source stands among a plan's changes when the plan could not read it yet. The apply
// reads it, so it is a change of the plan with the action read. Whatever else is no managed
// resource is passed over.
func TestParseKeepsDataSourcesTheApplyReads(t *testing.T) {
	p, err := Parse(strings.NewReader(`{"format_version":"1.2","resource_changes":[
	 {"address":"data.example_zone.late","mode":"data","type":"example_zone","provider_name":"registry.terraform.io/example/example",
	  "change":{"actions":["read"],"before":null,"after":{"name":null,"region":"north"},"after_unknown":{"name":true}}},
	 {"address":"data.example_zone.odd","mode":"data","type":"example_zone","change":{"actions":["no-op"],"before":{"name":"a"},"after":{"name":"a"}}},
	 {"address":"example_thing.t","mode":"managed","type":"example_thing","change":{"actions":["no-op"],"before":{"name":"t"},"after":{"name":"t"}}},
	 {"address":"other.kind","mode":"ephemeral","type":"example_secret","change":{"actions":["read"]}}
	],"configuration":{"root_module":{"resources":[
	 {"address":"data.example_zone.late","mode":"data","type":"example_zone","name":"late","expressions":{"name":{"references":["example_thing.t.name","example_thing.t"]},"region":{"constant_value":"north"}}}
	]}}}`), "terraform", false)
	if err != nil {
		t.Fatal(err)
	}
	// With the refresh left out, the unchanged managed resource is gone. The data source stays:
	// its read is not a refresh, it is how the apply learns what it needs.
	if len(p.Changes) != 1 {
		t.Fatalf("%d changes, want the one data source the apply reads", len(p.Changes))
	}
	ch := p.Changes[0]
	if !ch.Data || ch.Address != "data.example_zone.late" || ch.Type != "example_zone" || ch.Provider != "registry.terraform.io/example/example" ||
		len(ch.Actions) != 1 || ch.Actions[0] != "read" || ch.Replace {
		t.Errorf("the data source: %+v", ch)
	}
	if !ch.Configured["name"] || !ch.Configured["region"] {
		t.Errorf("what the author wrote for the data source: %v", ch.Configured)
	}
	if names := p.TypeNames(); len(names) != 1 || names[0] != "example_zone" {
		t.Errorf("the plan's types: %v", names)
	}
}

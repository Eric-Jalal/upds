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

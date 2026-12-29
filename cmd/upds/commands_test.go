package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Eric-Jalal/upds/internal/derive"
	"github.com/Eric-Jalal/upds/internal/plan"
	"github.com/Eric-Jalal/upds/internal/registry"
	"github.com/Eric-Jalal/upds/internal/report"
)

func TestParseArgsKeepsCommandAfterDoubleDash(t *testing.T) {
	fs := flag.NewFlagSet("exec", flag.ContinueOnError)
	role := fs.String("aws-role-arn", "", "")
	pos, err := parseArgs(fs, []string{"plan.json", "--aws-role-arn", "arn", "--", "sh", "-c", "echo hi"})
	if err != nil {
		t.Fatal(err)
	}
	if *role != "arn" || strings.Join(pos, "|") != "plan.json|sh|-c|echo hi" {
		t.Fatalf("role %q positional %q", *role, pos)
	}
}

func TestParseArgsInterspersed(t *testing.T) {
	fs := flag.NewFlagSet("permissions", flag.ContinueOnError)
	format := fs.String("format", "markdown", "")
	pos, err := parseArgs(fs, []string{"plan.json", "--format", "json"})
	if err != nil || *format != "json" || len(pos) != 1 {
		t.Fatalf("format %q pos %v err %v", *format, pos, err)
	}
}

// A report derived with only the plan's own declarations loaded is the report derived with all
// of them loaded.
func TestLoadingForThePlanChangesNoReport(t *testing.T) {
	for _, file := range []string{"gcp-app/plan-create.json", "aws-localstack/plan-create.json", "aws-localstack/plan-update.json", "aws-localstack/plan-destroy.json"} {
		f, err := os.Open(filepath.Join("..", "..", "examples", file))
		if err != nil {
			t.Fatal(err)
		}
		p, err := plan.Parse(f, "terraform", true)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		var types []string
		for _, ch := range p.Changes {
			types = append(types, ch.Type)
		}
		all, err := registry.Load(registry.Options{})
		if err != nil {
			t.Fatal(err)
		}
		some, err := registry.Load(registry.Options{Types: types})
		if err != nil {
			t.Fatal(err)
		}
		a, _ := json.Marshal(report.Build(derive.Derive(p, all), report.Meta{}, nil))
		b, _ := json.Marshal(report.Build(derive.Derive(p, some), report.Meta{}, nil))
		if len(a) < 1000 || string(a) != string(b) {
			t.Errorf("%s: the report differs when only the plan's types are loaded", file)
		}
	}
}

// A plan that uses the awscc provider is answered from the catalog converted from AWS's own
// declarations: the Cloud Control calls, and what the type's handlers need.
func TestDerivesAnAWSCCPlan(t *testing.T) {
	doc := `{
  "format_version": "1.2", "terraform_version": "1.17.3",
  "resource_changes": [{
    "address": "awscc_s3_bucket.logs", "mode": "managed", "type": "awscc_s3_bucket", "name": "logs",
    "provider_name": "registry.terraform.io/hashicorp/awscc",
    "change": {"actions": ["create"], "before": null, "after": {"bucket_name": "logs"}, "after_unknown": {}}
  }]
}`
	p, err := plan.Parse(strings.NewReader(doc), "terraform", true)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := registry.Load(registry.Options{Types: []string{"awscc_s3_bucket"}})
	if err != nil {
		t.Fatal(err)
	}
	rep := report.Build(derive.Derive(p, reg), report.Meta{}, nil)
	if len(rep.Missing) != 0 {
		t.Fatalf("no declaration found for %v", rep.Missing)
	}
	have := map[string]bool{}
	for _, perm := range rep.Permissions["aws"] {
		have[perm] = true
	}
	for _, want := range []string{"cloudformation:CreateResource", "cloudformation:GetResourceRequestStatus", "cloudformation:GetResource", "s3:CreateBucket"} {
		if !have[want] {
			t.Errorf("the plan's permissions lack %s", want)
		}
	}
	for _, not := range []string{"cloudformation:DeleteResource", "s3:DeleteBucket", "s3:ListAllMyBuckets"} {
		if have[not] {
			t.Errorf("a create asks for %s", not)
		}
	}
}

// On Kubernetes the role command writes a Role per namespace, with the objects' names in the
// rules, from a plan that names every object.
func TestRoleForKubernetes(t *testing.T) {
	var out bytes.Buffer
	if err := cmdRole([]string{"../../internal/derive/testdata/kubernetes-plan.json"}, &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"kind: Role", "namespace: shop", "namespace: billing", "name: upds-deployer",
		"resourceNames: [web]", "verbs: [get, patch]", "resourceNames: [old]", "verbs: [delete, get]",
		"resourceNames: [key]",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the roles lack %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "*") || strings.Contains(out.String(), "ClusterRole") {
		t.Errorf("a wildcard or a cluster-wide role for a plan that needs neither:\n%s", out.String())
	}
	// The same as a JSON list that kubectl apply takes.
	out.Reset()
	if err := cmdRole([]string{"../../internal/derive/testdata/kubernetes-plan.json", "--format", "json", "--role-id", "ci_deploy"}, &out); err != nil {
		t.Fatal(err)
	}
	var list struct {
		Kind  string `json:"kind"`
		Items []struct {
			Kind     string `json:"kind"`
			Metadata struct{ Name, Namespace string }
			Rules    []struct {
				Resources     []string `json:"resources"`
				ResourceNames []string `json:"resourceNames"`
			} `json:"rules"`
		} `json:"items"`
	}
	if err := json.Unmarshal(out.Bytes(), &list); err != nil || list.Kind != "List" || len(list.Items) != 2 {
		t.Fatalf("the JSON list: %v\n%s", err, out.String())
	}
	for _, item := range list.Items {
		if item.Kind != "Role" || item.Metadata.Name != "ci-deploy" || item.Metadata.Namespace == "" || len(item.Rules) == 0 {
			t.Errorf("an item of the list: %+v", item)
		}
	}
	if err := cmdRole([]string{"../../internal/derive/testdata/kubernetes-plan.json", "--format", "terraform"}, &bytes.Buffer{}); err == nil {
		t.Error("a format Kubernetes roles are not written in was accepted")
	}
}

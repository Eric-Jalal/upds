package derive

import (
	"os"
	"testing"

	"github.com/Eric-Jalal/upds/internal/plan"
	"github.com/Eric-Jalal/upds/internal/registry"
)

func load(t *testing.T, path string) *Report {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	p, err := plan.Parse(f, "terraform", true)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := registry.Load(registry.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return Derive(p, reg)
}

func TestS3CreatePermissions(t *testing.T) {
	rep := load(t, "../../examples/aws-localstack/plan-create.json")
	perms := map[string]bool{}
	actions := map[string]bool{}
	for _, r := range rep.Records {
		if r.Type != "aws_s3_bucket" {
			continue
		}
		actions[r.Action] = true
		for _, p := range r.Permissions {
			perms[p] = true
		}
	}
	if !perms["s3:CreateBucket"] || !perms["s3:PutBucketTagging"] {
		t.Errorf("missing create or tagging permission: %v", perms)
	}
	if perms["s3:PutBucketPolicy"] {
		t.Error("s3:PutBucketPolicy derived although no policy is configured")
	}
	if !actions["create"] || !actions["read"] || len(actions) != 2 {
		t.Errorf("want create and read-back, got %v", actions)
	}
}

func TestDestroyUsesPriorState(t *testing.T) {
	rep := load(t, "../../examples/aws-localstack/plan-destroy.json")
	sawDelete := false
	for _, r := range rep.Records {
		if r.Action == "delete" {
			sawDelete = true
			if !r.Destructive {
				t.Errorf("%s %s not marked destructive", r.Address, r.Call)
			}
		}
	}
	if !sawDelete {
		t.Fatal("no delete operations derived for the destroy plan")
	}
}

func TestUsagesRankRiskFirst(t *testing.T) {
	rep := load(t, "../../examples/aws-localstack/plan-create.json")
	us := rep.Usages()
	if len(us) == 0 {
		t.Fatal("no usages")
	}
	if us[0].Risk == "" {
		t.Errorf("first usage should be a risky permission (iam:PassRole is in the plan), got %s", us[0].Permission)
	}
}

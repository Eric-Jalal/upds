package aws

import "testing"

func TestParseSymbol(t *testing.T) {
	cases := []struct{ sym, module, class, fn string }{
		{"github.com/hashicorp/terraform-provider-aws/internal/service/s3.resourceBucketCreate", "s3", "", "resourceBucketCreate"},
		{"github.com/hashicorp/terraform-provider-aws/internal/service/appsync.(*apiResource).Create", "appsync", "apiResource", "Create"},
		{"github.com/hashicorp/terraform-provider-aws/internal/service/iam.(*servicePackage).ListTags", "iam", "servicePackage", "ListTags"},
	}
	for _, c := range cases {
		m, cl, fn := parseSymbol(c.sym)
		if m != c.module || cl != c.class || fn != c.fn {
			t.Errorf("%s: got %s %s %s", c.sym, m, cl, fn)
		}
	}
}

func TestResourceID(t *testing.T) {
	for _, c := range [][3]string{
		{"aws_s3_bucket", "s3", "aws/s3/bucket"},
		{"aws_db_instance", "rds", "aws/rds/db-instance"},
		{"aws_security_group", "ec2", "aws/ec2/security-group"},
	} {
		if got := resourceID(c[0], c[1]); got != c[2] {
			t.Errorf("%s: got %s want %s", c[0], got, c[2])
		}
	}
}

func TestTagArm(t *testing.T) {
	ops := []sdkOp{{"iam", "ListRoleTags"}, {"iam", "ListUserTags"}, {"iam", "ListPolicyTags"}}
	got := tagArm(ops, "Role")
	if len(got) != 1 || got[0].Operation != "ListRoleTags" {
		t.Errorf("got %v", got)
	}
	if len(tagArm(ops, "Unknown")) != 3 {
		t.Error("no matching arm should keep every operation")
	}
}

func TestActionsFor(t *testing.T) {
	ref := &serviceRef{byOperation: map[string][]string{}, actions: map[string]bool{"s3:ListBucket": true, "logs:CreateLogGroup": true}}
	ref.byOperation[norm("s3")+"|"+norm("head_bucket")] = []string{"s3:ListBucket"}
	if got, src := ref.actionsFor("s3", "s3", "HeadBucket"); src != "documented" || got[0] != "s3:ListBucket" {
		t.Errorf("HeadBucket: %v %s", got, src)
	}
	if got, src := ref.actionsFor("cloudwatchlogs", "logs", "CreateLogGroup"); src != "convention" || got[0] != "logs:CreateLogGroup" {
		t.Errorf("CreateLogGroup: %v %s", got, src)
	}
	if _, src := ref.actionsFor("s3", "s3", "MadeUp"); src != "none" {
		t.Errorf("MadeUp: %s", src)
	}
}

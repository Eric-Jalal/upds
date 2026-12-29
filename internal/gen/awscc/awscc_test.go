package awscc

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Eric-Jalal/upds/internal/manifest"
)

// A small provider checkout: three schemas of different shapes and the mapping file.
func checkout(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	write := func(rel, body string) {
		t.Helper()
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("internal/provider/all_schemas.hcl", `
defaults {
  terraform_type_name_prefix = "awscc"
}

resource_schema "aws_s3_bucket" {
  cloudformation_type_name = "AWS::S3::Bucket"
}

resource_schema "aws_demo_fixed_thing" {
  cloudformation_type_name               = "AWS::Demo::FixedThing"
  suppress_plural_data_source_generation = true
}

resource_schema "aws_demo_hidden" {
  cloudformation_type_name     = "AWS::Demo::Hidden"
  suppress_resource_generation = true
  suppression_reason_resource  = "not for this provider"
}

resource_schema "aws_demo_ghost" {
  cloudformation_type_name = "AWS::Demo::Ghost"
  non_provisionable        = true
}

resource_schema "aws_demo_untidy" {
  cloudformation_type_name = "AWS::Demo::Untidy"
}

resource_schema "aws_demo_missing" {
  cloudformation_type_name = "AWS::Demo::Missing"
}
`)
	schemas := "internal/service/cloudformation/schemas/"
	write(schemas+"AWS_S3_Bucket.json", `{
  "typeName": "AWS::S3::Bucket",
  "createOnlyProperties": ["/properties/BucketName", "/properties/ObjectLockEnabled"],
  "handlers": {
    "create": {"permissions": ["s3:CreateBucket", "s3:PutBucketTagging", "kms:Decrypt"]},
    "read":   {"permissions": ["s3:GetBucketTagging", "s3:GetEncryptionConfiguration"]},
    "update": {"permissions": ["s3:PutBucketTagging", "iam:PassRole"]},
    "delete": {"permissions": ["s3:DeleteBucket", "s3:ListBucket"]},
    "list":   {"permissions": ["s3:ListAllMyBuckets"]}
  }
}`)
	write(schemas+"AWS_Demo_FixedThing.json", `{
  "typeName": "AWS::Demo::FixedThing",
  "createOnlyProperties": ["/properties/KMSKeyId", "/properties/Rules/*/TargetArn"],
  "handlers": {
    "create": {"permissions": ["demo:CreateThing"]},
    "read":   {"permissions": ["demo:GetThing"]},
    "delete": {"permissions": ["demo:DeleteThing"]}
  }
}`)
	write(schemas+"AWS_Demo_Untidy.json", `{
  "typeName": "AWS::Demo::Untidy",
  "handlers": {
    "create": {"permissions": ["Demo:CreateUntidy", "demo:CreateUntidy", "ec2:Describe*", "not an action", "s3:REST.PUT.OBJECT", "vpc-lattice:AssociateViaAWSService-EventsAndStates"]},
    "read":   {"permissions": []},
    "update": {"permissions": ["demo:UpdateUntidy"]},
    "delete": {"permissions": ["demo:deleteUNTIDY", "Demo:DeleteUntidy"]}
  }
}`)
	write(schemas+"AWS_Demo_Hidden.json", `{"typeName": "AWS::Demo::Hidden", "handlers": {"create": {"permissions": ["demo:X"]}}}`)
	write(schemas+"AWS_Demo_Ghost.json", `{"typeName": "AWS::Demo::Ghost"}`)
	return root
}

func byType(t *testing.T, res *Result, name string) *manifest.Manifest {
	t.Helper()
	for _, m := range res.Manifests {
		if m.Aliases["terraform"][0] == name {
			return m
		}
	}
	t.Fatalf("no manifest for %s", name)
	return nil
}

func permissionsOf(m *manifest.Manifest, action string) []string {
	set := map[string]bool{}
	for _, op := range m.Operations(action) {
		for _, p := range op.Permissions {
			set[p] = true
		}
	}
	return manifest.SortedKeys(set)
}

func TestConvertsHandlersIntoActions(t *testing.T) {
	res, err := Generate(Options{ProviderRoot: checkout(t), ProviderVersion: "v9.9.9", Generated: "2026-12-29"})
	if err != nil {
		t.Fatal(err)
	}
	m := byType(t, res, "awscc_s3_bucket")
	if m.Resource != "aws/s3/bucket" || m.Provider.Name != "hashicorp/awscc" || m.Provider.Versions != "v9.9.9" {
		t.Errorf("identity: %s %+v", m.Resource, m.Provider)
	}
	for action, want := range map[string][]string{
		// Create asks Cloud Control, waits, reads back, and runs the create and the read handler.
		"create": {"cloudformation:CreateResource", "cloudformation:GetResource", "cloudformation:GetResourceRequestStatus", "kms:Decrypt", "s3:CreateBucket", "s3:GetBucketTagging", "s3:GetEncryptionConfiguration", "s3:PutBucketTagging"},
		"read":   {"cloudformation:GetResource", "s3:GetBucketTagging", "s3:GetEncryptionConfiguration"},
		"update": {"cloudformation:GetResource", "cloudformation:GetResourceRequestStatus", "cloudformation:UpdateResource", "iam:PassRole", "s3:GetBucketTagging", "s3:GetEncryptionConfiguration", "s3:PutBucketTagging"},
		"delete": {"cloudformation:DeleteResource", "cloudformation:GetResourceRequestStatus", "s3:DeleteBucket", "s3:ListBucket"},
	} {
		if got := permissionsOf(m, action); !reflect.DeepEqual(got, want) {
			t.Errorf("%s:\n got  %v\n want %v", action, got, want)
		}
	}
	// The list handler serves data sources, not the resource: its permission is in no action.
	for _, p := range m.AllPermissions() {
		if p == "s3:ListAllMyBuckets" {
			t.Error("the list handler's permission is in the resource's manifest")
		}
	}
	if m.Lifecycle.UpdateStrategy != "conditional" || !reflect.DeepEqual(m.Lifecycle.ReplaceTriggers, []string{"bucket_name", "object_lock_enabled"}) {
		t.Errorf("lifecycle: %+v", m.Lifecycle)
	}
	if len(m.Gaps) != 0 {
		t.Errorf("gaps: %v", m.Gaps)
	}
	if !m.Sensitive("iam:PassRole") {
		t.Error("iam:PassRole is not marked sensitive")
	}
	if errs := manifest.Validate(m); len(errs) > 0 {
		t.Errorf("not a valid manifest: %v", errs)
	}
	last := m.Operations("delete")[len(m.Operations("delete"))-1]
	if !last.Destructive || !last.CrossService {
		t.Errorf("the delete handler's operation: %+v", last)
	}
}

func TestATypeWithoutAnUpdateHandlerIsAlwaysReplaced(t *testing.T) {
	res, err := Generate(Options{ProviderRoot: checkout(t), ProviderVersion: "v9.9.9"})
	if err != nil {
		t.Fatal(err)
	}
	m := byType(t, res, "awscc_demo_fixed_thing")
	if _, ok := m.Actions["update"]; ok {
		t.Error("an update action without an update handler")
	}
	if m.Lifecycle.UpdateStrategy != "replace" {
		t.Errorf("update strategy %q", m.Lifecycle.UpdateStrategy)
	}
	if want := []string{"kms_key_id", "rules.target_arn"}; !reflect.DeepEqual(m.Lifecycle.ReplaceTriggers, want) {
		t.Errorf("replace triggers %v, want %v", m.Lifecycle.ReplaceTriggers, want)
	}
	if len(m.Gaps) != 0 {
		t.Errorf("a type that is complete for what it can do has gaps: %v", m.Gaps)
	}
}

func TestUntidySchemasAreNormalisedAndTheirGapsNamed(t *testing.T) {
	// The reference lists every action but demo:UpdateUntidy, and spells one in its own case.
	known := func(a string) (string, bool) {
		switch strings.ToLower(a) {
		case "demo:updateuntidy":
			return "", false
		case "demo:deleteuntidy":
			return "demo:DeleteUntidy", true
		}
		return a, true
	}
	res, err := Generate(Options{ProviderRoot: checkout(t), ProviderVersion: "v9.9.9", KnownAction: known})
	if err != nil {
		t.Fatal(err)
	}
	m := byType(t, res, "awscc_demo_untidy")
	create := permissionsOf(m, "create")
	if want := []string{"cloudformation:CreateResource", "cloudformation:GetResource", "cloudformation:GetResourceRequestStatus", "demo:CreateUntidy", "ec2:Describe*", "vpc-lattice:AssociateViaAWSService-EventsAndStates"}; !reflect.DeepEqual(create, want) {
		t.Errorf("create: %v", create)
	}
	joined := strings.Join(m.Gaps, "\n")
	for _, want := range []string{`"not an action"`, `"s3:REST.PUT.OBJECT"`, "the read handler of AWS::Demo::Untidy declares no permissions"} {
		if !strings.Contains(joined, want) {
			t.Errorf("gaps do not name %s:\n%s", want, joined)
		}
	}
	if errs := manifest.Validate(m); len(errs) > 0 {
		t.Errorf("not a valid manifest: %v", errs)
	}
	c := res.Coverage
	if c.Schemas != 6 || c.Types != 3 || c.TypesComplete != 2 || c.TypesWithGaps != 1 {
		t.Errorf("coverage: %+v", c)
	}
	if c.NotGenerated["the provider generates no resource for it"] != 1 || c.NotGenerated["the type is not provisionable"] != 1 || c.NotGenerated["the provider carries no schema file for it"] != 1 {
		t.Errorf("not generated: %v", c.NotGenerated)
	}
	if c.Wildcards != 1 || c.TypesWithWildcards != 1 || c.Unlisted != 1 || !c.Checked || c.WithoutUpdate != 1 {
		t.Errorf("coverage counts: %+v", c)
	}
	// Two spellings of one action are one permission, written the way AWS's reference writes it.
	if got := permissionsOf(m, "delete"); !reflect.DeepEqual(got, []string{"cloudformation:DeleteResource", "cloudformation:GetResourceRequestStatus", "demo:DeleteUntidy"}) {
		t.Errorf("delete: %v", got)
	}
	// A wildcard stands for actions nobody wrote down: it is marked for a second look.
	if !m.Sensitive("ec2:Describe*") {
		t.Error("the wildcard permission is not marked sensitive")
	}
	// A reason counts once per type, however many handlers it came from.
	for reason, n := range c.Gaps {
		if n != 1 {
			t.Errorf("gap %q counted %d times for one type", reason, n)
		}
	}
}

// Terraform keeps the names id and provider for itself. The provider's generator renames a
// top-level property Id to <type>_id and Provider to provider_name, and only at the top level.
func TestReplaceTriggersUseTheProvidersNamesForIdAndProvider(t *testing.T) {
	got := replaceTriggers([]string{"/properties/Id", "/properties/Provider", "/properties/Settings/Id", "/properties/Rules/*/Provider", "/properties/BucketName"}, "regex_pattern_set")
	want := []string{"bucket_name", "provider_name", "regex_pattern_set_id", "rules.provider", "settings.id"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestAttributeName(t *testing.T) {
	for in, want := range map[string]string{
		"BucketName":                        "bucket_name",
		"GlobalReplicationGroupDescription": "global_replication_group_description",
		"KMSKeyId":                          "kms_key_id",
		"HostResourceGroupArn":              "host_resource_group_arn",
		"VPC":                               "vpc",
		"VPCId":                             "vpc_id",
		"S3Bucket":                          "s3_bucket",
		"Ipv6Address":                       "ipv_6_address",
		"CloudWatchLogsConfiguration":       "cloudwatch_logs_configuration",
		"EnableDnsSupport":                  "enable_dns_support",
		"IAMRoleARN":                        "iam_role_arn",
		"Tags":                              "tags",
		"":                                  "",
		// The examples in the provider's own test of its naming rule.
		"  ":                        "",
		"Arn":                       "arn",
		"AWS99Thing":                "aws99_thing",
		"CloudWatchLogsLogGroupArn": "cloudwatch_logs_log_group_arn",
		"CNAMEs":                    "cnames",
		"OTelEnrichment":            "otel_enrichment",
	} {
		if got := AttributeName(in); got != want {
			t.Errorf("AttributeName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRefusesACheckoutThatIsNotOne(t *testing.T) {
	if _, err := Generate(Options{ProviderRoot: t.TempDir(), ProviderVersion: "v1"}); err == nil {
		t.Error("an empty directory was taken for a provider checkout")
	}
	if _, err := Generate(Options{ProviderRoot: checkout(t)}); err == nil {
		t.Error("a conversion without a version was accepted")
	}
}

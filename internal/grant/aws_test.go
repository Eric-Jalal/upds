package grant

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	ststypes "github.com/aws/aws-sdk-go-v2/service/sts/types"
)

type fakeIAM struct {
	policies map[string]string
}

func (f *fakeIAM) PutRolePolicy(_ context.Context, in *iam.PutRolePolicyInput, _ ...func(*iam.Options)) (*iam.PutRolePolicyOutput, error) {
	f.policies[*in.RoleName+"/"+*in.PolicyName] = *in.PolicyDocument
	return &iam.PutRolePolicyOutput{}, nil
}

func (f *fakeIAM) DeleteRolePolicy(_ context.Context, in *iam.DeleteRolePolicyInput, _ ...func(*iam.Options)) (*iam.DeleteRolePolicyOutput, error) {
	key := *in.RoleName + "/" + *in.PolicyName
	if _, ok := f.policies[key]; !ok {
		return nil, &iamtypes.NoSuchEntityException{Message: aws.String("gone")}
	}
	delete(f.policies, key)
	return &iam.DeleteRolePolicyOutput{}, nil
}

type fakeSTS struct {
	lastPolicy string
	assumed    string
	scoped     bool
}

func creds() *ststypes.Credentials {
	exp := time.Date(2026, 12, 16, 11, 0, 0, 0, time.UTC)
	return &ststypes.Credentials{AccessKeyId: aws.String("ASIAEXAMPLE"), SecretAccessKey: aws.String("secret"), SessionToken: aws.String("token"), Expiration: &exp}
}

func (f *fakeSTS) AssumeRole(_ context.Context, in *sts.AssumeRoleInput, _ ...func(*sts.Options)) (*sts.AssumeRoleOutput, error) {
	f.lastPolicy, f.assumed = *in.Policy, *in.RoleArn
	return &sts.AssumeRoleOutput{Credentials: creds()}, nil
}

func (f *fakeSTS) GetScopedCredentials(_ context.Context, in *sts.GetScopedCredentialsInput, _ ...func(*sts.Options)) (*sts.GetScopedCredentialsOutput, error) {
	f.lastPolicy, f.scoped = *in.Policy, true
	return &sts.GetScopedCredentialsOutput{Credentials: creds()}, nil
}

func newAWS() (*AWS, *fakeIAM, *fakeSTS) {
	fi, fs := &fakeIAM{policies: map[string]string{}}, &fakeSTS{}
	return &AWS{IAM: fi, STS: fs, Now: func() time.Time { return time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC) }}, fi, fs
}

func TestAWSGrantIsTimeBoxed(t *testing.T) {
	a, fi, _ := newAWS()
	rec, err := a.Grant(context.Background(), AWSRequest{Role: "terraform-apply", PolicyName: "upds-grant",
		Actions: []string{"s3:CreateBucket", "s3:PutBucketTagging", "iam:PassRole"}, TTL: time.Hour, Reason: "PR 7"})
	if err != nil {
		t.Fatal(err)
	}
	doc := fi.policies["terraform-apply/upds-grant"]
	var p struct {
		Statement []struct {
			Action    []string
			Condition map[string]map[string]string
		}
	}
	if err := json.Unmarshal([]byte(doc), &p); err != nil {
		t.Fatal(err)
	}
	if len(p.Statement) != 2 {
		t.Fatalf("want one statement per service, got %d", len(p.Statement))
	}
	for _, st := range p.Statement {
		if st.Condition["DateLessThan"]["aws:CurrentTime"] != "2026-12-16T11:00:00Z" {
			t.Errorf("statement %v has no expiry condition", st.Action)
		}
	}
	if err := a.Revoke(context.Background(), rec); err != nil {
		t.Fatal(err)
	}
	if len(fi.policies) != 0 {
		t.Error("policy still attached after revoke")
	}
	if err := a.Revoke(context.Background(), rec); err != nil {
		t.Errorf("revoking twice should be harmless: %v", err)
	}
}

func TestAWSGrantRefusesBadInput(t *testing.T) {
	a, _, _ := newAWS()
	cases := []AWSRequest{
		{Role: "bad role", PolicyName: "p", Actions: []string{"s3:GetObject"}, TTL: time.Hour},
		{Role: "r", PolicyName: "p", Actions: []string{"s3 GetObject"}, TTL: time.Hour},
		{Role: "r", PolicyName: "p", Actions: []string{"s3:GetObject"}, TTL: 24 * time.Hour},
		{Role: "r", PolicyName: "p", TTL: time.Hour},
	}
	for i, c := range cases {
		if _, err := a.Grant(context.Background(), c); err == nil {
			t.Errorf("case %d: expected a refusal", i)
		}
	}
}

func TestScopedCredentials(t *testing.T) {
	a, _, fs := newAWS()
	c, err := a.Scoped(context.Background(), []string{"s3:GetBucketPolicy", "s3:GetBucketAcl", "s3:CreateBucket"}, 15*time.Minute, "")
	if err != nil {
		t.Fatal(err)
	}
	if !fs.scoped || c.AccessKeyID != "ASIAEXAMPLE" {
		t.Fatalf("current session not scoped: %+v", fs)
	}
	if !strings.Contains(fs.lastPolicy, `"s3:Get*"`) || !strings.Contains(fs.lastPolicy, `"s3:CreateBucket"`) {
		t.Errorf("session policy should compress reads and keep writes exact: %s", fs.lastPolicy)
	}
	if _, err := a.Scoped(context.Background(), []string{"s3:CreateBucket"}, 15*time.Minute, "arn:aws:iam::123456789012:role/terraform-apply"); err != nil {
		t.Fatal(err)
	}
	if fs.assumed != "arn:aws:iam::123456789012:role/terraform-apply" {
		t.Errorf("role not assumed: %q", fs.assumed)
	}
	if _, err := a.Scoped(context.Background(), []string{"s3:CreateBucket"}, 15*time.Minute, "not-an-arn"); err == nil {
		t.Error("expected a refusal for a malformed role ARN")
	}
}

func TestScopedEnvRemovesOtherCredentials(t *testing.T) {
	base := []string{"PATH=/usr/bin", "AWS_PROFILE=admin", "AWS_ACCESS_KEY_ID=AKIAOLD", "AWS_REGION=eu-north-1",
		"ACTIONS_ID_TOKEN_REQUEST_TOKEN=x", "ACTIONS_ID_TOKEN_REQUEST_URL=https://example", "AWS_WEB_IDENTITY_TOKEN_FILE=/tmp/t"}
	env := ScopedEnv(base, aws.Credentials{AccessKeyID: "ASIANEW", SecretAccessKey: "s", SessionToken: "t"})
	joined := strings.Join(env, "\n")
	for _, gone := range []string{"AWS_PROFILE=", "AKIAOLD", "ACTIONS_ID_TOKEN_REQUEST", "AWS_WEB_IDENTITY_TOKEN_FILE"} {
		if strings.Contains(joined, gone) {
			t.Errorf("%s survived", gone)
		}
	}
	for _, kept := range []string{"PATH=/usr/bin", "AWS_REGION=eu-north-1", "AWS_ACCESS_KEY_ID=ASIANEW", "AWS_EC2_METADATA_DISABLED=true"} {
		if !strings.Contains(joined, kept) {
			t.Errorf("%s missing", kept)
		}
	}
}

package grant

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	ststypes "github.com/aws/aws-sdk-go-v2/service/sts/types"

	"github.com/Eric-Jalal/upds/internal/policy"
)

type fakeIAM struct {
	policies map[string]string
}

func (f *fakeIAM) GetRolePolicy(_ context.Context, in *iam.GetRolePolicyInput, _ ...func(*iam.Options)) (*iam.GetRolePolicyOutput, error) {
	doc, ok := f.policies[*in.RoleName+"/"+*in.PolicyName]
	if !ok {
		return nil, &iamtypes.NoSuchEntityException{Message: aws.String("none")}
	}
	return &iam.GetRolePolicyOutput{PolicyDocument: aws.String(url.QueryEscape(doc))}, nil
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

// AWS lists one IAM action whose name holds a hyphen. A grant that needs it is not refused.
func TestAWSGrantTakesAHyphenatedAction(t *testing.T) {
	a, iamAPI, _ := newAWS()
	action := "vpc-lattice:AssociateViaAWSService-EventsAndStates"
	if _, err := a.Grant(context.Background(), AWSRequest{Role: "r", PolicyName: "p", Actions: []string{action}, TTL: time.Hour}); err != nil {
		t.Fatal(err)
	}
	if doc := iamAPI.policies["r/p"]; !strings.Contains(doc, action) {
		t.Errorf("the policy does not hold %s:\n%s", action, doc)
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
	c, widened, err := a.Scoped(context.Background(), []string{"s3:GetBucketPolicy", "s3:GetBucketAcl", "s3:CreateBucket"}, 15*time.Minute, "")
	if err != nil {
		t.Fatal(err)
	}
	if !fs.scoped || c.AccessKeyID != "ASIAEXAMPLE" {
		t.Fatalf("current session not scoped: %+v", fs)
	}
	if strings.Contains(fs.lastPolicy, "Get*") || len(widened) > 0 || !strings.Contains(fs.lastPolicy, `"s3:GetBucketAcl"`) {
		t.Errorf("a policy that fits must list the actions exactly: %s (widened %v)", fs.lastPolicy, widened)
	}
	if _, _, err := a.Scoped(context.Background(), []string{"s3:CreateBucket"}, 15*time.Minute, "arn:aws:iam::123456789012:role/terraform-apply"); err != nil {
		t.Fatal(err)
	}
	if fs.assumed != "arn:aws:iam::123456789012:role/terraform-apply" {
		t.Errorf("role not assumed: %q", fs.assumed)
	}
	if _, _, err := a.Scoped(context.Background(), []string{"s3:CreateBucket"}, 15*time.Minute, "not-an-arn"); err == nil {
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

func TestAWSGrantRefusedWhileLiveAndRevokeLeavesNewerGrant(t *testing.T) {
	a, fi, _ := newAWS()
	req := AWSRequest{Role: "terraform-apply", PolicyName: "upds-grant", Actions: []string{"sqs:CreateQueue"}, TTL: time.Hour}
	first, err := a.Grant(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Grant(context.Background(), req); err == nil || !strings.Contains(err.Error(), "live grant") {
		t.Fatalf("second grant must be refused while the first is live, got %v", err)
	}
	// The first grant expires, a second run grants again, then a late revoke of the first runs.
	a.Now = func() time.Time { return time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC) }
	second, err := a.Grant(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Revoke(context.Background(), first); err == nil {
		t.Fatal("revoking the old record must not delete the newer live grant")
	}
	if _, ok := fi.policies["terraform-apply/upds-grant"]; !ok {
		t.Fatal("the newer grant was deleted")
	}
	if err := a.Revoke(context.Background(), second); err != nil {
		t.Fatal(err)
	}
}

func TestSessionPolicyNeverWidensDataReads(t *testing.T) {
	var actions []string
	for _, a := range []string{"GetObject", "GetBucketAcl", "GetBucketPolicy", "GetBucketTagging", "GetBucketVersioning"} {
		actions = append(actions, "s3:"+a)
	}
	for _, a := range []string{"GetSecretValue", "DescribeSecret", "GetResourcePolicy"} {
		actions = append(actions, "secretsmanager:"+a)
	}
	for i := 0; i < 60; i++ { // enough ordinary reads to force compression
		actions = append(actions, fmt.Sprintf("elasticloadbalancing:DescribeThing%02d", i))
	}
	doc, widened, err := policyDocument(actions, policy.AWSOptions{CompressReads: true}, policy.AWSSessionPolicyLimit)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(doc, `"s3:Get*"`) || strings.Contains(doc, `"secretsmanager:Get*"`) {
		t.Errorf("data reads widened: %s", doc)
	}
	if !strings.Contains(doc, `"elasticloadbalancing:Describe*"`) || len(widened) != 60 {
		t.Errorf("ordinary reads should be compressed (widened %d)", len(widened))
	}
}

// A grant whose id is given by the caller can be written twice: the second try finds the grant
// the first one wrote. A grantor that was stopped midway relies on this.
func TestAWSGrantWithAGivenIDIsSafeToRepeat(t *testing.T) {
	a, fi, _ := newAWS()
	req := AWSRequest{ID: "o-0123456789abcdef01234567", Role: "terraform-apply", PolicyName: "upds-prod", Actions: []string{"sqs:CreateQueue"}, TTL: time.Hour}
	first, err := a.Grant(context.Background(), req)
	if err != nil || first.ID != req.ID {
		t.Fatalf("grant: %v %+v", err, first)
	}
	written := fi.policies["terraform-apply/upds-prod"]
	// Later, with less of the hour left, the same id again.
	a.Now = func() time.Time { return time.Date(2026, 12, 16, 10, 20, 0, 0, time.UTC) }
	again, err := a.Grant(context.Background(), req)
	if err != nil {
		t.Fatalf("the same grant again: %v", err)
	}
	if fi.policies["terraform-apply/upds-prod"] != written || !again.Expires.Equal(first.Expires) {
		t.Errorf("the second try wrote the grant again, or changed its end: %s, first %s", again.Expires, first.Expires)
	}
	// Another id finds the policy taken, as before.
	other := req
	other.ID = "o-fedcba9876543210fedcba98"
	if _, err := a.Grant(context.Background(), other); err == nil || !strings.Contains(err.Error(), "live grant") {
		t.Errorf("another grant on the same policy: %v", err)
	}
	// And the record removes it.
	if err := a.Revoke(context.Background(), again); err != nil || len(fi.policies) != 0 {
		t.Errorf("revoke by the second try's record: %v, %v", err, fi.policies)
	}
	for _, bad := range []string{"no-dash-hex", "x", "o-XYZ", "o-12", "has space-0123456789abcdef"} {
		r := req
		r.ID = bad
		if _, err := a.Grant(context.Background(), r); err == nil {
			t.Errorf("the id %q was accepted", bad)
		}
	}
}

// A grant whose end was fixed by someone else ends then, to the second, and never later.
func TestAWSGrantWithAFixedEnd(t *testing.T) {
	a, fi, _ := newAWS() // 10:00:00
	end := time.Date(2026, 12, 16, 10, 30, 0, 700e6, time.UTC)
	rec, err := a.Grant(context.Background(), AWSRequest{Role: "terraform-apply", PolicyName: "upds-prod", Actions: []string{"sqs:CreateQueue"}, Expires: end})
	if err != nil {
		t.Fatal(err)
	}
	if !rec.Expires.Equal(end.Truncate(time.Second)) || !strings.Contains(fi.policies["terraform-apply/upds-prod"], "2026-12-16T10:30:00Z") {
		t.Errorf("the grant ends at %s, the fixed end is %s", rec.Expires, end)
	}
	_ = a.Revoke(context.Background(), rec)
	// The longest grant, fixed by a clock that is two minutes ahead of this one, is still a grant.
	if _, err := a.Grant(context.Background(), AWSRequest{Role: "terraform-apply", PolicyName: "upds-prod", Actions: []string{"sqs:CreateQueue"},
		Expires: time.Date(2026, 12, 16, 22, 1, 30, 0, time.UTC)}); err != nil {
		t.Errorf("12 hours from a clock 90 seconds ahead: %v", err)
	}
	for name, bad := range map[string]time.Time{
		"an end that has passed":   time.Date(2026, 12, 16, 9, 59, 0, 0, time.UTC),
		"an end that is now":       time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC),
		"an end a day from now":    time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC),
		"an end 13 hours from now": time.Date(2026, 12, 16, 23, 0, 0, 0, time.UTC),
	} {
		a2, _, _ := newAWS()
		if _, err := a2.Grant(context.Background(), AWSRequest{Role: "terraform-apply", PolicyName: "upds-prod", Actions: []string{"sqs:CreateQueue"}, Expires: bad}); err == nil {
			t.Errorf("%s: granted", name)
		}
	}
}

// The size the approval service works out when a request arrives is the size of the policy a
// grant is written as, with the longer of the two marks a grant's statements can carry.
func TestAWSPolicySizeIsTheSizeOfTheGrantsPolicy(t *testing.T) {
	actions := []string{"s3:CreateBucket", "s3:GetBucketPolicy", "dynamodb:CreateTable", "iam:PassRole"}
	size, err := AWSPolicySize(actions)
	if err != nil {
		t.Fatal(err)
	}
	end := time.Date(2027, 1, 12, 10, 35, 0, 0, time.UTC)
	for mark, want := range map[string]bool{grantMark("o-" + strings.Repeat("a", 24)): true, grantMark(newID()): false} {
		doc, _, err := policyDocument(sorted(actions), policy.AWSOptions{Expires: end, SidSuffix: mark}, policy.AWSInlineRoleLimit)
		if err != nil {
			t.Fatal(err)
		}
		var compact bytes.Buffer
		if err := json.Compact(&compact, []byte(doc)); err != nil {
			t.Fatal(err)
		}
		if got := compact.Len(); (got == size) != want || got > size {
			t.Errorf("a grant with the mark %s is %d characters, the size worked out is %d", mark, got, size)
		}
	}
	if _, err := AWSPolicySize([]string{"not an action"}); err == nil {
		t.Error("something that is no action has a size")
	}
	if _, err := AWSPolicySize(nil); err == nil {
		t.Error("no actions have a size")
	}
}

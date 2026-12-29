package doctor

import (
	"bytes"
	"context"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
)

// fakeIAM answers the doctor's reads from a made-up account, the way IAM does: documents come
// back percent-encoded, and lists come in pages.
type fakeIAM struct {
	roles    map[string]*fakeRole
	policies map[string]string // managed policy ARN to document
	pageSize int
	calls    []string
}

type fakeRole struct {
	arn, trust, boundary string
	attached             []string
	inline               map[string]string
	inlineOrder          []string
}

func (f *fakeIAM) role(name *string) (*fakeRole, error) {
	r, ok := f.roles[aws.ToString(name)]
	if !ok {
		return nil, &iamtypes.NoSuchEntityException{Message: aws.String("no role " + aws.ToString(name))}
	}
	return r, nil
}

func (f *fakeIAM) GetRole(_ context.Context, in *iam.GetRoleInput, _ ...func(*iam.Options)) (*iam.GetRoleOutput, error) {
	f.calls = append(f.calls, "GetRole")
	r, err := f.role(in.RoleName)
	if err != nil {
		return nil, err
	}
	role := &iamtypes.Role{Arn: aws.String(r.arn), RoleName: in.RoleName, AssumeRolePolicyDocument: aws.String(url.PathEscape(r.trust))}
	if r.boundary != "" {
		role.PermissionsBoundary = &iamtypes.AttachedPermissionsBoundary{PermissionsBoundaryArn: aws.String(r.boundary)}
	}
	return &iam.GetRoleOutput{Role: role}, nil
}

// page returns the slice from the marker on, and the next marker when more follow.
func (f *fakeIAM) page(items []string, marker *string) ([]string, *string) {
	start := 0
	if marker != nil {
		fmt.Sscanf(*marker, "%d", &start)
	}
	size := f.pageSize
	if size == 0 {
		size = 100
	}
	end := min(start+size, len(items))
	if end < len(items) {
		return items[start:end], aws.String(fmt.Sprint(end))
	}
	return items[start:end], nil
}

func (f *fakeIAM) ListAttachedRolePolicies(_ context.Context, in *iam.ListAttachedRolePoliciesInput, _ ...func(*iam.Options)) (*iam.ListAttachedRolePoliciesOutput, error) {
	f.calls = append(f.calls, "ListAttachedRolePolicies")
	r, err := f.role(in.RoleName)
	if err != nil {
		return nil, err
	}
	items, next := f.page(r.attached, in.Marker)
	out := &iam.ListAttachedRolePoliciesOutput{IsTruncated: next != nil, Marker: next}
	for _, arn := range items {
		out.AttachedPolicies = append(out.AttachedPolicies, iamtypes.AttachedPolicy{PolicyArn: aws.String(arn)})
	}
	return out, nil
}

func (f *fakeIAM) ListRolePolicies(_ context.Context, in *iam.ListRolePoliciesInput, _ ...func(*iam.Options)) (*iam.ListRolePoliciesOutput, error) {
	f.calls = append(f.calls, "ListRolePolicies")
	r, err := f.role(in.RoleName)
	if err != nil {
		return nil, err
	}
	names := r.inlineOrder
	if names == nil {
		for name := range r.inline {
			names = append(names, name)
		}
	}
	items, next := f.page(names, in.Marker)
	return &iam.ListRolePoliciesOutput{PolicyNames: items, IsTruncated: next != nil, Marker: next}, nil
}

func (f *fakeIAM) GetRolePolicy(_ context.Context, in *iam.GetRolePolicyInput, _ ...func(*iam.Options)) (*iam.GetRolePolicyOutput, error) {
	f.calls = append(f.calls, "GetRolePolicy")
	r, err := f.role(in.RoleName)
	if err != nil {
		return nil, err
	}
	doc, ok := r.inline[aws.ToString(in.PolicyName)]
	if !ok {
		return nil, &iamtypes.NoSuchEntityException{Message: aws.String("no such policy")}
	}
	return &iam.GetRolePolicyOutput{PolicyDocument: aws.String(url.PathEscape(doc))}, nil
}

func (f *fakeIAM) GetPolicy(_ context.Context, in *iam.GetPolicyInput, _ ...func(*iam.Options)) (*iam.GetPolicyOutput, error) {
	f.calls = append(f.calls, "GetPolicy")
	if _, ok := f.policies[aws.ToString(in.PolicyArn)]; !ok {
		return nil, &iamtypes.NoSuchEntityException{Message: aws.String("no such policy")}
	}
	return &iam.GetPolicyOutput{Policy: &iamtypes.Policy{Arn: in.PolicyArn, DefaultVersionId: aws.String("v3")}}, nil
}

func (f *fakeIAM) GetPolicyVersion(_ context.Context, in *iam.GetPolicyVersionInput, _ ...func(*iam.Options)) (*iam.GetPolicyVersionOutput, error) {
	f.calls = append(f.calls, "GetPolicyVersion")
	if aws.ToString(in.VersionId) != "v3" {
		return nil, &iamtypes.NoSuchEntityException{Message: aws.String("not the default version")}
	}
	return &iam.GetPolicyVersionOutput{PolicyVersion: &iamtypes.PolicyVersion{Document: aws.String(url.PathEscape(f.policies[aws.ToString(in.PolicyArn)]))}}, nil
}

const (
	account    = "arn:aws:iam::111122223333"
	deployARN  = account + ":role/upds/terraform-apply"
	grantorARN = account + ":role/service/upds-broker"
	ceilingARN = account + ":policy/upds/terraform-apply-ceiling"
	adminARN   = "arn:aws:iam::aws:policy/AdministratorAccess"
)

// What deploy/aws-target writes: the trust, the boundary and the grantor's policy.
const (
	goodTrust = `{"Version":"2012-10-17","Statement":[{"Sid":"OneDeployWorkflow","Effect":"Allow",
		"Principal":{"Federated":"` + account + `:oidc-provider/token.actions.githubusercontent.com"},
		"Action":"sts:AssumeRoleWithWebIdentity",
		"Condition":{"StringEquals":{
			"token.actions.githubusercontent.com:aud":"sts.amazonaws.com",
			"token.actions.githubusercontent.com:sub":"repo:acme/infra:environment:production",
			"token.actions.githubusercontent.com:job_workflow_ref":"acme/infra/.github/workflows/deploy.yml@refs/heads/main"}}}]}`
	goodCeiling = `{"Version":"2012-10-17","Statement":[
		{"Sid":"TheMostThisRoleMayEverHold","Effect":"Allow","Action":["s3:*","ec2:*","lambda:*"],"Resource":"*"},
		{"Sid":"IamOnlyOnWhatTheStackOwns","Effect":"Allow","Action":["iam:CreateRole","iam:DeleteRole","iam:PutRolePolicy","iam:PassRole"],"Resource":["` + account + `:role/shop/*"]},
		{"Sid":"TheGuardRailsStay","Effect":"Deny","Action":["iam:*","sts:AssumeRole","sts:TagSession","sts:SetSourceIdentity"],"Resource":["` + account + `:role/upds/*","` + grantorARN + `"]},
		{"Sid":"TheCeilingsStay","Effect":"Deny","Action":["iam:CreatePolicyVersion","iam:DeletePolicy","iam:DeletePolicyVersion","iam:SetDefaultPolicyVersion","iam:TagPolicy","iam:UntagPolicy"],"Resource":"` + account + `:policy/upds/*"},
		{"Sid":"WhatItCreatesIsUnderTheCeilingToo","Effect":"Deny","Action":["iam:CreateRole","iam:CreateUser","iam:PutRolePermissionsBoundary","iam:PutUserPermissionsBoundary"],"Resource":"*","Condition":{"StringNotEquals":{"iam:PermissionsBoundary":"` + ceilingARN + `"}}},
		{"Sid":"WhatIsNotUnderTheCeilingIsLeftAlone","Effect":"Deny","Action":["iam:AttachRolePolicy","iam:DetachRolePolicy","iam:PutRolePolicy","iam:DeleteRolePolicy","iam:UpdateAssumeRolePolicy","iam:UpdateRole","iam:UpdateRoleDescription","iam:DeleteRole","iam:AttachUserPolicy","iam:DetachUserPolicy","iam:PutUserPolicy","iam:DeleteUserPolicy"],"Resource":"*","Condition":{"StringNotEquals":{"iam:PermissionsBoundary":"` + ceilingARN + `"}}},
		{"Sid":"NoBoundaryIsTakenOff","Effect":"Deny","Action":["iam:DeleteRolePermissionsBoundary","iam:DeleteUserPermissionsBoundary"],"Resource":"*"}]}`
	goodGrantor = `{"Version":"2012-10-17","Statement":[{"Sid":"WriteAGrantOntoTheDeployRole","Effect":"Allow",
		"Action":["iam:GetRolePolicy","iam:PutRolePolicy","iam:DeleteRolePolicy"],"Resource":"` + deployARN + `"}]}`
	brokerTrust = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}`
	everything  = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`
)

var doctorNow = time.Date(2027, 1, 12, 10, 5, 0, 0, time.UTC)

func grantDoc(end string) string {
	return `{"Version":"2012-10-17","Statement":[
		{"Sid":"S3G7f3c2a9e","Effect":"Allow","Action":["s3:CreateBucket"],"Resource":"*","Condition":{"DateLessThan":{"aws:CurrentTime":"` + end + `"}}},
		{"Sid":"Ec2G7f3c2a9e","Effect":"Allow","Action":["ec2:RunInstances"],"Resource":"*","Condition":{"DateLessThan":{"aws:CurrentTime":"` + end + `"}}}]}`
}

// goodAccount is an account set up the way deploy/aws-target does it.
func goodAccount() *fakeIAM {
	return &fakeIAM{
		roles: map[string]*fakeRole{
			"terraform-apply": {arn: deployARN, trust: goodTrust, boundary: ceilingARN, inline: map[string]string{}},
			"upds-broker":     {arn: grantorARN, trust: brokerTrust, inline: map[string]string{"upds-grantor-terraform-apply": goodGrantor}},
		},
		policies: map[string]string{ceilingARN: goodCeiling, adminARN: everything},
	}
}

func checks(r *Report, part, status string) []Check {
	var out []Check
	for _, c := range r.Checks {
		if c.Part == part && c.Status == status {
			out = append(out, c)
		}
	}
	return out
}

func text(r *Report) string {
	var b bytes.Buffer
	r.Write(&b)
	return b.String()
}

func diagnose(t *testing.T, api *fakeIAM) *Report {
	t.Helper()
	r, err := AWS(context.Background(), api, AWSSetup{Role: "terraform-apply", Grantor: "upds-broker", Now: doctorNow})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestAWSSetupOfTheModuleIsHealthy(t *testing.T) {
	api := goodAccount()
	r := diagnose(t, api)
	if !r.Healthy() {
		t.Fatalf("the module's own setup is reported as broken:\n%s", text(r))
	}
	for _, part := range []string{PartEmpty, PartBecome, PartCeiling, PartGrantor, PartEnds} {
		if len(checks(r, part, OK)) == 0 {
			t.Errorf("%q has no check that passed:\n%s", part, text(r))
		}
	}
	// Two things stay weak in a sound setup, and the report says so: the stack may pass roles
	// under its own path, and AWS cannot bind a grant to one run.
	if len(checks(r, PartCeiling, Warn)) != 1 || !strings.Contains(checks(r, PartCeiling, Warn)[0].What, "role/shop/*") {
		t.Errorf("the roles the stack may pass are not named:\n%s", text(r))
	}
	if len(checks(r, PartOneRun, Warn)) != 1 {
		t.Errorf("the one-run limit of AWS is not reported:\n%s", text(r))
	}
	if n := r.Count(Unknown); n != 0 {
		t.Errorf("%d checks could not be judged in a setup the doctor knows:\n%s", n, text(r))
	}
	if len(r.NotSeen) == 0 {
		t.Error("the report does not say what it could not see")
	}
	for _, call := range api.calls {
		if !strings.HasPrefix(call, "Get") && !strings.HasPrefix(call, "List") {
			t.Errorf("the doctor made a call that is not a read: %s", call)
		}
	}
}

func TestAWSGrantOnTheRole(t *testing.T) {
	api := goodAccount()
	api.roles["terraform-apply"].inline["upds-terraform-apply"] = grantDoc("2027-01-12T10:35:00Z")
	api.roles["terraform-apply"].inline["upds-terraform-apply-1"] = grantDoc("2027-01-10T08:00:00Z")
	r := diagnose(t, api)
	if !r.Healthy() {
		t.Fatalf("a live grant and an ended one were reported as a fault:\n%s", text(r))
	}
	got := checks(r, PartEnds, OK)
	if len(got) != 2 || !strings.Contains(got[0].What, "live until 2027-01-12T10:35:00Z") || !strings.Contains(got[1].What, "ended at 2027-01-10T08:00:00Z") {
		t.Errorf("grants reported as:\n%s", text(r))
	}
	if len(checks(r, PartEmpty, OK)) != 1 {
		t.Errorf("a grant was counted as a standing policy:\n%s", text(r))
	}

	// A grant is known by its shape. upds grant writes one under another name.
	api = goodAccount()
	api.roles["terraform-apply"].inline["upds-grant"] = grantDoc("2027-01-12T10:35:00Z")
	// A policy that only denies gives the role nothing, so it is no standing right.
	api.roles["terraform-apply"].inline["guard"] = `{"Statement":[{"Effect":"Deny","Action":"s3:DeleteBucket","Resource":"*"}]}`
	r = diagnose(t, api)
	if !r.Healthy() || len(checks(r, PartEmpty, OK)) != 1 || !strings.Contains(text(r), "live until 2027-01-12T10:35:00Z (inline policy upds-grant)") {
		t.Errorf("a grant under another name, and a policy that only denies, reported as:\n%s", text(r))
	}

	// A policy that ends decades from now is a standing right with a date on it.
	api = goodAccount()
	api.roles["terraform-apply"].inline["upds-terraform-apply"] = grantDoc("2099-01-01T00:00:00Z")
	r = diagnose(t, api)
	if far := checks(r, PartEnds, Fail); len(far) != 1 || !strings.Contains(far[0].What, "No grant upds writes lasts longer than 12h0m0s") {
		t.Errorf("a grant that ends in 2099 was not reported:\n%s", text(r))
	}
	// The longest grant upds writes is still a grant.
	api.roles["terraform-apply"].inline["upds-terraform-apply"] = grantDoc("2027-01-12T22:05:00Z")
	if r = diagnose(t, api); !r.Healthy() {
		t.Errorf("a grant of the longest length was reported as a fault:\n%s", text(r))
	}

	// A policy under the grant's name whose statement has no end is a standing right.
	api = goodAccount()
	api.roles["terraform-apply"].inline["upds-terraform-apply"] = `{"Statement":[{"Sid":"Forever","Effect":"Allow","Action":"s3:*","Resource":"*"}]}`
	r = diagnose(t, api)
	bad := checks(r, PartEnds, Fail)
	if len(bad) != 1 || !strings.Contains(bad[0].What, "Forever") {
		t.Errorf("a grant with no end was not reported:\n%s", text(r))
	}
}

func TestAWSStandingRights(t *testing.T) {
	api := goodAccount()
	role := api.roles["terraform-apply"]
	role.attached = []string{adminARN}
	role.inline["legacy"] = `{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}`
	role.boundary = ""
	r := diagnose(t, api)
	if r.Healthy() {
		t.Fatal("a role with AdministratorAccess and no boundary was reported as healthy")
	}
	empty := checks(r, PartEmpty, Fail)
	if len(empty) != 1 || !strings.Contains(empty[0].What, "AdministratorAccess") || !strings.Contains(empty[0].What, "legacy") {
		t.Errorf("standing policies reported as:\n%s", text(r))
	}
	if c := checks(r, PartCeiling, Fail); len(c) != 1 || !strings.Contains(c[0].What, "no permissions boundary") {
		t.Errorf("the missing boundary was not reported:\n%s", text(r))
	}
}

func TestAWSTrust(t *testing.T) {
	provider := account + ":oidc-provider/token.actions.githubusercontent.com"
	trust := func(principal, condition string) string {
		return `{"Statement":[{"Effect":"Allow","Principal":` + principal + `,"Action":"sts:AssumeRoleWithWebIdentity"` + condition + `}]}`
	}
	for name, c := range map[string]struct {
		trust      string
		part, want string
		status     string
	}{
		"no repository named": {
			trust(`{"Federated":"`+provider+`"}`, `,"Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"}}`),
			PartBecome, "names no repository", Fail},
		"every branch and pull request": {
			trust(`{"Federated":"`+provider+`"}`, `,"Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":"repo:acme/infra:*"}}`),
			PartBecome, "repo:acme/infra:*", Fail},
		"a person's role": {
			trust(`{"AWS":"`+account+`:role/admin"}`, ``),
			PartBecome, "role/admin can become the deploy role without the pipeline", Fail},
		"everyone": {
			trust(`"*"`, ``),
			PartBecome, "any AWS identity", Fail},
		"a service": {
			trust(`{"Service":"ec2.amazonaws.com"}`, ``),
			PartBecome, "ec2.amazonaws.com", Fail},
		"people through a sign-in provider": {
			trust(`{"Federated":"`+account+`:saml-provider/corp"}`, ``),
			PartBecome, "saml-provider/corp", Fail},
		"the grantor": {
			trust(`{"AWS":"`+grantorARN+`"}`, ``),
			PartGrantor, "it could use what it grants", Fail},
		"the whole account, which holds the grantor": {
			trust(`{"AWS":"`+account+`:root"}`, ``),
			PartGrantor, "it could use what it grants", Fail},
		"no audience": {
			trust(`{"Federated":"`+provider+`"}`, `,"Condition":{"StringEquals":{"token.actions.githubusercontent.com:sub":"repo:acme/infra:ref:refs/heads/main"}}`),
			PartBecome, "audience", Warn},
		"no workflow file named": {
			trust(`{"Federated":"`+provider+`"}`, `,"Condition":{"StringEquals":{"token.actions.githubusercontent.com:sub":"repo:acme/infra:ref:refs/heads/main","token.actions.githubusercontent.com:aud":"sts.amazonaws.com"}}`),
			PartBecome, "any workflow file", Warn},
	} {
		api := goodAccount()
		api.roles["terraform-apply"].trust = c.trust
		r := diagnose(t, api)
		found := false
		for _, check := range checks(r, c.part, c.status) {
			if strings.Contains(check.What, c.want) {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: no %s check under %q that says %q:\n%s", name, c.status, c.part, c.want, text(r))
		}
		if c.status == Fail && r.Healthy() {
			t.Errorf("%s: reported as healthy", name)
		}
	}
}

func TestAWSCeilingThatCanBeLifted(t *testing.T) {
	for name, c := range map[string]struct{ ceiling, want string }{
		"allows everything": {everything, "allows every action"},
		"the role may write its own policies": {
			`{"Statement":[{"Effect":"Allow","Action":["s3:*","iam:*"],"Resource":"*"}]}`,
			"change itself or lift its own ceiling"},
		"roles without the ceiling may be made": {
			`{"Statement":[{"Effect":"Allow","Action":["s3:*","iam:CreateRole"],"Resource":"*"},
				{"Effect":"Deny","Action":"iam:*","Resource":["` + deployARN + `","` + ceilingARN + `"]}]}`,
			"carry no ceiling"},
		"roles that existed before may be changed": {
			`{"Statement":[{"Effect":"Allow","Action":["s3:*","iam:UpdateAssumeRolePolicy"],"Resource":"` + account + `:role/*"},
				{"Effect":"Deny","Action":"iam:*","Resource":["` + deployARN + `","` + ceilingARN + `"]}]}`,
			"carry no ceiling"},
		"any role may be passed to a service": {
			`{"Statement":[{"Effect":"Allow","Action":["lambda:*","iam:PassRole"],"Resource":"*"},
				{"Effect":"Deny","Action":"iam:*","Resource":["` + deployARN + `","` + ceilingARN + `"]}]}`,
			"no ceiling can limit iam:PassRole on *"},
		// A denial that is narrower than the permission must not hide it.
		"a narrow denial under a wide permission": {
			`{"Statement":[{"Effect":"Allow","Action":["s3:*","iam:*"],"Resource":"*"},
				{"Effect":"Deny","Action":"iam:*","Resource":["` + account + `:role/upds*","` + account + `:policy/upds*"]}]}`,
			"carry no ceiling"},
		// Users are judged as users: a denial on every role says nothing about them.
		"users without the ceiling may be made": {
			`{"Statement":[{"Effect":"Allow","Action":["iam:CreateUser","iam:AttachUserPolicy"],"Resource":"` + account + `:user/*"},
				{"Effect":"Deny","Action":"iam:*","Resource":["` + account + `:role/*","` + account + `:policy/*"]}]}`,
			"iam:CreateUser, iam:AttachUserPolicy"},
		// Everything it makes carries the ceiling, and it may take the ceiling off again.
		"the ceiling can be taken off what the role made": {
			`{"Statement":[{"Effect":"Allow","Action":"iam:*","Resource":"` + account + `:role/shop/*"},
				{"Effect":"Deny","Action":"iam:*","Resource":["` + account + `:role/upds/*","` + account + `:policy/upds/*"]},
				{"Effect":"Deny","Action":["iam:CreateRole","iam:CreateUser","iam:PutRolePermissionsBoundary","iam:PutUserPermissionsBoundary","iam:UpdateAssumeRolePolicy","iam:PutRolePolicy","iam:AttachRolePolicy","iam:PutUserPolicy","iam:AttachUserPolicy"],"Resource":"*","Condition":{"StringNotEquals":{"iam:PermissionsBoundary":"` + ceilingARN + `"}}}]}`,
			"step into it (iam:DeleteRolePermissionsBoundary, iam:DeleteUserPermissionsBoundary)"},
		"keys for any user": {
			`{"Statement":[{"Effect":"Allow","Action":["s3:*","iam:CreateAccessKey"],"Resource":"` + account + `:user/*"},
				{"Effect":"Deny","Action":"iam:*","Resource":["` + deployARN + `","` + ceilingARN + `"]}]}`,
			"no ceiling can limit iam:CreateAccessKey on " + account + ":user/*"},
		"any role that trusts the account may be assumed": {
			`{"Statement":[{"Effect":"Allow","Action":["s3:*","sts:AssumeRole"],"Resource":"*"},
				{"Effect":"Deny","Action":"iam:*","Resource":["` + deployARN + `","` + ceilingARN + `"]}]}`,
			"no ceiling can limit sts:AssumeRole on *"},
	} {
		api := goodAccount()
		api.policies[ceilingARN] = c.ceiling
		r := diagnose(t, api)
		found := false
		for _, check := range checks(r, PartCeiling, Fail) {
			if strings.Contains(check.What, c.want) {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: no failed ceiling check that says %q:\n%s", name, c.want, text(r))
		}
		if len(checks(r, PartCeiling, OK)) != 0 {
			t.Errorf("%s: the ceiling is also reported as sound:\n%s", name, text(r))
		}
	}
}

func TestAWSGrantorThatCanDoMore(t *testing.T) {
	for name, c := range map[string]struct {
		inline   string
		attached []string
		status   string
		want     string
	}{
		"administrator":           {goodGrantor, []string{adminARN}, Fail, "grant to itself"},
		"may change the trust":    {`{"Statement":[{"Effect":"Allow","Action":"iam:*","Resource":"` + deployARN + `"}]}`, nil, Fail, "let itself into the deploy role"},
		"may rewrite the ceiling": {`{"Statement":[{"Effect":"Allow","Action":["iam:GetRolePolicy","iam:PutRolePolicy","iam:DeleteRolePolicy"],"Resource":"` + deployARN + `"},{"Effect":"Allow","Action":"iam:CreatePolicyVersion","Resource":"*"}]}`, nil, Fail, "rewrite the ceiling"},
		"cannot grant":            {`{"Statement":[{"Effect":"Allow","Action":"iam:GetRolePolicy","Resource":"` + deployARN + `"}]}`, nil, Fail, "lacks iam:PutRolePolicy, iam:DeleteRolePolicy"},
		"writes onto other roles": {`{"Statement":[{"Effect":"Allow","Action":["iam:GetRolePolicy","iam:PutRolePolicy","iam:DeleteRolePolicy"],"Resource":"` + account + `:role/upds/*"}]}`, nil, Warn, "roles other than the deploy role"},
		"depends on a condition":  {`{"Statement":[{"Effect":"Allow","Action":["iam:GetRolePolicy","iam:PutRolePolicy","iam:DeleteRolePolicy"],"Resource":"` + deployARN + `","Condition":{"Bool":{"aws:MultiFactorAuthPresent":"true"}}}]}`, nil, Unknown, "depends on a condition"},
	} {
		api := goodAccount()
		api.roles["upds-broker"].inline = map[string]string{"policy": c.inline}
		api.roles["upds-broker"].attached = c.attached
		r := diagnose(t, api)
		found := false
		for _, check := range checks(r, PartGrantor, c.status) {
			if strings.Contains(check.What, c.want) {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: no %s grantor check that says %q:\n%s", name, c.status, c.want, text(r))
		}
		if c.status != Warn && len(checks(r, PartGrantor, OK)) != 0 {
			t.Errorf("%s: the grantor is also reported as sound:\n%s", name, text(r))
		}
	}
}

func TestAWSReadsEveryPage(t *testing.T) {
	api := goodAccount()
	api.pageSize = 2
	role := api.roles["terraform-apply"]
	for i := 0; i < 5; i++ {
		name := fmt.Sprintf("own-%d", i)
		role.inline[name] = `{"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`
		role.inlineOrder = append(role.inlineOrder, name)
		role.attached = append(role.attached, fmt.Sprintf("%s:policy/managed-%d", account, i))
	}
	r := diagnose(t, api)
	empty := checks(r, PartEmpty, Fail)
	if len(empty) != 1 || !strings.Contains(empty[0].What, "own-4") || !strings.Contains(empty[0].What, "managed-4") {
		t.Errorf("policies on later pages were not read:\n%s", text(r))
	}
}

func TestAWSWithoutAGrantorSaysSo(t *testing.T) {
	r, err := AWS(context.Background(), goodAccount(), AWSSetup{Role: "terraform-apply", Now: doctorNow})
	if err != nil {
		t.Fatal(err)
	}
	if len(checks(r, PartGrantor, Unknown)) != 1 || len(checks(r, PartGrantor, OK)) != 0 {
		t.Errorf("an unread grantor is not reported as not judged:\n%s", text(r))
	}
	if _, err := AWS(context.Background(), goodAccount(), AWSSetup{Role: "missing"}); err == nil {
		t.Error("a role that does not exist gave a report")
	}
}

// The guide shows a report. It has to be the report the doctor prints for that setup.
func TestTheGuideShowsARealReport(t *testing.T) {
	guide, err := os.ReadFile("../../docs/zero-standing.md")
	if err != nil {
		t.Fatal(err)
	}
	got := strings.TrimSpace(text(diagnose(t, goodAccount())))
	if !strings.Contains(string(guide), "```\n"+got+"\n```") {
		t.Errorf("docs/zero-standing.md does not show this report word for word:\n%s", got)
	}
}

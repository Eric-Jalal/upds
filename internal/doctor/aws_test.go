package doctor

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Eric-Jalal/upds/internal/doctor/doctortest"
)

const (
	account    = doctortest.Account
	deployARN  = doctortest.DeployARN
	grantorARN = doctortest.GrantorARN
	ceilingARN = doctortest.CeilingARN
	adminARN   = doctortest.AdminARN
	everything = doctortest.Everything
)

var doctorNow = time.Date(2027, 1, 12, 10, 5, 0, 0, time.UTC)

func grantDoc(end string) string {
	return `{"Version":"2012-10-17","Statement":[
		{"Sid":"S3G7f3c2a9e","Effect":"Allow","Action":["s3:CreateBucket"],"Resource":"*","Condition":{"DateLessThan":{"aws:CurrentTime":"` + end + `"}}},
		{"Sid":"Ec2G7f3c2a9e","Effect":"Allow","Action":["ec2:RunInstances"],"Resource":"*","Condition":{"DateLessThan":{"aws:CurrentTime":"` + end + `"}}}]}`
}

// goodAccount is an account set up the way deploy/aws-target does it. Three of its documents
// are the ones the module's own tests compare with what the module writes: the trust policy, the
// boundary and the grantor's policy. The names around them (the roles, the path, that the
// boundary is attached) are written in doctortest.ModuleAccount by hand.
func goodAccount(t *testing.T) *doctortest.IAM {
	t.Helper()
	api, err := doctortest.ModuleAccount("../../deploy/aws-target/tests/expected")
	if err != nil {
		t.Fatal(err)
	}
	return api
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

func diagnose(t *testing.T, api *doctortest.IAM) *Report {
	t.Helper()
	r, err := AWS(context.Background(), api, AWSSetup{Role: "terraform-apply", Grantor: "upds-broker", Now: doctorNow})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestAWSSetupOfTheModuleIsHealthy(t *testing.T) {
	api := goodAccount(t)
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
	for _, call := range api.Calls {
		if !strings.HasPrefix(call, "Get") && !strings.HasPrefix(call, "List") {
			t.Errorf("the doctor made a call that is not a read: %s", call)
		}
	}
}

func TestAWSGrantOnTheRole(t *testing.T) {
	api := goodAccount(t)
	api.Roles["terraform-apply"].Inline["upds-terraform-apply"] = grantDoc("2027-01-12T10:35:00Z")
	api.Roles["terraform-apply"].Inline["upds-terraform-apply-1"] = grantDoc("2027-01-10T08:00:00Z")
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
	api = goodAccount(t)
	api.Roles["terraform-apply"].Inline["upds-grant"] = grantDoc("2027-01-12T10:35:00Z")
	// A policy that only denies gives the role nothing, so it is no standing right.
	api.Roles["terraform-apply"].Inline["guard"] = `{"Statement":[{"Effect":"Deny","Action":"s3:DeleteBucket","Resource":"*"}]}`
	r = diagnose(t, api)
	if !r.Healthy() || len(checks(r, PartEmpty, OK)) != 1 || !strings.Contains(text(r), "live until 2027-01-12T10:35:00Z (inline policy upds-grant)") {
		t.Errorf("a grant under another name, and a policy that only denies, reported as:\n%s", text(r))
	}

	// A policy that ends decades from now is a standing right with a date on it.
	api = goodAccount(t)
	api.Roles["terraform-apply"].Inline["upds-terraform-apply"] = grantDoc("2099-01-01T00:00:00Z")
	r = diagnose(t, api)
	if far := checks(r, PartEnds, Fail); len(far) != 1 || !strings.Contains(far[0].What, "No grant upds writes lasts longer than 12h0m0s") {
		t.Errorf("a grant that ends in 2099 was not reported:\n%s", text(r))
	}
	// The longest grant upds writes is still a grant.
	api.Roles["terraform-apply"].Inline["upds-terraform-apply"] = grantDoc("2027-01-12T22:05:00Z")
	if r = diagnose(t, api); !r.Healthy() {
		t.Errorf("a grant of the longest length was reported as a fault:\n%s", text(r))
	}

	// A policy under the grant's name whose statement has no end is a standing right.
	api = goodAccount(t)
	api.Roles["terraform-apply"].Inline["upds-terraform-apply"] = `{"Statement":[{"Sid":"Forever","Effect":"Allow","Action":"s3:*","Resource":"*"}]}`
	r = diagnose(t, api)
	bad := checks(r, PartEnds, Fail)
	if len(bad) != 1 || !strings.Contains(bad[0].What, "Forever") {
		t.Errorf("a grant with no end was not reported:\n%s", text(r))
	}
}

func TestAWSStandingRights(t *testing.T) {
	api := goodAccount(t)
	role := api.Roles["terraform-apply"]
	role.Attached = []string{adminARN}
	role.Inline["legacy"] = `{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}`
	role.Boundary = ""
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
		"the repository's name alone": {
			trust(`{"Federated":"`+provider+`"}`, `,"Condition":{"StringEquals":{"token.actions.githubusercontent.com:sub":"repo:acme/infra:environment:production","token.actions.githubusercontent.com:aud":"sts.amazonaws.com"}}`),
			PartBecome, "by its name alone (repo:acme/infra:environment:production)", Warn},
		"the name alone beside the ids": {
			trust(`{"Federated":"`+provider+`"}`, `,"Condition":{"StringEquals":{"token.actions.githubusercontent.com:sub":["repo:acme@1/infra@2:ref:refs/heads/main","repo:acme/infra:ref:refs/heads/main"]}}`),
			PartBecome, "by its name alone (repo:acme/infra:ref:refs/heads/main)", Warn},
	} {
		api := goodAccount(t)
		api.Roles["terraform-apply"].Trust = c.trust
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
		api := goodAccount(t)
		api.Policies[ceilingARN] = c.ceiling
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
	goodGrantor := goodAccount(t).Roles["upds-broker"].Inline["upds-grantor-terraform-apply"]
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
		api := goodAccount(t)
		api.Roles["upds-broker"].Inline = map[string]string{"policy": c.inline}
		api.Roles["upds-broker"].Attached = c.attached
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
	api := goodAccount(t)
	api.PageSize = 2
	role := api.Roles["terraform-apply"]
	for i := 0; i < 5; i++ {
		name := fmt.Sprintf("own-%d", i)
		role.Inline[name] = `{"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`
		role.InlineOrder = append(role.InlineOrder, name)
		role.Attached = append(role.Attached, fmt.Sprintf("%s:policy/managed-%d", account, i))
	}
	r := diagnose(t, api)
	empty := checks(r, PartEmpty, Fail)
	if len(empty) != 1 || !strings.Contains(empty[0].What, "own-4") || !strings.Contains(empty[0].What, "managed-4") {
		t.Errorf("policies on later pages were not read:\n%s", text(r))
	}
}

func TestAWSWithoutAGrantorSaysSo(t *testing.T) {
	r, err := AWS(context.Background(), goodAccount(t), AWSSetup{Role: "terraform-apply", Now: doctorNow})
	if err != nil {
		t.Fatal(err)
	}
	if len(checks(r, PartGrantor, Unknown)) != 1 || len(checks(r, PartGrantor, OK)) != 0 {
		t.Errorf("an unread grantor is not reported as not judged:\n%s", text(r))
	}
	if _, err := AWS(context.Background(), goodAccount(t), AWSSetup{Role: "missing"}); err == nil {
		t.Error("a role that does not exist gave a report")
	}
}

// The guide shows a report. It has to be the report the doctor prints for that setup.
func TestTheGuideShowsARealReport(t *testing.T) {
	guide, err := os.ReadFile("../../docs/zero-standing.md")
	if err != nil {
		t.Fatal(err)
	}
	got := strings.TrimSpace(text(diagnose(t, goodAccount(t))))
	if !strings.Contains(string(guide), "```\n"+got+"\n```") {
		t.Errorf("docs/zero-standing.md does not show this report word for word:\n%s", got)
	}
}

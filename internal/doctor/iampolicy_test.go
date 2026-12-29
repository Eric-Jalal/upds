package doctor

import (
	"net/url"
	"testing"
)

func mustPolicy(t *testing.T, raw string) *document {
	t.Helper()
	d, err := parsePolicy(raw)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestLike(t *testing.T) {
	for _, c := range []struct {
		pattern, text string
		fold, want    bool
	}{
		{"*", "anything:At/All", false, true},
		{"iam:Put*", "iam:PutRolePolicy", true, true},
		{"IAM:put*", "iam:PutRolePolicy", true, true},
		{"IAM:put*", "iam:PutRolePolicy", false, false},
		{"iam:Put*", "iam:GetRole", true, false},
		{"arn:aws:iam::1:role/shop/*", "arn:aws:iam::1:role/shop/a/b", false, true},
		{"arn:aws:iam::1:role/shop/*", "arn:aws:iam::1:role/other", false, false},
		{"s3:Get?bject", "s3:GetObject", true, true},
		{"s3:Get?bject", "s3:GetObjectAcl", true, false},
		{"a*b*c", "a-b-b-c", false, true},
		{"a*b*c", "a-b-b", false, false},
		{"arn:aws:iam::1:user/${aws:username}", "arn:aws:iam::1:user/eve", false, true},
		{"", "", false, true},
		{"", "x", false, false},
	} {
		if got := like(c.pattern, c.text, c.fold); got != c.want {
			t.Errorf("like(%q, %q, fold=%v) = %v, want %v", c.pattern, c.text, c.fold, got, c.want)
		}
	}
}

func TestParsePolicyReadsWhatIAMReturns(t *testing.T) {
	// One statement as an object, a string where a list may stand, and the percent-encoding IAM
	// uses for documents it returns.
	raw := `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::a+b/*"}}`
	for name, text := range map[string]string{"plain": raw, "encoded": url.PathEscape(raw)} {
		d := mustPolicy(t, text)
		if len(d.Statement) != 1 || d.Statement[0].Action[0] != "s3:GetObject" || d.Statement[0].Resource[0] != "arn:aws:s3:::a+b/*" {
			t.Errorf("%s: read as %+v", name, d.Statement)
		}
	}
	if _, err := parsePolicy("not a policy"); err == nil {
		t.Error("text that is no policy was accepted")
	}
}

func TestDecide(t *testing.T) {
	docs := []*document{mustPolicy(t, `{"Statement":[
		{"Effect":"Allow","Action":["s3:*","iam:CreateRole"],"Resource":"*"},
		{"Effect":"Allow","Action":"iam:PassRole","Resource":"arn:aws:iam::1:role/shop/*"},
		{"Effect":"Allow","Action":"ec2:RunInstances","Resource":"*","Condition":{"StringEquals":{"aws:RequestedRegion":"eu-north-1"}}},
		{"Effect":"Deny","Action":"s3:DeleteBucket","Resource":"*"},
		{"Effect":"Deny","Action":"iam:CreateRole","Resource":"*","Condition":{"StringNotEquals":{"iam:PermissionsBoundary":"arn:aws:iam::1:policy/ceiling"}}},
		{"Effect":"Allow","NotAction":["iam:*","sts:*","s3:*","ec2:*"],"NotResource":"arn:aws:kms:*"}
	]}`)}
	for _, c := range []struct {
		action, resource string
		want             verdict
	}{
		{"s3:GetObject", "arn:aws:s3:::b/k", yes},
		{"S3:getobject", "arn:aws:s3:::b/k", yes},
		{"s3:DeleteBucket", "arn:aws:s3:::b", no},
		{"iam:PassRole", "arn:aws:iam::1:role/shop/web", yes},
		{"iam:PassRole", "arn:aws:iam::1:role/admin", no},
		{"ec2:RunInstances", "arn:aws:ec2:eu-north-1:1:instance/*", maybe},
		{"iam:CreateRole", "arn:aws:iam::1:role/x", maybe}, // allowed, and a deny that depends on a condition
		{"iam:DeleteRole", "arn:aws:iam::1:role/x", no},
		{"sqs:SendMessage", "arn:aws:sqs:eu-north-1:1:q", yes}, // through NotAction and NotResource
		{"kms:Decrypt", "arn:aws:kms:eu-north-1:1:key/k", no},
	} {
		if got := decide(docs, c.action, c.resource); got != c.want {
			t.Errorf("decide(%s on %s) = %v, want %v", c.action, c.resource, got, c.want)
		}
	}
	if !onlyUnder(docs, "iam:CreateRole", "arn:aws:iam::1:role/x", "arn:aws:iam::1:policy/ceiling") {
		t.Error("creating a role is tied to the ceiling, and that was not seen")
	}
	if onlyUnder(docs, "iam:CreateRole", "arn:aws:iam::1:role/x", "arn:aws:iam::1:policy/another") {
		t.Error("a tie to one boundary was read as a tie to another")
	}
	if onlyUnder(docs, "iam:PassRole", "arn:aws:iam::1:role/shop/web", "arn:aws:iam::1:policy/ceiling") {
		t.Error("passing a role was read as tied to the ceiling")
	}
}

func TestOnlyUnderWantsTheConditionAlone(t *testing.T) {
	// A deny with a second condition applies only when both hold, so it does not tie the action
	// to the boundary.
	docs := []*document{mustPolicy(t, `{"Statement":[{"Effect":"Deny","Action":"iam:CreateRole","Resource":"*","Condition":{
		"StringNotEquals":{"iam:PermissionsBoundary":"arn:aws:iam::1:policy/ceiling"},
		"StringEquals":{"aws:RequestedRegion":"eu-north-1"}}}]}`)}
	if onlyUnder(docs, "iam:CreateRole", "arn:aws:iam::1:role/x", "arn:aws:iam::1:policy/ceiling") {
		t.Error("a deny with two conditions was read as the tie to the boundary")
	}
}

func TestReach(t *testing.T) {
	docs := []*document{mustPolicy(t, `{"Statement":[
		{"Effect":"Allow","Action":"iam:*","Resource":["arn:aws:iam::1:role/shop/*","arn:aws:iam::1:policy/shop-?"]},
		{"Effect":"Allow","Action":"iam:CreateRole","Resource":"*"},
		{"Effect":"Deny","Action":"iam:CreateRole","Resource":"arn:aws:iam::1:role/never/*"}
	]}`)}
	got := reach(docs, "iam:CreateRole", "ANY", "probe")
	want := []string{"arn:aws:iam::1:role/shop/probe", "arn:aws:iam::1:policy/shop-x", "ANY"}
	if len(got) != len(want) {
		t.Fatalf("reach = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("reach[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

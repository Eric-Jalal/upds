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
}

func TestConditionValuesOfAnyKind(t *testing.T) {
	// IAM accepts true and numbers as condition values. A policy with one must still be read.
	d := mustPolicy(t, `{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*","Condition":{
		"Bool":{"aws:SecureTransport":true},
		"NumericLessThan":{"aws:MultiFactorAuthAge":3600},
		"StringEquals":{"aws:RequestedRegion":["eu-north-1","eu-west-1"]}}}]}`)
	c := d.Statement[0].Condition
	if got := c["Bool"]["aws:SecureTransport"]; len(got) != 1 || got[0] != "true" {
		t.Errorf("a boolean read as %v", got)
	}
	if got := c["NumericLessThan"]["aws:MultiFactorAuthAge"]; len(got) != 1 || got[0] != "3600" {
		t.Errorf("a number read as %v", got)
	}
	if got := c["StringEquals"]["aws:RequestedRegion"]; len(got) != 2 {
		t.Errorf("a list read as %v", got)
	}
	if _, err := parsePolicy(`{"Statement":[{"Effect":"Allow","Action":{"not":"an action"},"Resource":"*"}]}`); err == nil {
		t.Error("an object where a name belongs was accepted")
	}
}

func TestWithin(t *testing.T) {
	for _, c := range []struct {
		inner, outer string
		want         bool
	}{
		{"arn:aws:iam::1:role/shop/*", "*", true},
		{"arn:aws:iam::1:role/shop/*", "arn:aws:iam::1:role/*", true},
		{"arn:aws:iam::1:role/shop/*", "arn:aws:iam::1:role/shop/*", true},
		{"arn:aws:iam::1:role/shop/web", "arn:aws:iam::1:role/shop/*", true},
		{"arn:aws:iam::1:role/shop/web", "arn:aws:iam::1:role/shop/we?", true},
		// A narrow denial does not hold a wide permission.
		{"*", "arn:aws:iam::1:role/upds*", false},
		{"arn:aws:iam::1:role/*", "arn:aws:iam::1:role/upds/*", false},
		{"arn:aws:iam::1:role/*", "arn:aws:iam::1:role/?", false},
		{"arn:aws:iam::1:user/*", "arn:aws:iam::1:role/*", false},
		{"arn:aws:iam::1:role/shop/*", "arn:aws:iam::1:role/shop/a*", false},
		{"", "*", true},
		{"x", "", false},
	} {
		if got := within(c.inner, c.outer); got != c.want {
			t.Errorf("within(%q, %q) = %v, want %v", c.inner, c.outer, got, c.want)
		}
	}
}

func TestOpen(t *testing.T) {
	const ceiling = "arn:aws:iam::1:policy/ceiling"
	docs := []*document{mustPolicy(t, `{"Statement":[
		{"Effect":"Allow","Action":"iam:*","Resource":["arn:aws:iam::1:role/shop/*","arn:aws:iam::1:user/*"]},
		{"Effect":"Allow","Action":"iam:CreateRole","Resource":"*"},
		{"Effect":"Allow","NotAction":"s3:*","NotResource":"arn:aws:kms:*"},
		{"Effect":"Deny","Action":"iam:PassRole","Resource":"arn:aws:iam::1:role/shop/*"},
		{"Effect":"Deny","Action":"iam:CreateRole","Resource":"arn:aws:iam::1:role/upds*"},
		{"Effect":"Deny","Action":"iam:PutRolePolicy","Resource":"*","Condition":{"StringNotEquals":{"iam:PermissionsBoundary":"`+ceiling+`"}}},
		{"Effect":"Deny","Action":"iam:PutUserPolicy","Resource":"*","Condition":{"StringNotEquals":{"iam:PermissionsBoundary":"`+ceiling+`"},"Bool":{"aws:SecureTransport":true}}}
	]}`)}
	all := []string{"arn:aws:iam::1:role/shop/*", "arn:aws:iam::1:user/*", "*"}
	for _, c := range []struct {
		action, boundary string
		want             []string
	}{
		// The denial on role/shop/* closes that pattern and not the two wider ones.
		{"iam:PassRole", "", []string{"arn:aws:iam::1:user/*", "*"}},
		// A denial on role/upds* closes nothing that is allowed on every resource.
		{"iam:CreateRole", ceiling, all},
		// A denial tied to the ceiling closes everything, when the ceiling is the one asked about.
		{"iam:PutRolePolicy", ceiling, nil},
		{"iam:PutRolePolicy", "arn:aws:iam::1:policy/another", all},
		{"iam:PutRolePolicy", "", all},
		// A denial with a second condition holds only when both do, so it closes nothing.
		{"iam:PutUserPolicy", ceiling, all},
		{"s3:GetObject", "", nil},
	} {
		got := open(docs, c.action, c.boundary)
		if len(got) != len(c.want) {
			t.Errorf("open(%s, %q) = %v, want %v", c.action, c.boundary, got, c.want)
			continue
		}
		for i := range c.want {
			if got[i] != c.want[i] {
				t.Errorf("open(%s, %q)[%d] = %q, want %q", c.action, c.boundary, i, got[i], c.want[i])
			}
		}
	}
}

func TestWide(t *testing.T) {
	for pattern, want := range map[string]bool{
		"*":                              true,
		"arn:aws:iam::1:role/*":          true,
		"arn:aws:iam::*:user/*":          true,
		"arn:aws:iam::1:*":               true,
		"arn:aws:iam::1:role/shop/*":     false,
		"arn:aws:iam::1:role/shop-*":     false,
		"arn:aws:iam::1:role/web":        false,
		"arn:aws:iam::1:policy/shop/app": false,
	} {
		if got := wide(pattern); got != want {
			t.Errorf("wide(%q) = %v, want %v", pattern, got, want)
		}
	}
}

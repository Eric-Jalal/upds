package broker

import (
	"bytes"
	"context"
	"log/slog"
	"reflect"
	"strings"
	"testing"
)

func TestCeilingOutside(t *testing.T) {
	perms := []string{"compute.instances.create", "compute.disks.create", "storage.buckets.setIamPolicy", "iam.serviceAccounts.actAs", "pubsub.topics.create"}
	for name, c := range map[string]struct {
		ceiling *Ceiling
		want    []string
	}{
		"no ceiling":        {nil, nil},
		"allow list":        {&Ceiling{Allow: []string{"compute.*", "pubsub.*"}}, []string{"iam.serviceAccounts.actAs", "storage.buckets.setIamPolicy"}},
		"deny list":         {&Ceiling{Deny: []string{"*.setIamPolicy", "iam.*"}}, []string{"iam.serviceAccounts.actAs", "storage.buckets.setIamPolicy"}},
		"deny wins":         {&Ceiling{Allow: []string{"compute.*", "storage.*", "pubsub.*", "iam.*"}, Deny: []string{"*.setIamPolicy"}}, []string{"storage.buckets.setIamPolicy"}},
		"one exact name":    {&Ceiling{Allow: []string{"compute.*", "storage.*", "pubsub.*", "iam.serviceAccounts.actAs"}}, nil},
		"nothing allowed":   {&Ceiling{Allow: []string{"run.*"}}, []string{"compute.disks.create", "compute.instances.create", "iam.serviceAccounts.actAs", "pubsub.topics.create", "storage.buckets.setIamPolicy"}},
		"a star is not all": {&Ceiling{Allow: []string{"compute.instances.*"}}, []string{"compute.disks.create", "iam.serviceAccounts.actAs", "pubsub.topics.create", "storage.buckets.setIamPolicy"}},
	} {
		if got := c.ceiling.Outside("gcp", perms); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: outside %v, want %v", name, got, c.want)
		}
	}
	// A permission that is itself a wildcard stands for actions nobody wrote down. Under a ceiling
	// it is always outside, also when an allow pattern would seem to cover it.
	wild := &Ceiling{Allow: []string{"s3:*"}, Deny: []string{"s3:DeleteBucket", "s3:PutBucketPolicy"}}
	if got := wild.Outside("aws", []string{"s3:*", "s3:Get*", "s3:GetObject"}); !reflect.DeepEqual(got, []string{"s3:*", "s3:Get*"}) {
		t.Errorf("wildcard permissions: outside %v", got)
	}
	// AWS ignores case in action names, so a pattern written in another case still holds.
	aws := &Ceiling{Allow: []string{"s3:*", "EC2:Describe*"}, Deny: []string{"s3:deletebucket"}}
	if got := aws.Outside("aws", []string{"s3:GetObject", "S3:DeleteBucket", "ec2:DescribeVpcs", "ec2:RunInstances", "iam:PassRole"}); !reflect.DeepEqual(got, []string{"S3:DeleteBucket", "ec2:RunInstances", "iam:PassRole"}) {
		t.Errorf("aws: outside %v", got)
	}
}

func TestARequestOutsideTheCeilingIsRefusedBeforeAnyoneIsAsked(t *testing.T) {
	// The example plan needs permissions of nine services. This target may only ever touch three.
	config := strings.Replace(testConfig, "    extra: [storage.objects.get]", "    extra: [storage.objects.get]\n    ceiling:\n      allow: [\"compute.*\", \"storage.*\", \"pubsub.*\"]\n      deny: [\"*.setIamPolicy\"]", 1)
	f := newFixture(t, config)
	var logged bytes.Buffer
	f.svc.Log = slog.New(slog.NewTextHandler(&logged, nil))
	in := planInput(t, "../../examples/gcp-app/plan-create.json")
	_, _, err := f.svc.Create(context.Background(), f.token(nil), in)
	if status(err) != 422 {
		t.Fatalf("got %v, want a refusal", err)
	}
	// The operator learns of it too: a pipeline that asks beyond its ceiling is worth knowing about.
	if line := logged.String(); !strings.Contains(line, "request.refused") || !strings.Contains(line, "target=prod") || !strings.Contains(line, "outside the ceiling") {
		t.Errorf("the refusal was not logged: %q", line)
	}
	for _, want := range []string{"outside the ceiling of target prod", "iam.serviceAccounts.actAs"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not say %q: %v", want, err)
		}
	}
	if len(f.notes) != 0 {
		t.Errorf("an approver was notified of a request outside the ceiling: %v", f.notes)
	}

	// A ceiling the plan fits under lets the request through to the approvers.
	wide := strings.Replace(testConfig, "    extra: [storage.objects.get]", "    extra: [storage.objects.get]\n    ceiling:\n      deny: [\"iam.roles.*\", \"resourcemanager.projects.setIamPolicy\"]", 1)
	g := newFixture(t, wide)
	if _, _, err := g.svc.Create(context.Background(), g.token(nil), in); err != nil {
		t.Fatalf("a plan under the ceiling was refused: %v", err)
	}
}

func TestCeilingConfigChecks(t *testing.T) {
	with := func(ceiling string) string {
		return strings.ReplaceAll(strings.Replace(testConfig, "    extra: [storage.objects.get]", "    extra: [storage.objects.get]\n"+ceiling, 1), "ISSUER", "https://issuer.example")
	}
	for name, c := range map[string]string{
		"empty ceiling":             "    ceiling: {}",
		"ceiling with no value":     "    ceiling:",
		"ceiling, only comments":    "    ceiling:\n      # allow: [\"compute.*\"]",
		"an AWS pattern on Google":  "    ceiling:\n      deny: [\"iam:*\"]",
		"broken pattern":            "    ceiling:\n      allow: [\"compute.[\"]",
		"a pattern with a space":    "    ceiling:\n      deny: [\"iam .*\"]",
		"extra outside the ceiling": "    ceiling:\n      allow: [\"compute.*\"]",
		"extra denied":              "    ceiling:\n      deny: [\"storage.objects.*\"]",
	} {
		if _, err := ParseConfig([]byte(with(c))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	cfg, err := ParseConfig([]byte(with("    ceiling:\n      allow: [\"compute.*\", \"storage.*\"]\n      deny: [\"*.setIamPolicy\"]")))
	if err != nil {
		t.Fatal(err)
	}
	if c := cfg.Targets[0].Ceiling; c == nil || len(c.Allow) != 2 || len(c.Deny) != 1 {
		t.Errorf("ceiling not read: %+v", c)
	}
	// A wildcard among the extra permissions cannot be shown to lie under a ceiling.
	if _, err := ParseConfig([]byte(strings.ReplaceAll(strings.Replace(testConfig, "    extra: [storage.objects.get]", "    extra: [\"storage.objects.*\"]\n    ceiling:\n      allow: [\"storage.*\"]", 1), "ISSUER", "https://issuer.example"))); err == nil {
		t.Error("a wildcard extra permission was accepted under a ceiling")
	}
	// On AWS a pattern has to be written service:Action.
	aws := &Ceiling{Deny: []string{"iam.*"}}
	if err := aws.check("aws"); err == nil {
		t.Error("a pattern in Google's style was accepted for AWS")
	}
}

// A pattern that matches no permission upds knows is most often misspelled. It is reported.
func TestCeilingPatternsThatMatchNothingAreReported(t *testing.T) {
	known := []string{"iam.serviceAccounts.actAs", "iam.serviceAccounts.create", "compute.instances.create"}
	c := &Ceiling{Allow: []string{"compute.*", "comput.*"}, Deny: []string{"iam.serviceaccounts.*", "iam.serviceAccounts.*"}}
	if got := c.Unmatched("gcp", known); !reflect.DeepEqual(got, []string{"comput.*", "iam.serviceaccounts.*"}) {
		t.Errorf("unmatched %v", got)
	}
	// On AWS the case of a name does not matter, so the same slip is none there.
	a := &Ceiling{Deny: []string{"iam:passrole", "iam:PassRol"}}
	if got := a.Unmatched("aws", []string{"iam:PassRole"}); !reflect.DeepEqual(got, []string{"iam:PassRol"}) {
		t.Errorf("aws unmatched %v", got)
	}
	// The service reports them per target, from the registry's own declarations.
	config := strings.Replace(testConfig, "    extra: [storage.objects.get]", "    extra: [storage.objects.get]\n    ceiling:\n      deny: [\"iam.serviceaccounts.*\", \"*.setIamPolicy\"]", 1)
	f := newFixture(t, config)
	p, err := f.svc.Policy(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	slips := f.svc.CeilingSlips(p)
	if len(slips) != 1 || !strings.Contains(slips[0], "iam.serviceaccounts.*") || !strings.Contains(slips[0], "target prod") {
		t.Errorf("slips: %v", slips)
	}
}

// A change to the ceiling changes what may be granted, so a request waiting under the old one
// lapses. And only a change that lets more through counts as loosening the policy.
func TestCeilingChangesTheDigestAndIsDescribed(t *testing.T) {
	base := &Target{Name: "prod", Platform: "gcp"}
	tight := &Target{Name: "prod", Platform: "gcp", Ceiling: &Ceiling{Allow: []string{"compute.*"}, Deny: []string{"*.setIamPolicy"}}}
	if base.Digest() == tight.Digest() {
		t.Error("setting a ceiling does not change the target's digest")
	}
	// The order the patterns are written in means nothing, so it must not end waiting requests.
	a := &Target{Name: "prod", Platform: "gcp", Ceiling: &Ceiling{Allow: []string{"compute.*", "storage.*"}, Deny: []string{"a.*", "b.*"}}}
	b := &Target{Name: "prod", Platform: "gcp", Ceiling: &Ceiling{Allow: []string{"storage.*", "compute.*"}, Deny: []string{"b.*", "a.*"}}}
	if a.Digest() != b.Digest() {
		t.Error("reordering the ceiling's patterns changes the target's digest")
	}
	if a.Ceiling.Allow[0] != "compute.*" || b.Ceiling.Allow[0] != "storage.*" {
		t.Error("taking the digest reordered the target's own patterns")
	}
	for name, c := range map[string]struct {
		old, next *Ceiling
		weakens   int
		says      string
	}{
		"set":          {nil, tight.Ceiling, 0, "a ceiling is set"},
		"removed":      {tight.Ceiling, nil, 1, "the ceiling is removed"},
		"allow more":   {tight.Ceiling, &Ceiling{Allow: []string{"compute.*", "storage.*"}, Deny: []string{"*.setIamPolicy"}}, 1, "also allows storage.*"},
		"allow less":   {&Ceiling{Allow: []string{"compute.*", "storage.*"}}, &Ceiling{Allow: []string{"compute.*"}}, 0, "no longer allows storage.*"},
		"deny dropped": {tight.Ceiling, &Ceiling{Allow: []string{"compute.*"}}, 1, "no longer denies *.setIamPolicy"},
		"deny added":   {&Ceiling{Allow: []string{"compute.*"}}, tight.Ceiling, 0, "also denies *.setIamPolicy"},
		"list dropped": {&Ceiling{Allow: []string{"compute.*"}, Deny: []string{"x.*"}}, &Ceiling{Deny: []string{"x.*"}}, 1, "no longer has an allow list"},
		"list added":   {&Ceiling{Deny: []string{"x.*"}}, &Ceiling{Allow: []string{"compute.*"}, Deny: []string{"x.*"}}, 0, "allows only compute.*"},
		"unchanged":    {tight.Ceiling, tight.Ceiling, 0, ""},
	} {
		var n notes
		ceilingNotes(&n, "target prod", c.old, c.next)
		weakens, text := 0, ""
		for _, note := range n {
			text += note.Text + "\n"
			if note.Weakens {
				weakens++
			}
		}
		if weakens != c.weakens || !strings.Contains(text, c.says) || (c.says == "" && text != "") {
			t.Errorf("%s: %d loosening note(s), want %d, text:\n%s", name, weakens, c.weakens, text)
		}
	}
}

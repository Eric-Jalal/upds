package broker

import (
	"context"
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
	in := planInput(t, "../../examples/gcp-app/plan-create.json")
	_, _, err := f.svc.Create(context.Background(), f.token(nil), in)
	if status(err) != 422 {
		t.Fatalf("got %v, want a refusal", err)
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
}

// A change to the ceiling changes what may be granted, so a request waiting under the old one
// lapses. And only a change that lets more through counts as loosening the policy.
func TestCeilingChangesTheDigestAndIsDescribed(t *testing.T) {
	base := &Target{Name: "prod", Platform: "gcp"}
	tight := &Target{Name: "prod", Platform: "gcp", Ceiling: &Ceiling{Allow: []string{"compute.*"}, Deny: []string{"*.setIamPolicy"}}}
	if base.Digest() == tight.Digest() {
		t.Error("setting a ceiling does not change the target's digest")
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

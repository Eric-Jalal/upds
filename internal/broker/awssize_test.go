package broker

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/Eric-Jalal/upds/internal/grant"
	"github.com/Eric-Jalal/upds/internal/policy"
)

// awsConfig is the test configuration with its target on AWS, and with as many made-up actions
// in every grant as a test asks for.
func awsConfig(extra int, more string) string {
	var actions []string
	for i := 0; i < extra; i++ {
		actions = append(actions, fmt.Sprintf("svc%d:DoSomething%04d", i%7, i))
	}
	c := strings.Replace(testConfig, `    platform: gcp
    gcp:
      project: my-project
      member: serviceAccount:apply@my-project.iam.gserviceaccount.com
`, "    platform: aws\n    aws:\n      role: terraform-apply\n"+more, 1)
	return strings.Replace(c, "    extra: [storage.objects.get]\n", "    extra: ["+strings.Join(actions, ", ")+"]\n", 1)
}

// awsPlan is the plan of the repository's own AWS example: seven resources.
func awsPlan(t *testing.T) CreateInput {
	t.Helper()
	return planInput(t, "../../examples/aws-localstack/plan-create.json")
}

// awsPlanOf makes a plan that creates one resource of each given type.
func awsPlanOf(t *testing.T, kinds ...string) CreateInput {
	t.Helper()
	var list []map[string]any
	for _, kind := range kinds {
		list = append(list, map[string]any{
			"address": kind + ".x", "mode": "managed", "type": kind, "name": "x",
			"provider_name": "registry.terraform.io/hashicorp/aws",
			"change":        map[string]any{"actions": []string{"create"}, "before": nil, "after": map[string]any{}},
		})
	}
	raw, err := json.Marshal(map[string]any{"format_version": "1.2", "terraform_version": "1.9.8", "resource_changes": list})
	if err != nil {
		t.Fatal(err)
	}
	return CreateInput{Target: "prod", Phase: PhaseApply, Plan: raw, PlanSHA256: strings.Repeat("ab", 32)}
}

// A grant on AWS is an inline policy of the role, and AWS takes at most 10,240 characters for
// all inline policies of a role together. A grant that is larger than that by itself can never
// be made: that is said when the request arrives, before anyone is asked.
func TestAnAWSGrantThatCanNeverFitIsRefusedAtOnce(t *testing.T) {
	ctx := context.Background()
	big := newFixture(t, awsConfig(450, ""))
	_, _, err := big.svc.Create(ctx, big.token(nil), awsPlan(t))
	if status(err) != 422 || !strings.Contains(err.Error(), "AWS takes at most 10240 for all inline policies of a role") ||
		!strings.Contains(err.Error(), "role terraform-apply") || !strings.Contains(err.Error(), "Split the change") {
		t.Fatalf("a grant larger than the role's whole room: %v", err)
	}
	if len(big.notes) != 0 {
		t.Errorf("approvers were told of a request that can never be granted: %v", big.notes)
	}

	// One that fits is made, and knows its size: the size of the policy the grant is written as.
	f := newFixture(t, awsConfig(3, ""))
	r, _, err := f.svc.Create(ctx, f.token(nil), awsPlanOf(t, "aws_sqs_queue"))
	if err != nil || r.Status != StatusPending {
		t.Fatalf("a grant that fits: %v", err)
	}
	want, err := grant.AWSPolicySize(r.Permissions)
	if err != nil || r.PolicyChars != want || want <= 0 || want > policy.AWSInlineRoleLimit {
		t.Fatalf("the size the request knows: %d, the policy's %d (%v)", r.PolicyChars, want, err)
	}
	if doc := statusDoc(f.svc, r); doc["policy_chars"] != r.PolicyChars {
		t.Errorf("what the run is told of the size: %v", doc["policy_chars"])
	}
	page := func(f *fixture, r *Request) string {
		resp, err := http.Get(newServerURL(t, f) + "/r/" + r.ID)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	// It takes less than an even share of the room among the target's three runs at a time:
	// the page says nothing of room.
	if r.PolicyChars*3 > policy.AWSInlineRoleLimit {
		t.Fatalf("the small grant is %d characters: this test wants one under a third of the room", r.PolicyChars)
	}
	if strings.Contains(page(f, r), "characters the role has") {
		t.Error("the page of a small grant speaks of the role's room")
	}

	// A grant that fits by itself and takes more than an even share: the request is made, and
	// the approver reads that another run's grant may then not fit. The repository's own
	// example of seven resources, with three made-up actions beside it, is such a grant where
	// three runs may hold one at a time.
	wide := newFixture(t, awsConfig(3, ""))
	w, _, err := wide.svc.Create(ctx, wide.token(nil), awsPlan(t))
	if err != nil || w.PolicyChars*3 <= policy.AWSInlineRoleLimit || w.PolicyChars > policy.AWSInlineRoleLimit {
		t.Fatalf("a grant of more than a third of the room: %v, %d characters", err, w.PolicyChars)
	}
	text := page(wide, w)
	for _, want := range []string{"This grant takes " + thousands(w.PolicyChars) + " of the 10,240 characters the role has", "This target lets 3 runs hold a grant at the same time",
		"another run's grant may not fit"} {
		if !strings.Contains(text, want) {
			t.Errorf("the page does not say %q", want)
		}
	}
	// With one run at a time the whole room is this grant's, and the page says nothing.
	alone := newFixture(t, awsConfig(3, "    slots: 1\n"))
	a, _, err := alone.svc.Create(ctx, alone.token(nil), awsPlan(t))
	if err != nil || strings.Contains(page(alone, a), "characters the role has") {
		t.Errorf("a target with one run at a time: %v", err)
	}
	// On another platform a request knows no such size.
	g := newFixture(t, testConfig)
	if gr, _, err := g.svc.Create(ctx, g.token(nil), planInput(t, "../../examples/gcp-app/plan-create.json")); err != nil || gr.PolicyChars != 0 {
		t.Errorf("a Google Cloud request: %v, %d", err, gr.PolicyChars)
	}
	// The size the document gives for the repository's own example is counted here, and is the
	// fact the site's data holds.
	plain := newFixture(t, awsConfig(0, ""))
	ex, _, err := plain.svc.Create(ctx, plain.token(nil), awsPlan(t))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../../site/data/facts.json")
	if err != nil {
		t.Fatal(err)
	}
	var facts map[string]struct {
		Value float64 `json:"value"`
	}
	if err := json.Unmarshal(raw, &facts); err != nil {
		t.Fatal(err)
	}
	if int(facts["aws_example_grant_chars"].Value) != ex.PolicyChars {
		t.Errorf("the fact aws_example_grant_chars is %v, the example's grant is a policy of %d characters", facts["aws_example_grant_chars"].Value, ex.PolicyChars)
	}
	if thousands(999) != "999" || thousands(1000) != "1,000" || thousands(10240) != "10,240" || thousands(1234567) != "1,234,567" {
		t.Error("a count with commas between its thousands")
	}
}

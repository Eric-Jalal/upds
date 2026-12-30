package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Eric-Jalal/upds/internal/grant"
)

// planWith makes a plan document that creates one resource of each given type.
func planWith(t *testing.T, kinds ...string) CreateInput {
	t.Helper()
	var list []map[string]any
	for _, kind := range kinds {
		list = append(list, map[string]any{
			"address": kind + ".x", "mode": "managed", "type": kind, "name": "x",
			"provider_name": "registry.terraform.io/hashicorp/google",
			"change":        map[string]any{"actions": []string{"create"}, "before": nil, "after": map[string]any{}},
		})
	}
	raw, err := json.Marshal(map[string]any{"format_version": "1.2", "terraform_version": "1.9.8", "resource_changes": list})
	if err != nil {
		t.Fatal(err)
	}
	return CreateInput{Target: "prod", Phase: PhaseApply, Plan: raw, PlanSHA256: strings.Repeat("ab", 32)}
}

// A grant on Google Cloud is a custom role. What a custom role cannot hold is said when the
// request arrives, before anyone is asked: after the approval Google would refuse the role.
func TestWhatACustomRoleCannotHoldIsSaidAtOnce(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, testConfig)
	// A GKE hub fleet needs gkehub.fleet.create, which Google's table marks as not supported.
	_, _, err := f.svc.Create(ctx, f.token(nil), planWith(t, "google_gke_hub_fleet", "google_pubsub_topic"))
	if status(err) != 422 || !strings.Contains(err.Error(), "cannot be held by a custom role") || !strings.Contains(err.Error(), "gkehub.fleet.create") ||
		!strings.Contains(err.Error(), "Google's table, read "+grant.GCPSupportRead()) {
		t.Fatalf("a plan with a permission a custom role cannot hold: %v", err)
	}
	if len(f.notes) != 0 {
		t.Errorf("approvers were told of a request that cannot be granted: %v", f.notes)
	}

	// A name Google's table does not have may be a new permission or none. The request is
	// made, and the approver is shown the name and what follows if it is none. The name here is
	// made up and comes with every grant of the target, so that this test does not need a real
	// name to stay missing from Google's table.
	u := newFixture(t, strings.Replace(testConfig, "extra: [storage.objects.get]", "extra: [storage.objects.get, storage.buckets.fly]", 1))
	r, _, err := u.svc.Create(ctx, u.token(map[string]any{"run_id": "2"}), planWith(t, "google_pubsub_topic"))
	if err != nil || r.Status != StatusPending || !reflect.DeepEqual(r.Unlisted, []string{"storage.buckets.fly"}) || r.UnlistedRead != grant.GCPSupportRead() {
		t.Fatalf("a plan with a permission the table does not have: %v, %+v", err, r)
	}
	// The run and the approvers' channel are told too: if Google refuses the grant later, the
	// run's own output and the announcement name the likely cause.
	if doc := statusDoc(u.svc, r); !reflect.DeepEqual(doc["unlisted"], r.Unlisted) {
		t.Errorf("what the run is told of the unlisted names: %v", doc["unlisted"])
	}
	if len(u.notes) != 1 || !strings.Contains(u.notes[0], ", 1 not in Google's list of permissions") {
		t.Errorf("the announcement: %v", u.notes)
	}
	if doc := statusDoc(u.svc, &Request{ID: "x", Permissions: []string{"storage.buckets.get"}}); doc["unlisted"] != nil {
		t.Errorf("a request with nothing unlisted says %v", doc["unlisted"])
	}
	page := func() string {
		resp, err := http.Get(newServerURL(t, u) + "/r/" + r.ID)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	for _, want := range []string{"not in Google's list of permissions", "Google's list was read on " + grant.GCPSupportRead(), "Google refuses the whole grant after the approval", "<code>storage.buckets.fly</code>"} {
		if !strings.Contains(page(), want) {
			t.Errorf("the page does not say %q", want)
		}
	}
	// The day on the page is the day of the table the request was held against, also when the
	// service has been given a newer table since.
	var stored Request
	ver, err := getJSON(ctx, u.svc.Store, "requests/"+r.ID+".json", &stored)
	if err != nil {
		t.Fatal(err)
	}
	stored.UnlistedRead = "2020-02-02"
	if _, err := putJSON(ctx, u.svc.Store, "requests/"+r.ID+".json", &stored, ver); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(page(), "Google's list was read on 2020-02-02") {
		t.Error("the page gives the day of the table the service carries now")
	}
	// A request with nothing unlisted keeps no day.
	if plain, _, err := f.svc.Create(ctx, f.token(map[string]any{"run_id": "20"}), planWith(t, "google_pubsub_topic")); err != nil || plain.UnlistedRead != "" || len(plain.Unlisted) != 0 {
		t.Errorf("a plan with listed permissions only: %v", err)
	}
	f.notes = nil

	// A workload identity pool: Google writes its permissions with the service's address. The
	// request names them as Google does, none of them is missing from the table, and the grant
	// carries them.
	pool, _, err := f.svc.Create(ctx, f.token(map[string]any{"run_id": "3", "actor": "carol"}), planWith(t, "google_iam_workload_identity_pool"))
	if err != nil || !slices.Contains(pool.Permissions, "iam.googleapis.com/workloadIdentityPools.create") || len(pool.Unlisted) != 0 {
		t.Fatalf("a workload identity pool: %v, permissions %v, unlisted %v", err, pool.Permissions, pool.Unlisted)
	}
	// A pool lets identities from outside in. It is a risky change under Google's name for it
	// as under the common one, and needs the two approvals a risky change needs here.
	if pool.Risky == 0 || pool.Needed != 2 {
		t.Errorf("a workload identity pool: %d risky permission(s), %d approval(s) needed", pool.Risky, pool.Needed)
	}
	for _, name := range []string{"bob", "alice"} {
		if pool.Status == StatusPending {
			if pool, err = f.svc.Decide(ctx, pool.ID, Decision{Approver: name, Method: "passkey"}, true, pool.Hash); err != nil {
				t.Fatal(err)
			}
		}
	}
	if pool.Status != StatusGranted || !slices.Contains(f.granter.grants[len(f.granter.grants)-1].Permissions, "iam.googleapis.com/workloadIdentityPools.create") {
		t.Errorf("the pool's grant: %s", pool.Status)
	}

	// What applies above the project is left out of a grant and reported as such. It is not
	// what this check is about, also where Google's table marks it as not supported.
	org, _, err := f.svc.Create(ctx, f.token(map[string]any{"run_id": "4"}), planWith(t, "google_project_organization_policy", "google_pubsub_topic"))
	if err != nil || org.Status != StatusPending {
		t.Errorf("a plan with a permission above the project: %v", err)
	}

	// A workforce pool belongs to an organization. Its permissions are not what a project's
	// grant can give: the request is made, and they are among what is left out and reported.
	force, _, err := f.svc.Create(ctx, f.token(map[string]any{"run_id": "5"}), planWith(t, "google_iam_workforce_pool", "google_pubsub_topic"))
	if err != nil || force.Status != StatusPending || !slices.Contains(force.Permissions, "iam.googleapis.com/workforcePools.create") {
		t.Errorf("a plan with a workforce pool: %v", err)
	}

	// A change that needs only what applies above the project: a grant in the project would hold
	// nothing. That is said when the request arrives, and nobody is asked.
	bare := newFixture(t, strings.Replace(testConfig, "    extra: [storage.objects.get]\n", "", 1))
	_, _, err = bare.svc.Create(ctx, bare.token(nil), planWith(t, "google_billing_budget"))
	if status(err) != 422 || !strings.Contains(err.Error(), "applies above the project") || !strings.Contains(err.Error(), "my-project") {
		t.Errorf("a plan that needs only what is above the project: %v", err)
	}
	if len(bare.notes) != 0 {
		t.Errorf("approvers were told of a request that can grant nothing: %v", bare.notes)
	}
	// With something in the project beside it, the request is made as before, and the approver
	// is told before deciding what the grant will not hold.
	mixed, _, err := bare.svc.Create(ctx, bare.token(map[string]any{"run_id": "2"}), planWith(t, "google_billing_budget", "google_pubsub_topic"))
	if err != nil || mixed.Status != StatusPending || !slices.Contains(mixed.AboveProject, "billing.budgets.create") || slices.Contains(mixed.AboveProject, "pubsub.topics.create") {
		t.Fatalf("a plan with a budget and a topic: %v, above the project %v", err, mixed.AboveProject)
	}
	if doc := statusDoc(bare.svc, mixed); !reflect.DeepEqual(doc["above_project"], mixed.AboveProject) {
		t.Errorf("what the run is told of what lies above the project: %v", doc["above_project"])
	}
	resp, err := http.Get(newServerURL(t, bare) + "/r/" + mixed.ID)
	if err != nil {
		t.Fatal(err)
	}
	text, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	for _, want := range []string{"above the project", "These are left out of the grant", "<code>billing.budgets.create</code>"} {
		if !strings.Contains(string(text), want) {
			t.Errorf("the page does not say %q", want)
		}
	}
	// The same on a target whose every grant carries something of the project: the grant is
	// made and holds that, which a run may need for its state, and the page says what is left
	// out. Whether the change gets the rest from elsewhere is not the service's to know.
	if only, _, err := f.svc.Create(ctx, f.token(map[string]any{"run_id": "30"}), planWith(t, "google_billing_budget")); err != nil || only.Status != StatusPending ||
		!slices.Contains(only.AboveProject, "billing.budgets.create") {
		t.Errorf("a plan that needs only what is above the project, on a target with an extra permission: %v", err)
	}
	f.notes = nil

	// What every grant of a target carries should be something a custom role can hold. A
	// policy whose extra permissions are not is still read: a policy in force has to go on
	// working for its other targets when the service is given a newer table. It is said, by
	// upds-broker check and when the service starts, and that target's requests are refused.
	for extra, want := range map[string]string{
		"gkehub.fleet.get":    "extra: gkehub.fleet.get cannot be held by a custom role (Google's table, read " + grant.GCPSupportRead() + "). Every request of target prod is refused for it",
		"storage.objects.get": "",
		"storage.buckets.fly": "extra: storage.buckets.fly is not in Google's list of permissions (read " + grant.GCPSupportRead() + "). If it is no permission, Google refuses every grant of target prod",
		// Above the project: no grant of the target will ever hold it, and that is said.
		"orgpolicy.policy.set":                  "extra: orgpolicy.policy.set applies above the project, at an organization, a folder or a billing account. No grant of target prod holds it",
		"iam.googleapis.com/workforcePools.get": "extra: iam.googleapis.com/workforcePools.get applies above the project",
	} {
		cfg, err := ParseConfig([]byte(strings.ReplaceAll(strings.Replace(testConfig, "    extra: [storage.objects.get]", "    extra: ["+extra+", storage.buckets.get]", 1), "ISSUER", "https://issuer.example")))
		if err != nil {
			t.Errorf("a policy with the extra permission %s is not read: %v", extra, err)
			continue
		}
		notes := cfg.Policy.Target("prod").ExtraNotes()
		if (want == "" && len(notes) != 0) || (want != "" && (len(notes) != 1 || !strings.HasPrefix(notes[0], want))) {
			t.Errorf("the notes on the extra permission %s: %v", extra, notes)
		}
	}
	if notes := (&Target{Name: "prod", Platform: "aws", Extra: []string{"gkehub.fleet.get"}}).ExtraNotes(); len(notes) != 0 {
		t.Errorf("a target on another platform: %v", notes)
	}
	// Such a target's own requests are refused, each with the permission named.
	fleet := newFixture(t, strings.Replace(testConfig, "extra: [storage.objects.get]", "extra: [storage.objects.get, gkehub.fleet.get]", 1))
	if _, _, err := fleet.svc.Create(ctx, fleet.token(nil), planWith(t, "google_pubsub_topic")); status(err) != 422 || !strings.Contains(err.Error(), "gkehub.fleet.get") {
		t.Errorf("a request of a target with an extra permission no custom role can hold: %v", err)
	}

	// A ceiling's pattern for the service speaks of these permissions too.
	denied := newFixture(t, strings.Replace(testConfig, "    extra: [storage.objects.get]", "    extra: [storage.objects.get]\n    ceiling:\n      deny: [\"iam.*\"]", 1))
	if _, _, err := denied.svc.Create(ctx, denied.token(nil), planWith(t, "google_iam_workload_identity_pool")); status(err) != 422 ||
		!strings.Contains(err.Error(), "outside the ceiling") || !strings.Contains(err.Error(), "iam.googleapis.com/workloadIdentityPools.create") {
		t.Errorf("a pool under a ceiling that denies iam.*: %v", err)
	}
}

// A proposed policy gives a target an extra permission that no custom role can hold. Every
// request of the target would fail once the policy is in force. The admins read that beside
// the change before they decide, and the log says it when the policy comes into force.
func TestAProposedPolicySaysWhatACustomRoleCannotHold(t *testing.T) {
	f := policyFixture(t)
	var log bytes.Buffer
	f.svc.Log = slog.New(slog.NewTextHandler(&log, nil))
	next := strings.Replace(testPolicy, "    approvals: 1\n    approvals_risky: 1\n", "    approvals: 1\n    approvals_risky: 1\n    extra: [storage.objects.get, gkehub.fleet.get, storage.buckets.fly]\n", 1)
	r := f.propose(t, next, nil)
	var notes []string
	for _, n := range r.Policy.Notes {
		notes = append(notes, n.Text)
	}
	joined := strings.Join(notes, "\n")
	for _, want := range []string{
		"target prod: extra: gkehub.fleet.get cannot be held by a custom role (Google's table, read " + grant.GCPSupportRead() + "). Every request of target prod is refused for it",
		"target prod: extra: storage.buckets.fly is not in Google's list of permissions",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("the admins are not told %q:\n%s", want, joined)
		}
	}
	for _, name := range []string{"alice", "bob"} {
		if r.Status == StatusPending {
			var err error
			if r, err = approve(f, r, name); err != nil {
				t.Fatal(err)
			}
		}
	}
	if r.Status != StatusApplied {
		t.Fatalf("the proposal: %s", r.Status)
	}
	if !strings.Contains(log.String(), "event=policy.extra") || !strings.Contains(log.String(), "gkehub.fleet.get cannot be held by a custom role") {
		t.Errorf("the log does not say it when the policy comes into force:\n%s", log.String())
	}
	// A policy with nothing of the kind gets no such note and no such line.
	g := policyFixture(t)
	var quiet bytes.Buffer
	g.svc.Log = slog.New(slog.NewTextHandler(&quiet, nil))
	plain := g.propose(t, strings.Replace(testPolicy, "    approvals: 1\n    approvals_risky: 1\n", "    approvals: 1\n    approvals_risky: 1\n    extra: [storage.objects.get]\n", 1), nil)
	for _, n := range plain.Policy.Notes {
		if strings.Contains(n.Text, "extra:") && strings.Contains(n.Text, "custom role") {
			t.Errorf("a note for a policy with ordinary extra permissions: %s", n.Text)
		}
	}
	if strings.Contains(quiet.String(), "policy.extra") {
		t.Errorf("a line for a policy with ordinary extra permissions:\n%s", quiet.String())
	}
}

package broker

import (
	"context"
	"encoding/json"
	"io"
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
	// With something in the project beside it, the request is made as before.
	if r, _, err := bare.svc.Create(ctx, bare.token(map[string]any{"run_id": "2"}), planWith(t, "google_billing_budget", "google_pubsub_topic")); err != nil || r.Status != StatusPending {
		t.Errorf("a plan with a budget and a topic: %v", err)
	}

	// What every grant of a target carries has to be something a custom role can hold. A policy
	// whose extra permissions are not is refused when it is read, and not by every request.
	for extra, want := range map[string]string{
		"gkehub.fleet.get":                      "extra: gkehub.fleet.get cannot be held by a custom role (Google's table, read " + grant.GCPSupportRead() + ")",
		"storage.objects.get":                   "",
		"storage.buckets.fly":                   "", // not in the table: said by upds-broker check, not refused
		"orgpolicy.policy.set":                  "", // above the project: left out of a grant anyway
		"iam.googleapis.com/workforcePools.get": "",
	} {
		_, err := ParseConfig([]byte(strings.ReplaceAll(strings.Replace(testConfig, "    extra: [storage.objects.get]", "    extra: ["+extra+", storage.buckets.get]", 1), "ISSUER", "https://issuer.example")))
		if (err == nil) != (want == "") || (err != nil && !strings.Contains(err.Error(), want)) {
			t.Errorf("a policy with the extra permission %s: %v", extra, err)
		}
	}

	// A ceiling's pattern for the service speaks of these permissions too.
	denied := newFixture(t, strings.Replace(testConfig, "    extra: [storage.objects.get]", "    extra: [storage.objects.get]\n    ceiling:\n      deny: [\"iam.*\"]", 1))
	if _, _, err := denied.svc.Create(ctx, denied.token(nil), planWith(t, "google_iam_workload_identity_pool")); status(err) != 422 ||
		!strings.Contains(err.Error(), "outside the ceiling") || !strings.Contains(err.Error(), "iam.googleapis.com/workloadIdentityPools.create") {
		t.Errorf("a pool under a ceiling that denies iam.*: %v", err)
	}
}

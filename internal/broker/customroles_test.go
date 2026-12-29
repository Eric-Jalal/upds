package broker

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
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
	// made, and the approver is shown the name and what follows if it is none.
	r, _, err := f.svc.Create(ctx, f.token(map[string]any{"run_id": "2"}), planWith(t, "google_cloud_run_domain_mapping"))
	if err != nil || r.Status != StatusPending || !slices.Contains(r.Unlisted, "run.domainmappings.create") {
		t.Fatalf("a plan with a permission the table does not have: %v, %+v", err, r)
	}
	resp, err := http.Get(newServerURL(t, f) + "/r/" + r.ID)
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	for _, want := range []string{"not in Google's list of permissions", "Google's list was read on " + grant.GCPSupportRead(), "Google refuses the whole grant after the approval", "<code>run.domainmappings.create</code>"} {
		if !strings.Contains(string(page), want) {
			t.Errorf("the page does not say %q", want)
		}
	}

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

	// A ceiling's pattern for the service speaks of these permissions too.
	denied := newFixture(t, strings.Replace(testConfig, "    extra: [storage.objects.get]", "    extra: [storage.objects.get]\n    ceiling:\n      deny: [\"iam.*\"]", 1))
	if _, _, err := denied.svc.Create(ctx, denied.token(nil), planWith(t, "google_iam_workload_identity_pool")); status(err) != 422 ||
		!strings.Contains(err.Error(), "outside the ceiling") || !strings.Contains(err.Error(), "iam.googleapis.com/workloadIdentityPools.create") {
		t.Errorf("a pool under a ceiling that denies iam.*: %v", err)
	}
}

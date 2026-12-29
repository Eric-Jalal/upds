package doctor

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeGCP answers the doctor's three reads from a made-up project and writes down every request.
type fakeGCP struct {
	mu       sync.Mutex
	project  map[string]any // the project's allow policy
	account  map[string]any // the deploy service account's allow policy
	keys     []map[string]any
	requests []string
}

func (f *fakeGCP) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	body, _ := io.ReadAll(req.Body)
	f.requests = append(f.requests, req.Method+" "+req.URL.RequestURI())
	var answer any
	switch {
	case req.Method == http.MethodPost && req.URL.Path == "/crm/projects/shop-prod:getIamPolicy":
		if !strings.Contains(string(body), `"requestedPolicyVersion":3`) {
			http.Error(w, `{"error":{"message":"conditions need policy version 3"}}`, http.StatusBadRequest)
			return
		}
		answer = f.project
	case req.Method == http.MethodPost && req.URL.Path == "/iam/projects/-/serviceAccounts/terraform-apply@shop-prod.iam.gserviceaccount.com:getIamPolicy":
		answer = f.account
	case req.Method == http.MethodGet && req.URL.Path == "/iam/projects/-/serviceAccounts/terraform-apply@shop-prod.iam.gserviceaccount.com/keys":
		answer = map[string]any{"keys": f.keys}
	default:
		http.Error(w, `{"error":{"message":"not a call the doctor makes"}}`, http.StatusNotFound)
		return
	}
	_ = json.NewEncoder(w).Encode(answer)
}

const (
	gcpApply  = "serviceAccount:terraform-apply@shop-prod.iam.gserviceaccount.com"
	gcpBroker = "serviceAccount:upds-broker@shop-prod.iam.gserviceaccount.com"
	gcpPipes  = "principalSet://iam.googleapis.com/projects/774/locations/global/workloadIdentityPools/upds-ci/attribute.repository/acme/infra"
	gcpOnly   = `api.getAttribute('iam.googleapis.com/modifiedGrantsByRole', []).hasOnly(["projects/shop-prod/roles/upds_prod","projects/shop-prod/roles/upds_prod_1"])`
)

func binding(role, condition string, members ...string) map[string]any {
	b := map[string]any{"role": role, "members": members}
	if condition != "" {
		b["condition"] = map[string]any{"title": "t", "expression": condition}
	}
	return b
}

// goodProject is a project set up the way deploy/gcp-cloud-run does it.
func goodProject() *fakeGCP {
	return &fakeGCP{
		project: map[string]any{"version": 3, "bindings": []any{
			binding("roles/owner", "", "user:ada@example.com"),
			binding("roles/iam.roleAdmin", "", gcpBroker),
			binding("roles/resourcemanager.projectIamAdmin", gcpOnly, gcpBroker),
		}},
		account: map[string]any{"bindings": []any{binding("roles/iam.workloadIdentityUser", "", gcpPipes)}},
	}
}

func (f *fakeGCP) add(b map[string]any) {
	f.project["bindings"] = append(f.project["bindings"].([]any), b)
}

func diagnoseGCP(t *testing.T, f *fakeGCP, member string) *Report {
	t.Helper()
	srv := httptest.NewServer(f)
	defer srv.Close()
	api := &GCPReader{Client: srv.Client(), IAMBase: srv.URL + "/iam/", CRMBase: srv.URL + "/crm/"}
	r, err := GCP(context.Background(), api, GCPSetup{Project: "shop-prod", Member: member, Grantor: gcpBroker, Now: doctorNow})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func has(r *Report, part, status, want string) bool {
	for _, c := range checks(r, part, status) {
		if strings.Contains(c.What, want) {
			return true
		}
	}
	return false
}

func TestGCPSetupOfTheModuleIsHealthy(t *testing.T) {
	f := goodProject()
	r := diagnoseGCP(t, f, gcpApply)
	if !r.Healthy() {
		t.Fatalf("the module's own setup is reported as broken:\n%s", text(r))
	}
	for part, want := range map[string]string{
		PartEmpty:   "holds no role on the project outside a grant",
		PartBecome:  "pipelines of the pool upds-ci with attribute.repository/acme/infra",
		PartGrantor: "may bind 2 grant role(s) and no other role",
		PartEnds:    "no grant is bound",
	} {
		if !has(r, part, OK, want) {
			t.Errorf("%q: no passed check that says %q:\n%s", part, want, text(r))
		}
	}
	// What stays weak or unread in a sound setup is said, not hidden.
	if !has(r, PartGrantor, Warn, "every custom role of the project") {
		t.Errorf("the reach of Role Administrator is not reported:\n%s", text(r))
	}
	if !has(r, PartOneRun, Warn, "every run that can become the account") {
		t.Errorf("the one-run limit of a service account is not reported:\n%s", text(r))
	}
	if !has(r, PartCeiling, Unknown, "organisation policies were not read") || len(checks(r, PartCeiling, OK)) != 0 {
		t.Errorf("the unread ceiling is not reported as not judged:\n%s", text(r))
	}
	for _, req := range f.requests {
		if strings.Contains(req, "setIamPolicy") || strings.HasPrefix(req, "PUT") || strings.HasPrefix(req, "PATCH") || strings.HasPrefix(req, "DELETE") {
			t.Errorf("the doctor made a call that is not a read: %s", req)
		}
	}
	if len(f.requests) != 3 {
		t.Errorf("the doctor made %d requests, want 3: %v", len(f.requests), f.requests)
	}
}

func TestGCPGrants(t *testing.T) {
	f := goodProject()
	f.add(binding("projects/shop-prod/roles/upds_prod", `request.time < timestamp("2027-01-12T10:35:00Z")`, gcpApply))
	f.add(binding("projects/shop-prod/roles/upds_prod_1", `request.time < timestamp("2027-01-10T08:00:00Z")`, gcpApply))
	r := diagnoseGCP(t, f, gcpApply)
	if !r.Healthy() || !has(r, PartEnds, OK, "live until 2027-01-12T10:35:00Z") || !has(r, PartEnds, OK, "ended at 2027-01-10T08:00:00Z") {
		t.Errorf("a live grant and an ended one reported as:\n%s", text(r))
	}
	if !has(r, PartEmpty, OK, "no role on the project outside a grant") {
		t.Errorf("a grant was counted as a standing role:\n%s", text(r))
	}

	f = goodProject()
	f.add(binding("projects/shop-prod/roles/upds_prod", "", gcpApply))
	f.add(binding("projects/shop-prod/roles/upds_prod_1", "", "user:eve@example.com"))
	r = diagnoseGCP(t, f, gcpApply)
	if !has(r, PartEnds, Fail, "with no end") {
		t.Errorf("a grant role bound with no end was not reported:\n%s", text(r))
	}
	if !has(r, PartCeiling, Fail, "upds_prod_1 to user:eve@example.com") {
		t.Errorf("a grant role bound to someone else was not reported:\n%s", text(r))
	}
}

func TestGCPStandingRightsAndWaysIn(t *testing.T) {
	f := goodProject()
	f.add(binding("roles/editor", "", gcpApply, "user:bob@example.com"))
	f.add(binding("roles/iam.serviceAccountTokenCreator", "", "group:platform@example.com"))
	f.account["bindings"] = []any{
		binding("roles/iam.workloadIdentityUser", "", "principalSet://iam.googleapis.com/projects/774/locations/global/workloadIdentityPools/upds-ci/*"),
		binding("roles/iam.serviceAccountTokenCreator", "", "user:eve@example.com"),
		binding("roles/iam.serviceAccountUser", "", gcpBroker),
		binding("projects/shop-prod/roles/odd", "", "user:carol@example.com"),
	}
	f.keys = []map[string]any{{"name": "k1"}, {"name": "k2", "disabled": true}}
	r := diagnoseGCP(t, f, gcpApply)
	if r.Healthy() {
		t.Fatal("reported as healthy")
	}
	for _, c := range []struct{ part, status, want string }{
		{PartEmpty, Fail, "standing roles on the project: roles/editor"},
		{PartBecome, Fail, "every identity of the pool upds-ci"},
		{PartBecome, Fail, "user:eve@example.com holds roles/iam.serviceAccountTokenCreator"},
		{PartBecome, Fail, "1 long-lived key(s)"},
		{PartBecome, Warn, "no pipeline can become"},
		{PartBecome, Warn, "group:platform@example.com (roles/iam.serviceAccountTokenCreator)"},
		{PartBecome, Unknown, "user:carol@example.com holds projects/shop-prod/roles/odd"},
		{PartGrantor, Fail, "the grantor holds roles/iam.serviceAccountUser on the deploy identity"},
	} {
		if !has(r, c.part, c.status, c.want) {
			t.Errorf("no %s check under %q that says %q:\n%s", c.status, c.part, c.want, text(r))
		}
	}
}

func TestGCPGrantorThatCanDoMore(t *testing.T) {
	for name, c := range map[string]struct {
		bindings []map[string]any
		status   string
		want     string
	}{
		"binds any role": {
			[]map[string]any{binding("roles/resourcemanager.projectIamAdmin", "", gcpBroker)},
			Fail, "may bind any role of the project to anyone, itself included"},
		"binds roles that are not grant roles": {
			[]map[string]any{binding("roles/resourcemanager.projectIamAdmin", `api.getAttribute('iam.googleapis.com/modifiedGrantsByRole', []).hasOnly(['projects/shop-prod/roles/upds_prod','roles/owner'])`, gcpBroker)},
			Fail, "may also bind roles that are not grant roles: roles/owner"},
		"a condition joined with another": {
			[]map[string]any{binding("roles/resourcemanager.projectIamAdmin", gcpOnly+` || request.time < timestamp("2030-01-01T00:00:00Z")`, gcpBroker)},
			Unknown, "is not the one upds sets"},
		"owner": {
			[]map[string]any{binding("roles/resourcemanager.projectIamAdmin", gcpOnly, gcpBroker), binding("roles/owner", "", gcpBroker)},
			Fail, "the grantor holds roles/owner"},
		"can run as every account": {
			[]map[string]any{binding("roles/resourcemanager.projectIamAdmin", gcpOnly, gcpBroker), binding("roles/iam.serviceAccountUser", "", gcpBroker)},
			Fail, "it can run as every service account"},
		"holds a grant role itself": {
			[]map[string]any{binding("roles/resourcemanager.projectIamAdmin", gcpOnly, gcpBroker), binding("projects/shop-prod/roles/upds_prod", "", gcpBroker)},
			Fail, "the grantor holds the grant role projects/shop-prod/roles/upds_prod itself"},
		"cannot bind": {
			[]map[string]any{binding("roles/iam.roleAdmin", "", gcpBroker)},
			Fail, "cannot bind a grant role"},
		"other roles": {
			[]map[string]any{binding("roles/resourcemanager.projectIamAdmin", gcpOnly, gcpBroker), binding("roles/logging.logWriter", "", gcpBroker)},
			Unknown, "roles/logging.logWriter"},
	} {
		f := goodProject()
		f.project["bindings"] = []any{}
		for _, b := range c.bindings {
			f.add(b)
		}
		r := diagnoseGCP(t, f, gcpApply)
		if !has(r, PartGrantor, c.status, c.want) {
			t.Errorf("%s: no %s grantor check that says %q:\n%s", name, c.status, c.want, text(r))
		}
		if c.status == Fail && (r.Healthy() || len(checks(r, PartGrantor, OK)) != 0) {
			t.Errorf("%s: the grantor is also reported as sound:\n%s", name, text(r))
		}
	}
}

func TestGCPGrantToTheRunItself(t *testing.T) {
	f := goodProject()
	member := "principalSet://iam.googleapis.com/projects/774/locations/global/workloadIdentityPools/upds-ci/attribute.run_id/{run_id}"
	f.add(binding("projects/shop-prod/roles/upds_prod", `request.time < timestamp("2027-01-12T10:35:00Z")`,
		"principalSet://iam.googleapis.com/projects/774/locations/global/workloadIdentityPools/upds-ci/attribute.run_id/9001"))
	r := diagnoseGCP(t, f, member)
	if !r.Healthy() || !has(r, PartOneRun, OK, "a grant names the run") || !has(r, PartEnds, OK, "live until") {
		t.Errorf("a grant to one run reported as:\n%s", text(r))
	}
	if len(f.requests) != 1 {
		t.Errorf("with no service account there is one read to make, got %v", f.requests)
	}
}

func TestGCPErrorsAreNotAReport(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"error":{"message":"The caller does not have permission"}}`, http.StatusForbidden)
	}))
	defer srv.Close()
	api := &GCPReader{Client: srv.Client(), IAMBase: srv.URL + "/iam/", CRMBase: srv.URL + "/crm/"}
	_, err := GCP(context.Background(), api, GCPSetup{Project: "shop-prod", Member: gcpApply})
	if err == nil || !strings.Contains(err.Error(), "does not have permission") {
		t.Errorf("a refused read gave: %v", err)
	}
}

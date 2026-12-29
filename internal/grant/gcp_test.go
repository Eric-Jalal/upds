package grant

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeGoogle is a small in-memory IAM and Resource Manager with etag checks.
type fakeGoogle struct {
	mu         sync.Mutex
	roles      map[string]map[string]any
	policy     map[string]any
	etag       int
	conflicts  int // setIamPolicy answers 409 this many times first
	setCalls   int
	have       map[string]bool // what testIamPermissions reports
	lastUpdate string
}

func newFake() *fakeGoogle {
	return &fakeGoogle{roles: map[string]map[string]any{}, have: map[string]bool{},
		policy: map[string]any{
			"bindings":     []any{map[string]any{"role": "roles/viewer", "members": []any{"user:someone@example.com"}}},
			"auditConfigs": []any{map[string]any{"service": "allServices"}},
		}}
}

func (f *fakeGoogle) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	var in map[string]any
	_ = json.Unmarshal(body, &in)
	path := r.URL.Path
	reply := func(code int, v any) {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	switch {
	case strings.HasPrefix(path, "/iam/v1/projects/p-test-1/roles/") && r.Method == http.MethodGet:
		role, ok := f.roles[path]
		if !ok {
			reply(404, map[string]any{"error": map[string]any{"message": "role not found"}})
			return
		}
		reply(200, role)
	case path == "/iam/v1/projects/p-test-1/roles" && r.Method == http.MethodPost:
		role := in["role"].(map[string]any)
		role["etag"] = "r1"
		f.roles["/iam/v1/projects/p-test-1/roles/"+in["roleId"].(string)] = role
		reply(200, role)
	case strings.HasPrefix(path, "/iam/v1/projects/p-test-1/roles/") && r.Method == http.MethodPatch:
		role := f.roles[path]
		if role["etag"] != in["etag"] {
			reply(409, map[string]any{"error": map[string]any{"message": "etag mismatch"}})
			return
		}
		role["includedPermissions"] = in["includedPermissions"]
		role["etag"] = "r2"
		f.lastUpdate = r.URL.Query().Get("updateMask")
		reply(200, role)
	case strings.HasSuffix(path, ":getIamPolicy"):
		p := clone(f.policy)
		p["etag"] = fmt.Sprintf("e%d", f.etag)
		reply(200, p)
	case strings.HasSuffix(path, ":setIamPolicy"):
		f.setCalls++
		if f.conflicts > 0 {
			f.conflicts--
			f.etag++ // someone else wrote
			reply(409, map[string]any{"error": map[string]any{"message": "concurrent policy change"}})
			return
		}
		p := in["policy"].(map[string]any)
		if p["etag"] != fmt.Sprintf("e%d", f.etag) {
			reply(409, map[string]any{"error": map[string]any{"message": "stale etag"}})
			return
		}
		f.etag++
		delete(p, "etag")
		f.policy = p
		reply(200, p)
	case strings.HasSuffix(path, ":testIamPermissions"):
		var out []string
		for _, p := range in["permissions"].([]any) {
			if f.have[p.(string)] {
				out = append(out, p.(string))
			}
		}
		reply(200, map[string]any{"permissions": out})
	default:
		reply(404, map[string]any{"error": map[string]any{"message": "unexpected " + r.Method + " " + path}})
	}
}

func clone(m map[string]any) map[string]any {
	b, _ := json.Marshal(m)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	return out
}

func newClient(t *testing.T, f *fakeGoogle) *GCP {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	return &GCP{Client: srv.Client(), IAMBase: srv.URL + "/iam/v1/", CRMBase: srv.URL + "/crm/v1/", Now: func() time.Time { return now }}
}

var request = GCPRequest{Project: "p-test-1", Member: "serviceAccount:deployer@p-test-1.iam.gserviceaccount.com",
	RoleID: "upds_apply", Permissions: []string{"pubsub.topics.create", "pubsub.topics.get"}, TTL: time.Hour, Reason: "PR 42"}

func TestGrantCreatesRoleAndTimeBoxedBinding(t *testing.T) {
	f := newFake()
	g := newClient(t, f)
	rec, err := g.Grant(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	role := f.roles["/iam/v1/projects/p-test-1/roles/upds_apply"]
	if role == nil || len(role["includedPermissions"].([]any)) != 2 {
		t.Fatalf("role not created with the permissions: %v", role)
	}
	if _, ok := f.policy["auditConfigs"]; !ok {
		t.Fatal("auditConfigs were dropped from the project policy")
	}
	bindings := f.policy["bindings"].([]any)
	if len(bindings) != 2 {
		t.Fatalf("want the existing binding plus the grant, got %v", bindings)
	}
	cond := bindings[1].(map[string]any)["condition"].(map[string]any)
	if cond["expression"] != `request.time < timestamp("2026-12-16T11:00:00Z")` {
		t.Errorf("expiry condition: %v", cond["expression"])
	}
	if !strings.HasPrefix(cond["title"].(string), titlePrefix) || cond["title"] != titlePrefix+rec.ID {
		t.Errorf("title %v", cond["title"])
	}
	if f.policy["version"] != float64(3) {
		t.Errorf("policy version %v, want 3", f.policy["version"])
	}
}

func TestGrantReplacesPermissionsOfExistingRole(t *testing.T) {
	f := newFake()
	f.roles["/iam/v1/projects/p-test-1/roles/upds_apply"] = map[string]any{"etag": "r1", "includedPermissions": []any{"storage.buckets.delete"}}
	g := newClient(t, f)
	if _, err := g.Grant(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	got := f.roles["/iam/v1/projects/p-test-1/roles/upds_apply"]["includedPermissions"].([]any)
	if len(got) != 2 || got[0] != "pubsub.topics.create" {
		t.Errorf("permissions not replaced: %v", got)
	}
	if !strings.Contains(f.lastUpdate, "includedPermissions") {
		t.Errorf("update mask %q", f.lastUpdate)
	}
}

func TestGrantRetriesOnConcurrentPolicyChange(t *testing.T) {
	f := newFake()
	f.conflicts = 2
	g := newClient(t, f)
	if _, err := g.Grant(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	if f.setCalls != 3 {
		t.Errorf("want 3 setIamPolicy attempts, got %d", f.setCalls)
	}
}

func TestRevokeRemovesOnlyUpdsBindings(t *testing.T) {
	f := newFake()
	g := newClient(t, f)
	rec, err := g.Grant(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	// A binding someone else made for the same member and role, without the upds title, stays.
	f.policy["bindings"] = append(f.policy["bindings"].([]any), map[string]any{
		"role": rec.Role, "members": []any{rec.Member}})
	// An expired upds binding from an earlier run goes.
	f.policy["bindings"] = append(f.policy["bindings"].([]any), map[string]any{
		"role": rec.Role, "members": []any{rec.Member},
		"condition": map[string]any{"title": titlePrefix + "old", "expression": `request.time < timestamp("2026-12-15T00:00:00Z")`}})
	n, err := g.Revoke(context.Background(), rec)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Errorf("removed %d bindings, want 2", n)
	}
	bindings := f.policy["bindings"].([]any)
	if len(bindings) != 2 {
		t.Fatalf("want viewer and the foreign binding left, got %v", bindings)
	}
}

func TestRefusesPeopleAndBadInput(t *testing.T) {
	g := newClient(t, newFake())
	bad := []GCPRequest{}
	r := request
	r.Member = "user:alice@example.com"
	bad = append(bad, r)
	r = request
	r.TTL = 13 * time.Hour
	bad = append(bad, r)
	r = request
	r.Project = "Bad_Project"
	bad = append(bad, r)
	r = request
	r.Permissions = []string{"pubsub.topics.create", "not a permission"}
	bad = append(bad, r)
	for i, req := range bad {
		if _, err := g.Grant(context.Background(), req); err == nil {
			t.Errorf("case %d: expected a refusal", i)
		}
	}
}

func TestWaitReportsMissing(t *testing.T) {
	f := newFake()
	f.have["pubsub.topics.get"] = true
	g := newClient(t, f)
	missing, err := g.Wait(context.Background(), "p-test-1", []string{"pubsub.topics.get", "pubsub.topics.create"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(missing) != 1 || missing[0] != "pubsub.topics.create" {
		t.Errorf("missing %v", missing)
	}
}

func TestGrantRefusedWhileAnotherGrantIsLive(t *testing.T) {
	f := newFake()
	g := newClient(t, f)
	if _, err := g.Grant(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	other := request
	other.Permissions = []string{"storage.buckets.create"}
	if _, err := g.Grant(context.Background(), other); err == nil || !strings.Contains(err.Error(), "live grant") {
		t.Fatalf("second grant on the same role must be refused, got %v", err)
	}
	got := f.roles["/iam/v1/projects/p-test-1/roles/upds_apply"]["includedPermissions"].([]any)
	if len(got) != 2 || got[0] != "pubsub.topics.create" {
		t.Errorf("the refused grant changed the live grant's role: %v", got)
	}
}

func TestGrantDropsExpiredBindings(t *testing.T) {
	f := newFake()
	f.policy["bindings"] = append(f.policy["bindings"].([]any), map[string]any{
		"role": "projects/p-test-1/roles/upds_apply", "members": []any{request.Member},
		"condition": map[string]any{"title": titlePrefix + "old", "expression": `request.time < timestamp("2026-12-15T00:00:00Z")`}})
	g := newClient(t, f)
	if _, err := g.Grant(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	for _, b := range f.policy["bindings"].([]any) {
		cond, _ := b.(map[string]any)["condition"].(map[string]any)
		if cond != nil && cond["title"] == titlePrefix+"old" {
			t.Fatal("expired binding was not removed")
		}
	}
}

func TestGrantLeavesOutOrganizationLevelPermissions(t *testing.T) {
	f := newFake()
	g := newClient(t, f)
	r := request
	r.Permissions = []string{"pubsub.topics.create", "billing.resourceAssociations.create", "resourcemanager.folders.get"}
	rec, err := g.Grant(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.Permissions) != 1 || len(rec.NotGranted) != 2 {
		t.Errorf("granted %v, not granted %v", rec.Permissions, rec.NotGranted)
	}
}

func TestDefaultRoleID(t *testing.T) {
	if got := DefaultRoleID("serviceAccount:tf-apply@p.iam.gserviceaccount.com"); got != "upds_tf_apply" {
		t.Errorf("got %s", got)
	}
	a := DefaultRoleID("principal://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/subject/a")
	b := DefaultRoleID("principal://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/subject/b")
	if a == b || !strings.HasPrefix(a, "upds_") || len(a) > 64 {
		t.Errorf("principal role ids %s %s", a, b)
	}
}

func TestCustomRoles(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("pageToken") == "" {
			io.WriteString(w, `{"roles":[{"name":"projects/proj-one/roles/upds_prod"}],"nextPageToken":"x"}`)
			return
		}
		io.WriteString(w, `{"roles":[{"name":"projects/proj-one/roles/deployer"}]}`)
	}))
	defer srv.Close()
	g := NewGCP(srv.Client())
	g.IAMBase = srv.URL + "/v1/"
	names, err := g.CustomRoles(context.Background(), "proj-one")
	if err != nil || len(names) != 2 || names[1] != "projects/proj-one/roles/deployer" {
		t.Fatalf("%v %v", names, err)
	}
}

// A grant whose id is given by the caller can be bound twice: the second try finds the binding
// the first one made.
func TestGrantWithAGivenIDIsSafeToRepeat(t *testing.T) {
	f := newFake()
	g := newClient(t, f)
	req := request
	req.ID = "o-0123456789abcdef01234567"
	first, err := g.Grant(context.Background(), req)
	if err != nil || first.ID != req.ID {
		t.Fatalf("grant: %v %+v", err, first)
	}
	before := len(f.policy["bindings"].([]any))
	again, err := g.Grant(context.Background(), req)
	if err != nil {
		t.Fatalf("the same grant again: %v", err)
	}
	if got := len(f.policy["bindings"].([]any)); got != before || !again.Expires.Equal(first.Expires) {
		t.Errorf("the second try bound again: %d binding(s), was %d", got, before)
	}
	other := req
	other.ID = "o-fedcba9876543210fedcba98"
	if _, err := g.Grant(context.Background(), other); err == nil || !strings.Contains(err.Error(), "live grant") {
		t.Errorf("another grant on the same role: %v", err)
	}
	if n, err := g.Revoke(context.Background(), again); err != nil || n != 1 {
		t.Errorf("revoke by the second try's record: %d %v", n, err)
	}
}

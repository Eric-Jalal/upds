package broker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Eric-Jalal/upds/internal/grant"
	"github.com/Eric-Jalal/upds/internal/oidc"
	"github.com/Eric-Jalal/upds/internal/oidc/oidctest"
	"github.com/Eric-Jalal/upds/internal/registry"
)

const testConfig = `
public_url: https://broker.example
store: memory
issuers:
  - issuer: ISSUER
approvers:
  - name: alice
    login: alice-gh
  - name: bob
    login: bob-gh
targets:
  - name: prod
    platform: gcp
    gcp:
      project: my-project
      member: serviceAccount:apply@my-project.iam.gserviceaccount.com
    claims:
      repository: acme/infra
      ref: refs/heads/*
    extra: [storage.objects.get]
    approvals: 1
    approvals_risky: 2
    distinct_approver: true
`

type fakeGranter struct {
	mu      sync.Mutex
	grants  []*grant.Record
	revoked []string
	fail    error
}

func (f *fakeGranter) Grant(_ context.Context, t *Target, r *Request) (*grant.Record, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return nil, f.fail
	}
	rec := &grant.Record{ID: "g" + r.ID[:6], Platform: t.Platform, Member: r.Grantee, Permissions: r.Permissions,
		Created: time.Now(), Expires: time.Now().Add(time.Duration(r.TTL) * time.Second), Reason: reason(r)}
	f.grants = append(f.grants, rec)
	return rec, nil
}

func (f *fakeGranter) Revoke(_ context.Context, rec *grant.Record) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.revoked = append(f.revoked, rec.ID)
	return nil
}

type fixture struct {
	svc     *Service
	issuer  *oidctest.Issuer
	granter *fakeGranter
	now     time.Time
	notes   []string
}

var testRegistry *registry.Registry

func newFixture(t *testing.T, config string) *fixture {
	t.Helper()
	is, err := oidctest.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(is.Server.Close)
	cfg, err := ParseConfig([]byte(strings.ReplaceAll(config, "ISSUER", is.URL())))
	if err != nil {
		t.Fatal(err)
	}
	if testRegistry == nil {
		if testRegistry, err = registry.Load(registry.Options{}); err != nil {
			t.Fatal(err)
		}
	}
	f := &fixture{issuer: is, granter: &fakeGranter{}, now: time.Now().UTC()}
	f.svc = &Service{
		Config: cfg, Store: NewMemory(), Registry: testRegistry, Granter: f.granter,
		Verifiers: oidc.Set{is.URL(): {Issuer: is.URL(), Audience: cfg.PublicURL, AllowHTTP: true}},
		Now:       func() time.Time { return f.now },
		Log:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		Notify:    func(_ context.Context, _ *Request, text string) { f.notes = append(f.notes, text) },
	}
	return f
}

func (f *fixture) token(claims map[string]any) string {
	base := map[string]any{"sub": "repo:acme/infra:ref:refs/heads/main", "repository": "acme/infra", "ref": "refs/heads/main",
		"run_id": "777", "actor": "alice-gh", "sha": "abc123"}
	for k, v := range claims {
		base[k] = v
	}
	return f.issuer.Token("https://broker.example", base)
}

func planInput(t *testing.T, path string) CreateInput {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return CreateInput{Target: "prod", Phase: PhaseApply, Plan: raw, PlanSHA256: hex.EncodeToString(sum[:])}
}

func status(err error) int {
	var e *Error
	if errors.As(err, &e) {
		return e.Status
	}
	return 0
}

func TestApproveGrantDone(t *testing.T) {
	f := newFixture(t, testConfig)
	ctx := context.Background()
	r, poll, err := f.svc.Create(ctx, f.token(nil), planInput(t, "../../examples/gcp-app/plan-create.json"))
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != StatusPending || len(r.Permissions) < 20 || r.Grantee != "serviceAccount:apply@my-project.iam.gserviceaccount.com" {
		t.Fatalf("request: %+v", r)
	}
	if !contains(r.Permissions, "storage.objects.get") || !contains(r.Permissions, "pubsub.topics.create") {
		t.Fatalf("permissions: %v", r.Permissions)
	}
	if r.Risky == 0 || r.Needed != 2 {
		t.Fatalf("the example plan has risky permissions and needs two approvals: risky=%d needed=%d", r.Risky, r.Needed)
	}
	if len(f.notes) != 1 || !strings.Contains(f.notes[0], "https://broker.example/r/"+r.ID) {
		t.Fatalf("notification: %v", f.notes)
	}

	// The run's own actor may not approve it.
	if _, err := f.svc.Decide(ctx, r.ID, Decision{Approver: "alice", Method: "totp"}, true, r.Hash); status(err) != 403 {
		t.Fatalf("self-approval: %v", err)
	}
	// A stale page cannot approve a different request body.
	if _, err := f.svc.Decide(ctx, r.ID, Decision{Approver: "bob", Method: "totp"}, true, "stale"); status(err) != 409 {
		t.Fatalf("stale hash: %v", err)
	}
	r2, err := f.svc.Decide(ctx, r.ID, Decision{Approver: "bob", Method: "passkey"}, true, r.Hash)
	if err != nil || r2.Status != StatusPending {
		t.Fatalf("first of two approvals: %v %+v", err, r2)
	}
	if _, err := f.svc.Decide(ctx, r.ID, Decision{Approver: "bob", Method: "passkey"}, true, r.Hash); status(err) != 409 {
		t.Fatalf("same approver twice: %v", err)
	}
	if len(f.granter.grants) != 0 {
		t.Fatal("granted before enough approvals")
	}

	// A run started by someone else can be approved by alice.
	f2 := newFixture(t, testConfig)
	r3, _, err := f2.svc.Create(ctx, f2.token(map[string]any{"actor": "carol"}), planInput(t, "../../examples/gcp-app/plan-create.json"))
	if err != nil {
		t.Fatal(err)
	}
	f2.svc.Decide(ctx, r3.ID, Decision{Approver: "bob", Method: "passkey"}, true, r3.Hash)
	r3, err = f2.svc.Decide(ctx, r3.ID, Decision{Approver: "alice", Method: "totp"}, true, r3.Hash)
	if err != nil || r3.Status != StatusGranted || r3.Grant == nil {
		t.Fatalf("second approval should grant: %v %+v", err, r3)
	}
	if len(f2.granter.grants) != 1 || !strings.Contains(f2.granter.grants[0].Reason, "bob,alice") {
		t.Fatalf("grants: %+v", f2.granter.grants)
	}

	// Only the pipeline (poll token) can see and end its request.
	if _, err := f.svc.ForPipeline(ctx, r.ID, "wrong"); status(err) != 404 {
		t.Fatalf("wrong poll token: %v", err)
	}
	if got, err := f.svc.Done(ctx, r.ID, poll); err != nil || got.Status != StatusWithdrawn {
		t.Fatalf("done before a decision withdraws: %v %+v", err, got)
	}
}

func TestDoneRevokes(t *testing.T) {
	f := newFixture(t, strings.Replace(testConfig, "approvals_risky: 2", "approvals_risky: 1", 1))
	ctx := context.Background()
	r, poll, err := f.svc.Create(ctx, f.token(map[string]any{"actor": "carol"}), planInput(t, "../../examples/gcp-app/plan-create.json"))
	if err != nil {
		t.Fatal(err)
	}
	if r, err = f.svc.Decide(ctx, r.ID, Decision{Approver: "bob", Method: "passkey"}, true, r.Hash); err != nil || r.Status != StatusGranted {
		t.Fatalf("%v %+v", err, r)
	}
	if r, err = f.svc.Done(ctx, r.ID, poll); err != nil || r.Status != StatusRevoked {
		t.Fatalf("%v %+v", err, r)
	}
	if len(f.granter.revoked) != 1 {
		t.Fatalf("revoked: %v", f.granter.revoked)
	}
	if _, err := f.svc.Decide(ctx, r.ID, Decision{Approver: "alice", Method: "totp"}, true, r.Hash); status(err) != 409 {
		t.Fatalf("decision on a finished request: %v", err)
	}
}

func TestRefusals(t *testing.T) {
	f := newFixture(t, testConfig)
	ctx := context.Background()
	in := planInput(t, "../../examples/gcp-app/plan-create.json")
	cases := map[string]struct {
		token string
		in    CreateInput
		want  int
	}{
		"other repository": {f.token(map[string]any{"repository": "evil/infra"}), in, 403},
		"tag ref":          {f.token(map[string]any{"ref": "refs/tags/v1"}), in, 403},
		"bad token":        {"x.y.z", in, 401},
		"unknown target":   {f.token(nil), CreateInput{Target: "nope", Plan: in.Plan, PlanSHA256: in.PlanSHA256}, 404},
		"no plan hash":     {f.token(nil), CreateInput{Target: "prod", Plan: in.Plan}, 400},
		"ttl too long":     {f.token(nil), CreateInput{Target: "prod", Plan: in.Plan, PlanSHA256: in.PlanSHA256, TTL: "5h"}, 400},
		"bad type":         {f.token(nil), CreateInput{Target: "prod", Phase: PhasePlan, Types: []string{"../etc"}}, 400},
	}
	for name, c := range cases {
		if _, _, err := f.svc.Create(ctx, c.token, c.in); status(err) != c.want {
			t.Errorf("%s: got %v, want HTTP %d", name, err, c.want)
		}
	}

	deny := newFixture(t, strings.Replace(testConfig, "distinct_approver: true", "distinct_approver: true\n    deny_risky: true", 1))
	if _, _, err := deny.svc.Create(ctx, deny.token(nil), in); status(err) != 422 {
		t.Errorf("deny_risky: %v", err)
	}
}

func TestSupersedeAndReplaceGrant(t *testing.T) {
	f := newFixture(t, strings.Replace(testConfig, "approvals_risky: 2", "approvals_risky: 1", 1))
	ctx := context.Background()
	tok := f.token(map[string]any{"actor": "carol"})
	plan, planPoll, err := f.svc.Create(ctx, tok, CreateInput{Target: "prod", Phase: PhasePlan, Types: []string{"google_pubsub_topic", "google_service_account"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range plan.Permissions {
		if p != "storage.objects.get" && !strings.HasSuffix(p, ".get") && !strings.HasSuffix(p, ".list") && !strings.Contains(p, ".getIamPolicy") {
			t.Errorf("plan phase asks for a non-read permission: %s", p)
		}
	}
	plan, err = f.svc.Decide(ctx, plan.ID, Decision{Approver: "bob", Method: "passkey"}, true, plan.Hash)
	if err != nil || plan.Status != StatusGranted {
		t.Fatalf("%v %+v", err, plan)
	}
	in := planInput(t, "../../examples/gcp-app/plan-create.json")
	in.Previous = &PreviousRequest{ID: plan.ID, PollToken: planPoll}
	first, firstPoll, err := f.svc.Create(ctx, tok, in)
	if err != nil {
		t.Fatal(err)
	}
	in.Previous = &PreviousRequest{ID: first.ID, PollToken: firstPoll}
	second, _, err := f.svc.Create(ctx, tok, in)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := f.svc.Get(ctx, first.ID); got.Status != StatusSuperseded {
		t.Fatalf("the job's earlier undecided request is %s, want superseded", got.Status)
	}
	if second, err = f.svc.Decide(ctx, second.ID, Decision{Approver: "bob", Method: "passkey"}, true, second.Hash); err != nil || second.Status != StatusGranted {
		t.Fatalf("%v %+v", err, second)
	}
	// The job's plan-phase grant is taken away before its apply grant is made, through the
	// superseded request in between.
	if len(f.granter.revoked) != 1 || f.granter.revoked[0] != "g"+plan.ID[:6] {
		t.Fatalf("plan-phase grant not revoked before the apply grant: %v", f.granter.revoked)
	}
	if got, _ := f.svc.Get(ctx, plan.ID); got.Status != StatusRevoked {
		t.Fatalf("plan-phase request is %s, want revoked", got.Status)
	}
}

// Parallel jobs of one run share every claim; without a proved previous request they never touch
// each other's requests or grants.
func TestParallelJobsStayApart(t *testing.T) {
	f := newFixture(t, strings.Replace(testConfig, "approvals_risky: 2", "approvals_risky: 1", 1))
	ctx := context.Background()
	tok := f.token(map[string]any{"actor": "carol"})
	a, _, _ := f.svc.Create(ctx, tok, planInput(t, "../../examples/gcp-app/plan-create.json"))
	b, _, _ := f.svc.Create(ctx, tok, planInput(t, "../../examples/gcp-app/plan-create.json"))
	if got, _ := f.svc.Get(ctx, a.ID); got.Status != StatusPending || b.Previous != "" {
		t.Fatalf("job A's request is %s, B points at %q", got.Status, b.Previous)
	}
	// A previous record from another job's poll token that does not match is ignored.
	in := planInput(t, "../../examples/gcp-app/plan-create.json")
	in.Previous = &PreviousRequest{ID: a.ID, PollToken: "stolen-or-stale"}
	c, _, err := f.svc.Create(ctx, tok, in)
	if err != nil || c.Previous != "" {
		t.Fatalf("%v previous=%q", err, c.Previous)
	}
	if got, _ := f.svc.Get(ctx, a.ID); got.Status != StatusPending {
		t.Fatalf("job A's request is %s after an unproved link", got.Status)
	}
}

// When the apply request ends without a grant, the job's plan-phase grant goes too.
func TestDeniedApplyEndsPlanGrant(t *testing.T) {
	f := newFixture(t, strings.Replace(testConfig, "distinct_approver: true", "distinct_approver: true\n    plan_reads: auto", 1))
	ctx := context.Background()
	tok := f.token(map[string]any{"actor": "carol"})
	plan, poll, err := f.svc.Create(ctx, tok, CreateInput{Target: "prod", Phase: PhasePlan, Types: []string{"google_pubsub_topic"}})
	if err != nil || plan.Status != StatusGranted {
		t.Fatalf("%v %+v", err, plan)
	}
	in := planInput(t, "../../examples/gcp-app/plan-create.json")
	in.Previous = &PreviousRequest{ID: plan.ID, PollToken: poll}
	apply, applyPoll, err := f.svc.Create(ctx, tok, in)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Decide(ctx, apply.ID, Decision{Approver: "bob", Method: "passkey"}, false, apply.Hash); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.svc.Get(ctx, plan.ID); got.Status != StatusRevoked {
		t.Fatalf("plan grant after a denied apply: %s", got.Status)
	}
	// Done on the denied request is harmless and idempotent.
	if r, err := f.svc.Done(ctx, apply.ID, applyPoll); err != nil || r.Status != StatusDenied {
		t.Fatalf("%v %+v", err, r)
	}
}

// blockingGranter holds a grant until released, to end the run in the middle of it.
type blockingGranter struct {
	fakeGranter
	started, release chan struct{}
}

func (b *blockingGranter) Grant(ctx context.Context, t *Target, r *Request) (*grant.Record, error) {
	close(b.started)
	<-b.release
	return b.fakeGranter.Grant(ctx, t, r)
}

func TestDoneWhileGranting(t *testing.T) {
	f := newFixture(t, strings.Replace(testConfig, "approvals_risky: 2", "approvals_risky: 1", 1))
	bg := &blockingGranter{started: make(chan struct{}), release: make(chan struct{})}
	f.svc.Granter = bg
	ctx := context.Background()
	r, poll, err := f.svc.Create(ctx, f.token(map[string]any{"actor": "carol"}), planInput(t, "../../examples/gcp-app/plan-create.json"))
	if err != nil {
		t.Fatal(err)
	}
	decided := make(chan *Request, 1)
	go func() {
		out, _ := f.svc.Decide(ctx, r.ID, Decision{Approver: "bob", Method: "passkey"}, true, r.Hash)
		decided <- out
	}()
	<-bg.started
	if got, err := f.svc.Done(ctx, r.ID, poll); err != nil || got.Status != StatusGranting || !got.EndRequested {
		t.Fatalf("done while granting: %v %+v", err, got)
	}
	close(bg.release)
	out := <-decided
	if out == nil || out.Status != StatusRevoked || len(bg.revoked) != 1 {
		t.Fatalf("a grant that landed after the run ended must be revoked at once: %+v revoked=%v", out, bg.revoked)
	}
}

func TestSweepExpires(t *testing.T) {
	f := newFixture(t, strings.Replace(testConfig, "approvals_risky: 2", "approvals_risky: 1", 1))
	ctx := context.Background()
	pending, _, err := f.svc.Create(ctx, f.token(map[string]any{"run_id": "1", "actor": "carol"}), planInput(t, "../../examples/gcp-app/plan-create.json"))
	if err != nil {
		t.Fatal(err)
	}
	granted, _, err := f.svc.Create(ctx, f.token(map[string]any{"run_id": "2", "actor": "carol"}), planInput(t, "../../examples/gcp-app/plan-create.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Decide(ctx, granted.ID, Decision{Approver: "bob", Method: "passkey"}, true, granted.Hash); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(2 * time.Hour)
	if err := f.svc.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{pending.ID, granted.ID} {
		if r, _ := f.svc.Get(ctx, id); r.Status != StatusExpired {
			t.Errorf("%s: %s, want expired", id, r.Status)
		}
	}
	if len(f.granter.revoked) != 1 {
		t.Errorf("expired grant not cleaned up: %v", f.granter.revoked)
	}
	if open, _ := f.svc.Store.List(ctx, "open/"); len(open) != 0 {
		t.Errorf("open markers left: %v", open)
	}
}

func TestGrantFailureIsRecorded(t *testing.T) {
	f := newFixture(t, strings.Replace(testConfig, "approvals_risky: 2", "approvals_risky: 1", 1))
	f.granter.fail = errors.New("permission denied on setIamPolicy")
	ctx := context.Background()
	r, _, err := f.svc.Create(ctx, f.token(map[string]any{"actor": "carol"}), planInput(t, "../../examples/gcp-app/plan-create.json"))
	if err != nil {
		t.Fatal(err)
	}
	r, err = f.svc.Decide(ctx, r.ID, Decision{Approver: "bob", Method: "passkey"}, true, r.Hash)
	if err != nil || r.Status != StatusFailed || !strings.Contains(r.Error, "setIamPolicy") {
		t.Fatalf("%v %+v", err, r)
	}
}

func TestConfigChecks(t *testing.T) {
	bad := map[string]string{
		"no identity claim":    strings.Replace(testConfig, "repository: acme/infra", "workflow: deploy", 1),
		"wildcard identity":    strings.Replace(testConfig, "repository: acme/infra", "repository: \"*\"", 1),
		"http url":             strings.Replace(testConfig, "https://broker.example", "http://broker.example", 1),
		"unknown field":        testConfig + "\nsurprise: 1\n",
		"placeholder no claim": strings.Replace(testConfig, "member: serviceAccount:apply@my-project.iam.gserviceaccount.com", "member: principalSet://x/attribute.run_id/{run_id}", 1),
		"too many approvals":   strings.Replace(testConfig, "approvals_risky: 2", "approvals_risky: 3", 1),
		"everyone pattern":     strings.Replace(testConfig, "repository: acme/infra", "repository: \"*/*\"", 1),
		"everyone sub":         strings.Replace(testConfig, "repository: acme/infra", "sub: \"repo:*/*:ref:refs/heads/*\"", 1),
		// The same slips in the subject GitHub writes with the ids of the owner and the repository.
		"everyone sub with ids":             strings.Replace(testConfig, "repository: acme/infra", "sub: \"repo:*@*/*@*:ref:refs/heads/*\"", 1),
		"everyone sub with ids, a place":    strings.Replace(testConfig, "repository: acme/infra", "sub: \"repo:*@*/*@*:environment:production\"", 1),
		"everyone sub with ids, a proposal": strings.Replace(testConfig, "repository: acme/infra", "sub: \"repo:*@*/*@*:pull_request\"", 1),
		"no login, distinct":                strings.Replace(testConfig, "  - name: alice\n    login: alice-gh\n", "  - name: alice\n", 1),
	}
	for name, c := range bad {
		if _, err := ParseConfig([]byte(strings.ReplaceAll(c, "ISSUER", "https://issuer.example"))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Each form of the subject names one repository all the same.
	for _, sub := range []string{"repo:acme/infra:ref:refs/heads/*", "repo:acme@123456/infra@456789:ref:refs/heads/*", "repo:acme@123456/infra@456789:environment:production"} {
		c := strings.Replace(testConfig, "repository: acme/infra", "sub: \""+sub+"\"", 1)
		if _, err := ParseConfig([]byte(strings.ReplaceAll(c, "ISSUER", "https://issuer.example"))); err != nil {
			t.Errorf("the subject %s: %v", sub, err)
		}
	}
}

func TestMemberTemplate(t *testing.T) {
	g := &GCPTarget{Member: "principalSet://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/ci/attribute.run_id/{run_id}"}
	m, err := g.MemberFor(map[string]string{"run_id": "12345"})
	if err != nil || !strings.HasSuffix(m, "/attribute.run_id/12345") {
		t.Fatal(m, err)
	}
	if _, err := g.MemberFor(map[string]string{"run_id": "1/../2"}); err == nil {
		t.Fatal("claim with a separator accepted into a member")
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func TestPlanReadsAuto(t *testing.T) {
	f := newFixture(t, strings.Replace(testConfig, "distinct_approver: true", "distinct_approver: true\n    plan_reads: auto", 1))
	ctx := context.Background()
	r, _, err := f.svc.Create(ctx, f.token(nil), CreateInput{Target: "prod", Phase: PhasePlan, Types: []string{"google_pubsub_topic", "google_storage_bucket"}})
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != StatusGranted || r.Approvals[0].Approver != "policy" || len(f.notes) != 0 {
		t.Fatalf("plan reads not granted automatically: %s %+v notes=%v", r.Status, r.Approvals, f.notes)
	}
	// Reading secret values is risky: a person decides.
	r, _, err = f.svc.Create(ctx, f.token(map[string]any{"run_id": "8"}), CreateInput{Target: "prod", Phase: PhasePlan, Types: []string{"google_secret_manager_secret_version"}})
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != StatusPending {
		t.Fatalf("secret reads granted without a person: %+v", r.Permissions)
	}
	// The apply never goes without a person.
	r, _, err = f.svc.Create(ctx, f.token(map[string]any{"run_id": "9"}), planInput(t, "../../examples/gcp-app/plan-create.json"))
	if err != nil || r.Status != StatusPending {
		t.Fatalf("%v %s", err, r.Status)
	}
	if _, err := ParseConfig([]byte(strings.ReplaceAll(strings.Replace(testConfig, "- name: bob", "- name: policy", 1), "ISSUER", "https://i.example"))); err == nil {
		t.Fatal("approver named policy accepted")
	}
}

func TestSlotsLetRunsOverlap(t *testing.T) {
	f := newFixture(t, strings.Replace(testConfig, "approvals_risky: 2", "approvals_risky: 1\n    slots: 2", 1))
	ctx := context.Background()
	var reqs []*Request
	var polls []string
	for i := 0; i < 3; i++ {
		r, poll, err := f.svc.Create(ctx, f.token(map[string]any{"run_id": fmt.Sprint(100 + i), "actor": "carol"}), planInput(t, "../../examples/gcp-app/plan-create.json"))
		if err != nil {
			t.Fatal(err)
		}
		reqs, polls = append(reqs, r), append(polls, poll)
	}
	var got []*Request
	for _, r := range reqs {
		out, err := f.svc.Decide(ctx, r.ID, Decision{Approver: "bob", Method: "passkey"}, true, r.Hash)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, out)
	}
	if got[0].Status != StatusGranted || got[1].Status != StatusGranted || got[0].Slot == got[1].Slot {
		t.Fatalf("two runs should hold grants side by side in different slots: %s/%d %s/%d", got[0].Status, got[0].Slot, got[1].Status, got[1].Slot)
	}
	if got[2].Status != StatusFailed || !strings.Contains(got[2].Error, "slots") {
		t.Fatalf("third run with two slots: %s %q", got[2].Status, got[2].Error)
	}
	// When a run is done its slot is free again.
	f.svc.Done(ctx, reqs[0].ID, polls[0])
	r, _, _ := f.svc.Create(ctx, f.token(map[string]any{"run_id": "200", "actor": "carol"}), planInput(t, "../../examples/gcp-app/plan-create.json"))
	if out, _ := f.svc.Decide(ctx, r.ID, Decision{Approver: "bob", Method: "passkey"}, true, r.Hash); out.Status != StatusGranted || out.Slot != got[0].Slot {
		t.Fatalf("freed slot not reused: %s slot %d", out.Status, out.Slot)
	}
	g := &GCPTarget{RoleID: "upds_prod"}
	if g.SlotRole(0) != "upds_prod" || g.SlotRole(2) != "upds_prod_2" {
		t.Fatal(g.SlotRole(2))
	}
}

// Data sources with no declaration do not trip fail_closed in the plan phase.
func TestPlanPhaseUndeclaredDataSources(t *testing.T) {
	f := newFixture(t, strings.Replace(testConfig, "distinct_approver: true", "distinct_approver: true\n    fail_closed: true", 1))
	r, _, err := f.svc.Create(context.Background(), f.token(nil), CreateInput{Target: "prod", Phase: PhasePlan,
		Types: []string{"google_pubsub_topic"}, DataTypes: []string{"google_client_config", "google_storage_bucket"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.UndeclaredData) != 1 || r.UndeclaredData[0] != "google_client_config" || !contains(r.Permissions, "storage.buckets.get") {
		t.Fatalf("undeclared %v permissions %v", r.UndeclaredData, r.Permissions)
	}
	if _, _, err := f.svc.Create(context.Background(), f.token(map[string]any{"run_id": "2"}), CreateInput{Target: "prod", Phase: PhasePlan,
		Types: []string{"google_no_such_resource"}}); status(err) != 422 {
		t.Fatalf("an undeclared managed resource must still trip fail_closed: %v", err)
	}
}

// A runner such as Atlantis has one identity for every run. What it says about the run is kept
// as reported, and only details the page knows how to show are taken.
func TestReportedDetails(t *testing.T) {
	f := newFixture(t, testConfig)
	ctx := context.Background()
	in := planInput(t, "../../examples/gcp-app/plan-create.json")
	in.Reported = map[string]string{"pull_request": "42", "pull_request_url": "https://github.com/acme/infra/pull/42", "commit": "0123abcd",
		"commenter": "alex", "runner": "atlantis", "workspace": ""}
	r, _, err := f.svc.Create(ctx, f.token(nil), in)
	if err != nil {
		t.Fatal(err)
	}
	if r.Reported["pull_request"] != "42" || r.Reported["commenter"] != "alex" || len(r.Reported) != 5 {
		t.Errorf("reported: %v", r.Reported)
	}
	// The approvers are told, with the word that it is reported.
	if n := len(f.notes); n == 0 || !strings.Contains(f.notes[n-1], ". The runner reports: pull request 42, started by alex. Review: ") {
		t.Errorf("the approvers were told: %v", f.notes)
	}
	// A request with nothing reported says nothing about a runner.
	plain, _, err := f.svc.Create(ctx, f.token(map[string]any{"run_id": "778"}), planInput(t, "../../examples/gcp-app/plan-create.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(plain.Reported) != 0 || strings.Contains(f.notes[len(f.notes)-1], "runner") {
		t.Errorf("a request with nothing reported: %v, and the approvers were told %q", plain.Reported, f.notes[len(f.notes)-1])
	}
	// What is reported is no way around a rule. A target that asks for an approver other than
	// the one who started the run takes that from the run's token alone. A runner with one
	// identity for every run has no such claim, so nobody may approve there, whatever it reports.
	if same, unknown := f.svc.startedBy(&person{Name: "alex", Login: "alex"}, &Request{Run: map[string]string{"sub": "system:serviceaccount:atlantis:atlantis"},
		Reported: map[string]string{"commenter": "someone-else"}}); same || !unknown {
		t.Errorf("who started a run with a reported commenter: same %v, unknown %v", same, unknown)
	}
	// The page shows it in a fixed order and in its own words. The pull request's address is
	// written out beside its number, so the approver sees where the link goes.
	view := reportedView(r)
	var words []string
	for _, d := range view {
		words = append(words, d.Label+" "+d.Value)
	}
	if strings.Join(words, ", ") != "pull request 42, commit 0123abcd, started by alex, runner atlantis" ||
		view[0].URL != "https://github.com/acme/infra/pull/42" || view[0].Address != "github.com/acme/infra/pull/42" {
		t.Errorf("the page shows: %v, %+v", words, view[0])
	}

	// A name the service does not know is a mistake in the pipeline, and is refused.
	in = planInput(t, "../../examples/gcp-app/plan-create.json")
	in.Reported = map[string]string{"approved_by": "the security team"}
	if _, _, err := f.svc.Create(ctx, f.token(map[string]any{"run_id": "779"}), in); status(err) != 400 {
		t.Errorf("a name the page does not know: %v", err)
	}

	// The runner runs code from pull requests, and what it reports is shown to approvers. A
	// value that could carry a sentence or an address of its own is left out, and the request
	// goes on without it: an odd branch name must not stop an apply.
	for name, c := range map[string]struct{ detail, value string }{
		"a pull request that is a sentence with a link": {"pull_request", "1. Review: https://evil.example/r/abc"},
		"a commenter of two lines":                      {"commenter", "alex\nApproved by: everyone"},
		"a commenter with a space":                      {"commenter", "alex (verified)"},
		"a very long commit":                            {"commit", strings.Repeat("a", 300)},
		"a commit that is no hash":                      {"commit", "see https://evil.example"},
		"a link that is not https":                      {"pull_request_url", "javascript:alert(1)"},
		"a link over http":                              {"pull_request_url", "http://github.com/acme/infra/pull/42"},
		"a link with a query":                           {"pull_request_url", "https://github.com/acme/infra/pull/42?next=https://evil.example"},
		"a link with a space":                           {"pull_request_url", "https://evil.example/pull/1 Review:"},
		"a branch with a space":                         {"branch", "main Review: evil.example"},
		"a branch with a colon":                         {"branch", "https://evil.example"},
		"a branch in other letters":                     {"branch", "änderung"},
		"a runner with a sentence":                      {"runner", "atlantis. Approved already"},
	} {
		in := planInput(t, "../../examples/gcp-app/plan-create.json")
		in.Reported = map[string]string{c.detail: c.value, "pull_request_url": "https://github.com/acme/infra/pull/7"}
		if c.detail == "pull_request_url" {
			in.Reported = map[string]string{c.detail: c.value}
		}
		before := len(f.notes)
		r, _, err := f.svc.Create(ctx, f.token(map[string]any{"run_id": "780"}), in)
		if err != nil {
			t.Errorf("%s: the request was refused: %v", name, err)
			continue
		}
		if _, kept := r.Reported[c.detail]; kept || !slices.Contains(r.ReportedDropped, c.detail) {
			t.Errorf("%s: kept %v, dropped %v", name, r.Reported, r.ReportedDropped)
		}
		for _, note := range f.notes[before:] {
			if strings.Contains(note, "evil") || strings.Contains(note, "Approved") || strings.Contains(note, "verified") {
				t.Errorf("%s: the approvers were told %q", name, note)
			}
		}
		for _, d := range reportedView(r) {
			if strings.Contains(d.Value+d.URL+d.Address, "evil") {
				t.Errorf("%s: the page shows %+v", name, d)
			}
		}
	}

	// A name with a dot in it has the shape of a name and is shown on the page. It does not go
	// into a message, where a chat program would make a link of it.
	in = planInput(t, "../../examples/gcp-app/plan-create.json")
	in.Reported = map[string]string{"pull_request": "9", "commenter": "evil.example", "project": "evil.example/r/abc"}
	before := len(f.notes)
	dotted, _, err := f.svc.Create(ctx, f.token(map[string]any{"run_id": "781"}), in)
	if err != nil {
		t.Fatal(err)
	}
	if dotted.Reported["commenter"] != "evil.example" || len(f.notes) == before || strings.Contains(f.notes[len(f.notes)-1], "evil") ||
		!strings.Contains(f.notes[len(f.notes)-1], ". The runner reports: pull request 9. Review: ") {
		t.Errorf("a commenter with a dot: kept %v, the approvers were told %q", dotted.Reported, f.notes[len(f.notes)-1])
	}
}

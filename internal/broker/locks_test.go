package broker

import (
	"context"
	"strings"
	"testing"
	"time"
)

func lockFixture(t *testing.T) *fixture {
	t.Helper()
	return newFixture(t, strings.Replace(testConfig, "approvals_risky: 2", "approvals_risky: 1\n    require_lock: true", 1))
}

func TestLocks(t *testing.T) {
	f := lockFixture(t)
	ctx := context.Background()
	head, head2 := strings.Repeat("a", 40), strings.Repeat("c", 40)
	tok := f.token(nil)
	l, err := f.svc.TakeLock(ctx, tok, "prod", LockInput{PR: 7, HeadSHA: head})
	if err != nil || l.PR != 7 || l.Repo != "acme/infra" || !l.Expires.After(f.now) {
		t.Fatalf("take: %v %+v", err, l)
	}
	// Another pull request is refused, and told who holds it.
	if _, err := f.svc.TakeLock(ctx, tok, "prod", LockInput{PR: 8, HeadSHA: head}); status(err) != 409 || !strings.Contains(err.Error(), "#7") {
		t.Fatalf("other pull request: %v", err)
	}
	// A plan for another head than the lock's is refused; for its head, recorded.
	plan := strings.Repeat("e", 64)
	if _, err := f.svc.RecordPlan(ctx, tok, "prod", LockInput{PR: 7, HeadSHA: head2, PlanSHA256: plan, RunID: "41"}); status(err) != 409 {
		t.Fatalf("plan for another head: %v", err)
	}
	if l, err = f.svc.RecordPlan(ctx, tok, "prod", LockInput{PR: 7, HeadSHA: head, PlanSHA256: plan, RunID: "41"}); err != nil || l.PlanRun != "41" {
		t.Fatalf("record: %v %+v", err, l)
	}
	// New commits: taking the lock again forgets the plan made for the old head.
	if l, _ = f.svc.TakeLock(ctx, tok, "prod", LockInput{PR: 7, HeadSHA: head2}); l.PlanSHA256 != "" {
		t.Fatalf("plan kept across a new head: %+v", l)
	}
	// A pipeline the target does not allow cannot touch the lock.
	if _, err := f.svc.GetLock(ctx, f.token(map[string]any{"repository": "evil/repo"}), "prod"); status(err) != 403 {
		t.Fatalf("stranger: %v", err)
	}
	// Release: not by another pull request, unless forced.
	if err := f.svc.ReleaseLock(ctx, tok, "prod", LockInput{PR: 8}); status(err) != 409 {
		t.Fatalf("release by another: %v", err)
	}
	if err := f.svc.ReleaseLock(ctx, tok, "prod", LockInput{PR: 8, Force: true}); err != nil {
		t.Fatal(err)
	}
	if l, _ := f.svc.GetLock(ctx, tok, "prod"); l != nil {
		t.Fatalf("still held: %+v", l)
	}
	if err := f.svc.ReleaseLock(ctx, tok, "prod", LockInput{PR: 7}); err != nil {
		t.Fatalf("releasing a free target: %v", err)
	}
	// An expired lock is free.
	f.svc.TakeLock(ctx, tok, "prod", LockInput{PR: 9, HeadSHA: head})
	f.now = f.now.Add(LockTTL + time.Minute)
	if l, err := f.svc.TakeLock(ctx, f.token(map[string]any{"run_id": "2"}), "prod", LockInput{PR: 10, HeadSHA: head}); err != nil || l.PR != 10 {
		t.Fatalf("after expiry: %v %+v", err, l)
	}
}

func TestRequireLock(t *testing.T) {
	f := lockFixture(t)
	ctx := context.Background()
	head := strings.Repeat("a", 40)
	in := planInput(t, "../../examples/gcp-app/plan-create.json")
	tok := f.token(map[string]any{"actor": "dave-gh"})
	// Without a pull request, or before /upds plan: refused before anyone is asked.
	if _, _, err := f.svc.Create(ctx, tok, in); status(err) != 409 || !strings.Contains(err.Error(), "require_lock") {
		t.Fatalf("no pull request: %v", err)
	}
	in.PR = 7
	if _, _, err := f.svc.Create(ctx, tok, in); status(err) != 409 || !strings.Contains(err.Error(), "/upds plan first") {
		t.Fatalf("no lock: %v", err)
	}
	f.svc.TakeLock(ctx, tok, "prod", LockInput{PR: 7, HeadSHA: head})
	// Plan-phase reads: the lock is enough.
	plan := CreateInput{Target: "prod", Phase: PhasePlan, Types: []string{"google_storage_bucket"}, PR: 7}
	if _, _, err := f.svc.Create(ctx, tok, plan); err != nil {
		t.Fatalf("plan phase under the lock: %v", err)
	}
	// Apply: only the plan /upds plan recorded.
	if _, _, err := f.svc.Create(ctx, tok, in); status(err) != 409 || !strings.Contains(err.Error(), "not the one /upds plan recorded") {
		t.Fatalf("unrecorded plan: %v", err)
	}
	f.svc.RecordPlan(ctx, tok, "prod", LockInput{PR: 7, HeadSHA: head, PlanSHA256: in.PlanSHA256, RunID: "41"})
	r, _, err := f.svc.Create(ctx, tok, in)
	if err != nil || r.PR != 7 {
		t.Fatalf("recorded plan: %v %+v", err, r)
	}
	// Another pull request's lock: refused.
	in.PR = 8
	if _, _, err := f.svc.Create(ctx, tok, in); status(err) != 409 || !strings.Contains(err.Error(), "held by pull request #7") {
		t.Fatalf("other pull request: %v", err)
	}
	if r, _ := approve(f, r, "alice"); r.Status != StatusGranted {
		t.Fatalf("%+v", r)
	}
}

func TestStoredPlans(t *testing.T) {
	f := lockFixture(t)
	ctx := context.Background()
	keys, _ := NewKeys("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	head := strings.Repeat("a", 40)
	tok := f.token(nil)
	plan := []byte("a saved plan with a secret")
	if _, err := f.svc.StorePlan(ctx, keys, tok, "prod", LockInput{PR: 7, HeadSHA: head, RunID: "1"}, plan); status(err) != 409 {
		t.Fatalf("a plan without the lock: %v", err)
	}
	f.svc.TakeLock(ctx, tok, "prod", LockInput{PR: 7, HeadSHA: head})
	if _, err := f.svc.StorePlan(ctx, keys, tok, "prod", LockInput{PR: 7, HeadSHA: strings.Repeat("c", 40), RunID: "1"}, plan); status(err) != 409 {
		t.Fatalf("a plan of another head: %v", err)
	}
	l, err := f.svc.StorePlan(ctx, keys, tok, "prod", LockInput{PR: 7, HeadSHA: head, RunID: "1"}, plan)
	if err != nil || len(l.PlanSHA256) != 64 {
		t.Fatalf("%v %+v", err, l)
	}
	got, sum, err := f.svc.FetchPlan(ctx, keys, tok, "prod", 7)
	if err != nil || string(got) != string(plan) || sum != l.PlanSHA256 {
		t.Fatalf("fetch: %v %q", err, got)
	}
	if _, _, err := f.svc.FetchPlan(ctx, keys, tok, "prod", 8); status(err) != 404 {
		t.Fatalf("fetch by another pull request: %v", err)
	}
	other, _ := NewKeys("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=")
	if _, _, err := f.svc.FetchPlan(ctx, other, tok, "prod", 7); err == nil {
		t.Fatal("opened with another broker key")
	}
	// A new plan replaces the old one, whose stored copy goes.
	l2, _ := f.svc.StorePlan(ctx, keys, tok, "prod", LockInput{PR: 7, HeadSHA: head, RunID: "2"}, []byte("plan two"))
	if names, _ := f.svc.Store.List(ctx, "plans/"); len(names) != 1 || !strings.Contains(names[0], l2.PlanSHA256) {
		t.Fatalf("stored plans: %v", names)
	}
	// The apply is bound to the stored plan's digest, computed by the broker.
	in := planInput(t, "../../examples/gcp-app/plan-create.json")
	in.PR = 7
	if _, _, err := f.svc.Create(ctx, f.token(map[string]any{"actor": "dave-gh"}), in); status(err) != 409 {
		t.Fatalf("an apply of another plan than the stored one: %v", err)
	}
}

func TestRequireLockNoted(t *testing.T) {
	old, _ := ParsePolicy([]byte(strings.Replace(testPolicy, "approvals_risky: 1", "approvals_risky: 1\n    require_lock: true", 1)))
	next, _ := ParsePolicy([]byte(testPolicy))
	ns := policyNotes(old, next)
	if len(ns) != 1 || !ns[0].Weakens || !strings.Contains(ns[0].Text, "require_lock true → false") {
		t.Fatalf("%+v", ns)
	}
}

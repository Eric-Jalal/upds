package broker

import (
	"context"
	"encoding/json"
	"os"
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
	if _, err := f.svc.RecordPlan(ctx, tok, "prod", LockInput{PR: 7, HeadSHA: head2, PlanSHA256: plan}); status(err) != 409 {
		t.Fatalf("plan for another head: %v", err)
	}
	if l, err = f.svc.RecordPlan(ctx, tok, "prod", LockInput{PR: 7, HeadSHA: head, PlanSHA256: plan}); err != nil || l.PlanRun != "777" {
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
	f.svc.RecordPlan(ctx, tok, "prod", LockInput{PR: 7, HeadSHA: head, PlanSHA256: in.PlanSHA256})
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
	planJSON, err := os.ReadFile("../../examples/gcp-app/plan-create.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.StorePlan(ctx, keys, tok, "prod", LockInput{PR: 7, HeadSHA: head}, plan, planJSON); status(err) != 409 {
		t.Fatalf("a plan without the lock: %v", err)
	}
	f.svc.TakeLock(ctx, tok, "prod", LockInput{PR: 7, HeadSHA: head})
	if _, err := f.svc.StorePlan(ctx, keys, tok, "prod", LockInput{PR: 7, HeadSHA: strings.Repeat("c", 40)}, plan, planJSON); status(err) != 409 {
		t.Fatalf("a plan of another head: %v", err)
	}
	l, err := f.svc.StorePlan(ctx, keys, tok, "prod", LockInput{PR: 7, HeadSHA: head}, plan, planJSON)
	if err != nil || len(l.PlanSHA256) != 64 || l.PlanPermissionCount == 0 {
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
	// The same run cannot keep a second plan (code of the pull request could swap the one shown),
	// nor can a run that did not take the lock.
	if _, err := f.svc.StorePlan(ctx, keys, tok, "prod", LockInput{PR: 7, HeadSHA: head}, []byte("swapped"), planJSON); status(err) != 409 || !strings.Contains(err.Error(), "already") {
		t.Fatalf("second plan of a run: %v", err)
	}
	other778 := f.token(map[string]any{"run_id": "778"})
	if _, err := f.svc.StorePlan(ctx, keys, other778, "prod", LockInput{PR: 7, HeadSHA: head}, []byte("swapped"), planJSON); status(err) != 409 || !strings.Contains(err.Error(), "only the run that took the lock") {
		t.Fatalf("a run that did not take the lock: %v", err)
	}
	// A new /upds plan (a new run takes the lock) replaces the plan, whose stored copy goes.
	f.svc.TakeLock(ctx, other778, "prod", LockInput{PR: 7, HeadSHA: head})
	l2, _ := f.svc.StorePlan(ctx, keys, other778, "prod", LockInput{PR: 7, HeadSHA: head}, []byte("plan two"), planJSON)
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

// Review findings: a pending apply lapses when its lock is released, taken by another pull
// request or given a newer plan; a pull request number nobody checked is not kept.
func TestRequireLockAtDecision(t *testing.T) {
	f := lockFixture(t)
	ctx := context.Background()
	head := strings.Repeat("a", 40)
	tok := f.token(map[string]any{"actor": "dave-gh"})
	in := planInput(t, "../../examples/gcp-app/plan-create.json")
	in.PR = 7
	f.svc.TakeLock(ctx, tok, "prod", LockInput{PR: 7, HeadSHA: head})
	f.svc.RecordPlan(ctx, tok, "prod", LockInput{PR: 7, HeadSHA: head, PlanSHA256: in.PlanSHA256})
	r, _, err := f.svc.Create(ctx, tok, in)
	if err != nil {
		t.Fatal(err)
	}
	// While it waits for a phone, a maintainer frees the target and pull request 8 takes it.
	f.svc.ReleaseLock(ctx, tok, "prod", LockInput{PR: 8, Force: true})
	f.svc.TakeLock(ctx, f.token(map[string]any{"run_id": "800"}), "prod", LockInput{PR: 8, HeadSHA: head})
	if r, err = approve(f, r, "alice"); err != nil || r.Status != StatusSuperseded || !strings.Contains(r.Events[len(r.Events)-1].What, "held by pull request #8") {
		t.Fatalf("approved after the lock moved: %v %+v", err, r)
	}
	if len(f.granter.grants) != 0 {
		t.Fatal("granted")
	}
	// A target without require_lock does not keep (or show) a pull request number.
	plain := newFixture(t, strings.Replace(testConfig, "approvals_risky: 2", "approvals_risky: 1", 1))
	r, _, err = plain.svc.Create(ctx, plain.token(map[string]any{"actor": "dave-gh"}), in)
	if err != nil || r.PR != 0 {
		t.Fatalf("unchecked pull request kept: %v %d", err, r.PR)
	}
}

// Review finding: the apply must need exactly the permissions the broker derived from the plan
// /upds plan kept, whatever plan JSON the apply's job makes; and a run keeps a plan once, even
// across a release and a new take.
func TestKeptPlanBindsPermissions(t *testing.T) {
	f := lockFixture(t)
	ctx := context.Background()
	keys, _ := NewKeys("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	head := strings.Repeat("a", 40)
	tok := f.token(map[string]any{"actor": "dave-gh"})
	full, _ := os.ReadFile("../../examples/gcp-app/plan-create.json")
	var doc map[string]any
	json.Unmarshal(full, &doc)
	changes := doc["resource_changes"].([]any)
	doc["resource_changes"] = changes[:1]
	smaller, _ := json.Marshal(doc)

	f.svc.TakeLock(ctx, tok, "prod", LockInput{PR: 7, HeadSHA: head})
	plan := []byte("the saved plan")
	l, err := f.svc.StorePlan(ctx, keys, tok, "prod", LockInput{PR: 7, HeadSHA: head}, plan, smaller)
	if err != nil {
		t.Fatal(err)
	}
	// The apply's job sends the kept plan's digest with a plan JSON that needs more.
	in := CreateInput{Target: "prod", Phase: PhaseApply, Plan: full, PlanSHA256: l.PlanSHA256, PR: 7}
	if _, _, err := f.svc.Create(ctx, tok, in); status(err) != 409 || !strings.Contains(err.Error(), "not the") {
		t.Fatalf("inflated apply: %v", err)
	}
	in.Plan = smaller
	if r, _, err := f.svc.Create(ctx, tok, in); err != nil || len(r.Permissions) != l.PlanPermissionCount {
		t.Fatalf("the kept plan's permissions: %v", err)
	}
	// A release and a new take by the same run do not let it keep a second plan.
	f.svc.ReleaseLock(ctx, tok, "prod", LockInput{PR: 7})
	f.svc.TakeLock(ctx, tok, "prod", LockInput{PR: 7, HeadSHA: head})
	if _, err := f.svc.StorePlan(ctx, keys, tok, "prod", LockInput{PR: 7, HeadSHA: head}, []byte("swapped"), full); status(err) != 409 {
		t.Fatalf("second plan after a new take: %v", err)
	}
}

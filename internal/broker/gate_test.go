package broker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Eric-Jalal/upds/internal/github"
)

const gateConfig = `
public_url: https://broker.example
store: memory
issuers:
  - issuer: ISSUER
github:
  app_id: "12345"
  installation_id: 42
  client_id: Iv1.client
  webhook: true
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
    max_ttl: 3h
    approvals: 1
    gate:
      environment: production
  - name: plain
    platform: gcp
    gcp:
      project: my-project
      member: serviceAccount:other@my-project.iam.gserviceaccount.com
    claims:
      repository: acme/infra
    approvals: 1
  - name: stage
    platform: gcp
    gcp:
      project: my-project
      member: serviceAccount:stage@my-project.iam.gserviceaccount.com
    claims:
      repository: acme/infra
      ref: refs/tags/*
    approvals: 1
    gate:
      environment: staging
`

const examplePlan = "../../examples/gcp-app/plan-create.json"

// gateReview is one answer about a job GitHub holds, as the stand-in for GitHub took it.
type gateReview struct {
	Repo                string
	Run                 int64
	Env, State, Comment string
}

// gateGitHub stands in for GitHub: it says which attempt a run is in, and takes what the
// service says about the jobs GitHub holds. With down set it takes nothing.
type gateGitHub struct {
	mu      sync.Mutex
	reviews []gateReview
	down    error
	refused int
	// attempt is the attempt GitHub says a run is in (1 when not set), and noAttempt makes
	// GitHub not say.
	attempt   int
	noAttempt error
	// during is called while an answer (not a status report) is on its way to GitHub, and
	// duringNote while a status report is.
	during     func()
	duringNote func()
}

func (g *gateGitHub) CallbackRun(callback, repo string) (int64, error) {
	return (&github.App{API: "https://api.github.test"}).CallbackRun(callback, repo)
}

func (g *gateGitHub) RunAttempt(_ context.Context, _ string, _ int64) (int, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.noAttempt != nil {
		return 0, g.noAttempt
	}
	if g.attempt == 0 {
		return 1, nil
	}
	return g.attempt, nil
}

func (g *gateGitHub) ReviewDeployment(_ context.Context, repo string, run int64, env, state, comment string) error {
	g.mu.Lock()
	during := g.during
	if state == "" {
		during = g.duringNote
	}
	g.mu.Unlock()
	if during != nil {
		during()
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.down != nil {
		g.refused++
		return g.down
	}
	g.reviews = append(g.reviews, gateReview{repo, run, env, state, comment})
	return nil
}

func (g *gateGitHub) set(down error, during func()) {
	g.mu.Lock()
	g.down, g.during = down, during
	g.mu.Unlock()
}

func (g *gateGitHub) setNote(during func()) {
	g.mu.Lock()
	g.duringNote = during
	g.mu.Unlock()
}

// inAttempt is what GitHub says from now on about the attempt a run is in.
func (g *gateGitHub) inAttempt(n int) {
	g.mu.Lock()
	g.attempt, g.noAttempt = n, nil
	g.mu.Unlock()
}

// answers lists what GitHub was told, in order: approved, rejected, or note for a status report.
func (g *gateGitHub) answers() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []string
	for _, r := range g.reviews {
		if r.State == "" {
			out = append(out, "note")
		} else {
			out = append(out, r.State)
		}
	}
	return strings.Join(out, " ")
}

func (g *gateGitHub) last(t *testing.T) gateReview {
	t.Helper()
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.reviews) == 0 {
		t.Fatal("GitHub was told nothing")
	}
	return g.reviews[len(g.reviews)-1]
}

// flakyStore is a store whose writes a test can make fail, watch, or hold to their context.
type flakyStore struct {
	Store
	mu sync.Mutex
	// fail says whether the write of a key fails.
	fail func(key string) bool
	// after is called after a write that worked.
	after func(key string)
	// beforeDelete is called right before a key is deleted. failDelete says whether the
	// deleting fails, and loseDelete whether it works and only its answer is lost.
	beforeDelete func(key string)
	failDelete   func(key string) bool
	loseDelete   func(key string) bool
	// failGet says whether reading a key fails, and hangList whether listing a prefix never
	// answers: it then waits until its context is over.
	failGet  func(key string) bool
	hangList func(prefix string) bool
	// obeys makes a write fail when its context is over, as a store on a network does.
	obeys bool
	// lists counts how often the keys under each prefix were listed, and failList says
	// whether listing a prefix fails.
	lists    map[string]int
	failList func(prefix string) bool
}

func (s *flakyStore) Put(ctx context.Context, key string, value []byte, ifVersion string) (string, error) {
	s.mu.Lock()
	fail, after, obeys := s.fail, s.after, s.obeys
	s.mu.Unlock()
	if obeys && ctx.Err() != nil {
		return "", ctx.Err()
	}
	if fail != nil && fail(key) {
		return "", errors.New("the store is away")
	}
	ver, err := s.Store.Put(ctx, key, value, ifVersion)
	if err == nil && after != nil {
		after(key)
	}
	return ver, err
}

func (s *flakyStore) Get(ctx context.Context, key string) ([]byte, string, error) {
	s.mu.Lock()
	fail := s.failGet
	s.mu.Unlock()
	if fail != nil && fail(key) {
		return nil, "", errors.New("the store is away")
	}
	return s.Store.Get(ctx, key)
}

// failingGet makes the reading of some keys fail.
func (s *flakyStore) failingGet(fail func(key string) bool) {
	s.mu.Lock()
	s.failGet = fail
	s.mu.Unlock()
}

// hangingList makes the listing of some prefixes wait until the caller's time is over.
func (s *flakyStore) hangingList(hang func(prefix string) bool) {
	s.mu.Lock()
	s.hangList = hang
	s.mu.Unlock()
}

func (s *flakyStore) Delete(ctx context.Context, key string) error {
	s.mu.Lock()
	before, fail, lose := s.beforeDelete, s.failDelete, s.loseDelete
	s.mu.Unlock()
	if before != nil {
		before(key)
	}
	if fail != nil && fail(key) {
		return errors.New("the store is away")
	}
	err := s.Store.Delete(ctx, key)
	if lose != nil && lose(key) {
		return errors.New("the store did not answer")
	}
	return err
}

// losingDelete makes the deleting of some keys work and its answer get lost.
func (s *flakyStore) losingDelete(lose func(key string) bool) {
	s.mu.Lock()
	s.loseDelete = lose
	s.mu.Unlock()
}

// failingDelete makes the deleting of some keys fail.
func (s *flakyStore) failingDelete(fail func(key string) bool) {
	s.mu.Lock()
	s.failDelete = fail
	s.mu.Unlock()
}

// deleting has the test called right before a key is deleted.
func (s *flakyStore) deleting(before func(key string)) {
	s.mu.Lock()
	s.beforeDelete = before
	s.mu.Unlock()
}

func (s *flakyStore) List(ctx context.Context, prefix string) ([]string, error) {
	s.mu.Lock()
	if s.lists == nil {
		s.lists = map[string]int{}
	}
	s.lists[prefix]++
	fail, hang := s.failList, s.hangList
	s.mu.Unlock()
	if hang != nil && hang(prefix) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if fail != nil && fail(prefix) {
		return nil, errors.New("the store is away")
	}
	return s.Store.List(ctx, prefix)
}

func (s *flakyStore) listed(prefix string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lists[prefix]
}

func (s *flakyStore) failing(fail func(key string) bool) {
	s.mu.Lock()
	s.fail = fail
	s.mu.Unlock()
}

func (s *flakyStore) watching(after func(key string)) {
	s.mu.Lock()
	s.after = after
	s.mu.Unlock()
}

type gateFixture struct {
	*fixture
	gh   *gateGitHub
	keys *Keys
	t    *testing.T
}

func newGateFixture(t *testing.T) *gateFixture {
	t.Helper()
	return newGateFixtureOf(t, gateConfig)
}

// newGateFixtureOf is a gate fixture with a configuration of the test's own.
func newGateFixtureOf(t *testing.T, config string) *gateFixture {
	t.Helper()
	f := newFixture(t, config)
	gh := &gateGitHub{}
	f.svc.Deployments = gh
	keys, err := NewKeys(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	return &gateFixture{fixture: f, gh: gh, keys: keys, t: t}
}

// flaky puts a store in front of the service's that the test can make fail.
func (f *gateFixture) flaky() *flakyStore {
	s := &flakyStore{Store: f.svc.Store}
	f.svc.Store = s
	return s
}

// later moves the service's clock on.
func (f *gateFixture) later(d time.Duration) { f.now = f.now.Add(d) }

// planJob is the token of the job that plans and asks: it runs outside the environment.
func (f *gateFixture) planJob(attempt string, more map[string]any) string {
	claims := map[string]any{"run_attempt": attempt, "repository_id": "9", "actor": "carol"}
	for k, v := range more {
		claims[k] = v
	}
	return f.token(claims)
}

// applyJob is the token of the job that applies: GitHub let it into the environment.
func (f *gateFixture) applyJob(attempt string, more map[string]any) string {
	claims := map[string]any{"run_attempt": attempt, "repository_id": "9", "actor": "carol",
		"environment": "production", "sub": "repo:acme/infra:environment:production"}
	for k, v := range more {
		claims[k] = v
	}
	return f.token(claims)
}

// gateInput is a request for the example plan that asks to go through its target's gate.
func gateInput(t *testing.T) CreateInput {
	t.Helper()
	in := planInput(t, examplePlan)
	in.Gate = true
	return in
}

// askOnly makes the apply request of the run at the gate and sends no plan after it.
func (f *gateFixture) askOnly(attempt string, change func(*CreateInput)) (*Request, string, error) {
	f.t.Helper()
	in := gateInput(f.t)
	if change != nil {
		change(&in)
	}
	return f.svc.Create(context.Background(), f.planJob(attempt, nil), in)
}

// keep sends the saved plan of a request, as the job that asked does right after asking. In
// these tests the plan's digest is taken over the plan JSON, so that is the saved plan.
func (f *gateFixture) keep(r *Request, poll string) *Request {
	f.t.Helper()
	out, err := f.svc.KeepPlan(context.Background(), f.keys, r.ID, poll, []byte(planInput(f.t, examplePlan).Plan))
	if err != nil {
		f.t.Fatal(err)
	}
	return out
}

// ask is the job that plans: it asks at the gate and sends the plan.
func (f *gateFixture) ask(attempt string) (*Request, string) {
	f.t.Helper()
	r, poll, err := f.askOnly(attempt, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	return f.keep(r, poll), poll
}

// gateQuestion is GitHub's question about run 777 at the environment.
func gateQuestion(deployment int64) GateEvent {
	return GateEvent{Delivery: fmt.Sprintf("delivery-%d", deployment), Installation: 42, Repository: "acme/infra", Environment: "production",
		Callback: "https://api.github.test/repos/acme/infra/actions/runs/777/deployment_protection_rule", Deployment: deployment,
		SHA: "abc123", Ref: "main", Event: "push"}
}

func (f *gateFixture) asked(deployment int64) string {
	f.t.Helper()
	answer, err := f.svc.GateAsked(context.Background(), gateQuestion(deployment))
	if err != nil {
		f.t.Fatal(err)
	}
	return answer
}

// askedIn is GitHub asking about a job of a later attempt of the run, a minute on.
func (f *gateFixture) askedIn(attempt int, deployment int64) string {
	f.t.Helper()
	f.later(time.Minute)
	f.gh.inAttempt(attempt)
	return f.asked(deployment)
}

func (f *gateFixture) approve(r *Request) *Request {
	f.t.Helper()
	out, err := f.svc.Decide(context.Background(), r.ID, Decision{Approver: "bob", Method: "passkey"}, true, r.Hash)
	if err != nil {
		f.t.Fatal(err)
	}
	return out
}

func (f *gateFixture) deny(r *Request) {
	f.t.Helper()
	if _, err := f.svc.Decide(context.Background(), r.ID, Decision{Approver: "bob", Method: "passkey"}, false, r.Hash); err != nil {
		f.t.Fatal(err)
	}
}

// tryClaim is a job's claim. The job makes its poll token up, as the tool does, unless the
// claim names a digest of its own.
func (f *gateFixture) tryClaim(token string, in ClaimInput) (*Request, string, error) {
	poll := newToken(32)
	if in.PollHash == "" {
		in.PollHash = digest(poll)
	}
	r, err := f.svc.Claim(context.Background(), token, in)
	if err != nil {
		return nil, "", err
	}
	return r, poll, nil
}

func (f *gateFixture) claim(attempt string, r *Request) (*Request, string) {
	f.t.Helper()
	out, poll, err := f.tryClaim(f.applyJob(attempt, nil), ClaimInput{Target: "prod", PlanSHA256: r.PlanSHA256})
	if err != nil {
		f.t.Fatal(err)
	}
	return out, poll
}

func (f *gateFixture) done(r *Request, poll string) {
	f.t.Helper()
	if _, err := f.svc.Done(context.Background(), r.ID, poll); err != nil {
		f.t.Fatal(err)
	}
}

func (f *gateFixture) sweep() {
	f.t.Helper()
	if err := f.svc.Sweep(context.Background()); err != nil {
		f.t.Fatal(err)
	}
}

func (f *gateFixture) gate() *Gate {
	f.t.Helper()
	var g Gate
	if _, err := getJSON(context.Background(), f.svc.Store, gateKey("prod", "777"), &g); err != nil {
		f.t.Fatal(err)
	}
	return &g
}

func (f *gateFixture) get(r *Request) *Request {
	f.t.Helper()
	cur, err := f.svc.Get(context.Background(), r.ID)
	if err != nil {
		f.t.Fatal(err)
	}
	return cur
}

// markOf is the key of the mark that keeps a gate's latest asking open for the sweep.
func (f *gateFixture) markOf(target, id string) string {
	f.t.Helper()
	var g Gate
	if _, err := getJSON(context.Background(), f.svc.Store, gateKey(target, id), &g); err != nil {
		f.t.Fatal(err)
	}
	return gateOpenKey(target, id, g.Asking)
}

func (f *gateFixture) open() bool {
	keys, _ := f.svc.Store.List(context.Background(), "gate-open/")
	return len(keys) > 0
}

// others lists the requests in the store beside the given ones, with their states.
func (f *gateFixture) others(known ...*Request) map[string]string {
	out := map[string]string{}
	keys, _ := f.svc.Store.List(context.Background(), "requests/")
next:
	for _, key := range keys {
		id := strings.TrimSuffix(strings.TrimPrefix(key, "requests/"), ".json")
		for _, k := range known {
			if k != nil && k.ID == id {
				continue next
			}
		}
		if cur, err := f.svc.Get(context.Background(), id); err == nil {
			out[id] = cur.Status
		}
	}
	return out
}

func history(r *Request) string {
	var lines []string
	for _, e := range r.Events {
		lines = append(lines, e.What)
	}
	return strings.Join(lines, "\n")
}

// The whole way: the job that plans asks, GitHub holds the job that applies and asks about it,
// a person approves, GitHub is told to start the job, and the job takes the request over.
func TestGateHoldsTheJobUntilTheGrant(t *testing.T) {
	f := newGateFixture(t)
	ctx := context.Background()
	r, planPoll := f.ask("1")
	if r.Gate == nil || r.Gate.Environment != "production" || r.Gate.Run != 777 {
		t.Fatalf("the request does not know its gate: %+v", r.Gate)
	}
	if got := f.gh.answers(); got != "" {
		t.Fatalf("GitHub was told %q before it asked", got)
	}

	// GitHub asks. The request waits for a person, and so does the job: the run's page gets
	// one line that says where to approve.
	if got := f.asked(1001); got != GateWaiting {
		t.Fatalf("asked while the request waits: %q", got)
	}
	note := f.gh.last(t)
	if f.gh.answers() != "note" || note.Repo != "acme/infra" || note.Run != 777 || note.Env != "production" ||
		!strings.Contains(note.Comment, "https://broker.example/r/"+r.ID) {
		t.Fatalf("the status report: %+v (all: %s)", note, f.gh.answers())
	}
	if g := f.gate(); !f.open() || g.Attempt != 1 || g.Asking == "" {
		t.Fatalf("the gate is not kept as open, or does not know its asking: %+v", g)
	}
	// The sweep comes by while the job waits, and says nothing twice.
	for i := 0; i < 3; i++ {
		f.sweep()
	}
	if got := f.gh.answers(); got != "note" {
		t.Fatalf("GitHub was told %q while the request waits", got)
	}
	if cur := f.get(r); strings.Count(history(cur), "GitHub holds the job that applies at the environment production") != 1 {
		t.Fatalf("the request's history does not say once that GitHub holds the job:\n%s", history(cur))
	}

	// A person approves. The grant is made, and only then GitHub is told.
	granted := f.approve(r)
	if granted.Status != StatusGranted || len(f.granter.grants) != 1 {
		t.Fatalf("after the approval: %s, %d grants", granted.Status, len(f.granter.grants))
	}
	yes := f.gh.last(t)
	if f.gh.answers() != "note approved" || yes.Run != 777 || yes.Env != "production" {
		t.Fatalf("GitHub was told %q, last %+v", f.gh.answers(), yes)
	}
	for _, name := range []string{"bob", "alice", "carol", "storage.", "pubsub."} {
		if strings.Contains(yes.Comment, name) || strings.Contains(note.Comment, name) {
			t.Errorf("what GitHub shows on the run's page names %q: %q / %q", name, note.Comment, yes.Comment)
		}
	}
	g := f.gate()
	if g.Answer != GateApproved || g.Request != r.ID || g.Answered.IsZero() || f.open() {
		t.Fatalf("the gate after the answer: %+v, open %v", g, f.open())
	}
	cur := f.get(r)
	if cur.Gate.Released.IsZero() || cur.Gate.ReleasedFor != g.Asking || !strings.Contains(history(cur), "GitHub was told to start the job") {
		t.Fatalf("the request does not say that its job was let go, and for which asking: %+v\n%s", cur.Gate, history(cur))
	}

	// The job that applies starts and takes the request over. It has to hold the approved plan.
	in := ClaimInput{Target: "prod", PlanSHA256: cur.PlanSHA256}
	other := in
	other.PlanSHA256 = strings.Repeat("0", 64)
	if _, _, err := f.tryClaim(f.applyJob("1", nil), other); status(err) != 409 || !strings.Contains(err.Error(), "not the plan") {
		t.Fatalf("a claim with another plan: %v", err)
	}
	mine, poll, err := f.tryClaim(f.applyJob("1", nil), in)
	if err != nil {
		t.Fatal(err)
	}
	if mine.ID != r.ID || mine.Status != StatusGranted || mine.Gate.Claimed.IsZero() || mine.Gate.ClaimedBy["environment"] != "production" {
		t.Fatalf("the claimed request: %s %s %+v", mine.ID, mine.Status, mine.Gate)
	}
	if !strings.Contains(history(mine), "taken over by the job that applies") {
		t.Fatalf("the history does not say who took the request:\n%s", history(mine))
	}
	// The token of the job that asked stops working, and the one the claiming job made works.
	if _, err := f.svc.ForPipeline(ctx, r.ID, planPoll); status(err) != 404 {
		t.Fatalf("the asking job's poll token after the claim: %v", err)
	}
	if _, err := f.svc.ForPipeline(ctx, r.ID, poll); err != nil {
		t.Fatalf("the claiming job's poll token: %v", err)
	}
	// A request is taken once.
	if _, _, err := f.tryClaim(f.applyJob("1", nil), in); status(err) != 409 || !strings.Contains(err.Error(), "taken") {
		t.Fatalf("a second claim: %v", err)
	}
	// The job is done: the grant goes, and GitHub hears nothing more.
	done, err := f.svc.Done(ctx, r.ID, poll)
	if err != nil || done.Status != StatusRevoked || len(f.granter.revoked) != 1 {
		t.Fatalf("done: %v %+v", err, done)
	}
	f.sweep()
	if got := f.gh.answers(); got != "note approved" {
		t.Fatalf("GitHub was told %q in the end", got)
	}
}

// GitHub may ask before the request is there, and the request may be granted before GitHub asks.
func TestGateInEitherOrder(t *testing.T) {
	t.Run("GitHub asks first", func(t *testing.T) {
		f := newGateFixture(t)
		if got := f.asked(1001); got != GateWaiting || f.gh.answers() != "" {
			t.Fatalf("asked with no request yet: %q, told %q", got, f.gh.answers())
		}
		r, _ := f.ask("1")
		if got := f.gh.answers(); got != "note" {
			t.Fatalf("after the request came: GitHub was told %q", got)
		}
		f.approve(r)
		if got := f.gh.answers(); got != "note approved" {
			t.Fatalf("after the approval: GitHub was told %q", got)
		}
	})
	t.Run("the grant is made first", func(t *testing.T) {
		f := newGateFixture(t)
		r, _ := f.ask("1")
		f.approve(r)
		if got := f.gh.answers(); got != "" {
			t.Fatalf("GitHub was told %q before it asked", got)
		}
		f.later(time.Minute)
		if got := f.asked(1001); got != GateApproved || f.gh.answers() != "approved" {
			t.Fatalf("asked after the grant: %q, told %q", got, f.gh.answers())
		}
	})
	t.Run("the name of the environment in another case", func(t *testing.T) {
		f := newGateFixture(t)
		r, _ := f.ask("1")
		f.approve(r)
		ev := gateQuestion(1001)
		ev.Environment = "Production"
		if got, err := f.svc.GateAsked(context.Background(), ev); err != nil || got != GateApproved {
			t.Fatalf("asked about Production: %q %v", got, err)
		}
		// GitHub is answered in the spelling it asked in.
		if last := f.gh.last(t); last.Env != "Production" {
			t.Fatalf("GitHub was answered for %q", last.Env)
		}
		// The job's token may carry the name as the workflow wrote it.
		if _, _, err := f.tryClaim(f.applyJob("1", map[string]any{"environment": "Production"}), ClaimInput{Target: "prod", PlanSHA256: r.PlanSHA256}); err != nil {
			t.Fatalf("a claim from the environment Production: %v", err)
		}
	})
	// The request alone, before any plan follows it, tells GitHub where to approve.
	t.Run("GitHub asks first, and the request comes with no plan yet", func(t *testing.T) {
		f := newGateFixture(t)
		f.asked(1001)
		r, _, err := f.askOnly("1", nil)
		if err != nil {
			t.Fatal(err)
		}
		if note := f.gh.last(t); f.gh.answers() != "note" || !strings.Contains(note.Comment, "/r/"+r.ID) {
			t.Fatalf("after the request came: GitHub was told %q", f.gh.answers())
		}
	})
	// The saved plan comes in a call of its own after the request. A request that is granted
	// before its plan is there, by a rule of the policy or by quick people, lets no job go
	// yet: the job would find no plan to apply.
	t.Run("the grant is made before the plan is kept", func(t *testing.T) {
		f := newGateFixture(t)
		r, poll, err := f.askOnly("1", nil)
		if err != nil {
			t.Fatal(err)
		}
		f.asked(1001)
		f.approve(r)
		if got := f.gh.answers(); got != "note" {
			t.Fatalf("GitHub was told %q before the plan was kept", got)
		}
		f.sweep()
		if got := f.gh.answers(); got != "note" || !f.open() {
			t.Fatalf("GitHub was told %q before the plan was kept, open %v", got, f.open())
		}
		f.keep(r, poll)
		if g := f.gate(); f.gh.answers() != "note approved" || g.Answer != GateApproved {
			t.Fatalf("after the plan was kept: GitHub was told %q, the gate: %+v", f.gh.answers(), g)
		}
	})
}

// A request that ends without a grant rejects the job, in words that name nobody.
func TestGateRejectsWhenTheRequestEnds(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		end  func(f *gateFixture, r *Request, poll string)
		want string
	}{
		"denied": {func(f *gateFixture, r *Request, _ string) { f.deny(r) }, "was denied"},
		"nobody decided": {func(f *gateFixture, r *Request, _ string) {
			f.later(31 * time.Minute)
			f.sweep()
		}, "nobody decided"},
		"the grant could not be made": {func(f *gateFixture, r *Request, _ string) {
			f.granter.fail = errors.New("iam: the role quota of my-project is used up")
			if out, err := f.svc.Decide(ctx, r.ID, Decision{Approver: "bob", Method: "passkey"}, true, r.Hash); err != nil || out.Status != StatusFailed {
				f.t.Fatalf("a grant that fails: %v %+v", err, out)
			}
		}, "the grant could not be made"},
		"withdrawn by the job that asked": {func(f *gateFixture, r *Request, poll string) { f.done(r, poll) }, "was withdrawn"},
	} {
		// While the job waits, and before GitHub asks about the job at all: a job that
		// becomes due late, behind another job, is told at once what became of its request.
		for _, asksFirst := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, GitHub asked before: %v", name, asksFirst), func(t *testing.T) {
				f := newGateFixture(t)
				r, poll := f.ask("1")
				want := "rejected"
				if asksFirst {
					f.asked(1001)
					want = "note rejected"
				}
				f.later(time.Minute)
				tc.end(f, r, poll)
				if !asksFirst {
					f.later(10 * time.Minute)
					if got := f.asked(1001); got != GateRejected {
						t.Fatalf("asked after the request ended: %q", got)
					}
				}
				no := f.gh.last(t)
				if f.gh.answers() != want || !strings.Contains(no.Comment, tc.want) {
					t.Fatalf("GitHub was told %q, last %+v", f.gh.answers(), no)
				}
				for _, word := range []string{"bob", "alice", "quota", "my-project"} {
					if strings.Contains(no.Comment, word) {
						t.Errorf("the rejection GitHub shows names %q: %q", word, no.Comment)
					}
				}
				if g := f.gate(); g.Answer != GateRejected || f.open() {
					t.Fatalf("the gate: %+v, open %v", g, f.open())
				}
				if len(f.granter.grants) != 0 {
					t.Fatalf("%d grants were made", len(f.granter.grants))
				}
				cur := f.get(r)
				if !strings.Contains(history(cur), "GitHub was told to reject the job") {
					t.Fatalf("the history does not say that the job was rejected:\n%s", history(cur))
				}
				// A job that GitHub rejected takes nothing over.
				if _, _, err := f.tryClaim(f.applyJob("1", nil), ClaimInput{Target: "prod", PlanSHA256: cur.PlanSHA256}); status(err) != 409 {
					t.Fatalf("a claim of a request that ended: %v", err)
				}
			})
		}
	}
}

// A job that waits for a run that never asked is rejected when the approval window is over, and
// not before: the job that asks may still be on its way.
func TestGateWithNoRequest(t *testing.T) {
	f := newGateFixture(t)
	ctx := context.Background()
	f.asked(1001)
	f.later(29 * time.Minute)
	f.sweep()
	if got := f.gh.answers(); got != "" {
		t.Fatalf("GitHub was told %q inside the window", got)
	}
	f.later(2 * time.Minute)
	f.sweep()
	no := f.gh.last(t)
	if f.gh.answers() != "rejected" || !strings.Contains(no.Comment, "no request for this run") || !strings.Contains(no.Comment, "--gate") {
		t.Fatalf("GitHub was told %q, last %+v", f.gh.answers(), no)
	}
	if f.open() {
		t.Fatal("the gate stays open after its answer")
	}
	// A request of the same run that did not ask for the gate is not the gate's, of whatever
	// target it is and however far it has come: its own job waits for it.
	for _, target := range []string{"plain", "prod"} {
		f = newGateFixture(t)
		in := planInput(t, examplePlan)
		in.Target = target
		r, _, err := f.svc.Create(ctx, f.planJob("1", nil), in)
		if err != nil {
			t.Fatal(err)
		}
		f.approve(r)
		if got := f.asked(1001); got != GateWaiting || f.gh.answers() != "" {
			t.Fatalf("a request of %s that did not ask for the gate: %q, told %q", target, got, f.gh.answers())
		}
	}
}

// A run is started again, in whole or in part, and GitHub asks about the job that applies again.
// What the job may still use is read off the request and the attempt the job is of.
func TestGateWhenARunIsStartedAgain(t *testing.T) {
	ctx := context.Background()
	// waitsForANewRequest: the job is told to wait for the job that plans, and is rejected
	// when the window is over and none came.
	waitsForANewRequest := func(t *testing.T, f *gateFixture, r *Request, told, says string) {
		t.Helper()
		note := f.gh.last(t)
		if f.gh.answers() != told || !strings.Contains(note.Comment, says) || !strings.Contains(note.Comment, "waits for the job that plans to ask again") {
			t.Fatalf("GitHub was told %q, last %+v", f.gh.answers(), note)
		}
		f.later(28 * time.Minute)
		f.sweep()
		if got := f.gh.answers(); got != told {
			t.Fatalf("GitHub was told %q inside the window", got)
		}
		f.later(3 * time.Minute)
		f.sweep()
		no := f.gh.last(t)
		if f.gh.answers() != told+" rejected" || !strings.Contains(no.Comment, "no new one reached") || !strings.Contains(no.Comment, "Run the workflow again") {
			t.Fatalf("GitHub was told %q, last %+v", f.gh.answers(), no)
		}
		// The earlier request's own history says nothing of a job that was not its job:
		// not that it waited, and not that it was rejected.
		if cur := f.get(r); strings.Contains(history(cur), "GitHub was told to reject") || strings.Contains(history(cur), "waits for the job that plans") {
			t.Fatalf("the earlier request's history speaks of a job that was not its job:\n%s", history(cur))
		}
	}

	// The job that applies took its request, and is run again alone. An approval stands for
	// one apply: the job waits for a new request, which the job that plans has to make.
	t.Run("the request was taken by the earlier attempt's job", func(t *testing.T) {
		f := newGateFixture(t)
		r, _ := f.ask("1")
		f.asked(1001)
		f.approve(r)
		f.claim("1", r)
		if got := f.askedIn(2, 1002); got != GateWaiting {
			t.Fatalf("asked again: %q", got)
		}
		if _, _, err := f.tryClaim(f.applyJob("2", nil), ClaimInput{Target: "prod", PlanSHA256: r.PlanSHA256}); status(err) != 409 || !strings.Contains(err.Error(), "taken") {
			t.Fatalf("a claim by the later attempt of a request that was taken: %v", err)
		}
		waitsForANewRequest(t, f, r, "note approved note", "was used by a job of an earlier attempt")
	})
	t.Run("the request was taken, and its job is done", func(t *testing.T) {
		f := newGateFixture(t)
		r, _ := f.ask("1")
		f.asked(1001)
		f.approve(r)
		_, poll := f.claim("1", r)
		f.done(r, poll)
		if got := f.askedIn(2, 1002); got != GateWaiting {
			t.Fatalf("asked again: %q", got)
		}
		waitsForANewRequest(t, f, r, "note approved note", "was used by a job of an earlier attempt")
	})
	// The job that applies was let go and failed before it took its request. Run again alone,
	// it finds the request as it was: granted, and taken by nobody. It is let go again.
	t.Run("the request let a job go, which took nothing", func(t *testing.T) {
		f := newGateFixture(t)
		r, _ := f.ask("1")
		f.asked(1001)
		f.approve(r)
		first := f.gate().Asking
		if got := f.askedIn(2, 1002); got != GateApproved || f.gh.answers() != "note approved approved" {
			t.Fatalf("asked again: %q, GitHub was told %q", got, f.gh.answers())
		}
		if g, cur := f.gate(), f.get(r); g.Asking == first || cur.Gate.ReleasedFor != g.Asking {
			t.Fatalf("the request does not say which asking it let a job go for: %+v, the gate: %+v", cur.Gate, g)
		}
		if mine, _, err := f.tryClaim(f.applyJob("2", nil), ClaimInput{Target: "prod", PlanSHA256: r.PlanSHA256}); err != nil || mine.ID != r.ID {
			t.Fatalf("the claim of the later attempt's job: %v", err)
		}
	})
	// Only the jobs that failed are run again. The job that plans keeps what it did in the
	// earlier attempt, and the job that applies runs for the first time, in a later attempt.
	t.Run("only the jobs that failed are run again", func(t *testing.T) {
		f := newGateFixture(t)
		r, _ := f.ask("1")
		if got := f.askedIn(2, 1001); got != GateWaiting || f.gh.answers() != "note" {
			t.Fatalf("asked in a later attempt than the request's: %q, GitHub was told %q", got, f.gh.answers())
		}
		f.approve(r)
		if got := f.gh.answers(); got != "note approved" {
			t.Fatalf("GitHub was told %q", got)
		}
		mine, _, err := f.tryClaim(f.applyJob("2", nil), ClaimInput{Target: "prod", PlanSHA256: r.PlanSHA256})
		if err != nil || mine.ID != r.ID || mine.Gate.ClaimedBy["run_attempt"] != "2" {
			t.Fatalf("the claim of the later attempt's job: %v", err)
		}
	})
	// The same, and the earlier attempt's request is denied while the later attempt's job
	// waits: the job is told at once. A request that ends under a job's eyes is that job's.
	t.Run("the earlier attempt's request ends while the later attempt's job waits", func(t *testing.T) {
		f := newGateFixture(t)
		r, _ := f.ask("1")
		f.askedIn(2, 1001)
		f.later(time.Minute)
		f.deny(r)
		if no := f.gh.last(t); f.gh.answers() != "note rejected" || !strings.Contains(no.Comment, "was denied") {
			t.Fatalf("GitHub was told %q, last %+v", f.gh.answers(), no)
		}
	})
	// The request ended before GitHub asked, and the asking is of a later attempt: the job
	// that plans may be on its way to ask again.
	t.Run("the earlier attempt's request was denied", func(t *testing.T) {
		f := newGateFixture(t)
		r, _ := f.ask("1")
		f.deny(r)
		if got := f.askedIn(2, 1001); got != GateWaiting {
			t.Fatalf("asked after the denial: %q", got)
		}
		waitsForANewRequest(t, f, r, "note", "is denied")
	})
	// GitHub does not always say which attempt a run is in. Then what cannot be told apart is
	// waited out, and the question is taken all the same.
	t.Run("GitHub does not say which attempt", func(t *testing.T) {
		f := newGateFixture(t)
		r, _ := f.ask("1")
		f.deny(r)
		f.later(time.Minute)
		f.gh.noAttempt = errors.New("github: 403 Resource not accessible by integration")
		if got := f.asked(1001); got != GateWaiting {
			t.Fatalf("asked with the attempt unknown: %q", got)
		}
		if g := f.gate(); g.Attempt != 0 || !f.open() {
			t.Fatalf("the gate: %+v", g)
		}
		waitsForANewRequest(t, f, r, "note", "is denied")

		f = newGateFixture(t)
		r, _ = f.ask("1")
		f.approve(r)
		f.claim("1", r)
		f.later(time.Minute)
		f.gh.noAttempt = errors.New("github: 502")
		if got := f.asked(1001); got != GateWaiting {
			t.Fatalf("asked with the attempt unknown, of a request that was taken: %q", got)
		}
		waitsForANewRequest(t, f, r, "note", "was used by a job of an earlier attempt")
	})
	// A second job of the same attempt at the same environment is another matter: no new
	// request will come for it. It is rejected at once, with the reason.
	t.Run("a second job of the same attempt", func(t *testing.T) {
		f := newGateFixture(t)
		r, _ := f.ask("1")
		f.asked(1001)
		f.approve(r)
		f.claim("1", r)
		if got := f.askedIn(1, 1002); got != GateRejected {
			t.Fatalf("a second job of the attempt: %q", got)
		}
		if no := f.gh.last(t); f.gh.answers() != "note approved rejected" || !strings.Contains(no.Comment, "taken by another job of the run") {
			t.Fatalf("GitHub was told %q, last %+v", f.gh.answers(), no)
		}
		// The same when the second job is asked about before the first has taken the request,
		// and the first takes it then.
		f = newGateFixture(t)
		r, _ = f.ask("1")
		f.asked(1001)
		f.approve(r)
		f.later(time.Minute)
		f.gh.set(errors.New("github: 502"), nil)
		if got := f.asked(1002); got != GateWaiting {
			t.Fatalf("a second job while GitHub takes no answer: %q", got)
		}
		f.later(time.Minute)
		f.claim("1", r)
		f.gh.set(nil, nil)
		f.sweep()
		if no := f.gh.last(t); f.gh.answers() != "note approved rejected" || !strings.Contains(no.Comment, "taken by another job of the run") {
			t.Fatalf("GitHub was told %q, last %+v", f.gh.answers(), no)
		}
	})
	// And the same when GitHub does not say which attempt the jobs are of: a job that
	// another asking let go, and that took the request after this asking came, is of the
	// same attempt as this asking's job, for a run is not started again while it runs.
	t.Run("a second job, and GitHub does not say which attempt", func(t *testing.T) {
		f := newGateFixture(t)
		f.gh.noAttempt = errors.New("github: 502")
		r, _ := f.ask("1")
		f.asked(1001)
		f.approve(r)
		f.later(time.Minute)
		f.gh.set(errors.New("github: 502"), nil)
		if got := f.asked(1002); got != GateWaiting {
			t.Fatalf("a second job while GitHub takes no answer: %q", got)
		}
		f.later(time.Minute)
		f.claim("1", r)
		f.gh.set(nil, nil)
		f.sweep()
		if no := f.gh.last(t); f.gh.answers() != "note approved rejected" || !strings.Contains(no.Comment, "taken by another job of the run") {
			t.Fatalf("GitHub was told %q, last %+v", f.gh.answers(), no)
		}
	})
	// The job of the first attempt was let go and failed before it took the request. Run again,
	// it is let go again. GitHub takes that answer, and that it did is lost. The job takes the
	// request: it runs, and is not rejected as if another job had taken it.
	t.Run("let go again, and GitHub's word on that is lost", func(t *testing.T) {
		f := newGateFixture(t)
		r, _ := f.ask("1")
		f.approve(r)
		if got := f.asked(1001); got != GateApproved {
			t.Fatalf("the first attempt's job: %q", got)
		}
		f.gh.set(errors.New("the connection broke"), nil)
		if got := f.askedIn(2, 2001); got != GateWaiting {
			t.Fatalf("the second attempt's job while GitHub's answers are lost: %q", got)
		}
		f.later(time.Minute)
		f.claim("2", r)
		f.gh.set(nil, nil)
		f.sweep()
		if g := f.gate(); f.gh.answers() != "approved" || g.Answer != GatePassed || f.open() {
			t.Fatalf("GitHub was told %q, the gate: %+v, open %v", f.gh.answers(), g, f.open())
		}
	})
	// A job took the request over before GitHub ever asked: the environment had no rule yet.
	// When the rule is there and the job is run again alone, the request is as used as any.
	t.Run("the request was taken before GitHub ever asked", func(t *testing.T) {
		f := newGateFixture(t)
		r, _ := f.ask("1")
		f.approve(r)
		f.claim("1", r)
		if got := f.askedIn(2, 1001); got != GateWaiting {
			t.Fatalf("asked about a run whose request a job took before: %q", got)
		}
		waitsForANewRequest(t, f, r, "note", "was used by a job of an earlier attempt")
	})

	// The same question delivered again is no new question.
	t.Run("the same question delivered again", func(t *testing.T) {
		f := newGateFixture(t)
		r, _ := f.ask("1")
		f.asked(1001)
		f.approve(r)
		asking := f.gate().Asking
		f.later(time.Minute)
		if got := f.asked(1001); got != GateApproved || f.gh.answers() != "note approved" {
			t.Fatalf("the same question again: %q, told %q", got, f.gh.answers())
		}
		// With no deployment in the event, the delivery tells one question from the next.
		ev := gateQuestion(0)
		ev.Delivery = "delivery-1001"
		if got, err := f.svc.GateAsked(ctx, ev); err != nil || got != GateApproved || f.gh.answers() != "note approved" {
			t.Fatalf("the same delivery again: %q %v, told %q", got, err, f.gh.answers())
		}
		if g := f.gate(); g.Asking != asking {
			t.Fatalf("the same question got another name: %+v", g)
		}
		// Another delivery is another event of GitHub's, whatever deployment it names. It is a
		// question of its own and gets an answer of its own: taken for the earlier one, it
		// would get none, and a job would wait for it.
		ev = gateQuestion(1001)
		ev.Delivery = "another-event"
		if got, err := f.svc.GateAsked(ctx, ev); err != nil || got != GateApproved || f.gh.answers() != "note approved approved" {
			t.Fatalf("another event about the same deployment: %q %v, told %q", got, err, f.gh.answers())
		}
		if g := f.gate(); g.Asking == asking {
			t.Fatalf("another event got the earlier question's name: %+v", g)
		}
		// An event with no delivery of its own, which GitHub does not send, is never taken for
		// an earlier one.
		ev.Delivery = ""
		for range 2 {
			before := f.gate().Asking
			if got, err := f.svc.GateAsked(ctx, ev); err != nil || got != GateApproved || f.gate().Asking == before {
				t.Fatalf("an event with no delivery: %q %v", got, err)
			}
		}
	})
}

// A run asks again at a gate: a later attempt, or the same job once more. What it asked before
// gives way, with its grant, unless a job has taken it or it is another job's.
func TestGateRunAsksAgain(t *testing.T) {
	ctx := context.Background()
	t.Run("the earlier request waited", func(t *testing.T) {
		f := newGateFixture(t)
		first, _ := f.ask("1")
		f.asked(1001)
		second, _ := f.ask("2")
		if cur := f.get(first); cur.Status != StatusSuperseded || !strings.Contains(history(cur), "the run asked again") {
			t.Fatalf("the earlier request: %s\n%s", cur.Status, history(cur))
		}
		if got := f.askedIn(2, 1002); got != GateWaiting {
			t.Fatalf("asked in the second attempt: %q", got)
		}
		f.approve(second)
		if g := f.gate(); g.Answer != GateApproved || g.Request != second.ID {
			t.Fatalf("the gate: %+v", g)
		}
		// The job of the second attempt takes the second request. A job of the first
		// attempt cannot: the request is of a later attempt than the job.
		in := ClaimInput{Target: "prod", PlanSHA256: second.PlanSHA256}
		if _, _, err := f.tryClaim(f.applyJob("1", nil), in); status(err) != 409 || !strings.Contains(err.Error(), "attempt 2") {
			t.Fatalf("a claim by the first attempt: %v", err)
		}
		if mine, _, err := f.tryClaim(f.applyJob("2", nil), in); err != nil || mine.ID != second.ID {
			t.Fatalf("a claim by the second attempt: %v", err)
		}
	})
	t.Run("the earlier request held a grant", func(t *testing.T) {
		f := newGateFixture(t)
		first, _ := f.ask("1")
		f.approve(first)
		if len(f.granter.grants) != 1 {
			t.Fatal("no grant")
		}
		f.ask("2")
		if cur := f.get(first); cur.Status != StatusRevoked || len(f.granter.revoked) != 1 {
			t.Fatalf("the earlier request: %s, %d revoked", cur.Status, len(f.granter.revoked))
		}
	})
	// The guide asks for an order of the two jobs. Without it GitHub asks about the job that
	// applies before the job that plans has asked again. Where the earlier request is used up, the
	// job waits for the new one.
	t.Run("GitHub asks before the job that plans has asked again", func(t *testing.T) {
		f := newGateFixture(t)
		first, _ := f.ask("1")
		f.asked(1001)
		f.approve(first)
		_, poll := f.claim("1", first)
		f.done(first, poll)
		if got := f.askedIn(2, 1002); got != GateWaiting {
			t.Fatalf("asked in the second attempt, before its request: %q", got)
		}
		if got := f.gh.answers(); got != "note approved note" {
			t.Fatalf("GitHub was told %q", got)
		}
		f.later(time.Minute)
		second, _ := f.ask("2")
		if note := f.gh.last(t); f.gh.answers() != "note approved note note" || !strings.Contains(note.Comment, "/r/"+second.ID) {
			t.Fatalf("after the second request came: GitHub was told %q, last %+v", f.gh.answers(), note)
		}
		f.approve(second)
		if g := f.gate(); f.gh.answers() != "note approved note note approved" || g.Answer != GateApproved || g.Request != second.ID {
			t.Fatalf("GitHub was told %q, the gate: %+v", f.gh.answers(), g)
		}
		if mine, _, err := f.tryClaim(f.applyJob("2", nil), ClaimInput{Target: "prod", PlanSHA256: second.PlanSHA256}); err != nil || mine.ID != second.ID {
			t.Fatalf("the claim of the second attempt's job: %v", err)
		}
	})
	// The job that asked asks once more in the same attempt: its first answer never reached
	// it, so it knows neither the request nor its token. The same plan tells that it is the
	// same job. The request it made first gives way, also when it was granted meanwhile.
	t.Run("the same job asks once more", func(t *testing.T) {
		for _, granted := range []bool{false, true} {
			f := newGateFixture(t)
			first, _, err := f.askOnly("1", nil)
			if err != nil {
				t.Fatal(err)
			}
			if granted {
				f.approve(first)
			}
			second, poll := f.ask("1")
			want := StatusSuperseded
			if granted {
				want = StatusRevoked
			}
			if cur := f.get(first); cur.Status != want || second.ID == first.ID {
				t.Fatalf("granted %v: the first request after the job asked once more: %s", granted, cur.Status)
			}
			if _, err := f.svc.ForPipeline(ctx, second.ID, poll); err != nil || len(f.notes) != 2 {
				t.Fatalf("granted %v: the second request: %v, the approvers were told %d times", granted, err, len(f.notes))
			}
		}
	})
	// Another plan in the same attempt is another job. One job of a run asks at a gate.
	t.Run("another job of the attempt asks", func(t *testing.T) {
		f := newGateFixture(t)
		first, _ := f.ask("1")
		_, _, err := f.askOnly("1", func(in *CreateInput) { in.PlanSHA256 = strings.Repeat("a", 64) })
		if status(err) != 409 || !strings.Contains(err.Error(), "for another plan") {
			t.Fatalf("a second job of the attempt: %v", err)
		}
		if cur := f.get(first); cur.Status != StatusPending || len(f.others(first)) != 0 {
			t.Fatalf("the first request: %s, other requests in the store: %v", cur.Status, f.others(first))
		}
		// Once the first one has ended, the attempt may ask for another plan.
		f.deny(first)
		if _, _, err := f.askOnly("1", func(in *CreateInput) { in.PlanSHA256 = strings.Repeat("a", 64) }); err != nil {
			t.Fatalf("a request after the first one ended: %v", err)
		}
	})
	// Two jobs of one attempt ask at the same moment: each finds no request of the run when
	// it looks. One becomes the run's request. The other is taken back and nobody is asked
	// to approve it.
	t.Run("two jobs of the attempt ask at the same moment", func(t *testing.T) {
		f := newGateFixture(t)
		store := f.flaky()
		var first *Request
		store.watching(func(key string) {
			if strings.HasPrefix(key, "requests/") {
				store.watching(nil)
				first, _ = f.ask("1")
			}
		})
		_, _, err := f.askOnly("1", func(in *CreateInput) { in.PlanSHA256 = strings.Repeat("a", 64) })
		if status(err) != 409 || !strings.Contains(err.Error(), "for another plan") {
			t.Fatalf("the job that came second: %v", err)
		}
		var link runLink
		if _, err := getJSON(ctx, f.svc.Store, gateRunKey("prod", 777), &link); err != nil || first == nil || link.Request != first.ID {
			t.Fatalf("the run's link: %+v %v", link, err)
		}
		others := f.others(first)
		if cur := f.get(first); cur.Status != StatusPending || len(others) != 1 || len(f.notes) != 1 {
			t.Fatalf("the request that came first: %s, the others: %v, the approvers were told %d times", cur.Status, others, len(f.notes))
		}
		for id, state := range others {
			if state != StatusWithdrawn {
				t.Fatalf("the request that came second (%s) is %s", id, state)
			}
		}
	})
	// A request a job has taken does not give way to the same attempt asking again: the
	// apply is under way. It gives way to a later attempt.
	t.Run("the earlier request was taken", func(t *testing.T) {
		f := newGateFixture(t)
		first, _ := f.ask("1")
		f.approve(first)
		f.claim("1", first)
		if _, _, err := f.askOnly("1", nil); status(err) != 409 || !strings.Contains(err.Error(), "taken by a job of this attempt") {
			t.Fatalf("the same attempt asks again after its request was taken: %v", err)
		}
		if cur := f.get(first); cur.Status != StatusGranted || len(f.granter.revoked) != 0 {
			t.Fatalf("the request that was taken: %s, %d revoked", cur.Status, len(f.granter.revoked))
		}
		// An earlier attempt's request that a job of the later attempt took, as when only
		// the failed jobs were run again: the later attempt's job that plans does not
		// take it away either.
		f = newGateFixture(t)
		first, _ = f.ask("1")
		f.approve(first)
		if _, _, err := f.tryClaim(f.applyJob("2", nil), ClaimInput{Target: "prod", PlanSHA256: first.PlanSHA256}); err != nil {
			t.Fatal(err)
		}
		if _, _, err := f.askOnly("2", nil); status(err) != 409 {
			t.Fatalf("the later attempt asks after its job took the earlier request: %v", err)
		}
		// A later attempt than the taker's replaces it.
		if _, _, err := f.askOnly("3", nil); err != nil {
			t.Fatalf("a later attempt asks: %v", err)
		}
		if cur := f.get(first); cur.Status != StatusRevoked {
			t.Fatalf("the request the earlier attempt's job took: %s", cur.Status)
		}
		// And an earlier attempt than the request's does not ask at all.
		if _, _, err := f.askOnly("2", nil); status(err) != 409 || !strings.Contains(err.Error(), "a later attempt of this run has asked") {
			t.Fatalf("an earlier attempt asks after a later one: %v", err)
		}
	})
}

// What may ask for a gate, and that a request which does not ask is left as it ever was.
func TestGateIsAskedFor(t *testing.T) {
	ctx := context.Background()
	f := newGateFixture(t)
	for name, tc := range map[string]struct {
		claims map[string]any
		change func(*CreateInput)
		status int
		say    string
	}{
		"a token with no attempt":      {map[string]any{"repository_id": "9"}, nil, 422, "names no repository, run_id and run_attempt"},
		"an attempt that is no number": {map[string]any{"run_attempt": "first"}, nil, 422, "run_attempt"},
		"an attempt with a zero first": {map[string]any{"run_attempt": "01"}, nil, 422, "run_attempt"},
		"a run that is no number":      {map[string]any{"run_attempt": "1", "run_id": "seven"}, nil, 422, "run_id"},
		"a run with a zero first":      {map[string]any{"run_attempt": "1", "run_id": "0777"}, nil, 422, "run_id"},
		"a run that is a path":         {map[string]any{"run_attempt": "1", "run_id": "../../policy"}, nil, 422, "run_id"},
		"a target with no gate":        {map[string]any{"run_attempt": "1"}, func(in *CreateInput) { in.Target = "plain" }, 422, "has no gate"},
		"the reads of a plan, for a gate": {map[string]any{"run_attempt": "1"}, func(in *CreateInput) {
			*in = CreateInput{Target: "prod", Phase: PhasePlan, Types: []string{"google_pubsub_topic"}, Gate: true}
		}, 400, "a gate is for the apply"},
	} {
		in := gateInput(t)
		if tc.change != nil {
			tc.change(&in)
		}
		_, _, err := f.svc.Create(ctx, f.token(tc.claims), in)
		if status(err) != tc.status || !strings.Contains(err.Error(), tc.say) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if keys, _ := f.svc.Store.List(ctx, ""); len(keys) != 0 {
		t.Fatalf("requests that were refused left something in the store: %v", keys)
	}

	// A request that does not ask for the gate is its job's own, on a target with a gate too:
	// the plan's reads, and an apply that waits itself. A job may ask twice in one attempt,
	// and the second request replaces the first, as on any target.
	if _, _, err := f.svc.Create(ctx, f.token(nil), CreateInput{Target: "prod", Phase: PhasePlan, Types: []string{"google_pubsub_topic"}}); err != nil {
		t.Fatalf("a plan-phase request of a target with a gate: %v", err)
	}
	first, poll, err := f.svc.Create(ctx, f.planJob("1", nil), planInput(t, examplePlan))
	if err != nil || first.Gate != nil {
		t.Fatalf("an apply that waits itself on a target with a gate: %v %+v", err, first)
	}
	f.approve(first)
	in := planInput(t, examplePlan)
	in.Previous = &PreviousRequest{ID: first.ID, PollToken: poll}
	second, _, err := f.svc.Create(ctx, f.planJob("1", nil), in)
	if err != nil || second.Gate != nil || second.Previous != first.ID {
		t.Fatalf("the job's second request in one attempt: %v %+v", err, second)
	}
	f.approve(second)
	if cur := f.get(first); cur.Status != StatusRevoked {
		t.Fatalf("the job's first request after its second was granted: %s", cur.Status)
	}
	if keys, _ := f.svc.Store.List(ctx, "gate"); len(keys) != 0 {
		t.Fatalf("requests that did not ask for the gate left something of a gate: %v", keys)
	}
	// Such a request is handed to no job.
	if _, _, err := f.tryClaim(f.applyJob("1", nil), ClaimInput{Target: "prod", PlanSHA256: second.PlanSHA256}); status(err) != 404 {
		t.Fatalf("a claim of a request that did not ask for the gate: %v", err)
	}
}

// A request that could not be made ends nothing: the one an earlier attempt left stands, with
// its grant, and the run's link names no request that is not there.
func TestGateRequestThatCouldNotBeMade(t *testing.T) {
	ctx := context.Background()
	t.Run("the request could not be stored", func(t *testing.T) {
		f := newGateFixture(t)
		store := f.flaky()
		first, _ := f.ask("1")
		f.approve(first)
		store.failing(func(key string) bool { return strings.HasPrefix(key, "requests/") && !strings.Contains(key, first.ID) })
		if _, _, err := f.askOnly("2", nil); err == nil {
			t.Fatal("a request that could not be stored was made")
		}
		store.failing(nil)
		if cur := f.get(first); cur.Status != StatusGranted || len(f.granter.revoked) != 0 {
			t.Fatalf("the earlier attempt's request after a later one failed: %s, %d revoked", cur.Status, len(f.granter.revoked))
		}
		var link runLink
		if _, err := getJSON(ctx, f.svc.Store, gateRunKey("prod", 777), &link); err != nil || link.Request != first.ID {
			t.Fatalf("the run's link after a request that failed: %+v %v", link, err)
		}
	})
	t.Run("the request could not be made the request of its run", func(t *testing.T) {
		f := newGateFixture(t)
		store := f.flaky()
		first, _ := f.ask("1")
		f.approve(first)
		store.failing(func(key string) bool { return strings.HasPrefix(key, "gate-run/") })
		if _, _, err := f.askOnly("2", nil); err == nil {
			t.Fatal("a request that is not the request of its run was made")
		}
		store.failing(nil)
		if cur := f.get(first); cur.Status != StatusGranted || len(f.granter.revoked) != 0 {
			t.Fatalf("the earlier attempt's request: %s, %d revoked", cur.Status, len(f.granter.revoked))
		}
		// The new request was stored. It is taken back, and nobody was asked to approve it.
		others := f.others(first)
		for id, state := range others {
			if state != StatusWithdrawn {
				t.Fatalf("the request that could not join its run (%s) is %s", id, state)
			}
		}
		if len(others) != 1 || len(f.notes) != 1 {
			t.Fatalf("%d other requests, and the approvers were told %d times", len(others), len(f.notes))
		}
	})
}

// An answer GitHub does not take is tried again by the sweep, for a time. The decision itself
// stands.
func TestGateAnswerIsTriedAgain(t *testing.T) {
	ctx := context.Background()
	f := newGateFixture(t)
	r, _ := f.ask("1")
	f.asked(1001)
	f.gh.set(errors.New("github: 502"), nil)
	if out := f.approve(r); out.Status != StatusGranted {
		t.Fatalf("the approval while GitHub is away: %s", out.Status)
	}
	if g := f.gate(); g.Answer != "" || g.Tries != 1 || g.Failing.IsZero() || !strings.Contains(g.Error, "502") || !f.open() {
		t.Fatalf("the gate after a failed answer: %+v, open %v", g, f.open())
	}
	// The sweep tries again and is not itself a failure for it: an answer GitHub does not
	// take is an expected state, written down in the gate.
	if err := f.svc.Sweep(ctx); err != nil {
		t.Fatalf("the sweep while GitHub is away: %v", err)
	}
	if g := f.gate(); g.Tries != 2 || g.FailingAs != GateApproved || !f.open() {
		t.Fatalf("the gate after the sweep tried again: %+v", g)
	}
	// A gate the service could not look at for reasons of its own, its store, is a failure
	// of the sweep, and whoever called it is told.
	store := f.flaky()
	store.failingGet(func(key string) bool { return key == gateKey("prod", "777") })
	if err := f.svc.Sweep(ctx); err == nil || !strings.Contains(err.Error(), "gate 777 of prod") {
		t.Fatalf("the sweep while a gate cannot be read: %v", err)
	}
	store.failingGet(nil)
	if g := f.gate(); g.Tries != 2 || !f.open() {
		t.Fatalf("the gate after a sweep that could not read it: %+v, open %v", g, f.open())
	}
	f.gh.set(nil, nil)
	f.sweep()
	if g := f.gate(); g.Answer != GateApproved || g.Error != "" || f.open() || f.gh.answers() != "note approved" {
		t.Fatalf("the gate after GitHub came back: %+v, told %q", g, f.gh.answers())
	}

	// How long an answer is tried goes by the clock and not by the tries: several instances
	// of the service each sweep. An approval is tried for an hour, a rejection for ten minutes.
	for _, tc := range []struct {
		approve bool
		within  time.Duration
	}{{true, 59 * time.Minute}, {false, 9 * time.Minute}} {
		f := newGateFixture(t)
		// The grant lasts two hours, so that it outlasts the hour its approval is tried for.
		r, poll, err := f.askOnly("1", func(in *CreateInput) { in.TTL = "2h" })
		if err != nil {
			t.Fatal(err)
		}
		f.keep(r, poll)
		f.asked(1001)
		f.gh.set(errors.New("github: 403 Resource not accessible by integration"), nil)
		if _, err := f.svc.Decide(ctx, r.ID, Decision{Approver: "bob", Method: "passkey"}, tc.approve, r.Hash); err != nil {
			t.Fatal(err)
		}
		// Many sweeps in a short time, as several instances make them, do not use the time up.
		for i := 0; i < 200; i++ {
			f.svc.Sweep(ctx)
		}
		f.later(tc.within)
		f.svc.Sweep(ctx)
		if g := f.gate(); g.Answer != "" || g.Tries != 202 || !f.open() {
			t.Fatalf("approve %v: the gate %s after the first failure: %+v, open %v", tc.approve, tc.within, g, f.open())
		}
		f.later(2 * time.Minute)
		f.svc.Sweep(ctx)
		if g := f.gate(); g.Answer != GateDropped || f.open() {
			t.Fatalf("approve %v: the gate after its time: %+v, open %v", tc.approve, g, f.open())
		}
		// A gate that was given up is left alone.
		refused := f.gh.refused
		f.sweep()
		if f.gh.refused != refused {
			t.Fatalf("approve %v: a gate that was given up was tried again", tc.approve)
		}
		// Until a person has GitHub send the event again: then the answer is tried anew,
		// for as long as a first one.
		if !tc.approve {
			continue
		}
		f.later(10 * time.Minute)
		if got := f.asked(1001); got != GateWaiting {
			t.Fatalf("the event sent again while GitHub still takes no answer: %q", got)
		}
		if g := f.gate(); g.Answer != "" || g.Tries != 1 || !g.Failing.Equal(f.now) || !f.open() {
			t.Fatalf("the gate after the event was sent again: %+v, open %v", g, f.open())
		}
		f.gh.set(nil, nil)
		f.sweep()
		if g := f.gate(); g.Answer != GateApproved || f.open() {
			t.Fatalf("the gate after GitHub came back: %+v", g)
		}
	}

	// An approval that GitHub did not take for a quarter of an hour does not use the time of
	// the rejection up that follows it when the grant runs out: each kind of answer is given
	// its own time.
	f = newGateFixture(t)
	r, _ = f.ask("1")
	f.asked(1001)
	f.gh.set(errors.New("github: 403 Resource not accessible by integration"), nil)
	f.approve(r)
	f.later(15 * time.Minute)
	f.svc.Sweep(ctx)
	if g := f.gate(); g.Answer != "" || g.FailingAs != GateApproved || g.Tries != 2 {
		t.Fatalf("the gate while the approval fails: %+v", g)
	}
	f.later(12 * time.Hour) // the grant runs out
	f.svc.Sweep(ctx)
	if g := f.gate(); g.Answer != "" || g.FailingAs != GateRejected || g.Tries != 1 || !g.Failing.Equal(f.now) || !f.open() {
		t.Fatalf("the gate at the first failure of the rejection: %+v, open %v", g, f.open())
	}
	f.later(9 * time.Minute)
	f.svc.Sweep(ctx)
	if g := f.gate(); g.Answer != "" || g.Tries != 2 {
		t.Fatalf("the gate nine minutes into the rejection's failing: %+v", g)
	}
	f.later(2 * time.Minute)
	f.svc.Sweep(ctx)
	if g := f.gate(); g.Answer != GateDropped || f.open() {
		t.Fatalf("the gate after the rejection's time: %+v, open %v", g, f.open())
	}

	// A status report GitHub does not take is tried a few times and costs nothing else. The
	// tries are counted for each request: a later request of the same asking gets its own.
	f = newGateFixture(t)
	first, _ := f.ask("1")
	f.gh.set(errors.New("github: 502"), nil)
	if got := f.asked(1001); got != GateWaiting {
		t.Fatalf("asked while GitHub takes no report: %q", got)
	}
	for i := 0; i < 10; i++ {
		f.sweep()
	}
	if f.gh.refused != maxGateNotes {
		t.Fatalf("the status report was tried %d times", f.gh.refused)
	}
	f.gh.set(nil, nil)
	second, _ := f.ask("2")
	if note := f.gh.last(t); f.gh.answers() != "note" || !strings.Contains(note.Comment, "/r/"+second.ID) || second.ID == first.ID {
		t.Fatalf("the report of the later request: GitHub was told %q", f.gh.answers())
	}
	f.approve(second)
	if got := f.gh.answers(); got != "note approved" {
		t.Fatalf("GitHub was told %q", got)
	}
}

// Several instances of the service share one store. When two of them answer one gate at the
// same moment, GitHub takes the first answer and may refuse the second. The second instance
// then finds the answer written down, and leaves the gate as it is.
func TestGateAnsweredByAnotherInstance(t *testing.T) {
	ctx := context.Background()
	f := newGateFixture(t)
	r, _ := f.ask("1")
	f.asked(1001)
	f.gh.set(errors.New("github: 422 there is no deployment to review"), func() {
		// The other instance writes its answer down while this one's is on its way.
		if _, err := update(ctx, f.svc.Store, gateKey("prod", "777"), func(g *Gate) error {
			g.Answer, g.Request, g.Answered = GateApproved, r.ID, f.now
			return nil
		}); err != nil {
			t.Error(err)
		}
	})
	if out := f.approve(r); out.Status != StatusGranted {
		t.Fatalf("the approval: %s", out.Status)
	}
	if g := f.gate(); g.Answer != GateApproved || g.Tries != 0 || g.Error != "" {
		t.Fatalf("the gate after the second instance's answer was refused: %+v", g)
	}
	f.sweep()
	if f.gh.refused != 1 {
		t.Fatalf("GitHub was asked %d times", f.gh.refused)
	}
}

// An answer that reached GitHub is never contradicted, also when the service could not write it
// down: a job that was let go and runs is not rejected a minute later.
func TestGateAnswerThatWasDeliveredStands(t *testing.T) {
	ctx := context.Background()
	t.Run("the gate could not be written", func(t *testing.T) {
		f := newGateFixture(t)
		store := f.flaky()
		r, _ := f.ask("1")
		f.asked(1001)
		store.failing(func(key string) bool { return strings.HasPrefix(key, "gate/") })
		f.approve(r)
		store.failing(nil)
		if g := f.gate(); g.Answer != "" || f.gh.answers() != "note approved" {
			t.Fatalf("the gate after its write failed: %+v, GitHub was told %q", g, f.gh.answers())
		}
		f.later(time.Minute)
		f.claim("1", r)
		f.later(time.Minute)
		f.sweep()
		g := f.gate()
		if f.gh.answers() != "note approved" || g.Answer != GateApproved || g.Request != r.ID || f.open() {
			t.Fatalf("after the sweep: GitHub was told %q, the gate: %+v, open %v", f.gh.answers(), g, f.open())
		}
		if cur := f.get(r); strings.Count(history(cur), "GitHub was told to start the job") != 1 {
			t.Fatalf("the request's history:\n%s", history(cur))
		}
	})
	t.Run("nothing could be written", func(t *testing.T) {
		f := newGateFixture(t)
		store := f.flaky()
		r, _ := f.ask("1")
		f.asked(1001)
		// The store goes away the moment the answer is on its way, and comes back after.
		f.gh.set(nil, func() { store.failing(func(string) bool { return true }) })
		f.approve(r)
		f.gh.set(nil, nil)
		store.failing(nil)
		if cur := f.get(r); !cur.Gate.Released.IsZero() || f.gh.answers() != "note approved" {
			t.Fatalf("the request after nothing could be written: %+v, GitHub was told %q", cur.Gate, f.gh.answers())
		}
		// GitHub let the job go, and the job takes the request over.
		f.later(time.Minute)
		f.claim("1", r)
		f.later(time.Minute)
		f.sweep()
		g := f.gate()
		if f.gh.answers() != "note approved" || g.Answer != GatePassed || g.Request != r.ID || f.open() {
			t.Fatalf("after the sweep: GitHub was told %q, the gate: %+v, open %v", f.gh.answers(), g, f.open())
		}
		if cur := f.get(r); !strings.Contains(history(cur), "got through the environment production (attempt 1 of the run) with no answer of this service on record") {
			t.Fatalf("the request's history:\n%s", history(cur))
		}
	})
	t.Run("the caller's time was over when GitHub had answered", func(t *testing.T) {
		f := newGateFixture(t)
		store := f.flaky()
		r, _ := f.ask("1")
		f.asked(1001)
		// The grant is made with GitHub away, so that the answer is left to a later look.
		f.gh.set(errors.New("github: 502"), nil)
		f.approve(r)
		store.mu.Lock()
		store.obeys = true
		store.mu.Unlock()
		short, cancel := context.WithCancel(ctx)
		f.gh.set(nil, cancel)
		if got, err := f.svc.settleGate(short, "prod", "777"); err != nil || got != GateApproved {
			t.Fatalf("an answer whose caller's time ran out on the way: %q %v", got, err)
		}
		if g, cur := f.gate(), f.get(r); g.Answer != GateApproved || cur.Gate.Released.IsZero() || f.open() {
			t.Fatalf("the gate: %+v, the request: %+v, open %v", g, cur.Gate, f.open())
		}
	})
}

// Someone with the right can let a job pass an environment's rules. The job then runs with no
// answer of this service, takes its request over and waits itself. It is not rejected, and it
// is granted nothing before the approval.
func TestGateJobThatPassedWithoutAnAnswer(t *testing.T) {
	f := newGateFixture(t)
	r, _ := f.ask("1")
	f.asked(1001)
	f.later(time.Minute)
	mine, poll := f.claim("1", r)
	if mine.Status != StatusPending || len(f.granter.grants) != 0 {
		t.Fatalf("the request after the claim: %s, %d grants", mine.Status, len(f.granter.grants))
	}
	f.later(time.Minute)
	f.sweep()
	if g := f.gate(); f.gh.answers() != "note" || g.Answer != GatePassed || f.open() {
		t.Fatalf("GitHub was told %q, the gate: %+v, open %v", f.gh.answers(), g, f.open())
	}
	f.approve(r)
	if got, err := f.svc.ForPipeline(context.Background(), r.ID, poll); err != nil || got.Status != StatusGranted || f.gh.answers() != "note" {
		t.Fatalf("after the approval: %v, GitHub was told %q", err, f.gh.answers())
	}
}

// GitHub's question is written down while an answer about the same run is on its way: an
// event is not sent twice by GitHub, and one that is not written down is a job that waits for
// good. The asking waits for no other caller to write, and for an answer only as long as its
// own time allows. And the answer that was on its way is not taken for the new asking's.
func TestGateEventIsWrittenDownWhileAnAnswerIsOnItsWay(t *testing.T) {
	f := newGateFixture(t)
	r, _ := f.ask("1")
	f.asked(1001)
	earlier := f.gate().Asking
	inFlight, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	f.gh.set(nil, func() {
		once.Do(func() {
			close(inFlight)
			<-release
		})
	})
	done := make(chan *Request, 1)
	go func() { done <- f.approve(r) }()
	select {
	case <-inFlight:
	case <-time.After(20 * time.Second):
		t.Fatal("the approval was not told to GitHub")
	}

	// GitHub asks anew while the approval is on its way to it.
	short, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	began := time.Now()
	got, err := f.svc.GateAsked(short, gateQuestion(1002))
	if err != nil || got != GateWaiting {
		t.Fatalf("an event while an answer is on its way: %q %v", got, err)
	}
	if took := time.Since(began); took > 5*time.Second {
		t.Fatalf("the event waited %s", took)
	}
	if g := f.gate(); g.Deployment != 1002 || g.Answer != "" || g.Asking == earlier || !f.open() {
		t.Fatalf("the gate after the event: %+v, open %v", g, f.open())
	}
	close(release)
	if out := <-done; out.Status != StatusGranted {
		t.Fatalf("the approval: %s", out.Status)
	}
	// The answer that was on its way was given to the earlier asking, and the request says
	// so. The new asking is not marked with it, and is not taken for answered because of it.
	if g, cur := f.gate(), f.get(r); g.Deployment != 1002 || g.Answer != "" || cur.Gate.ReleasedFor != earlier {
		t.Fatalf("after the earlier answer came back: the gate %+v, the request %+v", g, cur.Gate)
	}
	// GitHub is told for the new asking too: its job waits as the first one did.
	f.sweep()
	if g, cur := f.gate(), f.get(r); g.Answer != GateApproved || g.Deployment != 1002 || cur.Gate.ReleasedFor != g.Asking || f.open() {
		t.Fatalf("the gate after the sweep: %+v, the request %+v, open %v", g, cur.Gate, f.open())
	}
	if got := f.gh.answers(); got != "note approved approved" {
		t.Fatalf("GitHub was told %q", got)
	}
}

// What comes back from GitHub for one asking is not written onto the next: a status report or
// a failed answer that was on its way when GitHub asked anew.
func TestGateWhatComesBackForAnEarlierAsking(t *testing.T) {
	ctx := context.Background()
	// asksAnew is GitHub asking again while something is on its way to it. The new asking is
	// written down at once. It is not settled then: the caller that is on its way holds the gate.
	asksAnew := func(f *gateFixture) func() {
		var once sync.Once
		return func() {
			once.Do(func() {
				f.later(time.Minute)
				short, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
				defer cancel()
				if got, err := f.svc.GateAsked(short, gateQuestion(1002)); err != nil || got != GateWaiting {
					f.t.Errorf("GitHub asking anew: %q %v", got, err)
				}
			})
		}
	}
	t.Run("a status report", func(t *testing.T) {
		f := newGateFixture(t)
		f.ask("1")
		f.gh.setNote(asksAnew(f))
		f.asked(1001)
		f.gh.setNote(nil)
		if g := f.gate(); g.Deployment != 1002 || g.Noted != "" || g.NoteTries != 0 {
			t.Fatalf("the new asking after the earlier one's report came back: %+v", g)
		}
		// The new asking gets a report of its own.
		f.sweep()
		if g := f.gate(); f.gh.answers() != "note note" || g.Noted == "" {
			t.Fatalf("GitHub was told %q, the gate: %+v", f.gh.answers(), g)
		}
	})
	t.Run("a status report GitHub did not take", func(t *testing.T) {
		f := newGateFixture(t)
		f.ask("1")
		f.gh.set(errors.New("github: 502"), nil)
		f.gh.setNote(asksAnew(f))
		f.asked(1001)
		if g := f.gate(); g.Deployment != 1002 || g.NoteTries != 0 || g.NoteFor != "" {
			t.Fatalf("the new asking after the earlier one's report failed: %+v", g)
		}
	})
	t.Run("an answer GitHub did not take", func(t *testing.T) {
		f := newGateFixture(t)
		r, _ := f.ask("1")
		f.asked(1001)
		f.gh.set(errors.New("github: 502"), asksAnew(f))
		f.approve(r)
		if g := f.gate(); g.Deployment != 1002 || g.Tries != 0 || !g.Failing.IsZero() || g.Error != "" || g.Answer != "" {
			t.Fatalf("the new asking after the earlier one's answer failed: %+v", g)
		}
	})
}

// An event is written down even when GitHub has stopped listening by the time it is read, and
// when GitHub does not say which attempt the run is in: the question was asked, and it will not
// be asked again.
func TestGateEventIsWrittenDownWhateverElseFails(t *testing.T) {
	f := newGateFixture(t)
	store := f.flaky()
	store.obeys = true
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	if got, err := f.svc.GateAsked(gone, gateQuestion(1001)); err != nil || got != GateWaiting {
		t.Fatalf("an event whose caller is gone: %q %v", got, err)
	}
	if g := f.gate(); g.Deployment != 1001 || !f.open() {
		t.Fatalf("the gate: %+v, open %v", g, f.open())
	}

	f = newGateFixture(t)
	f.gh.noAttempt = errors.New("github: 500")
	if got := f.asked(1001); got != GateWaiting {
		t.Fatalf("an event when GitHub does not say the attempt: %q", got)
	}
	if g := f.gate(); g.Deployment != 1001 || g.Attempt != 0 || !f.open() {
		t.Fatalf("the gate: %+v, open %v", g, f.open())
	}
	// The same event sent again, when GitHub does say, fills the attempt in.
	f.gh.inAttempt(3)
	f.asked(1001)
	if g := f.gate(); g.Attempt != 3 {
		t.Fatalf("the gate after the event came again: %+v", g)
	}
}

// An event whose job cannot be answered at once is not lost: GitHub does not send it again by
// itself. What has to be told is written down first and tried again by the sweep, and the
// writing itself is tried more than once.
func TestGateEventIsNotLost(t *testing.T) {
	ctx := context.Background()
	pause := eventPause
	eventPause = time.Millisecond
	defer func() { eventPause = pause }()

	// An environment that is no target's gate, and GitHub does not take the rejection.
	t.Run("the rejection of an unknown environment fails", func(t *testing.T) {
		f := newGateFixture(t)
		f.gh.set(errors.New("github: 502"), nil)
		ev := gateQuestion(1001)
		ev.Environment = "preview"
		if got, err := f.svc.GateAsked(ctx, ev); err != nil || got != GateWaiting {
			t.Fatalf("an unknown environment while GitHub takes no answer: %q %v", got, err)
		}
		if keys, _ := f.svc.Store.List(ctx, "gate-open/"); len(keys) != 1 || keys[0] != f.markOf(noTarget, gateID(noTarget, 777, "preview")) {
			t.Fatalf("the question is not kept for the sweep: %v", keys)
		}
		f.gh.set(nil, nil)
		f.sweep()
		if no := f.gh.last(t); f.gh.answers() != "rejected" || no.Env != "preview" || !strings.Contains(no.Comment, "no target") || f.open() {
			t.Fatalf("after the sweep: GitHub was told %q, last %+v, open %v", f.gh.answers(), no, f.open())
		}
	})
	// The service's own store is away for a moment when the event comes.
	t.Run("the store is away for a moment", func(t *testing.T) {
		f := newGateFixture(t)
		store := f.flaky()
		failures := 2
		store.failing(func(key string) bool {
			if strings.HasPrefix(key, "gate/") && failures > 0 {
				failures--
				return true
			}
			return false
		})
		if got, err := f.svc.GateAsked(ctx, gateQuestion(1001)); err != nil || got != GateWaiting {
			t.Fatalf("an event while the store is away for a moment: %q %v", got, err)
		}
		if g := f.gate(); g.Deployment != 1001 || !f.open() {
			t.Fatalf("the gate: %+v, open %v", g, f.open())
		}
	})
	t.Run("the store stays away", func(t *testing.T) {
		f := newGateFixture(t)
		store := f.flaky()
		tried := 0
		store.failing(func(key string) bool {
			if strings.HasPrefix(key, "gate/") {
				tried++
				return true
			}
			return false
		})
		if got, err := f.svc.GateAsked(ctx, gateQuestion(1001)); err == nil || tried != eventTries {
			t.Fatalf("an event while the store stays away: %q %v, tried %d times", got, err, tried)
		}
	})
}

// A job that is run again is asked about again. The delivery of the event tells the two questions
// apart, and nothing else does: GitHub's pages do not say that a job that is run again has a
// deployment of its own, and GitHub may not say which attempt the run is in.
func TestGateAskingOfAJobThatIsRunAgain(t *testing.T) {
	ctx := context.Background()
	for name, silent := range map[string]bool{"GitHub says the attempt": false, "GitHub does not say the attempt": true} {
		t.Run(name, func(t *testing.T) {
			f := newGateFixture(t)
			if silent {
				f.gh.noAttempt = errors.New("github: 502")
			}
			r, _ := f.ask("1")
			f.asked(1001)
			f.deny(r)
			first := f.gate()
			if first.Answer != GateRejected {
				t.Fatalf("the first asking: %+v", first)
			}
			// The run is started again, and its job is asked about with the same deployment.
			f.later(time.Minute)
			if !silent {
				f.gh.inAttempt(2)
			}
			ev := gateQuestion(1001)
			ev.Delivery = "delivery-of-attempt-2"
			if got, err := f.svc.GateAsked(ctx, ev); err != nil || got != GateWaiting {
				t.Fatalf("the question about the job that is run again: %q %v", got, err)
			}
			if g := f.gate(); g.Asking == first.Asking || g.Answer != "" || !f.open() {
				t.Fatalf("the later asking: %+v, open %v", g, f.open())
			}
			second, _ := f.ask("2")
			f.approve(second)
			if g := f.gate(); f.gh.answers() != "note rejected note note approved" || g.Answer != GateApproved {
				t.Fatalf("GitHub was told %q, the gate: %+v", f.gh.answers(), g)
			}
			// The same event sent again is the same question, whatever attempt the run is in by
			// then.
			f.later(time.Minute)
			if !silent {
				f.gh.inAttempt(3)
			}
			if got, err := f.svc.GateAsked(ctx, ev); err != nil || got != GateApproved || f.gh.answers() != "note rejected note note approved" {
				t.Fatalf("the same event again: %q %v, GitHub was told %q", got, err, f.gh.answers())
			}
		})
	}
}

// An event that is sent again is no new question, also when another one came after it. The gate
// remembers the deliveries of its earlier questions, as many as it says.
func TestGateEarlierEventSentAgain(t *testing.T) {
	f := newGateFixture(t)
	// The grant lasts two hours, so that it outlasts the hour its approval is tried for.
	r, poll, err := f.askOnly("1", func(in *CreateInput) { in.TTL = "2h" })
	if err != nil {
		t.Fatal(err)
	}
	f.keep(r, poll)
	f.approve(r)
	f.asked(1001)
	f.askedIn(2, 1002)
	latest := f.gate()
	if latest.Answer != GateApproved || f.gh.answers() != "approved approved" {
		t.Fatalf("two questions about a granted request: %+v, told %q", latest, f.gh.answers())
	}
	f.later(time.Minute)
	if got := f.asked(1001); got != GateApproved || f.gh.answers() != "approved approved" || f.gate().Asking != latest.Asking {
		t.Fatalf("the earlier event again: %q, GitHub was told %q, the gate: %+v", got, f.gh.answers(), f.gate())
	}
	// It brings a gate back whose answer was given up, as the latest one does.
	f.gh.set(errors.New("github: 502"), nil)
	f.asked(1003)
	f.later(gateApprovalPatience + time.Minute)
	f.sweep()
	if g := f.gate(); g.Answer != GateDropped {
		t.Fatalf("the gate after an hour in which GitHub took nothing: %+v", g)
	}
	f.gh.set(nil, nil)
	if got := f.asked(1001); got != GateApproved || f.gh.answers() != "approved approved approved" {
		t.Fatalf("the earlier event for a gate that was given up: %q, GitHub was told %q", got, f.gh.answers())
	}
	// What a gate remembers has a bound.
	for i := range maxEarlier + 10 {
		f.asked(int64(2000 + i))
	}
	if g := f.gate(); len(g.Earlier) != maxEarlier || g.Earlier[maxEarlier-1] != fmt.Sprintf("delivery-%d", 2000+maxEarlier+8) {
		t.Fatalf("after %d questions the gate remembers %d, the latest %q", maxEarlier+13, len(g.Earlier), g.Earlier[len(g.Earlier)-1])
	}
}

// The run asks again at the moment the service looks at what it asked before: between the read
// of which request is the run's and the read of that request. The earlier request then reads as
// ended, and the job that waits is not rejected for that: the later request can still serve it.
func TestGateRequestReplacedWhileItIsLookedAt(t *testing.T) {
	for name, decided := range map[string]bool{"before it was decided": false, "after it was granted": true} {
		t.Run(name, func(t *testing.T) {
			f := newGateFixture(t)
			store := f.flaky()
			r, _, err := f.askOnly("1", nil)
			if err != nil {
				t.Fatal(err)
			}
			if got := f.asked(1001); got != GateWaiting {
				t.Fatalf("GitHub asks about a request nobody decided: %q", got)
			}
			if decided {
				f.approve(r) // its plan is not kept yet, so the job still waits
			}
			var later *Request
			store.failingGet(func(key string) bool {
				if key == "requests/"+r.ID+".json" && later == nil {
					later = &Request{} // this read only
					again, _, err := f.askOnly("1", nil)
					if err != nil {
						t.Error(err)
					}
					later = again
				}
				return false
			})
			f.sweep()
			store.failingGet(nil)
			if cur := f.get(r); later == nil || !Final(cur.Status) {
				t.Fatalf("the run did not ask again in the middle: the earlier request is %s", cur.Status)
			}
			if got := f.gh.answers(); strings.Contains(got, GateRejected) || f.gate().Answer != "" || !f.open() {
				t.Fatalf("GitHub was told %q, and the gate: %+v", got, f.gate())
			}
			// The later request serves the job.
			if _, linked, err := f.svc.runRequest(context.Background(), "prod", 777); err != nil || linked == nil || linked.ID != later.ID {
				t.Fatalf("the request of the run: %+v %v", linked, err)
			}
			if got := f.get(later).Status; got != StatusPending {
				t.Fatalf("the later request is %s", got)
			}
		})
	}
}

// The plan of a request that has ended cannot be deleted right now. The sweep keeps the request in
// its list, and deletes the plan when it comes by again. That is said in the log and is no failure
// of the sweep: in a bucket that keeps everything for a time it would be one every minute.
func TestGatePlanThatCannotBeDeletedIsTriedAgain(t *testing.T) {
	ctx := context.Background()
	f := newGateFixture(t)
	store := f.flaky()
	r, _ := f.ask("1")
	kept := func() bool {
		_, _, err := f.svc.Store.Get(ctx, gatePlanKey("prod", r.ID))
		return err == nil
	}
	store.failingDelete(func(key string) bool { return strings.HasPrefix(key, "plans/") })
	f.deny(r)
	if !kept() {
		t.Fatal("the plan is gone, so the next lines say nothing")
	}
	var log bytes.Buffer
	f.svc.Log = slog.New(slog.NewTextHandler(&log, nil))
	if err := f.svc.Sweep(ctx); err != nil || !strings.Contains(log.String(), "event=gate.plan_left") || !strings.Contains(log.String(), r.ID) {
		t.Fatalf("a sweep that could not delete a plan: %v, and its log:\n%s", err, log.String())
	}
	if keys, _ := f.svc.Store.List(ctx, "open/"); len(keys) != 1 {
		t.Fatalf("the sweep has no request in its list whose plan is still there: %v", keys)
	}
	store.failingDelete(nil)
	f.sweep()
	if kept() {
		t.Fatal("the plan is still kept after a sweep that could delete it")
	}
	if keys, _ := f.svc.Store.List(ctx, "open/"); len(keys) != 0 {
		t.Fatalf("the sweep still looks at a request that has ended and has no plan: %v", keys)
	}
}

// A mark that keeps a gate open for the sweep is taken away when it has no gate, and when GitHub
// has asked anew since: that asking has a mark of its own. Nothing else would take it away, and
// every sweep would read it again.
func TestGateMarksWithNoGate(t *testing.T) {
	ctx := context.Background()
	f := newGateFixture(t)
	for _, key := range []string{gateOpenKey("prod", "777", "asking"), gateOpenKey("prod", "778", "earlier"), "gate-open/prod/777", "gate-open/prod/not-a-run/asking", "gate-open/stray"} {
		if _, err := f.svc.Store.Put(ctx, key, []byte("{}"), ""); err != nil {
			t.Fatal(err)
		}
	}
	// One mark has its gate, and stays.
	if _, err := f.svc.GateAsked(ctx, GateEvent{Delivery: "d", Installation: 42, Repository: "acme/infra", Environment: "production",
		Callback: "https://api.github.test/repos/acme/infra/actions/runs/778/deployment_protection_rule", Deployment: 5}); err != nil {
		t.Fatal(err)
	}
	f.sweep()
	if keys, _ := f.svc.Store.List(ctx, "gate-open/"); len(keys) != 1 || keys[0] != f.markOf("prod", "778") {
		t.Fatalf("the marks after a sweep: %v", keys)
	}
}

// The service stops after it wrote a new question of GitHub's down and before it put the mark of
// that question. The mark of the question before is still there. The sweep does not take it away
// for an old one: it puts the missing mark first, and looks at the gate.
func TestGateMarkIsHandedOn(t *testing.T) {
	ctx := context.Background()
	f := newGateFixture(t)
	store := f.flaky()
	f.asked(1001)
	earlier := f.markOf("prod", "777")
	store.failing(func(key string) bool { return strings.HasPrefix(key, "gate-open/") })
	if _, _, err := f.svc.writeAsking(ctx, gateQuestion(1002), 777, 1); err == nil {
		t.Fatal("the mark was put, so the next lines say nothing")
	}
	// It cannot be put yet: the earlier one stays, and the sweep says that it did not finish.
	if err := f.svc.Sweep(ctx); err == nil {
		t.Fatal("a sweep that could not put a mark has nothing to say")
	}
	if keys, _ := f.svc.Store.List(ctx, "gate-open/"); len(keys) != 1 || keys[0] != earlier {
		t.Fatalf("while no mark can be put there are %v", keys)
	}
	store.failing(nil)
	f.sweep()
	if keys, _ := f.svc.Store.List(ctx, "gate-open/"); len(keys) != 1 || keys[0] != f.markOf("prod", "777") || keys[0] == earlier {
		t.Fatalf("after a sweep the marks are %v", keys)
	}
	// And so the job is rejected when no request comes for its run.
	f.later(31 * time.Minute)
	f.sweep()
	if got := f.gh.answers(); got != "rejected" || f.open() {
		t.Fatalf("GitHub was told %q, open %v", got, f.open())
	}
}

// What an event may and may not do.
func TestGateEvents(t *testing.T) {
	ctx := context.Background()
	f := newGateFixture(t)
	r, _ := f.ask("1")
	f.approve(r)
	for name, tc := range map[string]struct {
		change func(*GateEvent)
		status int
	}{
		"another installation": {func(ev *GateEvent) { ev.Installation = 43 }, 403},
		"a callback address of another host": {func(ev *GateEvent) {
			ev.Callback = "https://api.github.example/repos/acme/infra/actions/runs/777/deployment_protection_rule"
		}, 400},
		"a callback address of another repository": {func(ev *GateEvent) {
			ev.Callback = "https://api.github.test/repos/acme/other/actions/runs/777/deployment_protection_rule"
		}, 400},
		"no callback address":      {func(ev *GateEvent) { ev.Callback = "" }, 400},
		"no repository":            {func(ev *GateEvent) { ev.Repository = "" }, 400},
		"a repository with a path": {func(ev *GateEvent) { ev.Repository = "acme/infra/../other" }, 400},
		"no environment":           {func(ev *GateEvent) { ev.Environment = "" }, 400},
	} {
		ev := gateQuestion(1001)
		tc.change(&ev)
		if got, err := f.svc.GateAsked(ctx, ev); status(err) != tc.status {
			t.Errorf("%s: %q %v", name, got, err)
		}
	}
	if got := f.gh.answers(); got != "" {
		t.Fatalf("GitHub was told %q for events that were refused", got)
	}
	if keys, _ := f.svc.Store.List(ctx, "gate"); len(keys) != 1 || keys[0] != gateRunKey("prod", 777) {
		t.Fatalf("events that were refused left something in the store: %v", keys)
	}

	// An environment that is no target's gate: the job is rejected at once, so that it does not
	// wait for good. The question is written down like any other, under no target.
	ev := gateQuestion(1001)
	ev.Environment = "preview"
	if got, err := f.svc.GateAsked(ctx, ev); err != nil || got != GateRejected {
		t.Fatalf("an unknown environment: %q %v", got, err)
	}
	if no := f.gh.last(t); no.State != GateRejected || no.Env != "preview" || !strings.Contains(no.Comment, "no target") {
		t.Fatalf("the rejection: %+v", no)
	}
	ev = gateQuestion(1002)
	ev.Repository = "acme/other"
	ev.Callback = "https://api.github.test/repos/acme/other/actions/runs/778/deployment_protection_rule"
	if got, err := f.svc.GateAsked(ctx, ev); err != nil || got != GateRejected {
		t.Fatalf("an unknown repository: %q %v", got, err)
	}
	if keys, _ := f.svc.Store.List(ctx, "gate/"); len(keys) != 2 || keys[0] != gateKey(noTarget, gateID(noTarget, 777, "preview")) || keys[1] != gateKey(noTarget, gateID(noTarget, 778, "production")) || f.open() {
		t.Fatalf("after two questions about what is no gate: %v, open %v", keys, f.open())
	}
	// No target can be named as the place of such questions is.
	if namePattern.MatchString(noTarget) {
		t.Fatalf("%q could be a target's name", noTarget)
	}

	// What an event carries is kept short and on one line.
	f.later(time.Minute)
	ev = gateQuestion(1001)
	ev.Ref, ev.SHA, ev.Delivery = "main\nevent=forged", strings.Repeat("a", 500), strings.Repeat("d", 500)
	if _, err := f.svc.GateAsked(ctx, ev); err != nil {
		t.Fatal(err)
	}
	if g := f.gate(); strings.ContainsAny(g.Ref, "\n\r") || len(g.SHA) > 64 || len(g.Delivery) > 64 {
		t.Fatalf("the gate keeps what the event carried as it came: %+v", g)
	}

	// A service with no GitHub App has no gate.
	f.svc.Deployments = nil
	if _, err := f.svc.GateAsked(ctx, gateQuestion(1001)); status(err) != 404 {
		t.Fatalf("an event for a service with no gate: %v", err)
	}
}

// takesAnyCallback is a client that reads a run out of whatever it is given.
type takesAnyCallback struct {
	*gateGitHub
	asked int
}

func (c *takesAnyCallback) CallbackRun(string, string) (int64, error) {
	c.asked++
	return 777, nil
}

// What an event names is looked at by the service itself, before its client for GitHub is asked
// anything: the service does not lean on the client to turn a bad name away.
func TestGateEventNamesAreCheckedFirst(t *testing.T) {
	f := newGateFixture(t)
	client := &takesAnyCallback{gateGitHub: f.gh}
	f.svc.Deployments = client
	for name, change := range map[string]func(*GateEvent){
		"a repository with a path":    func(ev *GateEvent) { ev.Repository = "acme/infra/../other" },
		"a repository with one name":  func(ev *GateEvent) { ev.Repository = "infra" },
		"a repository with a pattern": func(ev *GateEvent) { ev.Repository = "acme/*" },
		"no repository":               func(ev *GateEvent) { ev.Repository = "" },
		"no environment":              func(ev *GateEvent) { ev.Environment = "" },
		"an environment of 300 bytes": func(ev *GateEvent) { ev.Environment = strings.Repeat("e", 300) },
	} {
		ev := gateQuestion(1001)
		change(&ev)
		if got, err := f.svc.GateAsked(context.Background(), ev); status(err) != 400 {
			t.Errorf("%s: %q %v", name, got, err)
		}
	}
	if client.asked != 0 || f.gh.answers() != "" {
		t.Fatalf("the client was asked %d times and GitHub told %q for events with bad names", client.asked, f.gh.answers())
	}
	// The same client with a good event is asked, once.
	if got, err := f.svc.GateAsked(context.Background(), gateQuestion(1001)); err != nil || got != GateWaiting || client.asked != 1 {
		t.Fatalf("a good event: %q %v, the client was asked %d times", got, err, client.asked)
	}
}

// An event that comes again while its gate has no answer makes sure the sweep still knows of
// the gate: the mark may be missing if the service stopped between its two writes.
func TestGateEventAgainKeepsTheGateOpen(t *testing.T) {
	ctx := context.Background()
	f := newGateFixture(t)
	f.asked(1001)
	if err := f.svc.Store.Delete(ctx, f.markOf("prod", "777")); err != nil {
		t.Fatal(err)
	}
	if got := f.asked(1001); got != GateWaiting || !f.open() {
		t.Fatalf("the same event again: %q, kept as open: %v", got, f.open())
	}
	// Once answered, the gate is not left open by the same event.
	r, _ := f.ask("1")
	f.approve(r)
	if got := f.asked(1001); got != GateApproved || f.open() {
		t.Fatalf("the same event after the answer: %q, kept as open: %v", got, f.open())
	}
}

// A grant that has run out lets no job start and is handed to nobody, also before the sweep has
// come by to write that down.
func TestGateGrantThatRanOut(t *testing.T) {
	f := newGateFixture(t)
	r, _ := f.ask("1")
	f.approve(r)
	f.later(13 * time.Hour) // longer than any grant lasts
	if cur := f.get(r); cur.Status != StatusGranted {
		t.Fatalf("the request before the sweep: %s", cur.Status)
	}
	if _, _, err := f.tryClaim(f.applyJob("1", nil), ClaimInput{Target: "prod", PlanSHA256: r.PlanSHA256}); status(err) != 409 || !strings.Contains(err.Error(), "run out") {
		t.Fatalf("a claim of a grant that ran out: %v", err)
	}
	if got := f.asked(1001); got != GateRejected {
		t.Fatalf("asked about a grant that ran out: %q", got)
	}
	if no := f.gh.last(t); !strings.Contains(no.Comment, "ran out") {
		t.Fatalf("the rejection: %q", no.Comment)
	}
}

// The policy may change while a job waits. A target that lost its gate, or got another one,
// rejects the job, and hands its request to no job of the new environment.
func TestGateOfATargetThatChanged(t *testing.T) {
	for name, change := range map[string]func(t *Target){
		"the gate is taken away":       func(t *Target) { t.Gate = nil },
		"the gate is another one now":  func(t *Target) { t.Gate = &TargetGate{Environment: "canary"} },
		"the target is another repo's": func(t *Target) { t.Claims["repository"] = "acme/other" },
	} {
		f := newGateFixture(t)
		f.ask("1")
		f.asked(1001)
		change(f.svc.Config.Target("prod"))
		f.sweep()
		if no := f.gh.last(t); no.State != GateRejected || !strings.Contains(no.Comment, "gone from the approval service") {
			t.Errorf("%s: GitHub was told %+v", name, no)
		}
	}
	// A request that was granted under the old gate is not handed to a job of the new one.
	f := newGateFixture(t)
	r, _ := f.ask("1")
	f.approve(r)
	f.svc.Config.Target("prod").Gate = &TargetGate{Environment: "canary"}
	_, _, err := f.tryClaim(f.applyJob("1", map[string]any{"environment": "canary"}), ClaimInput{Target: "prod", PlanSHA256: r.PlanSHA256})
	if status(err) != 409 || !strings.Contains(err.Error(), "gate of target prod changed") {
		t.Fatalf("a claim from the target's new environment: %v", err)
	}
}

// What the store holds is not taken on trust where a request is handed over or a job let go.
func TestGateReadsNothingOffAnotherRequest(t *testing.T) {
	ctx := context.Background()
	// The run's link names a request that never asked for the gate, and is granted.
	f := newGateFixture(t)
	in := planInput(t, examplePlan)
	in.Target = "plain"
	other, _, err := f.svc.Create(ctx, f.planJob("1", nil), in)
	if err != nil {
		t.Fatal(err)
	}
	f.approve(other)
	if _, err := putJSON(ctx, f.svc.Store, gateRunKey("prod", 777), runLink{Request: other.ID, Attempt: "1"}, ""); err != nil {
		t.Fatal(err)
	}
	if got := f.asked(1001); got != GateWaiting || f.gh.answers() != "" {
		t.Fatalf("a link to a request with no gate: %q, GitHub was told %q", got, f.gh.answers())
	}
	if _, _, err := f.tryClaim(f.applyJob("1", nil), ClaimInput{Target: "prod", PlanSHA256: other.PlanSHA256}); status(err) != 404 {
		t.Fatalf("a claim through a link to a request with no gate: %v", err)
	}

	// The same with a request of the gate's own target that never asked for the gate.
	f = newGateFixture(t)
	own, _, err := f.svc.Create(ctx, f.planJob("1", nil), planInput(t, examplePlan))
	if err != nil {
		t.Fatal(err)
	}
	f.approve(own)
	if _, err := putJSON(ctx, f.svc.Store, gateRunKey("prod", 777), runLink{Request: own.ID, Attempt: "1"}, ""); err != nil {
		t.Fatal(err)
	}
	if got := f.asked(1001); got != GateWaiting || f.gh.answers() != "" {
		t.Fatalf("a link to a request of the target with no gate: %q, GitHub was told %q", got, f.gh.answers())
	}
	if _, _, err := f.tryClaim(f.applyJob("1", nil), ClaimInput{Target: "prod", PlanSHA256: own.PlanSHA256}); status(err) != 404 {
		t.Fatalf("a claim through a link to a request of the target with no gate: %v", err)
	}

	// The run's link names the request the same run made at another target's gate. That
	// target takes tags, so the token of its job is another one, of the same run.
	f = newGateFixture(t)
	in = gateInput(t)
	in.Target = "stage"
	staged, stagedPoll, err := f.svc.Create(ctx, f.planJob("1", map[string]any{"ref": "refs/tags/v1"}), in)
	if err != nil {
		t.Fatal(err)
	}
	f.keep(staged, stagedPoll)
	f.approve(staged)
	if _, err := putJSON(ctx, f.svc.Store, gateRunKey("prod", 777), runLink{Request: staged.ID, Attempt: "1"}, ""); err != nil {
		t.Fatal(err)
	}
	if got := f.asked(1001); got != GateWaiting || f.gh.answers() != "" {
		t.Fatalf("a link to another target's request: %q, GitHub was told %q", got, f.gh.answers())
	}
	if _, _, err := f.tryClaim(f.applyJob("1", nil), ClaimInput{Target: "prod", PlanSHA256: staged.PlanSHA256}); status(err) != 404 {
		t.Fatalf("a claim through a link to another target's request: %v", err)
	}

	// The request was made by a run of another issuer with the same repository and number.
	f = newGateFixture(t)
	r, _ := f.ask("1")
	f.approve(r)
	if _, err := update(ctx, f.svc.Store, "requests/"+r.ID+".json", func(x *Request) error {
		x.Run["iss"] = "https://another-issuer.example"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.tryClaim(f.applyJob("1", nil), ClaimInput{Target: "prod", PlanSHA256: r.PlanSHA256}); status(err) != 404 {
		t.Fatalf("a claim of a request of another issuer's run: %v", err)
	}
}

// Who may take a request over: a job of the same run, of the request's attempt or a later one,
// in the gate's environment.
func TestClaimRefusals(t *testing.T) {
	ctx := context.Background()
	f := newGateFixture(t)
	r, _ := f.ask("2")
	f.approve(r)
	in := ClaimInput{Target: "prod", PlanSHA256: r.PlanSHA256}
	for name, tc := range map[string]struct {
		token  string
		in     ClaimInput
		status int
		say    string
	}{
		"the job that asked, outside the environment":      {f.planJob("2", nil), in, 403, "does not run in the GitHub environment production"},
		"a job in another environment":                     {f.applyJob("2", map[string]any{"environment": "staging"}), in, 403, "does not run in the GitHub environment production"},
		"a job of another run":                             {f.applyJob("2", map[string]any{"run_id": "778"}), in, 404, "has made no request"},
		"a job of an earlier attempt than the request's":   {f.applyJob("1", nil), in, 409, "attempt 2"},
		"a job with no attempt":                            {f.applyJob("", nil), in, 409, "attempt"},
		"a job with an attempt that is no number":          {f.applyJob("two", nil), in, 409, "attempt"},
		"a repository of the same name and another number": {f.applyJob("2", map[string]any{"repository_id": "10"}), in, 404, "has made no request"},
		"a job of another repository":                      {f.applyJob("2", map[string]any{"repository": "acme/other"}), in, 403, "may not ask"},
		"a job of a branch the target does not take":       {f.applyJob("2", map[string]any{"ref": "refs/tags/v1"}), in, 403, "may not ask"},
		"a token that names no run":                        {f.applyJob("2", map[string]any{"run_id": "x/y"}), in, 422, "names no workflow run"},
		"a target with no gate":                            {f.applyJob("2", nil), ClaimInput{Target: "plain", PlanSHA256: r.PlanSHA256}, 404, "has no gate"},
		"a target that is not there":                       {f.applyJob("2", nil), ClaimInput{Target: "nope", PlanSHA256: r.PlanSHA256}, 404, "no target"},
		"a plan that is no digest":                         {f.applyJob("2", nil), ClaimInput{Target: "prod", PlanSHA256: strings.Repeat("Z", 64)}, 400, "plan_sha256"},
		"another plan":                                     {f.applyJob("2", nil), ClaimInput{Target: "prod", PlanSHA256: strings.Repeat("a", 64)}, 409, "not the plan"},
		"a poll token's digest that is none":               {f.applyJob("2", nil), ClaimInput{Target: "prod", PlanSHA256: r.PlanSHA256, PollHash: "a poll token in the clear"}, 400, "poll_hash"},
		"no token":                                         {"nonsense", in, 401, ""},
	} {
		got, poll, err := f.tryClaim(tc.token, tc.in)
		if status(err) != tc.status || got != nil || poll != "" || !strings.Contains(err.Error(), tc.say) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A claim with no digest of a poll token at all is none either.
	if _, err := f.svc.Claim(ctx, f.applyJob("2", nil), in); status(err) != 400 {
		t.Errorf("a claim with no poll token's digest: %v", err)
	}
	// None of them changed the request, and the job that may take it still can.
	cur := f.get(r)
	if !cur.Gate.Claimed.IsZero() || cur.PollHash != r.PollHash {
		t.Fatalf("a refused claim changed the request: %+v", cur.Gate)
	}
	// A job of a later attempt than the request's takes it: only the jobs that failed were
	// run again, and the job that plans kept what it did.
	job := f.applyJob("3", map[string]any{"job_workflow_ref": "acme/infra/.github/workflows/deploy.yml@refs/heads/main"})
	mine, poll, err := f.tryClaim(job, in)
	if err != nil {
		t.Fatalf("the claim of the right job: %v", err)
	}
	if by := mine.Gate.ClaimedBy; by["run_attempt"] != "3" || by["job_workflow_ref"] == "" || by["sub"] != "repo:acme/infra:environment:production" {
		t.Fatalf("who took the request is not written down: %v", by)
	}

	// The answer to a claim may be lost on its way. The job asks again with the digest of the
	// same token, and is told the same: nothing changes, and its token works. Another job,
	// with a token of its own, is told that the request is taken.
	again := in
	again.PollHash = digest(poll)
	before := f.get(r)
	once, err := f.svc.Claim(ctx, job, again)
	if err != nil || once.ID != r.ID || !once.Gate.Claimed.Equal(before.Gate.Claimed) || len(once.Events) != len(before.Events) {
		t.Fatalf("the same claim again: %v", err)
	}
	if _, err := f.svc.ForPipeline(ctx, r.ID, poll); err != nil {
		t.Fatalf("the job's token after it claimed twice: %v", err)
	}
	if _, _, err := f.tryClaim(job, in); status(err) != 409 || !strings.Contains(err.Error(), "taken") {
		t.Fatalf("another claim of a request that is taken: %v", err)
	}
	// Also the same claim again is held to the run and the environment.
	if _, err := f.svc.Claim(ctx, f.applyJob("3", map[string]any{"run_id": "778"}), again); status(err) != 404 {
		t.Fatalf("the same poll token's digest from another run: %v", err)
	}
	if _, err := f.svc.Claim(ctx, f.planJob("3", nil), again); status(err) != 403 {
		t.Fatalf("the same poll token's digest from outside the environment: %v", err)
	}

	// An apply request always carries the digest of its plan, so there is always one to hold
	// the claiming job's plan against.
	f = newGateFixture(t)
	if _, _, err := f.askOnly("1", func(in *CreateInput) { in.PlanSHA256 = "" }); status(err) != 400 {
		t.Fatalf("an apply request with no plan digest: %v", err)
	}

	// A claim may come before the grant: where the environment has no rule, GitHub starts the
	// job at once, and the job waits itself.
	f = newGateFixture(t)
	r, _ = f.ask("1")
	mine, poll, err = f.tryClaim(f.applyJob("1", nil), ClaimInput{Target: "prod", PlanSHA256: r.PlanSHA256})
	if err != nil || mine.Status != StatusPending || poll == "" {
		t.Fatalf("a claim before the grant: %v", err)
	}
	if out := f.approve(r); out.Status != StatusGranted {
		t.Fatalf("the approval after the claim: %s", out.Status)
	}
	if got, err := f.svc.ForPipeline(ctx, r.ID, poll); err != nil || got.Status != StatusGranted {
		t.Fatalf("the claiming job reads its request: %v", err)
	}
}

// The saved plan of a request at a gate is kept by the service, sealed, and handed to the job
// that takes the request over, and to nobody else. It is deleted when the request ends.
func TestGateKeepsThePlan(t *testing.T) {
	ctx := context.Background()
	plan := []byte("a saved plan with the password hunter2 in the clear")
	sum := sha256.Sum256(plan)
	withPlan := func(in *CreateInput) { in.PlanSHA256 = hex.EncodeToString(sum[:]) }
	ask := func(f *gateFixture, claims map[string]any) (*Request, string) {
		t.Helper()
		in := gateInput(t)
		withPlan(&in)
		r, poll, err := f.svc.Create(ctx, f.planJob("1", claims), in)
		if err != nil {
			t.Fatal(err)
		}
		return r, poll
	}
	kept := func(f *gateFixture, r *Request) []byte {
		raw, _, err := f.svc.Store.Get(ctx, gatePlanKey("prod", r.ID))
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	f := newGateFixture(t)
	keys := f.keys
	r, poll := ask(f, nil)
	// Who may not keep a plan, and what is no plan of this request.
	if _, err := f.svc.KeepPlan(ctx, keys, r.ID, "another token", plan); status(err) != 404 {
		t.Errorf("a plan sent with another poll token: %v", err)
	}
	if _, err := f.svc.KeepPlan(ctx, keys, r.ID, poll, []byte("another plan")); status(err) != 409 || !strings.Contains(err.Error(), "not the plan") {
		t.Errorf("another plan: %v", err)
	}
	if kept(f, r) != nil {
		t.Fatal("a plan that was refused is in the store")
	}
	// A claim that names no plan finds none kept.
	if _, _, err := f.tryClaim(f.applyJob("1", nil), ClaimInput{Target: "prod"}); status(err) != 409 || !strings.Contains(err.Error(), "keeps no plan") {
		t.Errorf("a claim with no plan while none is kept: %v", err)
	}

	out, err := f.svc.KeepPlan(ctx, keys, r.ID, poll, plan)
	if err != nil || out.Gate.PlanKept != int64(len(plan)) || !strings.Contains(history(out), "the saved plan is kept here, sealed") {
		t.Fatalf("keeping the plan: %v %+v", err, out)
	}
	sealed := kept(f, r)
	if sealed == nil || bytes.Contains(sealed, []byte("hunter2")) || bytes.Contains(sealed, plan[:12]) {
		t.Fatalf("the plan in the store is not sealed: %q", sealed)
	}
	// Sent again, it is there already, and the history says it once.
	if out, err := f.svc.KeepPlan(ctx, keys, r.ID, poll, plan); err != nil || strings.Count(history(out), "the saved plan is kept") != 1 {
		t.Fatalf("the same plan again: %v", err)
	}
	// The digest people approve does not depend on whether the plan is kept.
	if cur := f.get(r); ApprovalHash(cur) != r.Hash {
		t.Fatal("keeping the plan changed the digest an approval covers")
	}
	// Nobody gets the plan before the request is taken over: not the job that asked either.
	if _, _, err := f.svc.KeptPlan(ctx, keys, r.ID, poll); status(err) != 403 {
		t.Errorf("the plan before the claim: %v", err)
	}
	f.approve(r)
	_, mine, err := f.tryClaim(f.applyJob("1", nil), ClaimInput{Target: "prod"})
	if err != nil {
		t.Fatalf("a claim with no plan while one is kept: %v", err)
	}
	if _, _, err := f.svc.KeptPlan(ctx, keys, r.ID, poll); status(err) != 404 {
		t.Errorf("the plan for the asking job's token after the claim: %v", err)
	}
	if _, err := f.svc.KeepPlan(ctx, keys, r.ID, mine, plan); status(err) != 409 {
		t.Errorf("a plan sent after the claim: %v", err)
	}
	got, digest, err := f.svc.KeptPlan(ctx, keys, r.ID, mine)
	if err != nil || !bytes.Equal(got, plan) || digest != hex.EncodeToString(sum[:]) {
		t.Fatalf("the plan for the job that took the request: %v %q %s", err, got, digest)
	}
	// Another service's key does not open it.
	other, _ := NewKeys(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{8}, 32)))
	if _, _, err := f.svc.KeptPlan(ctx, other, r.ID, mine); err == nil {
		t.Error("the plan opened with another key")
	}
	// A plan in the store that is not the request's is not handed out, even sealed with the
	// service's own key for this very request.
	replace := func(with []byte) {
		t.Helper()
		_, ver, _ := f.svc.Store.Get(ctx, gatePlanKey("prod", r.ID))
		if _, err := f.svc.Store.Put(ctx, gatePlanKey("prod", r.ID), with, ver); err != nil {
			t.Fatal(err)
		}
	}
	swapped, _ := keys.SealBytes([]byte("another plan"), "gate-plan:"+r.ID)
	replace(swapped)
	if got, _, err := f.svc.KeptPlan(ctx, keys, r.ID, mine); err == nil {
		t.Errorf("a plan with another digest was handed out: %q", got)
	}
	// What the service itself sealed for another request does not open for this one, though
	// it is the same plan with the same digest: a sealed plan cannot be moved between requests.
	elsewhere, elsewherePoll := ask(f, map[string]any{"run_id": "778"})
	if _, err := f.svc.KeepPlan(ctx, keys, elsewhere.ID, elsewherePoll, plan); err != nil {
		t.Fatal(err)
	}
	moved, _, err := f.svc.Store.Get(ctx, gatePlanKey("prod", elsewhere.ID))
	if err != nil {
		t.Fatal(err)
	}
	replace(moved)
	if got, _, err := f.svc.KeptPlan(ctx, keys, r.ID, mine); err == nil {
		t.Errorf("a plan sealed for another request was handed out: %q", got)
	}
	// When the job is done the plan goes.
	f.done(r, mine)
	if kept(f, r) != nil {
		t.Fatal("the plan is still kept after the job was done")
	}
	if _, _, err := f.svc.KeptPlan(ctx, keys, r.ID, mine); status(err) != 409 {
		t.Errorf("the plan after the job was done: %v", err)
	}

	// However a request ends, its plan goes, and at once.
	for name, end := range map[string]func(f *gateFixture, r *Request, poll string){
		"denied": func(f *gateFixture, r *Request, _ string) { f.deny(r) },
		"nobody decided": func(f *gateFixture, r *Request, _ string) {
			f.later(31 * time.Minute)
			f.sweep()
		},
		"withdrawn": func(f *gateFixture, r *Request, poll string) { f.done(r, poll) },
		"the grant could not be made": func(f *gateFixture, r *Request, _ string) {
			f.granter.fail = errors.New("no")
			if _, err := f.svc.Decide(ctx, r.ID, Decision{Approver: "bob", Method: "passkey"}, true, r.Hash); err != nil {
				t.Fatal(err)
			}
		},
		"the run asked again": func(f *gateFixture, r *Request, _ string) {
			if _, _, err := f.askOnly("2", nil); err != nil {
				t.Fatal(err)
			}
		},
	} {
		f := newGateFixture(t)
		r, poll := ask(f, nil)
		if _, err := f.svc.KeepPlan(ctx, f.keys, r.ID, poll, plan); err != nil {
			t.Fatal(err)
		}
		end(f, r, poll)
		if cur := f.get(r); !Final(cur.Status) || kept(f, r) != nil {
			t.Errorf("%s: the request is %s and its plan is kept: %v", name, cur.Status, kept(f, r) != nil)
		}
	}

	// A plan is put into the store before its request says so. If the request cannot be
	// written then, the job is told that it failed, and the plan stays where it is: it may be
	// the plan of an earlier call, which the request owns up to already.
	f = newGateFixture(t)
	store := f.flaky()
	r, poll = ask(f, nil)
	requestsFail := func(key string) bool { return strings.HasPrefix(key, "requests/") }
	store.failing(requestsFail)
	if _, err := f.svc.KeepPlan(ctx, f.keys, r.ID, poll, plan); err == nil || f.get(r).Gate.PlanKept != 0 {
		t.Errorf("a plan whose request could not be written: %v, and the request says %d bytes are kept", err, f.get(r).Gate.PlanKept)
	}
	// Such a plan goes when its request ends, whatever the request says of it.
	if kept(f, r) == nil {
		t.Fatal("the plan is not in the store, so the next lines say nothing")
	}
	store.failing(nil)
	f.done(r, poll)
	if kept(f, r) != nil {
		t.Error("a plan the request does not know of is left after the request ended")
	}

	// The job sends the plan again, and the second time the request is told.
	f = newGateFixture(t)
	store = f.flaky()
	r, poll = ask(f, nil)
	store.failing(requestsFail)
	if _, err := f.svc.KeepPlan(ctx, f.keys, r.ID, poll, plan); err == nil {
		t.Fatal("the request could not be written, and the job was told that the plan is kept")
	}
	store.failing(nil)
	if out, err := f.svc.KeepPlan(ctx, f.keys, r.ID, poll, plan); err != nil || out.Gate.PlanKept != int64(len(plan)) {
		t.Fatalf("the plan sent again: %v", err)
	}
	// Sent a third time, while the request cannot be written: the plan the request owns up
	// to is not taken out for that. A job that was let go for it would find no plan.
	store.failing(requestsFail)
	if _, err := f.svc.KeepPlan(ctx, f.keys, r.ID, poll, plan); err == nil {
		t.Fatal("the request could not be written, and the job was told that the plan is kept")
	}
	store.failing(nil)
	if cur := f.get(r); cur.Gate.PlanKept == 0 || kept(f, r) == nil {
		t.Fatalf("after a plan was sent again and failed: the request says %d bytes, the store has the plan: %v", cur.Gate.PlanKept, kept(f, r) != nil)
	}
	f.approve(r)
	_, mineNow := f.claim("1", f.get(r))
	if got, _, err := f.svc.KeptPlan(ctx, f.keys, r.ID, mineNow); err != nil || !bytes.Equal(got, plan) {
		t.Fatalf("the plan after it was sent three times: %v", err)
	}

	// The request ends while its plan is on the way: after the service looked at the request,
	// and before the plan is in the store. Whoever ended the request found no plan to take
	// along. The call that brought the plan takes it out again.
	f = newGateFixture(t)
	store = f.flaky()
	r, poll = ask(f, nil)
	ended := false
	store.failing(func(key string) bool {
		if strings.HasPrefix(key, "plans/") && !ended {
			ended = true
			f.done(r, poll)
		}
		return false
	})
	if _, err := f.svc.KeepPlan(ctx, f.keys, r.ID, poll, plan); status(err) != 409 || !ended {
		t.Fatalf("a plan that arrives after its request ended: %v", err)
	}
	if kept(f, r) != nil {
		t.Error("a plan that arrived after its request ended is left in the store")
	}

	// A request that does not go through a gate keeps no plan here.
	f = newGateFixture(t)
	in := planInput(t, examplePlan)
	withPlan(&in)
	r, poll, err = f.svc.Create(ctx, f.planJob("1", nil), in)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.KeepPlan(ctx, f.keys, r.ID, poll, plan); status(err) != 409 || !strings.Contains(err.Error(), "does not go through a gate") {
		t.Errorf("a plan for a request with no gate: %v", err)
	}
	if _, _, err := f.svc.KeptPlan(ctx, f.keys, r.ID, poll); status(err) != 404 {
		t.Errorf("the plan of a request with no gate: %v", err)
	}
	// A plan that arrives after its request ended is not kept.
	f = newGateFixture(t)
	r, poll = ask(f, nil)
	f.done(r, poll)
	if _, err := f.svc.KeepPlan(ctx, f.keys, r.ID, poll, plan); status(err) != 409 || kept(f, r) != nil {
		t.Errorf("a plan for a request that has ended: %v, kept %v", err, kept(f, r) != nil)
	}
	// Nor one whose request ends while the plan is on its way into the store: whatever
	// deletes the plans of ended requests has come by already then.
	f = newGateFixture(t)
	store = f.flaky()
	r, poll = ask(f, nil)
	store.watching(func(key string) {
		if strings.HasPrefix(key, "plans/") {
			store.watching(nil)
			f.done(r, poll)
		}
	})
	if _, err := f.svc.KeepPlan(ctx, f.keys, r.ID, poll, plan); status(err) != 409 || kept(f, r) != nil {
		t.Errorf("a plan whose request ended on the plan's way: %v, kept %v", err, kept(f, r) != nil)
	}
}

// Many callers at one moment make the service sweep once: the call from outside is open to
// anyone, and a sweep lists the store and calls GitHub for every job that waits.
func TestSweepIfDueSweepsOnce(t *testing.T) {
	f := newGateFixture(t)
	store := f.flaky()
	f.ask("1")
	f.asked(1001)
	before := store.listed("open/")
	var wg sync.WaitGroup
	swept := make(chan bool, 64)
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			did, err := f.svc.SweepIfDue(context.Background(), 30*time.Second)
			if err != nil {
				t.Error(err)
			}
			swept <- did
		}()
	}
	wg.Wait()
	close(swept)
	did := 0
	for d := range swept {
		if d {
			did++
		}
	}
	if did != 1 || store.listed("open/")-before != 1 {
		t.Fatalf("%d of 64 callers swept, and the store was listed %d times", did, store.listed("open/")-before)
	}
	// A sweep the service made by its own clock counts too: a call from outside a moment
	// later finds nothing due.
	f.later(time.Minute)
	f.sweep()
	f.later(10 * time.Second)
	if did, err := f.svc.SweepIfDue(context.Background(), 30*time.Second); err != nil || did {
		t.Fatalf("a call from outside ten seconds after the service's own sweep: swept %v, %v", did, err)
	}
	f.later(21 * time.Second)
	if did, err := f.svc.SweepIfDue(context.Background(), 30*time.Second); err != nil || !did {
		t.Fatalf("a call from outside half a minute after the service's own sweep: swept %v, %v", did, err)
	}
}

// What a target with a gate has to look like.
func TestGateConfig(t *testing.T) {
	if _, err := ParseConfig([]byte(strings.ReplaceAll(gateConfig, "ISSUER", "https://issuer.example"))); err != nil {
		t.Fatalf("the configuration of these tests: %v", err)
	}
	const prodGate = "    max_ttl: 3h\n    approvals: 1\n    gate:\n      environment: production"
	for name, tc := range map[string]struct{ old, new, want string }{
		"no events from GitHub":       {"  webhook: true\n", "", "webhook: true"},
		"no GitHub App":               {"github:\n  app_id: \"12345\"\n  installation_id: 42\n  client_id: Iv1.client\n  webhook: true\n", "", "github app"},
		"no environment":              {"environment: production", "environment: \"\"", "environment"},
		"an environment with a break": {"environment: production", "environment: \"pro\\nduction\"", "environment"},
		"an environment with a space": {"environment: production", "environment: \" production\"", "environment"},
		"a repository pattern":        {"      repository: acme/infra\n      ref: refs/heads/*\n" + prodGate, "      repository: acme/*\n      ref: refs/heads/*\n" + prodGate, "one repository"},
		"no repository":               {"      repository: acme/infra\n      ref: refs/heads/*\n" + prodGate, "      repository_owner: acme\n" + prodGate, "one repository"},
		"the subject pinned":          {"      ref: refs/heads/*\n" + prodGate, "      sub: repo:acme/infra:ref:refs/heads/main\n" + prodGate, "cannot pin the claim sub"},
		"the environment pinned":      {"      ref: refs/heads/*\n" + prodGate, "      environment: production\n" + prodGate, "cannot pin the claim environment"},
		"with require_lock":           {prodGate, "    max_ttl: 3h\n    approvals: 1\n    require_lock: true\n    gate:\n      environment: production", "require_lock"},
		"two targets behind one gate": {"      repository: acme/infra\n    approvals: 1\n", "      repository: acme/infra\n    approvals: 1\n    gate:\n      environment: Production\n", "is the gate of target"},
		"a setting the gate has not":  {"environment: production", "environment: production\n      wait: 1h", "wait"},
	} {
		text := strings.Replace(gateConfig, tc.old, tc.new, 1)
		if text == gateConfig {
			t.Fatalf("%s: the configuration was not changed", name)
		}
		_, err := ParseConfig([]byte(strings.ReplaceAll(text, "ISSUER", "https://issuer.example")))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A gate is part of what a request was made under: a request made before the gate changed
	// lapses. A target with no gate has the digest it had before gates were there.
	cfg, err := ParseConfig([]byte(strings.ReplaceAll(gateConfig, "ISSUER", "https://issuer.example")))
	if err != nil {
		t.Fatal(err)
	}
	prod, plain := cfg.Target("prod"), cfg.Target("plain")
	before := prod.Digest()
	prod.Gate.Environment = "canary"
	if prod.Digest() == before {
		t.Error("the digest of a target does not cover its gate")
	}
	const plainDigest = "38927fcd34e36f45d8b6f92b954459a15af101b7d8f286bd6fdf5ec70d2850be"
	if got := plain.Digest(); got != plainDigest {
		t.Errorf("the digest of a target with no gate is %s, and was %s before gates", got, plainDigest)
	}
	// Taking a gate away or giving one is told in a comparison of two policies, and loosens nothing.
	next, err := ParseConfig([]byte(strings.ReplaceAll(strings.Replace(gateConfig, "    gate:\n      environment: production\n", "", 1), "ISSUER", "https://issuer.example")))
	if err != nil {
		t.Fatal(err)
	}
	prod.Gate.Environment = "production"
	for name, tc := range map[string]struct {
		from, to *Policy
		want     string
	}{
		"a gate taken away": {&cfg.Policy, &next.Policy, "gate the GitHub environment production → none"},
		"a gate given":      {&next.Policy, &cfg.Policy, "gate none → the GitHub environment production"},
	} {
		found := false
		for _, n := range policyNotes(tc.from, tc.to) {
			if strings.Contains(n.Text, tc.want) {
				found = !n.Weakens
			}
		}
		if !found {
			t.Errorf("%s: the comparison of the two policies does not say %q", name, tc.want)
		}
	}
}

// One sweep at a time, and a call from outside waits for the sweep that is under way. On a host
// that gives the service time only while a call is open, a sweep the service began by its own
// clock would stop half-way if the call that woke it were answered at once.
func TestSweepFromOutsideWaitsForTheSweepUnderWay(t *testing.T) {
	f := newGateFixture(t)
	store := f.flaky()
	ctx := context.Background()
	reached, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	store.mu.Lock()
	store.failList = func(prefix string) bool {
		if prefix == "open/" {
			once.Do(func() { close(reached); <-release })
		}
		return false
	}
	store.mu.Unlock()
	own := make(chan error, 1)
	go func() { own <- f.svc.Sweep(ctx) }()
	select {
	case <-reached:
	case <-time.After(20 * time.Second):
		t.Fatal("the service's own sweep never began")
	}
	type result struct {
		did bool
		err error
	}
	outside := make(chan result, 1)
	go func() {
		did, err := f.svc.SweepIfDue(ctx, 30*time.Second)
		outside <- result{did, err}
	}()
	select {
	case got := <-outside:
		t.Fatalf("the call from outside came back (swept %v, %v) while the service's own sweep was under way", got.did, got.err)
	case <-time.After(200 * time.Millisecond):
	}
	// A caller whose time runs out does not wait for good. For a call from outside that is no
	// failure: the sweep under way goes on. The service's own sweep says that it had no turn.
	short := func(call func(ctx context.Context) result) result {
		t.Helper()
		ctx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
		defer cancel()
		back := make(chan result, 1)
		go func() { back <- call(ctx) }()
		select {
		case got := <-back:
			return got
		case <-time.After(10 * time.Second):
			close(release)
			t.Fatal("a caller whose time ran out still waits for its turn")
			return result{}
		}
	}
	if got := short(func(ctx context.Context) result {
		did, err := f.svc.SweepIfDue(ctx, 30*time.Second)
		return result{did, err}
	}); got.err != nil || got.did {
		t.Fatalf("a call from outside whose time ran out: swept %v, %v", got.did, got.err)
	}
	if got := short(func(ctx context.Context) result { return result{false, f.svc.Sweep(ctx)} }); !errors.Is(got.err, context.DeadlineExceeded) {
		t.Fatalf("a sweep that got no turn in its time: %v", got.err)
	}
	close(release)
	if err := <-own; err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-outside:
		if got.err != nil || got.did {
			t.Fatalf("the call from outside after the sweep it waited for: swept %v, %v", got.did, got.err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the call from outside never came back")
	}
	if n := store.listed("open/"); n != 1 {
		t.Fatalf("the requests were listed %d times: one sweep was asked for", n)
	}
}

// A run may wait at several environments that are no target's gate, when the app was made
// their rule by mistake. Each has a record of its own and is answered by itself.
func TestGateOfNoTargetIsKeptByEnvironment(t *testing.T) {
	f := newGateFixture(t)
	ctx := context.Background()
	for i, env := range []string{"sandbox", "preview"} {
		ev := gateQuestion(int64(1001 + i))
		ev.Environment = env
		if got, err := f.svc.GateAsked(ctx, ev); err != nil || got != GateRejected {
			t.Fatalf("a question about %s, which is no gate: %q %v", env, got, err)
		}
		if no := f.gh.last(t); no.State != GateRejected || no.Env != env {
			t.Fatalf("the rejection for %s: %+v", env, no)
		}
	}
	if keys, _ := f.svc.Store.List(ctx, "gate/"); len(keys) != 2 || f.open() {
		t.Fatalf("two environments of one run: %v, open %v", keys, f.open())
	}
	// Both at one moment, and GitHub takes no answer yet: neither question is lost for the
	// other, and the sweep answers each.
	f = newGateFixture(t)
	f.gh.set(errors.New("github: 502"), nil)
	var wg sync.WaitGroup
	for i, env := range []string{"sandbox", "preview"} {
		ev := gateQuestion(int64(1001 + i))
		ev.Environment = env
		wg.Add(1)
		go func() {
			defer wg.Done()
			if got, err := f.svc.GateAsked(ctx, ev); err != nil || got != GateWaiting {
				t.Errorf("a question about %s while GitHub takes no answer: %q %v", env, got, err)
			}
		}()
	}
	wg.Wait()
	if keys, _ := f.svc.Store.List(ctx, "gate-open/"); len(keys) != 2 {
		t.Fatalf("two questions at one moment are kept for the sweep as %v", keys)
	}
	f.gh.set(nil, nil)
	f.sweep()
	told := map[string]string{}
	f.gh.mu.Lock()
	for _, r := range f.gh.reviews {
		told[r.Env] = r.State
	}
	f.gh.mu.Unlock()
	if len(told) != 2 || told["sandbox"] != GateRejected || told["preview"] != GateRejected || f.open() {
		t.Fatalf("after the sweep GitHub was told %v, open %v", told, f.open())
	}
	// The same environment in other letters is the same gate: GitHub takes the name of an
	// environment without regard to case.
	if gateID(noTarget, 777, "Sandbox") != gateID(noTarget, 777, "sandbox") || gateID(noTarget, 777, "sandbox") == gateID(noTarget, 777, "preview") {
		t.Fatal("the names of gates that are no target's do not go by the environment")
	}
	for _, id := range []string{gateID(noTarget, 777, "sandbox"), gateID("prod", 777, "production")} {
		if !gateIDPattern.MatchString(id) {
			t.Errorf("the sweep would not take %q for the name of a gate", id)
		}
	}
}

// Two questions about one gate reach the store at the same moment. The one that finds the
// other's writing in its way is no copy of it, and is not dropped for one.
func TestGateFirstQuestionsAtOneMoment(t *testing.T) {
	f := newGateFixture(t)
	store := f.flaky()
	ctx := context.Background()
	raced := false
	store.failing(func(key string) bool {
		if key == gateKey("prod", "777") && !raced {
			raced = true
			if _, _, err := f.svc.writeAsking(ctx, gateQuestion(1002), 777, 1); err != nil {
				t.Error(err)
			}
		}
		return false
	})
	if _, _, err := f.svc.writeAsking(ctx, gateQuestion(1001), 777, 1); err != nil {
		t.Fatal(err)
	}
	if g := f.gate(); !raced || g.Deployment != 1001 {
		t.Fatalf("the question that came second to the store was dropped: the gate is of deployment %d", g.Deployment)
	}
	// The same question twice at one moment is one question: what the first wrote stays.
	f = newGateFixture(t)
	store = f.flaky()
	raced = false
	asking := ""
	store.failing(func(key string) bool {
		if key == gateKey("prod", "777") && !raced {
			raced = true
			if _, _, err := f.svc.writeAsking(ctx, gateQuestion(1001), 777, 1); err != nil {
				t.Error(err)
			}
			asking = f.gate().Asking
		}
		return false
	})
	if _, _, err := f.svc.writeAsking(ctx, gateQuestion(1001), 777, 1); err != nil {
		t.Fatal(err)
	}
	if g := f.gate(); !raced || g.Asking != asking || !f.open() {
		t.Fatalf("one question sent twice at one moment: asking %q, then %q, open %v", asking, g.Asking, f.open())
	}
}

// Each asking of a gate has a mark of its own. When the one of an asking that has its answer is
// taken away, and GitHub asks anew at that very moment, the new asking keeps its mark: without it
// no sweep would ever look at the gate again.
func TestGateMarkOfANewAskingIsNotTakenAway(t *testing.T) {
	ctx := context.Background()
	for name, look := range map[string]func(f *gateFixture){
		// The answer is written, and the mark taken away with it.
		"as the answer is written": func(f *gateFixture) {
			if got := f.asked(1001); got != GateApproved {
				t.Fatalf("GitHub asks about a granted request: %q", got)
			}
		},
		// The gate has its answer, and is looked at once more.
		"as an answered gate is looked at again": func(f *gateFixture) {
			store := f.svc.Store.(*flakyStore)
			held := store.beforeDelete
			store.deleting(nil)
			if got := f.asked(1001); got != GateApproved || f.open() {
				t.Fatalf("GitHub asks about a granted request: %q, open %v", got, f.open())
			}
			store.deleting(held)
			if got, err := f.svc.settleGate(ctx, "prod", "777"); err != nil || got != GateApproved {
				t.Fatalf("an answered gate looked at again: %q %v", got, err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newGateFixture(t)
			store := f.flaky()
			r, _ := f.ask("1")
			f.approve(r)
			raced := false
			store.deleting(func(key string) {
				if strings.HasPrefix(key, "gate-open/prod/777/") && !raced {
					raced = true
					// GitHub asks about the job of a second attempt, right now.
					f.later(time.Minute)
					if _, _, err := f.svc.writeAsking(ctx, gateQuestion(2002), 777, 2); err != nil {
						t.Error(err)
					}
				}
			})
			look(f)
			if !raced || !f.open() {
				t.Fatalf("raced %v, and the asking that came in meanwhile has its mark: %v", raced, f.open())
			}
			f.sweep()
			if got := f.gh.answers(); got != "approved approved" || f.open() || f.gate().Deployment != 2002 || f.gate().Answer != GateApproved {
				t.Fatalf("after the sweep GitHub was told %q, open %v, gate %+v", got, f.open(), f.gate())
			}
		})
	}
}

// A request that could not be made the request of its run is taken back, and that is all. The
// grant of the job's earlier request, which it would have replaced once granted, stays.
func TestGateRequestThatCouldNotJoinLeavesTheEarlierGrant(t *testing.T) {
	f := newGateFixture(t)
	store := f.flaky()
	ctx := context.Background()
	// The job that plans holds the reads of its plan.
	reads, readsPoll, err := f.svc.Create(ctx, f.planJob("1", nil), CreateInput{Target: "prod", Phase: PhasePlan, Types: []string{"google_pubsub_topic"}})
	if err != nil {
		t.Fatal(err)
	}
	if reads.Status == StatusPending {
		reads = f.approve(reads)
	}
	if reads.Status != StatusGranted || len(f.granter.grants) != 1 {
		t.Fatalf("the reads of the plan are %s, %d grants", reads.Status, len(f.granter.grants))
	}
	// It asks at the gate. At the moment its request is stored, another job of the run asks
	// there for another plan, and becomes the run's request first.
	raced := false
	store.watching(func(key string) {
		if strings.HasPrefix(key, "requests/") && key != "requests/"+reads.ID+".json" && !raced {
			raced = true
			if _, _, err := f.askOnly("1", func(in *CreateInput) { in.PlanSHA256 = strings.Repeat("a", 64) }); err != nil {
				t.Error(err)
			}
		}
	})
	_, _, err = f.askOnly("1", func(in *CreateInput) { in.Previous = &PreviousRequest{ID: reads.ID, PollToken: readsPoll} })
	store.watching(nil)
	if status(err) != 409 || !raced || !strings.Contains(err.Error(), "for another plan") {
		t.Fatalf("a request that came second to its run's gate: %v", err)
	}
	if cur := f.get(reads); cur.Status != StatusGranted || len(f.granter.revoked) != 0 {
		t.Fatalf("a request that was refused took the job's earlier grant away: the reads are %s, %d grants taken away", cur.Status, len(f.granter.revoked))
	}
	// The refused request is withdrawn, so that nobody is asked to approve it, and the other
	// job's is the request of the run.
	states := map[string]int{}
	for _, state := range f.others(reads) {
		states[state]++
	}
	if len(states) != 2 || states[StatusWithdrawn] != 1 || states[StatusPending] != 1 {
		t.Fatalf("the requests beside the reads: %v", f.others(reads))
	}
	_, linked, err := f.svc.runRequest(ctx, "prod", 777)
	if err != nil || linked == nil || linked.Status != StatusPending || linked.PlanSHA256 != strings.Repeat("a", 64) {
		t.Fatalf("the request of the run: %+v %v", linked, err)
	}
}

// What the sweep makes up for is no error of the service in its log: GitHub not taking an
// answer is written down in the gate and tried again. A failure of the service's own store is.
func TestGateLogSaysAnErrorOnlyForTheServicesOwn(t *testing.T) {
	f := newGateFixture(t)
	store := f.flaky()
	var log bytes.Buffer
	f.svc.Log = slog.New(slog.NewTextHandler(&log, nil))
	r, _ := f.ask("1")
	if got := f.asked(1001); got != GateWaiting {
		t.Fatalf("GitHub asks about a request nobody decided: %q", got)
	}
	f.gh.set(errors.New("github: 502"), nil)
	log.Reset()
	f.approve(r)
	if !strings.Contains(log.String(), "event=gate.failed") || !strings.Contains(log.String(), "level=WARN") || strings.Contains(log.String(), "level=ERROR") {
		t.Fatalf("an answer GitHub did not take, in the log:\n%s", log.String())
	}
	// No time left, because another gate of the same slot is being answered: the sweep makes
	// up for that as well.
	f = newGateFixture(t)
	f.svc.Log = slog.New(slog.NewTextHandler(&log, nil))
	inline := gateInline
	gateInline = 50 * time.Millisecond
	defer func() { gateInline = inline }()
	r, _ = f.ask("1")
	f.asked(1001)
	slot := f.svc.gateSlot("prod", "777")
	slot <- struct{}{}
	log.Reset()
	f.approve(r)
	<-slot
	if !strings.Contains(log.String(), "event=gate.failed") || !strings.Contains(log.String(), "level=WARN") || strings.Contains(log.String(), "level=ERROR") {
		t.Fatalf("an answer there was no time for, in the log:\n%s", log.String())
	}
	f.sweep()
	if got := f.gh.last(t); got.State != GateApproved {
		t.Fatalf("the sweep did not make up for it: %+v", got)
	}

	// The same with the service's own store away.
	f = newGateFixture(t)
	store = f.flaky()
	f.svc.Log = slog.New(slog.NewTextHandler(&log, nil))
	r, _ = f.ask("1")
	f.asked(1001)
	store.failing(func(key string) bool { return strings.HasPrefix(key, "gate/") })
	log.Reset()
	f.approve(r)
	if !strings.Contains(log.String(), "event=gate.failed") || !strings.Contains(log.String(), "level=ERROR") {
		t.Fatalf("an answer that could not be written down, in the log:\n%s", log.String())
	}
}

// A sweep ends in a time and gives its turn up. One whose store never answered would hold every
// later sweep up.
func TestSweepEndsInTime(t *testing.T) {
	f := newGateFixture(t)
	store := f.flaky()
	limit := sweepLimit
	sweepLimit = 50 * time.Millisecond
	defer func() { sweepLimit = limit }()
	store.hangingList(func(prefix string) bool { return prefix == "open/" })
	done := make(chan error, 1)
	go func() { done <- f.svc.Sweep(context.Background()) }()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("a sweep whose store never answers: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a sweep whose store never answers does not end")
	}
	store.hangingList(nil)
	f.sweep()
}

// A gate whose answer was given up is asked about again at the moment its mark is taken away: a
// person had GitHub send the event once more. The answer is tried anew, and the gate has a mark.
func TestGateGivenUpAndAskedAgainKeepsItsMark(t *testing.T) {
	for name, lost := range map[string]bool{"the mark is taken away": false, "the store's answer to that is lost": true} {
		t.Run(name, func(t *testing.T) { gateGivenUpAndAskedAgain(t, lost) })
	}
}

func gateGivenUpAndAskedAgain(t *testing.T, lost bool) {
	f := newGateFixture(t)
	store := f.flaky()
	ctx := context.Background()
	// The grant lasts two hours, so that it outlasts the hour its approval is tried for.
	r, poll, err := f.askOnly("1", func(in *CreateInput) { in.TTL = "2h" })
	if err != nil {
		t.Fatal(err)
	}
	f.keep(r, poll)
	f.approve(r)
	f.gh.set(errors.New("github: 502"), nil)
	if got := f.asked(1001); got != GateWaiting {
		t.Fatalf("GitHub asks and takes no answer: %q", got)
	}
	raced := false
	store.deleting(func(key string) {
		if strings.HasPrefix(key, "gate-open/prod/777/") && !raced {
			raced = true
			if _, _, err := f.svc.writeAsking(ctx, gateQuestion(1001), 777, 1); err != nil {
				t.Error(err)
			}
		}
	})
	store.losingDelete(func(key string) bool { return lost && strings.HasPrefix(key, "gate-open/prod/777/") })
	f.later(gateApprovalPatience + time.Minute)
	f.sweep()
	store.losingDelete(nil)
	if g := f.gate(); !raced || g.Answer != "" || !f.open() {
		t.Fatalf("raced %v, the gate's answer is %q, and it has its mark: %v", raced, g.Answer, f.open())
	}
	f.gh.set(nil, nil)
	f.sweep()
	if got := f.gh.answers(); got != "approved" || f.open() {
		t.Fatalf("after GitHub came back it was told %q, open %v", got, f.open())
	}
}

// A job that took its request over and asks again is told the same once more, for the approved
// plan only. It may hold another file by then: a step wrote over the plan, or left half of one.
func TestGateClaimAgainIsForTheApprovedPlanOnly(t *testing.T) {
	ctx := context.Background()
	f := newGateFixture(t)
	r, _ := f.ask("1")
	f.approve(r)
	token, mine := f.applyJob("1", nil), newToken(32)
	in := ClaimInput{Target: "prod", PlanSHA256: r.PlanSHA256, PollHash: digest(mine)}
	if _, err := f.svc.Claim(ctx, token, in); err != nil {
		t.Fatal(err)
	}
	if again, err := f.svc.Claim(ctx, token, in); err != nil || again.ID != r.ID {
		t.Fatalf("the claim again, with the approved plan: %v", err)
	}
	other := in
	other.PlanSHA256 = strings.Repeat("0", 64)
	if _, err := f.svc.Claim(ctx, token, other); status(err) != 409 || !strings.Contains(err.Error(), "is not the plan the request was made for") {
		t.Fatalf("the claim again, with another plan: %v", err)
	}
	// With no plan in hand it is told the same, and gets the plan the service keeps.
	none := in
	none.PlanSHA256 = ""
	if _, err := f.svc.Claim(ctx, token, none); err != nil {
		t.Fatalf("the claim again, with no plan in hand: %v", err)
	}
	if cur := f.get(r); cur.Status != StatusGranted || cur.PollHash != digest(mine) {
		t.Fatalf("after the claims the request is %s, and answers to another token: %v", cur.Status, cur.PollHash != digest(mine))
	}

	// Where the job brought the plan itself and the service keeps none, a claim again with no
	// plan in hand is refused as a first one is: there is no plan to hand over.
	f = newGateFixture(t)
	r, _, err := f.askOnly("1", nil)
	if err != nil {
		t.Fatal(err)
	}
	f.approve(r)
	token = f.applyJob("1", nil)
	in = ClaimInput{Target: "prod", PlanSHA256: r.PlanSHA256, PollHash: digest(mine)}
	if _, err := f.svc.Claim(ctx, token, in); err != nil {
		t.Fatal(err)
	}
	none = in
	none.PlanSHA256 = ""
	if _, err := f.svc.Claim(ctx, token, none); status(err) != 409 || !strings.Contains(err.Error(), "keeps no plan") {
		t.Fatalf("the claim again, with no plan anywhere: %v", err)
	}
	if cur := f.get(r); cur.Status != StatusGranted {
		t.Fatalf("a refused claim changed the request: %s", cur.Status)
	}
}

// A policy in the store may have a gate while the service was started without GitHub's events.
// GitHub's question would never arrive. A request for the gate is refused then, before anything
// is written, and a request that waits itself is taken as ever.
func TestGateNeedsAServiceThatTakesGitHubsEvents(t *testing.T) {
	ctx := context.Background()
	f := newGateFixture(t)
	f.svc.Deployments = nil
	_, _, err := f.askOnly("1", nil)
	if status(err) != 422 || !strings.Contains(err.Error(), "takes no events from GitHub") {
		t.Fatalf("a request for the gate of a service that takes no events: %v", err)
	}
	if left := f.others(); len(left) != 0 {
		t.Fatalf("the refused request left something: %v", left)
	}
	if _, _, err := f.svc.Create(ctx, f.planJob("1", nil), planInput(t, examplePlan)); err != nil {
		t.Fatalf("a request that waits itself: %v", err)
	}
}

// What GitHub was told is in the request's history once for each attempt of the run. A job that
// was let go, failed before it took its request, and is run again is let go again, and the
// history says both.
func TestGateHistorySaysEachAttempt(t *testing.T) {
	f := newGateFixture(t)
	r, _ := f.ask("1")
	if got := f.asked(1001); got != GateWaiting {
		t.Fatalf("GitHub asks about a request nobody decided: %q", got)
	}
	f.approve(r)
	if got := f.askedIn(2, 2002); got != GateApproved {
		t.Fatalf("GitHub asks about the job of the second attempt: %q", got)
	}
	h := history(f.get(r))
	for line, want := range map[string]int{
		"GitHub holds the job that applies at the environment production (attempt 1 of the run) until this request is granted": 1,
		"GitHub was told to start the job that applies at the environment production (attempt 1 of the run)":                   1,
		"GitHub was told to start the job that applies at the environment production (attempt 2 of the run)":                   1,
	} {
		if got := strings.Count(h, line); got != want {
			t.Errorf("%d lines %q in the history, want %d:\n%s", got, line, want, h)
		}
	}
	// Where GitHub does not say the attempt, the line names none.
	f = newGateFixture(t)
	f.gh.mu.Lock()
	f.gh.noAttempt = errors.New("github: 403")
	f.gh.mu.Unlock()
	r, _ = f.ask("1")
	f.approve(r)
	if got := f.asked(1001); got != GateApproved {
		t.Fatalf("GitHub asks and does not say the attempt: %q", got)
	}
	if h := history(f.get(r)); !strings.Contains(h, "GitHub was told to start the job that applies at the environment production\n") && !strings.HasSuffix(h, "GitHub was told to start the job that applies at the environment production") {
		t.Errorf("the history where GitHub did not say the attempt:\n%s", h)
	}
}

// A request that a rule of the policy decides when it is made is told to GitHub once, by
// whoever made it. Told twice in a row, a GitHub that takes no answer would be asked twice, and
// the tries of the answer counted twice.
func TestGateRequestDecidedByARuleTellsGitHubOnce(t *testing.T) {
	ctx := context.Background()
	f := newGateFixtureOf(t, strings.ReplaceAll(gateConfig, "    approvals: 1\n", "    approvals: 1\n    repeat_within: 168h\n"))
	f.enrol(t)
	in := planOf(t, topic, bucket)
	in.Gate = true
	// A person approves the request of run 777, and its job is done.
	first, poll, err := f.svc.Create(ctx, f.planJob("1", nil), in)
	if err != nil {
		t.Fatal(err)
	}
	if first, err = f.svc.Decide(ctx, first.ID, Decision{Approver: "bob", Method: "passkey", At: f.now}, true, first.Hash); err != nil || first.Status != StatusGranted {
		t.Fatalf("the first request: %v", err)
	}
	f.done(first, poll)
	// GitHub holds the job of run 778 and asks, before that run's request has come. Then
	// GitHub takes no answer, and the grant of the request that comes cannot be made.
	f.later(time.Hour)
	ev := gateQuestion(3001)
	ev.Callback = "https://api.github.test/repos/acme/infra/actions/runs/778/deployment_protection_rule"
	if got, err := f.svc.GateAsked(ctx, ev); err != nil || got != GateWaiting {
		t.Fatalf("GitHub asks before the request has come: %q %v", got, err)
	}
	f.gh.set(errors.New("github: 502"), nil)
	f.granter.fail = errors.New("no")
	again, _, _ := f.svc.Create(ctx, f.planJob("1", map[string]any{"run_id": "778"}), in)
	var g Gate
	if _, err := getJSON(ctx, f.svc.Store, gateKey("prod", "778"), &g); err != nil {
		t.Fatal(err)
	}
	if g.Tries != 1 || g.FailingAs != GateRejected {
		t.Fatalf("after the request was made and decided at once, GitHub was tried %d times with %q (the request: %+v)", g.Tries, g.FailingAs, again)
	}
}

// A claim names a token the job has made up for it, and may name tokens the job holds from claims
// before. Those get the job its request back. They never take one: they come out of a file, and
// whoever can put a file there must not choose the token a request answers to.
func TestGateClaimWithTokensTheJobHolds(t *testing.T) {
	ctx := context.Background()
	f := newGateFixture(t)
	r, _ := f.ask("1")
	f.approve(r)
	token := f.applyJob("1", nil)
	lost, other, fresh := newToken(32), newToken(32), newToken(32)
	claim := func(pollHash string, held ...string) (*Request, error) {
		return f.svc.Claim(ctx, token, ClaimInput{Target: "prod", PollHash: pollHash, Held: held})
	}
	// Nobody has taken the request. To ask for what is held takes nothing.
	if _, err := claim("", digest(lost)); status(err) != 404 || !strings.Contains(err.Error(), "has not taken") {
		t.Fatalf("a job that asks for what it holds, and holds nothing: %v", err)
	}
	if cur := f.get(r); !cur.Gate.Claimed.IsZero() {
		t.Fatal("asking for what is held took the request")
	}
	// A first claim takes it, by the token made up for it and by no other that is named.
	got, err := claim(digest(lost), digest(other))
	if err != nil || got.PollHash != digest(lost) {
		t.Fatalf("a first claim: %v", err)
	}
	// A later claim with the token among the held ones gets it back, and the request goes on
	// answering to that token.
	for name, held := range map[string][]string{"with a new token beside it": {digest(other), digest(lost)}, "alone": {digest(lost)}} {
		pollHash := digest(fresh)
		if name == "alone" {
			pollHash = ""
		}
		if got, err := claim(pollHash, held...); err != nil || got.ID != r.ID || got.PollHash != digest(lost) {
			t.Fatalf("the request by a token that is held, %s: %v", name, err)
		}
	}
	// Tokens that hold nothing are told that another job has it.
	if _, err := claim(digest(fresh), digest(other)); status(err) != 409 || !strings.Contains(err.Error(), "taken by a job already") {
		t.Fatalf("a claim with tokens that hold nothing: %v", err)
	}
	// What is no digest, too many of them, and none at all.
	many := make([]string, maxHeld+1)
	for i := range many {
		many[i] = digest(newToken(32))
	}
	for name, in := range map[string]ClaimInput{
		"no digest":             {Target: "prod"},
		"a held token in clear": {Target: "prod", PollHash: digest(fresh), Held: []string{lost}},
		"too many held ones":    {Target: "prod", PollHash: digest(fresh), Held: many},
	} {
		if _, err := f.svc.Claim(ctx, token, in); status(err) != 400 {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := claim(digest(fresh), many[:maxHeld]...); status(err) != 409 {
		t.Errorf("as many held tokens as may be named: %v", err)
	}
}

// A job that asks again for a request that is over is told that, as a first claim is, and not
// that the request is granted: a command would be started under a grant that has run out.
func TestGateClaimAgainWhenTheRequestIsOver(t *testing.T) {
	for name, over := range map[string]struct {
		do   func(f *gateFixture, r *Request, poll string)
		want string
	}{
		"its grant ran out":      {func(f *gateFixture, _ *Request, _ string) { f.later(2 * time.Hour) }, "has run out"},
		"the sweep has come by":  {func(f *gateFixture, _ *Request, _ string) { f.later(2 * time.Hour); f.sweep() }, "is expired"},
		"the job has ended it":   {func(f *gateFixture, r *Request, poll string) { f.done(r, poll) }, "is revoked"},
		"it is being ended now":  {func(f *gateFixture, r *Request, _ string) { f.change(r, func(x *Request) { x.EndRequested = true }) }, "is being ended"},
		"GitHub is at attempt 1": {func(*gateFixture, *Request, string) {}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			f := newGateFixture(t)
			r, _ := f.ask("1")
			f.approve(r)
			_, poll := f.claim("1", r)
			over.do(f, f.get(r), poll)
			_, err := f.svc.Claim(context.Background(), f.applyJob("1", nil), ClaimInput{Target: "prod", PollHash: digest(newToken(32)), Held: []string{digest(poll)}})
			if over.want == "" {
				if err != nil {
					t.Fatalf("the request lives, and the job asks for it again: %v", err)
				}
				return
			}
			if status(err) != 409 || !strings.Contains(err.Error(), over.want) {
				t.Fatalf("the job asks again: %v", err)
			}
		})
	}
}

// change writes a request as a test wants it.
func (f *gateFixture) change(r *Request, how func(*Request)) {
	f.t.Helper()
	if _, err := update(context.Background(), f.svc.Store, "requests/"+r.ID+".json", func(x *Request) error { how(x); return nil }); err != nil {
		f.t.Fatal(err)
	}
}

// The run asks again, and after its earlier request was looked at, right before the new one takes
// its place, the job that applies takes the earlier one. The job works under it, so it stays: the
// new request gives way, and the run's request is the earlier one again.
func TestGateRequestTakenAsTheRunAsksAgain(t *testing.T) {
	ctx := context.Background()
	for name, decided := range map[string]bool{"before it was decided": false, "after it was granted": true} {
		t.Run(name, func(t *testing.T) {
			f := newGateFixture(t)
			store := f.flaky()
			r, _ := f.ask("1")
			if decided {
				f.approve(r)
			}
			var taken *Request
			var poll string
			store.failing(func(key string) bool {
				if key == gateRunKey("prod", 777) && taken == nil {
					taken = &Request{}
					taken, poll = f.claim("1", r)
				}
				return false
			})
			_, _, err := f.askOnly("1", nil)
			store.failing(nil)
			if status(err) != 409 || taken == nil || !strings.Contains(err.Error(), "was taken by a job of this attempt already") {
				t.Fatalf("the run asks again as its earlier request is taken: %v", err)
			}
			cur := f.get(r)
			if Final(cur.Status) || cur.EndRequested || len(f.granter.revoked) != 0 {
				t.Fatalf("the request the job works under is %s, %d grants taken away", cur.Status, len(f.granter.revoked))
			}
			if _, linked, err := f.svc.runRequest(ctx, "prod", 777); err != nil || linked == nil || linked.ID != r.ID {
				t.Fatalf("the run's request is %+v, %v", linked, err)
			}
			for id, state := range f.others(r) {
				if state != StatusWithdrawn {
					t.Errorf("the request that gave way, %.6s, is %s", id, state)
				}
			}
			f.done(r, poll)
		})
	}
}

// Once a request is being ended no job can take it, also while its grant is still there: the
// cloud takes its time, and a job that took it then would lose its rights a moment later.
func TestGateRequestBeingEndedIsNotHandedOver(t *testing.T) {
	f := newGateFixture(t)
	first, _ := f.ask("1")
	f.approve(first)
	var during error
	f.granter.revoking = func() {
		// The claim names the earlier request's plan. It is told of the run's request, which
		// is the new one by now, and the earlier one is refused by itself.
		_, during = update(context.Background(), f.svc.Store, gateRunKey("prod", 777), func(l *runLink) error { l.Request = first.ID; return nil })
		if during == nil {
			_, _, during = f.tryClaim(f.applyJob("1", nil), ClaimInput{Target: "prod", PlanSHA256: first.PlanSHA256})
		}
	}
	if _, _, err := f.askOnly("1", nil); err != nil {
		t.Fatal(err)
	}
	if status(during) != 409 || !strings.Contains(during.Error(), "is being ended") {
		t.Fatalf("a claim while the grant is being taken away: %v", during)
	}
}

// The job that asked takes its request back, and right before that the job that applies takes it
// over. It is that job's then, and the asking job's token ends nothing any more.
func TestGateRequestTakenAsItsAskerEndsIt(t *testing.T) {
	f := newGateFixture(t)
	store := f.flaky()
	r, asker := f.ask("1")
	f.approve(r)
	reads := 0
	store.failingGet(func(key string) bool {
		if key == "requests/"+r.ID+".json" {
			if reads++; reads == 2 { // after the token was looked at, before the request is written
				f.claim("1", r)
			}
		}
		return false
	})
	_, err := f.svc.Done(context.Background(), r.ID, asker)
	store.failingGet(nil)
	if status(err) != 404 {
		t.Fatalf("the asking job ends a request that was taken over at that moment: %v", err)
	}
	if cur := f.get(r); cur.Status != StatusGranted || cur.EndRequested || len(f.granter.revoked) != 0 {
		t.Fatalf("the request is %s, %d grants taken away", cur.Status, len(f.granter.revoked))
	}
}

// The cloud did not take a grant away when its run ended. The sweep does, when the cloud is back,
// and does not wait for the grant's own end.
func TestGrantThatCouldNotBeTakenAwayIsTakenAwayLater(t *testing.T) {
	f := newGateFixture(t)
	r, poll := f.ask("1")
	f.approve(r)
	f.granter.revokeFail = errors.New("the cloud is away")
	if _, err := f.svc.Done(context.Background(), r.ID, poll); err == nil {
		t.Fatal("the grant was taken away by a cloud that is away")
	}
	if err := f.svc.Sweep(context.Background()); err == nil || f.get(r).Status != StatusGranted {
		t.Fatalf("a sweep while the cloud is away: %v, the request is %s", err, f.get(r).Status)
	}
	f.granter.revokeFail = nil
	f.sweep()
	if cur := f.get(r); cur.Status != StatusRevoked || len(f.granter.revoked) != 1 {
		t.Fatalf("after the cloud came back the request is %s, %d grants taken away", cur.Status, len(f.granter.revoked))
	}
}

// A cloud that never answers for some requests does not keep the sweep from the others, nor from
// the jobs GitHub holds. Each request has its time, the requests together have half of the
// sweep's, and what there was no time for comes first in the next one.
func TestSweepGoesOnPastWhatHangs(t *testing.T) {
	ctx := context.Background()
	f := newGateFixture(t)
	limit, one := sweepLimit, sweepOne
	sweepLimit, sweepOne = 400*time.Millisecond, 110*time.Millisecond
	defer func() { sweepLimit, sweepOne = limit, one }()
	// Three requests whose grants have run out, one more than half a sweep has time for, and
	// whose cloud does not answer.
	in := planInput(t, examplePlan)
	in.Target = "plain"
	hanging := map[string]bool{}
	for i := range 3 {
		r, _, err := f.svc.Create(ctx, f.planJob("1", map[string]any{"run_id": fmt.Sprint(900 + i)}), in)
		if err != nil {
			t.Fatal(err)
		}
		if r = f.approve(r); r.Grant == nil {
			t.Fatalf("request %d is %s: %s", i, r.Status, r.Error)
		}
		hanging[r.Grant.ID] = true
	}
	tried := map[string]int{}
	f.granter.hang = func(ctx context.Context, id string) error {
		tried[id]++
		if !hanging[id] {
			return nil
		}
		<-ctx.Done()
		return ctx.Err()
	}
	f.later(3 * time.Hour)
	// A job GitHub holds, whose request somebody denies while GitHub takes no answer.
	r, _ := f.ask("1")
	f.asked(1001)
	f.gh.set(errors.New("github: 502"), nil)
	f.deny(r)
	f.gh.set(nil, nil)
	if err := f.svc.Sweep(ctx); err == nil {
		t.Fatal("a sweep with a cloud that does not answer has nothing to say")
	}
	if got := f.gh.answers(); got != "note rejected" || f.open() {
		t.Fatalf("after one sweep GitHub was told %q, open %v", got, f.open())
	}
	// Every one of them has its turn, and none is tried over and over in front of the others.
	for range 4 {
		f.later(time.Minute)
		f.svc.Sweep(ctx)
	}
	least, most := 1000, 0
	for id := range hanging {
		least, most = min(least, tried[id]), max(most, tried[id])
	}
	if least == 0 || most-least > 1 {
		t.Fatalf("over five sweeps the requests that hang were tried between %d and %d times", least, most)
	}
	// The cloud answers again: everything is cleaned up.
	hanging = map[string]bool{}
	sweepLimit, sweepOne = limit, one
	f.sweep()
	if keys, _ := f.svc.Store.List(ctx, "open/"); len(keys) != 0 {
		t.Fatalf("the sweep still looks at %v", keys)
	}
}

// The order in which a sweep looks at things: from where the last one had no time left, and
// around.
func TestInTurn(t *testing.T) {
	for _, c := range []struct {
		from, want string
	}{{"", "a b c d"}, {"c", "c d a b"}, {"bb", "c d a b"}, {"a", "a b c d"}, {"z", "a b c d"}} {
		from := c.from
		if got := strings.Join(inTurn([]string{"b", "d", "a", "c"}, &from), " "); got != c.want || from != "" {
			t.Errorf("from %q: %s, and then from %q", c.from, got, from)
		}
	}
	from := "x"
	if got := inTurn(nil, &from); len(got) != 0 {
		t.Errorf("nothing to look at: %v", got)
	}
}

// A caller whose time is over asks GitHub nothing. That is no refusal of GitHub's, and the time an
// answer is tried for does not begin with it.
func TestGateNoTimeLeftIsNotGitHubRefusing(t *testing.T) {
	f := newGateFixture(t)
	r, _ := f.ask("1")
	f.gh.set(errors.New("github: 502"), nil)
	f.asked(1001)
	f.approve(r)
	tries, notes := f.gate().Tries, f.gate().NoteTries
	over, cancel := context.WithCancel(context.Background())
	cancel()
	for range 20 { // the slot is free, so some of these get past it
		f.svc.settleGate(over, "prod", "777")
	}
	if g := f.gate(); g.Tries != tries || g.NoteTries != notes {
		t.Fatalf("callers with no time left count as %d tries and %d notes that failed", g.Tries-tries, g.NoteTries-notes)
	}
}

// A change of the policy makes a request that waits one that nobody can approve any more. Its page
// says so, and the job GitHub holds for it is told within a sweep, not when the request's own time
// is over. A request that waits with its own job is left for that job to find out, as before.
//
// That is for a policy in the store, which is one for every instance of the service. With a policy
// in a file, an old instance would end what was asked for under the new policy.
func TestGateRequestThatLapsedIsToldByTheSweep(t *testing.T) {
	ctx := context.Background()
	settings, policy, _ := strings.Cut(gateConfig, "approvers:\n")
	policy = "admins:\n  approvers: [alice, bob]\n  approvals: 1\napprovers:\n" + policy
	f := newGateFixtureOf(t, settings+"policy: store\n")
	if _, err := SetPolicy(ctx, f.svc.Store, []byte(policy), "first policy", f.now, true); err != nil {
		t.Fatal(err)
	}
	r, _ := f.ask("1")
	f.asked(1001)
	in := planInput(t, examplePlan)
	in.Target = "plain"
	plain, _, err := f.svc.Create(ctx, f.planJob("1", nil), in)
	if err != nil {
		t.Fatal(err)
	}
	f.sweep()
	if got := f.gh.answers(); got != "note" || f.get(r).Status != StatusPending {
		t.Fatalf("before the change GitHub was told %q, the request is %s", got, f.get(r).Status)
	}
	longer := strings.ReplaceAll(policy, "    approvals: 1\n", "    approvals: 1\n    ttl: 45m\n")
	if _, err := SetPolicy(ctx, f.svc.Store, []byte(longer), "longer grants", f.now, false); err != nil {
		t.Fatal(err)
	}
	f.later(time.Minute)
	f.sweep()
	if cur := f.get(r); cur.Status != StatusSuperseded || !strings.Contains(history(cur), "changed since this request") {
		t.Fatalf("after the change the request is %s:\n%s", cur.Status, history(cur))
	}
	if no := f.gh.last(t); f.gh.answers() != "note rejected" || !strings.Contains(no.Comment, "or its target changed") {
		t.Fatalf("after the change GitHub was told %q, last %+v", f.gh.answers(), no)
	}
	if cur := f.get(plain); cur.Status != StatusPending {
		t.Fatalf("the request that waits with its own job is %s", cur.Status)
	}

	// The same change of a policy in a file.
	f = newGateFixture(t)
	r, _ = f.ask("1")
	f.svc.Config.Target("prod").TTL = Duration(45 * time.Minute)
	f.later(time.Minute)
	f.sweep()
	if cur := f.get(r); cur.Status != StatusPending {
		t.Fatalf("with the policy in a file the sweep made the request %s", cur.Status)
	}
}

// The policy changed after the request was granted. Its job would be started for nothing, in an
// environment nobody approved a job for, and its claim refused. GitHub is told to reject it.
func TestGateGrantedRequestOfATargetThatChanged(t *testing.T) {
	for name, change := range map[string]func(t *Target){
		"its gate is another environment": func(t *Target) { t.Gate = &TargetGate{Environment: "canary"} },
		"it takes other branches":         func(t *Target) { t.Claims = map[string]string{"repository": "acme/infra", "ref": "refs/tags/*"} },
		"only the case of its gate":       func(t *Target) { t.Gate = &TargetGate{Environment: "Production"} },
	} {
		t.Run(name, func(t *testing.T) {
			f := newGateFixture(t)
			r, _ := f.ask("1")
			f.approve(r)
			change(f.svc.Config.Target("prod"))
			ev := gateQuestion(1001)
			ev.Environment = f.svc.Config.Target("prod").Gate.Environment
			got, err := f.svc.GateAsked(context.Background(), ev)
			if err != nil {
				t.Fatal(err)
			}
			if name == "only the case of its gate" {
				if got != GateApproved {
					t.Fatalf("the same environment in other letters: %q", got)
				}
				return
			}
			if no := f.gh.last(t); got != GateRejected || !strings.Contains(no.Comment, "the target changed after this run asked") {
				t.Fatalf("GitHub asks about a request of a target that changed: %q, told %+v", got, no)
			}
		})
	}
}

// The time for a grant is over before the cloud has answered. That the grant failed is written down
// all the same, and the job GitHub holds is told. Left as a grant that is being made, the request
// would keep the job waiting until long after the approval window.
func TestGateGrantThatTookTooLongIsSaid(t *testing.T) {
	f := newGateFixture(t)
	store := f.flaky()
	r, _ := f.ask("1")
	f.asked(1001)
	store.mu.Lock()
	store.obeys = true
	store.mu.Unlock()
	f.granter.granting = func(ctx context.Context) error {
		f.granter.cutShort()
		return context.DeadlineExceeded
	}
	cut, cancel := context.WithCancel(context.Background())
	f.granter.cutShort = cancel
	p, err := f.svc.Policy(cut)
	if err != nil {
		t.Fatal(err)
	}
	f.change(r, func(x *Request) { x.Status = StatusGranting })
	out, err := f.svc.grant(cut, p.Target("prod"), f.get(r))
	if err != nil || out.Status != StatusFailed {
		t.Fatalf("a grant whose time was over: %+v %v", out, err)
	}
	if cur := f.get(r); cur.Status != StatusFailed || cur.Error == "" {
		t.Fatalf("the request is %s (%s)", cur.Status, cur.Error)
	}
	f.sweep()
	if got := f.gh.answers(); got != "note rejected" {
		t.Fatalf("GitHub was told %q", got)
	}
}

// A plan may be left when its request has ended and nothing else names it: its deleting failed, or
// it came when the request was over and the service stopped. Within the hour it is found by itself.
// Plans of requests that live stay, and so do the plans of the comment flow.
func TestGatePlansThatWereLeftAreFound(t *testing.T) {
	ctx := context.Background()
	f := newGateFixture(t)
	f.sweep() // the hour begins
	over, overPoll := f.ask("1")
	f.done(over, overPoll)
	f.sweep()
	lives, _ := f.ask("1")
	sealed, err := f.keys.SealBytes([]byte("a plan"), "gate-plan:"+over.ID)
	if err != nil {
		t.Fatal(err)
	}
	comment := planKey("prod", strings.Repeat("ab", 32))
	for _, key := range []string{gatePlanKey("prod", over.ID), gatePlanKey("prod", "nosuchrequest"), comment} {
		if _, err := f.svc.Store.Put(ctx, key, sealed, ""); err != nil {
			t.Fatal(err)
		}
	}
	f.later(10 * time.Minute)
	f.sweep()
	if keys, _ := f.svc.Store.List(ctx, "plans/"); len(keys) != 4 {
		t.Fatalf("within the hour the plans are %v", keys)
	}
	f.later(time.Hour)
	// The request that lives is past its time by now, so it is given more.
	f.change(lives, func(x *Request) { x.Deadline = f.now.Add(time.Hour) })
	f.sweep()
	keys, _ := f.svc.Store.List(ctx, "plans/")
	if len(keys) != 2 || !slices.Contains(keys, comment) || !slices.Contains(keys, gatePlanKey("prod", lives.ID)) {
		t.Fatalf("after the hour the plans are %v", keys)
	}
}

// A grant's time runs from the approval, and at a gate the job starts some time after that. One
// that would begin in the last minutes is not started, and its claim is refused: its apply would
// lose its rights half-way. A job that has the request already keeps it to the end.
func TestGateGrantThatIsAboutToEnd(t *testing.T) {
	for name, c := range map[string]struct {
		ttl  string
		wait time.Duration
		ok   bool
	}{
		"most of the time is left":         {"1h", 20 * time.Minute, true},
		"just over five minutes are left":  {"1h", 54 * time.Minute, true},
		"just under five minutes are left": {"1h", 56 * time.Minute, false},
		"half of a short one is left":      {"6m", 2 * time.Minute, true},
		"less than half of a short one":    {"6m", 4 * time.Minute, false},
	} {
		t.Run(name, func(t *testing.T) {
			f := newGateFixture(t)
			r, poll, err := f.askOnly("1", func(in *CreateInput) { in.TTL = c.ttl })
			if err != nil {
				t.Fatal(err)
			}
			f.keep(r, poll)
			f.approve(r)
			f.later(c.wait)
			want := GateApproved
			if !c.ok {
				want = GateRejected
			}
			got := f.asked(1001)
			if got != want || (!c.ok && !strings.Contains(f.gh.last(t).Comment, "--ttl")) {
				t.Fatalf("GitHub asks with %s of %s gone: %q, told %+v", c.wait, c.ttl, got, f.gh.last(t))
			}
			_, mine, err := f.tryClaim(f.applyJob("1", nil), ClaimInput{Target: "prod", PlanSHA256: r.PlanSHA256})
			if c.ok {
				if err != nil {
					t.Fatalf("the claim: %v", err)
				}
				// The job goes on with its request in the last minutes too.
				f.later(f.get(r).Grant.Expires.Sub(f.now) - time.Minute)
				if _, err := f.svc.Claim(context.Background(), f.applyJob("1", nil), ClaimInput{Target: "prod", Held: []string{digest(mine)}}); err != nil {
					t.Fatalf("the job asks for its request again in the last minute: %v", err)
				}
				return
			}
			if status(err) != 409 || !strings.Contains(err.Error(), "--ttl") {
				t.Fatalf("the claim: %v", err)
			}
		})
	}
}

// The grant was made and could not be written down. It is taken away again, and the request has
// failed: its slot is free and the job GitHub holds is told. Left as a grant that is being made, it
// would hold both for a long time. Where the grant could not be taken away either, the request is
// not written off: a live grant must not be forgotten.
func TestGateGrantThatCouldNotBeWrittenDown(t *testing.T) {
	for name, stuck := range map[string]bool{"it is taken away again": false, "it cannot be taken away": true} {
		t.Run(name, func(t *testing.T) {
			f := newGateFixture(t)
			store := f.flaky()
			r, _ := f.ask("1")
			f.asked(1001)
			if stuck {
				f.granter.revokeFail = errors.New("the cloud is away")
			}
			failed := false
			store.failing(func(key string) bool {
				if !failed && len(f.granter.grants) == 1 && key == "requests/"+r.ID+".json" {
					failed = true // the one write that says that the grant is there
					return true
				}
				return false
			})
			out, err := f.svc.Decide(context.Background(), r.ID, Decision{Approver: "bob", Method: "passkey"}, true, r.Hash)
			if !failed {
				t.Fatal("no write failed, so the next lines say nothing")
			}
			if stuck {
				if err == nil || f.get(r).Status != StatusGranting || f.gh.answers() != "note" {
					t.Fatalf("a grant that is there and not written down: %v, the request is %s, GitHub was told %q", err, f.get(r).Status, f.gh.answers())
				}
				// Nothing makes the grant any more. Ten minutes after the approval the request ends.
				f.later(11 * time.Minute)
				f.sweep()
				if f.get(r).Status != StatusFailed || f.gh.answers() != "note rejected" {
					t.Fatalf("ten minutes later the request is %s, GitHub was told %q", f.get(r).Status, f.gh.answers())
				}
				return
			}
			if err != nil || out.Status != StatusFailed || len(f.granter.revoked) != 1 || f.gh.answers() != "note rejected" {
				t.Fatalf("a grant that was taken away again: %v, the request is %s, %d grants taken away, GitHub was told %q", err, f.get(r).Status, len(f.granter.revoked), f.gh.answers())
			}
		})
	}
}

package broker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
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

// gateGitHub stands in for GitHub: it takes what the service says about the jobs GitHub holds.
// With down set it takes nothing.
type gateGitHub struct {
	mu      sync.Mutex
	reviews []gateReview
	down    error
	refused int
	// during is called while an answer (not a status report) is on its way to GitHub, and
	// duringNote while a status report is.
	during     func()
	duringNote func()
}

func (g *gateGitHub) CallbackRun(callback, repo string) (int64, error) {
	return (&github.App{API: "https://api.github.test"}).CallbackRun(callback, repo)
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
	// obeys makes a write fail when its context is over, as a store on a network does.
	obeys bool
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
	gh *gateGitHub
	t  *testing.T
}

func newGateFixture(t *testing.T) *gateFixture {
	t.Helper()
	f := newFixture(t, gateConfig)
	gh := &gateGitHub{}
	f.svc.Deployments = gh
	return &gateFixture{fixture: f, gh: gh, t: t}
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

// ask makes the apply request of the run at the gate, as the job that plans does.
func (f *gateFixture) ask(attempt string) (*Request, string) {
	f.t.Helper()
	r, poll, err := f.svc.Create(context.Background(), f.planJob(attempt, nil), gateInput(f.t))
	if err != nil {
		f.t.Fatal(err)
	}
	return r, poll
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

func (f *gateFixture) claim(attempt string, r *Request) (*Request, string) {
	f.t.Helper()
	out, poll, err := f.svc.Claim(context.Background(), f.applyJob(attempt, nil), ClaimInput{Target: "prod", PlanSHA256: r.PlanSHA256})
	if err != nil {
		f.t.Fatal(err)
	}
	return out, poll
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
	if _, err := getJSON(context.Background(), f.svc.Store, gateKey("prod", 777), &g); err != nil {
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

func (f *gateFixture) open() bool {
	keys, _ := f.svc.Store.List(context.Background(), "gate-open/")
	return len(keys) > 0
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
	if !f.open() {
		t.Fatal("the gate is not kept as open")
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
	if cur.Gate.Released.IsZero() || !strings.Contains(history(cur), "GitHub was told to start the job") {
		t.Fatalf("the request does not say that its job was let go: %+v\n%s", cur.Gate, history(cur))
	}

	// The job that applies starts and takes the request over. It has to hold the approved plan.
	in := ClaimInput{Target: "prod", PlanSHA256: cur.PlanSHA256}
	other := in
	other.PlanSHA256 = strings.Repeat("0", 64)
	if _, _, err := f.svc.Claim(ctx, f.applyJob("1", nil), other); status(err) != 409 || !strings.Contains(err.Error(), "not the plan") {
		t.Fatalf("a claim with another plan: %v", err)
	}
	mine, poll, err := f.svc.Claim(ctx, f.applyJob("1", nil), in)
	if err != nil {
		t.Fatal(err)
	}
	if mine.ID != r.ID || mine.Status != StatusGranted || mine.Gate.Claimed.IsZero() || mine.Gate.ClaimedBy["environment"] != "production" {
		t.Fatalf("the claimed request: %s %s %+v", mine.ID, mine.Status, mine.Gate)
	}
	if !strings.Contains(history(mine), "taken over by the job that applies") {
		t.Fatalf("the history does not say who took the request:\n%s", history(mine))
	}
	// The token of the job that asked stops working, and the new one works.
	if _, err := f.svc.ForPipeline(ctx, r.ID, planPoll); status(err) != 404 {
		t.Fatalf("the asking job's poll token after the claim: %v", err)
	}
	if _, err := f.svc.ForPipeline(ctx, r.ID, poll); err != nil {
		t.Fatalf("the claiming job's poll token: %v", err)
	}
	// A request is taken once.
	if _, _, err := f.svc.Claim(ctx, f.applyJob("1", nil), in); status(err) != 409 || !strings.Contains(err.Error(), "taken") {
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
		if _, _, err := f.svc.Claim(context.Background(), f.applyJob("1", map[string]any{"environment": "Production"}), ClaimInput{Target: "prod", PlanSHA256: r.PlanSHA256}); err != nil {
			t.Fatalf("a claim from the environment Production: %v", err)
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
		"withdrawn by the job that asked": {func(f *gateFixture, r *Request, poll string) {
			if _, err := f.svc.Done(ctx, r.ID, poll); err != nil {
				f.t.Fatal(err)
			}
		}, "was withdrawn"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newGateFixture(t)
			r, poll := f.ask("1")
			f.asked(1001)
			f.later(time.Minute)
			tc.end(f, r, poll)
			no := f.gh.last(t)
			if f.gh.answers() != "note rejected" || !strings.Contains(no.Comment, tc.want) {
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
			if _, _, err := f.svc.Claim(ctx, f.applyJob("1", nil), ClaimInput{Target: "prod", PlanSHA256: cur.PlanSHA256}); status(err) != 409 {
				t.Fatalf("a claim of a request that ended: %v", err)
			}
		})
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

// A job that GitHub asks about again finds the request of its run used, or ended before the
// asking. The run was started again, in whole or in part. The job waits for a new request as
// long as a first one would be waited for, the run's page says so, and then it is rejected.
func TestGateAskedAgainForAUsedRequest(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		use  func(f *gateFixture, r *Request)
		says string
	}{
		"the request was taken by a job":               {func(f *gateFixture, r *Request) { f.claim("1", r) }, "was used by a job of an earlier attempt"},
		"the request let a job go, which took nothing": {func(f *gateFixture, r *Request) {}, "was used by a job of an earlier attempt"},
		"the request was taken and its job is done": {func(f *gateFixture, r *Request) {
			_, poll := f.claim("1", r)
			if _, err := f.svc.Done(ctx, r.ID, poll); err != nil {
				f.t.Fatal(err)
			}
		}, "is revoked"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newGateFixture(t)
			r, _ := f.ask("1")
			f.asked(1001)
			f.approve(r)
			tc.use(f, r)
			f.later(time.Minute)
			if got := f.asked(1002); got != GateWaiting {
				t.Fatalf("asked again: %q", got)
			}
			note := f.gh.last(t)
			if f.gh.answers() != "note approved note" || !strings.Contains(note.Comment, tc.says) || !strings.Contains(note.Comment, "waits for the job that plans to ask again") {
				t.Fatalf("GitHub was told %q, last %+v", f.gh.answers(), note)
			}
			// The request's own history is not written into for a job that is not its job.
			if cur := f.get(r); strings.Count(history(cur), "GitHub holds the job") != 1 {
				t.Fatalf("the earlier request's history:\n%s", history(cur))
			}
			// A job of the later attempt cannot take the earlier attempt's request.
			if _, _, err := f.svc.Claim(ctx, f.applyJob("2", nil), ClaimInput{Target: "prod", PlanSHA256: r.PlanSHA256}); status(err) != 409 {
				t.Fatalf("a claim by a later attempt: %v", err)
			}
			// Nothing new comes: the job is rejected when the window is over, and not before.
			f.later(28 * time.Minute)
			f.sweep()
			if got := f.gh.answers(); got != "note approved note" {
				t.Fatalf("GitHub was told %q inside the window", got)
			}
			f.later(3 * time.Minute)
			f.sweep()
			no := f.gh.last(t)
			if f.gh.answers() != "note approved note rejected" || !strings.Contains(no.Comment, "no new one reached") || !strings.Contains(no.Comment, "Run the workflow again") {
				t.Fatalf("GitHub was told %q, last %+v", f.gh.answers(), no)
			}
			if cur := f.get(r); strings.Contains(history(cur), "GitHub was told to reject") {
				t.Fatalf("the earlier request's history says its job was rejected:\n%s", history(cur))
			}
		})
	}

	// A job took the request over before GitHub ever asked: the environment had no rule yet.
	// When the rule is there and the job is run again alone, the request is as used as any.
	t.Run("the request was taken before GitHub ever asked", func(t *testing.T) {
		f := newGateFixture(t)
		r, _ := f.ask("1")
		f.approve(r)
		f.claim("1", r)
		f.later(time.Minute)
		if got := f.asked(1001); got != GateWaiting {
			t.Fatalf("asked about a run whose request a job took before: %q", got)
		}
		if note := f.gh.last(t); f.gh.answers() != "note" || !strings.Contains(note.Comment, "was used by a job of an earlier attempt") {
			t.Fatalf("GitHub was told %q, last %+v", f.gh.answers(), note)
		}
	})

	// The same holds for a request that ended before GitHub asked at all.
	t.Run("the request was denied before GitHub asked", func(t *testing.T) {
		f := newGateFixture(t)
		r, _ := f.ask("1")
		f.deny(r)
		f.later(time.Minute)
		if got := f.asked(1001); got != GateWaiting {
			t.Fatalf("asked after the denial: %q", got)
		}
		if note := f.gh.last(t); f.gh.answers() != "note" || !strings.Contains(note.Comment, "is denied") {
			t.Fatalf("GitHub was told %q, last %+v", f.gh.answers(), note)
		}
		f.later(31 * time.Minute)
		f.sweep()
		if got := f.gh.answers(); got != "note rejected" {
			t.Fatalf("GitHub was told %q after the window", got)
		}
	})

	// The same question delivered again is no new question.
	t.Run("the same question delivered again", func(t *testing.T) {
		f := newGateFixture(t)
		r, _ := f.ask("1")
		f.asked(1001)
		f.approve(r)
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
		// And the same deployment under another delivery is the same question too.
		ev = gateQuestion(1001)
		ev.Delivery = "sent-once-more"
		if got, err := f.svc.GateAsked(ctx, ev); err != nil || got != GateApproved || f.gh.answers() != "note approved" {
			t.Fatalf("the same deployment under another delivery: %q %v, told %q", got, err, f.gh.answers())
		}
	})
}

// A run that is started again asks again: its earlier request ends, with its grant, and the gate
// goes by the new one, whichever of the two jobs GitHub starts first.
func TestGateRunStartedAgain(t *testing.T) {
	ctx := context.Background()
	t.Run("the earlier request waited", func(t *testing.T) {
		f := newGateFixture(t)
		first, _ := f.ask("1")
		f.asked(1001)
		second, _ := f.ask("2")
		if cur := f.get(first); cur.Status != StatusSuperseded || !strings.Contains(history(cur), "the run was started again") {
			t.Fatalf("the earlier request: %s\n%s", cur.Status, history(cur))
		}
		f.later(time.Minute)
		if got := f.asked(1002); got != GateWaiting {
			t.Fatalf("asked in the second attempt: %q", got)
		}
		f.approve(second)
		if g := f.gate(); g.Answer != GateApproved || g.Request != second.ID {
			t.Fatalf("the gate: %+v", g)
		}
		// The job of the second attempt takes the second request, and the first attempt's none.
		in := ClaimInput{Target: "prod", PlanSHA256: second.PlanSHA256}
		if _, _, err := f.svc.Claim(ctx, f.applyJob("1", nil), in); status(err) != 409 {
			t.Fatalf("a claim by the first attempt: %v", err)
		}
		if mine, _, err := f.svc.Claim(ctx, f.applyJob("2", nil), in); err != nil || mine.ID != second.ID {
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
	// A workflow need not order its two jobs: the plan travels through the service. Then
	// GitHub may ask about the job that applies before the job that plans has asked again.
	t.Run("GitHub asks before the job that plans has asked again", func(t *testing.T) {
		f := newGateFixture(t)
		first, _ := f.ask("1")
		f.asked(1001)
		f.approve(first)
		_, poll := f.claim("1", first)
		if _, err := f.svc.Done(ctx, first.ID, poll); err != nil {
			t.Fatal(err)
		}
		f.later(time.Minute)
		if got := f.asked(1002); got != GateWaiting {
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
		if mine, _, err := f.svc.Claim(ctx, f.applyJob("2", nil), ClaimInput{Target: "prod", PlanSHA256: second.PlanSHA256}); err != nil || mine.ID != second.ID {
			t.Fatalf("the claim of the second attempt's job: %v", err)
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
		_, _, err := f.svc.Create(ctx, f.planJob("1", nil), gateInput(t))
		if status(err) != 409 || !strings.Contains(err.Error(), "already has a request") {
			t.Fatalf("the job that came second: %v", err)
		}
		var link runLink
		if _, err := getJSON(ctx, f.svc.Store, gateRunKey("prod", 777), &link); err != nil || first == nil || link.Request != first.ID {
			t.Fatalf("the run's link: %+v %v", link, err)
		}
		if cur := f.get(first); cur.Status != StatusPending {
			t.Fatalf("the request that came first: %s", cur.Status)
		}
		keys, _ := f.svc.Store.List(ctx, "requests/")
		for _, key := range keys {
			id := strings.TrimSuffix(strings.TrimPrefix(key, "requests/"), ".json")
			if cur, _ := f.svc.Get(ctx, id); id != first.ID && cur.Status != StatusWithdrawn {
				t.Fatalf("the request that came second is %s", cur.Status)
			}
		}
		if len(keys) != 2 || len(f.notes) != 1 {
			t.Fatalf("%d requests, and the approvers were told %d times", len(keys), len(f.notes))
		}
	})
	t.Run("a second request in the same attempt", func(t *testing.T) {
		f := newGateFixture(t)
		first, _ := f.ask("1")
		_, _, err := f.svc.Create(ctx, f.planJob("1", nil), gateInput(t))
		if status(err) != 409 || !strings.Contains(err.Error(), "already has a request") {
			t.Fatalf("a second request of the attempt: %v", err)
		}
		if cur := f.get(first); cur.Status != StatusPending {
			t.Fatalf("the first request: %s", cur.Status)
		}
		if keys, _ := f.svc.Store.List(ctx, "requests/"); len(keys) != 1 {
			t.Fatalf("the refused request was stored: %v", keys)
		}
		// Once the first one has ended, the attempt may ask again.
		f.deny(first)
		if _, _, err := f.svc.Create(ctx, f.planJob("1", nil), gateInput(t)); err != nil {
			t.Fatalf("a request after the first one ended: %v", err)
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
		"a token with no attempt": {map[string]any{"repository_id": "9"}, nil, 422, "names no repository, run_id and run_attempt"},
		"a run that is no number": {map[string]any{"run_attempt": "1", "run_id": "seven"}, nil, 422, "run_id"},
		"a run with a zero first": {map[string]any{"run_attempt": "1", "run_id": "0777"}, nil, 422, "run_id"},
		"a run that is a path":    {map[string]any{"run_attempt": "1", "run_id": "../../policy"}, nil, 422, "run_id"},
		"a target with no gate":   {map[string]any{"run_attempt": "1"}, func(in *CreateInput) { in.Target = "plain" }, 422, "has no gate"},
		"the reads of a plan, for the gate": {map[string]any{"run_attempt": "1"}, func(in *CreateInput) {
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
	if _, _, err := f.svc.Claim(ctx, f.applyJob("1", nil), ClaimInput{Target: "prod", PlanSHA256: second.PlanSHA256}); status(err) != 404 {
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
		if _, _, err := f.svc.Create(ctx, f.planJob("2", nil), gateInput(t)); err == nil {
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
		if _, _, err := f.svc.Create(ctx, f.planJob("2", nil), gateInput(t)); err == nil {
			t.Fatal("a request that is not the request of its run was made")
		}
		store.failing(nil)
		if cur := f.get(first); cur.Status != StatusGranted || len(f.granter.revoked) != 0 {
			t.Fatalf("the earlier attempt's request: %s, %d revoked", cur.Status, len(f.granter.revoked))
		}
		// The new request was stored. It is taken back, and nobody was asked to approve it.
		keys, _ := f.svc.Store.List(ctx, "requests/")
		if len(keys) != 2 {
			t.Fatalf("%d requests in the store", len(keys))
		}
		for _, key := range keys {
			id := strings.TrimSuffix(strings.TrimPrefix(key, "requests/"), ".json")
			if cur, _ := f.svc.Get(ctx, id); id != first.ID && cur.Status != StatusWithdrawn {
				t.Fatalf("the request that could not join its run is %s", cur.Status)
			}
		}
		if len(f.notes) != 1 {
			t.Fatalf("the approvers were told %d times", len(f.notes))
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
	if err := f.svc.Sweep(ctx); err == nil || !strings.Contains(err.Error(), "502") {
		t.Fatalf("the sweep while GitHub is away: %v", err)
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
		in := gateInput(t)
		in.TTL = "2h"
		r, _, err := f.svc.Create(ctx, f.planJob("1", nil), in)
		if err != nil {
			t.Fatal(err)
		}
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
	}

	// A status report GitHub does not take is tried a few times and costs nothing else.
	f = newGateFixture(t)
	r, _ = f.ask("1")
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
	f.approve(r)
	if got := f.gh.answers(); got != "approved" {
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
		if _, err := update(ctx, f.svc.Store, gateKey("prod", 777), func(g *Gate) error {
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
		if cur := f.get(r); !strings.Contains(history(cur), "got through the environment production with no answer of this service on record") {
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
		if got, err := f.svc.settleGate(short, "prod", 777); err != nil || got != GateApproved {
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
// own time allows.
func TestGateEventIsWrittenDownWhileAnAnswerIsOnItsWay(t *testing.T) {
	f := newGateFixture(t)
	r, _ := f.ask("1")
	f.asked(1001)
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
	<-inFlight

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
	if g := f.gate(); g.Deployment != 1002 || g.Answer != "" || !f.open() {
		t.Fatalf("the gate after the event: %+v, open %v", g, f.open())
	}
	close(release)
	if out := <-done; out.Status != StatusGranted {
		t.Fatalf("the approval: %s", out.Status)
	}
	// The answer that was on its way was sent for the earlier asking. Its sender does not
	// mark the new asking with it: that one is settled by a look of its own.
	if g := f.gate(); g.Deployment != 1002 || g.Answer != "" {
		t.Fatalf("the gate after the earlier answer came back: %+v", g)
	}
	f.sweep()
	if g := f.gate(); g.Answer != GateApproved || g.Deployment != 1002 || f.open() {
		t.Fatalf("the gate after the sweep: %+v, open %v", g, f.open())
	}
	if got := f.gh.answers(); got != "note approved" {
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

// An event is written down even when GitHub has stopped listening by the time it is read: the
// question was asked, and it will not be asked again.
func TestGateEventWhoseCallerIsGone(t *testing.T) {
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
	// wait for good, and nothing is kept.
	ev := gateQuestion(1001)
	ev.Environment = "preview"
	if got, err := f.svc.GateAsked(ctx, ev); err != nil || got != GateRejected {
		t.Fatalf("an unknown environment: %q %v", got, err)
	}
	if no := f.gh.last(t); no.State != GateRejected || no.Env != "preview" || !strings.Contains(no.Comment, "no target") {
		t.Fatalf("the rejection: %+v", no)
	}
	ev = gateQuestion(1001)
	ev.Repository = "acme/other"
	ev.Callback = "https://api.github.test/repos/acme/other/actions/runs/777/deployment_protection_rule"
	if got, err := f.svc.GateAsked(ctx, ev); err != nil || got != GateRejected {
		t.Fatalf("an unknown repository: %q %v", got, err)
	}
	if keys, _ := f.svc.Store.List(ctx, "gate"); len(keys) != 1 {
		t.Fatalf("an unknown environment left something in the store: %v", keys)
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
	if err := f.svc.Store.Delete(ctx, gateOpenKey("prod", 777)); err != nil {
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
	ctx := context.Background()
	f := newGateFixture(t)
	r, _ := f.ask("1")
	f.approve(r)
	f.later(13 * time.Hour) // longer than any grant lasts
	if cur := f.get(r); cur.Status != StatusGranted {
		t.Fatalf("the request before the sweep: %s", cur.Status)
	}
	if _, _, err := f.svc.Claim(ctx, f.applyJob("1", nil), ClaimInput{Target: "prod", PlanSHA256: r.PlanSHA256}); status(err) != 409 || !strings.Contains(err.Error(), "run out") {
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
	ctx := context.Background()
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
	_, _, err := f.svc.Claim(ctx, f.applyJob("1", map[string]any{"environment": "canary"}), ClaimInput{Target: "prod", PlanSHA256: r.PlanSHA256})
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
	if _, _, err := f.svc.Claim(ctx, f.applyJob("1", nil), ClaimInput{Target: "prod", PlanSHA256: other.PlanSHA256}); status(err) != 404 {
		t.Fatalf("a claim through a link to a request with no gate: %v", err)
	}

	// The run's link names the request the same run made at another target's gate. That
	// target takes tags, so the token of its job is another one, of the same run.
	f = newGateFixture(t)
	in = gateInput(t)
	in.Target = "stage"
	staged, _, err := f.svc.Create(ctx, f.planJob("1", map[string]any{"ref": "refs/tags/v1"}), in)
	if err != nil {
		t.Fatal(err)
	}
	f.approve(staged)
	if _, err := putJSON(ctx, f.svc.Store, gateRunKey("prod", 777), runLink{Request: staged.ID, Attempt: "1"}, ""); err != nil {
		t.Fatal(err)
	}
	if got := f.asked(1001); got != GateWaiting || f.gh.answers() != "" {
		t.Fatalf("a link to another target's request: %q, GitHub was told %q", got, f.gh.answers())
	}
	if _, _, err := f.svc.Claim(ctx, f.applyJob("1", nil), ClaimInput{Target: "prod", PlanSHA256: staged.PlanSHA256}); status(err) != 404 {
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
	if _, _, err := f.svc.Claim(ctx, f.applyJob("1", nil), ClaimInput{Target: "prod", PlanSHA256: r.PlanSHA256}); status(err) != 404 {
		t.Fatalf("a claim of a request of another issuer's run: %v", err)
	}
}

// Who may take a request over: a job of the same run and attempt, in the gate's environment.
func TestClaimRefusals(t *testing.T) {
	ctx := context.Background()
	f := newGateFixture(t)
	r, _ := f.ask("1")
	f.approve(r)
	in := ClaimInput{Target: "prod", PlanSHA256: r.PlanSHA256}
	for name, tc := range map[string]struct {
		token  string
		in     ClaimInput
		status int
		say    string
	}{
		"the job that asked, outside the environment":      {f.planJob("1", nil), in, 403, "does not run in the GitHub environment production"},
		"a job in another environment":                     {f.applyJob("1", map[string]any{"environment": "staging"}), in, 403, "does not run in the GitHub environment production"},
		"a job of another run":                             {f.applyJob("1", map[string]any{"run_id": "778"}), in, 404, "has made no request"},
		"a job of another attempt":                         {f.applyJob("2", nil), in, 409, "attempt 1"},
		"a job with no attempt":                            {f.applyJob("", nil), in, 409, "attempt"},
		"a repository of the same name and another number": {f.applyJob("1", map[string]any{"repository_id": "10"}), in, 404, "has made no request"},
		"a job of another repository":                      {f.applyJob("1", map[string]any{"repository": "acme/other"}), in, 403, "may not ask"},
		"a job of a branch the target does not take":       {f.applyJob("1", map[string]any{"ref": "refs/tags/v1"}), in, 403, "may not ask"},
		"a token that names no run":                        {f.applyJob("1", map[string]any{"run_id": "x/y"}), in, 422, "names no workflow run"},
		"a target with no gate":                            {f.applyJob("1", nil), ClaimInput{Target: "plain", PlanSHA256: r.PlanSHA256}, 404, "has no gate"},
		"a target that is not there":                       {f.applyJob("1", nil), ClaimInput{Target: "nope", PlanSHA256: r.PlanSHA256}, 404, "no target"},
		"no plan, and none kept by the service":            {f.applyJob("1", nil), ClaimInput{Target: "prod"}, 409, "keeps no plan"},
		"a plan that is no digest":                         {f.applyJob("1", nil), ClaimInput{Target: "prod", PlanSHA256: strings.Repeat("Z", 64)}, 400, "plan_sha256"},
		"another plan":                                     {f.applyJob("1", nil), ClaimInput{Target: "prod", PlanSHA256: strings.Repeat("a", 64)}, 409, "not the plan"},
		"no token":                                         {"nonsense", in, 401, ""},
	} {
		_, poll, err := f.svc.Claim(ctx, tc.token, tc.in)
		if status(err) != tc.status || poll != "" || !strings.Contains(err.Error(), tc.say) {
			t.Errorf("%s: %v (poll %q)", name, err, poll)
		}
	}
	// None of them changed the request, and the job that may take it still can.
	cur := f.get(r)
	if !cur.Gate.Claimed.IsZero() || cur.PollHash != r.PollHash {
		t.Fatalf("a refused claim changed the request: %+v", cur.Gate)
	}
	mine, _, err := f.svc.Claim(ctx, f.applyJob("1", map[string]any{"job_workflow_ref": "acme/infra/.github/workflows/deploy.yml@refs/heads/main"}), in)
	if err != nil {
		t.Fatalf("the claim of the right job: %v", err)
	}
	if by := mine.Gate.ClaimedBy; by["run_attempt"] != "1" || by["job_workflow_ref"] == "" || by["sub"] != "repo:acme/infra:environment:production" {
		t.Fatalf("who took the request is not written down: %v", by)
	}

	// An apply request always carries the digest of its plan, so there is always one to hold
	// the claiming job's plan against.
	f = newGateFixture(t)
	plan := gateInput(t)
	plan.PlanSHA256 = ""
	if _, _, err := f.svc.Create(ctx, f.planJob("1", nil), plan); status(err) != 400 {
		t.Fatalf("an apply request with no plan digest: %v", err)
	}

	// A claim may come before the grant: where the environment has no rule, GitHub starts the
	// job at once, and the job waits itself.
	f = newGateFixture(t)
	r, _ = f.ask("1")
	mine, poll, err := f.svc.Claim(ctx, f.applyJob("1", nil), ClaimInput{Target: "prod", PlanSHA256: r.PlanSHA256})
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
	keys, err := NewKeys(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	plan := []byte("a saved plan with the password hunter2 in the clear")
	sum := sha256.Sum256(plan)
	ask := func(f *gateFixture, claims map[string]any) (*Request, string) {
		t.Helper()
		in := gateInput(t)
		in.PlanSHA256 = hex.EncodeToString(sum[:])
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
	if _, _, err := f.svc.Claim(ctx, f.applyJob("1", nil), ClaimInput{Target: "prod"}); status(err) != 409 || !strings.Contains(err.Error(), "keeps no plan") {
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
	_, mine, err := f.svc.Claim(ctx, f.applyJob("1", nil), ClaimInput{Target: "prod"})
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
	if _, err := f.svc.Done(ctx, r.ID, mine); err != nil {
		t.Fatal(err)
	}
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
		"withdrawn": func(f *gateFixture, r *Request, poll string) {
			if _, err := f.svc.Done(ctx, r.ID, poll); err != nil {
				t.Fatal(err)
			}
		},
		"the grant could not be made": func(f *gateFixture, r *Request, _ string) {
			f.granter.fail = errors.New("no")
			if _, err := f.svc.Decide(ctx, r.ID, Decision{Approver: "bob", Method: "passkey"}, true, r.Hash); err != nil {
				t.Fatal(err)
			}
		},
		"the run was started again": func(f *gateFixture, r *Request, _ string) {
			if _, _, err := f.svc.Create(ctx, f.planJob("2", nil), gateInput(t)); err != nil {
				t.Fatal(err)
			}
		},
	} {
		f := newGateFixture(t)
		r, poll := ask(f, nil)
		if _, err := f.svc.KeepPlan(ctx, keys, r.ID, poll, plan); err != nil {
			t.Fatal(err)
		}
		end(f, r, poll)
		if cur := f.get(r); !Final(cur.Status) || kept(f, r) != nil {
			t.Errorf("%s: the request is %s and its plan is kept: %v", name, cur.Status, kept(f, r) != nil)
		}
	}

	// A request that does not go through a gate keeps no plan here.
	f = newGateFixture(t)
	in := planInput(t, examplePlan)
	in.PlanSHA256 = hex.EncodeToString(sum[:])
	r, poll, err = f.svc.Create(ctx, f.planJob("1", nil), in)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.KeepPlan(ctx, keys, r.ID, poll, plan); status(err) != 409 || !strings.Contains(err.Error(), "does not go through a gate") {
		t.Errorf("a plan for a request with no gate: %v", err)
	}
	if _, _, err := f.svc.KeptPlan(ctx, keys, r.ID, poll); status(err) != 404 {
		t.Errorf("the plan of a request with no gate: %v", err)
	}
	// A plan that arrives after its request ended is not kept.
	f = newGateFixture(t)
	r, poll = ask(f, nil)
	if _, err := f.svc.Done(ctx, r.ID, poll); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.KeepPlan(ctx, keys, r.ID, poll, plan); status(err) != 409 || kept(f, r) != nil {
		t.Errorf("a plan for a request that has ended: %v, kept %v", err, kept(f, r) != nil)
	}
	// Nor one whose request ends while the plan is on its way into the store: whatever
	// deletes the plans of ended requests has come by already then.
	f = newGateFixture(t)
	store := f.flaky()
	r, poll = ask(f, nil)
	store.watching(func(key string) {
		if strings.HasPrefix(key, "plans/") {
			store.watching(nil)
			if _, err := f.svc.Done(ctx, r.ID, poll); err != nil {
				t.Error(err)
			}
		}
	})
	if _, err := f.svc.KeepPlan(ctx, keys, r.ID, poll, plan); status(err) != 409 || kept(f, r) != nil {
		t.Errorf("a plan whose request ended on the plan's way: %v, kept %v", err, kept(f, r) != nil)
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

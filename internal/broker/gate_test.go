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
`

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
	// during is called while an answer is on its way to GitHub.
	during func()
}

func (g *gateGitHub) CallbackRun(callback, repo string) (int64, error) {
	return (&github.App{API: "https://api.github.test"}).CallbackRun(callback, repo)
}

func (g *gateGitHub) ReviewDeployment(_ context.Context, repo string, run int64, env, state, comment string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.during != nil && state != "" {
		g.during()
	}
	if g.down != nil {
		g.refused++
		return g.down
	}
	g.reviews = append(g.reviews, gateReview{repo, run, env, state, comment})
	return nil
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

// ask makes the apply request of the run, as the job that plans does.
func (f *gateFixture) ask(attempt string) (*Request, string) {
	f.t.Helper()
	r, poll, err := f.svc.Create(context.Background(), f.planJob(attempt, nil), planInput(f.t, "../../examples/gcp-app/plan-create.json"))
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

func (f *gateFixture) gate() *Gate {
	f.t.Helper()
	var g Gate
	if _, err := getJSON(context.Background(), f.svc.Store, gateKey("prod", 777), &g); err != nil {
		f.t.Fatal(err)
	}
	return &g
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
		if err := f.svc.Sweep(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if got := f.gh.answers(); got != "note" {
		t.Fatalf("GitHub was told %q while the request waits", got)
	}
	if cur, _ := f.svc.Get(ctx, r.ID); !strings.Contains(history(cur), "GitHub holds the job that applies at the environment production") {
		t.Fatalf("the request's history does not say that GitHub holds the job:\n%s", history(cur))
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
	cur, _ := f.svc.Get(ctx, r.ID)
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
	if err := f.svc.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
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
		cur, _ := f.svc.Get(context.Background(), r.ID)
		if _, _, err := f.svc.Claim(context.Background(), f.applyJob("1", map[string]any{"environment": "Production"}), ClaimInput{Target: "prod", PlanSHA256: cur.PlanSHA256}); err != nil {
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
		"denied": {func(f *gateFixture, r *Request, _ string) {
			if _, err := f.svc.Decide(ctx, r.ID, Decision{Approver: "bob", Method: "passkey"}, false, r.Hash); err != nil {
				f.t.Fatal(err)
			}
		}, "was denied"},
		"nobody decided": {func(f *gateFixture, r *Request, _ string) {
			f.now = f.now.Add(31 * time.Minute)
			if err := f.svc.Sweep(ctx); err != nil {
				f.t.Fatal(err)
			}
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
			cur, _ := f.svc.Get(ctx, r.ID)
			if !strings.Contains(history(cur), "GitHub was told to reject the job") {
				t.Fatalf("the history does not say that the job was rejected:\n%s", history(cur))
			}
			// A job that GitHub rejected takes nothing over.
			if _, _, err := f.svc.Claim(ctx, f.applyJob("1", nil), ClaimInput{Target: "prod", PlanSHA256: cur.PlanSHA256}); status(err) != 409 {
				t.Fatalf("a claim of a request that ended: %v", err)
			}
		})
	}
	// A request that ended before GitHub asked rejects at once.
	t.Run("ended before GitHub asked", func(t *testing.T) {
		f := newGateFixture(t)
		r, _ := f.ask("1")
		if _, err := f.svc.Decide(ctx, r.ID, Decision{Approver: "bob", Method: "passkey"}, false, r.Hash); err != nil {
			t.Fatal(err)
		}
		if got := f.asked(1001); got != GateRejected || f.gh.answers() != "rejected" {
			t.Fatalf("asked after the denial: %q, told %q", got, f.gh.answers())
		}
	})
}

// A grant that has run out lets no job start and is handed to nobody, also before the sweep has
// come by to write that down.
func TestGateGrantThatRanOut(t *testing.T) {
	ctx := context.Background()
	f := newGateFixture(t)
	r, _ := f.ask("1")
	f.approve(r)
	f.now = f.now.Add(13 * time.Hour) // longer than any grant lasts
	if cur, _ := f.svc.Get(ctx, r.ID); cur.Status != StatusGranted {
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
	// Once answered, the gate is not opened again by the same event.
	r, _ := f.ask("1")
	f.approve(r)
	if got := f.asked(1001); got != GateApproved || f.open() {
		t.Fatalf("the same event after the answer: %q, kept as open: %v", got, f.open())
	}
}

// A job that waits for a run that never asked is rejected when the approval window is over, and
// not before: the job that asks may still be on its way.
func TestGateWithNoRequest(t *testing.T) {
	f := newGateFixture(t)
	ctx := context.Background()
	f.asked(1001)
	f.now = f.now.Add(29 * time.Minute)
	if err := f.svc.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if got := f.gh.answers(); got != "" {
		t.Fatalf("GitHub was told %q inside the window", got)
	}
	f.now = f.now.Add(2 * time.Minute)
	if err := f.svc.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	no := f.gh.last(t)
	if f.gh.answers() != "rejected" || !strings.Contains(no.Comment, "no request for this run") || !strings.Contains(no.Comment, "--gate") {
		t.Fatalf("GitHub was told %q, last %+v", f.gh.answers(), no)
	}
	if f.open() {
		t.Fatal("the gate stays open after its answer")
	}
	// A request of another target of the same run is not the gate's.
	f = newGateFixture(t)
	in := planInput(t, "../../examples/gcp-app/plan-create.json")
	in.Target = "plain"
	if _, _, err := f.svc.Create(ctx, f.planJob("1", nil), in); err != nil {
		t.Fatal(err)
	}
	if got := f.asked(1001); got != GateWaiting || f.gh.answers() != "" {
		t.Fatalf("a request of another target: %q, told %q", got, f.gh.answers())
	}
}

// A job that is run again alone finds the request of its run used, and is rejected at once.
func TestGateJobRunAgainAlone(t *testing.T) {
	ctx := context.Background()
	t.Run("after the request was taken", func(t *testing.T) {
		f := newGateFixture(t)
		r, _ := f.ask("1")
		f.asked(1001)
		f.approve(r)
		cur, _ := f.svc.Get(ctx, r.ID)
		if _, _, err := f.svc.Claim(ctx, f.applyJob("1", nil), ClaimInput{Target: "prod", PlanSHA256: cur.PlanSHA256}); err != nil {
			t.Fatal(err)
		}
		f.now = f.now.Add(time.Minute)
		if got := f.asked(1002); got != GateRejected {
			t.Fatalf("asked again: %q", got)
		}
		if no := f.gh.last(t); !strings.Contains(no.Comment, "earlier attempt") || !strings.Contains(no.Comment, "Run the workflow again") {
			t.Fatalf("the rejection: %q", no.Comment)
		}
		// The job of the later attempt could not take the request either.
		if _, _, err := f.svc.Claim(ctx, f.applyJob("2", nil), ClaimInput{Target: "prod", PlanSHA256: cur.PlanSHA256}); status(err) != 409 {
			t.Fatalf("a claim by a later attempt: %v", err)
		}
	})
	t.Run("after the job was let go and took nothing", func(t *testing.T) {
		f := newGateFixture(t)
		r, _ := f.ask("1")
		f.asked(1001)
		f.approve(r)
		f.now = f.now.Add(time.Minute)
		if got := f.asked(1002); got != GateRejected {
			t.Fatalf("asked again: %q", got)
		}
		if no := f.gh.last(t); !strings.Contains(no.Comment, "earlier attempt") {
			t.Fatalf("the rejection: %q", no.Comment)
		}
		cur, _ := f.svc.Get(ctx, r.ID)
		if _, _, err := f.svc.Claim(ctx, f.applyJob("2", nil), ClaimInput{Target: "prod", PlanSHA256: cur.PlanSHA256}); status(err) != 409 || !strings.Contains(err.Error(), "attempt 1") {
			t.Fatalf("a claim by a later attempt: %v", err)
		}
	})
	t.Run("the same question delivered again", func(t *testing.T) {
		f := newGateFixture(t)
		r, _ := f.ask("1")
		f.asked(1001)
		f.approve(r)
		f.now = f.now.Add(time.Minute)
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
// goes by the new one. A second request in the same attempt is refused.
func TestGateRunStartedAgain(t *testing.T) {
	ctx := context.Background()
	t.Run("the earlier request waited", func(t *testing.T) {
		f := newGateFixture(t)
		first, _ := f.ask("1")
		f.asked(1001)
		second, _ := f.ask("2")
		if cur, _ := f.svc.Get(ctx, first.ID); cur.Status != StatusSuperseded || !strings.Contains(history(cur), "the run was started again") {
			t.Fatalf("the earlier request: %s\n%s", cur.Status, history(cur))
		}
		f.now = f.now.Add(time.Minute)
		if got := f.asked(1002); got != GateWaiting {
			t.Fatalf("asked in the second attempt: %q", got)
		}
		f.approve(second)
		if g := f.gate(); g.Answer != GateApproved || g.Request != second.ID {
			t.Fatalf("the gate: %+v", g)
		}
		// The job of the second attempt takes the second request, and the first attempt's none.
		cur, _ := f.svc.Get(ctx, second.ID)
		in := ClaimInput{Target: "prod", PlanSHA256: cur.PlanSHA256}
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
		if cur, _ := f.svc.Get(ctx, first.ID); cur.Status != StatusRevoked || len(f.granter.revoked) != 1 {
			t.Fatalf("the earlier request: %s, %d revoked", cur.Status, len(f.granter.revoked))
		}
	})
	t.Run("a second request in the same attempt", func(t *testing.T) {
		f := newGateFixture(t)
		first, _ := f.ask("1")
		_, _, err := f.svc.Create(ctx, f.planJob("1", nil), planInput(t, "../../examples/gcp-app/plan-create.json"))
		if status(err) != 409 || !strings.Contains(err.Error(), "already has a request") {
			t.Fatalf("a second request of the attempt: %v", err)
		}
		if cur, _ := f.svc.Get(ctx, first.ID); cur.Status != StatusPending {
			t.Fatalf("the first request: %s", cur.Status)
		}
		// Once the first one has ended, the attempt may ask again.
		if _, err := f.svc.Decide(ctx, first.ID, Decision{Approver: "bob", Method: "passkey"}, false, first.Hash); err != nil {
			t.Fatal(err)
		}
		if _, _, err := f.svc.Create(ctx, f.planJob("1", nil), planInput(t, "../../examples/gcp-app/plan-create.json")); err != nil {
			t.Fatalf("a request after the first one ended: %v", err)
		}
	})
	t.Run("a token that names no run", func(t *testing.T) {
		f := newGateFixture(t)
		for _, claims := range []map[string]any{
			{"repository_id": "9"},                         // no attempt
			{"run_attempt": "1", "run_id": "seven"},        // a run that is no number
			{"run_attempt": "1", "run_id": "0777"},         // a number with a zero first
			{"run_attempt": "1", "run_id": "../../policy"}, // a run that is a path
		} {
			_, _, err := f.svc.Create(ctx, f.token(claims), planInput(t, "../../examples/gcp-app/plan-create.json"))
			if status(err) != 422 {
				t.Errorf("a request with the claims %v: %v", claims, err)
			}
		}
		// The reads of a plan are waited for by the job that asks, gate or no gate.
		if _, _, err := f.svc.Create(ctx, f.token(nil), CreateInput{Target: "prod", Phase: PhasePlan, Types: []string{"google_pubsub_topic"}}); err != nil {
			t.Fatalf("a plan-phase request of a target with a gate: %v", err)
		}
	})
}

// An answer GitHub does not take is tried again by the sweep. The decision itself stands.
func TestGateAnswerIsTriedAgain(t *testing.T) {
	ctx := context.Background()
	f := newGateFixture(t)
	r, _ := f.ask("1")
	f.asked(1001)
	f.gh.down = errors.New("github: 502")
	if out := f.approve(r); out.Status != StatusGranted {
		t.Fatalf("the approval while GitHub is away: %s", out.Status)
	}
	if g := f.gate(); g.Answer != "" || g.Tries != 1 || !strings.Contains(g.Error, "502") || !f.open() {
		t.Fatalf("the gate after a failed answer: %+v, open %v", g, f.open())
	}
	if err := f.svc.Sweep(ctx); err == nil || !strings.Contains(err.Error(), "502") {
		t.Fatalf("the sweep while GitHub is away: %v", err)
	}
	f.gh.down = nil
	if err := f.svc.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if g := f.gate(); g.Answer != GateApproved || g.Error != "" || f.open() || f.gh.answers() != "note approved" {
		t.Fatalf("the gate after GitHub came back: %+v, told %q", g, f.gh.answers())
	}

	// An approval is tried maxGateTries times, a rejection maxGateRejections times. Then the
	// gate is given up, and the sweep leaves it alone.
	for _, tc := range []struct {
		approve bool
		tries   int
	}{{true, maxGateTries}, {false, maxGateRejections}} {
		f := newGateFixture(t)
		r, _ := f.ask("1")
		f.asked(1001)
		f.gh.down = errors.New("github: 403 Resource not accessible by integration")
		if _, err := f.svc.Decide(ctx, r.ID, Decision{Approver: "bob", Method: "passkey"}, tc.approve, r.Hash); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < tc.tries+5; i++ {
			f.svc.Sweep(ctx)
		}
		g := f.gate()
		// One try is the status report that was posted before GitHub went away.
		if g.Answer != GateDropped || g.Tries != tc.tries || f.open() || f.gh.refused != tc.tries {
			t.Fatalf("approve %v: the gate after %d sweeps: %+v, open %v, GitHub refused %d", tc.approve, tc.tries+5, g, f.open(), f.gh.refused)
		}
	}

	// A status report GitHub does not take is tried a few times and costs nothing else.
	f = newGateFixture(t)
	r, _ = f.ask("1")
	f.gh.down = errors.New("github: 502")
	if got := f.asked(1001); got != GateWaiting {
		t.Fatalf("asked while GitHub takes no report: %q", got)
	}
	for i := 0; i < 10; i++ {
		if err := f.svc.Sweep(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if f.gh.refused != maxGateNotes {
		t.Fatalf("the status report was tried %d times", f.gh.refused)
	}
	f.gh.down = nil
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
	f.gh.during = func() {
		// The other instance writes its answer down while this one's is on its way.
		if _, err := update(ctx, f.svc.Store, gateKey("prod", 777), func(g *Gate) error {
			g.Answer, g.Request, g.Answered = GateApproved, r.ID, f.now
			return nil
		}); err != nil {
			t.Error(err)
		}
	}
	f.gh.down = errors.New("github: 422 there is no deployment to review")
	if out := f.approve(r); out.Status != StatusGranted {
		t.Fatalf("the approval: %s", out.Status)
	}
	if g := f.gate(); g.Answer != GateApproved || g.Tries != 0 || g.Error != "" {
		t.Fatalf("the gate after the second instance's answer was refused: %+v", g)
	}
	if err := f.svc.Sweep(ctx); err != nil {
		t.Fatalf("the sweep after it: %v", err)
	}
	if f.gh.refused != 1 {
		t.Fatalf("GitHub was asked %d times", f.gh.refused)
	}
}

// The policy may change while a job waits. A target that lost its gate, or got another one,
// rejects the job, and hands its request to no job of the new environment.
func TestGateOfATargetThatChanged(t *testing.T) {
	ctx := context.Background()
	for name, change := range map[string]func(t *Target){
		"the gate is taken away":       func(t *Target) { t.Gate = nil },
		"the gate is another one now":  func(t *Target) { t.Gate = &TargetGate{Environment: "staging"} },
		"the target is another repo's": func(t *Target) { t.Claims["repository"] = "acme/other" },
	} {
		f := newGateFixture(t)
		f.ask("1")
		f.asked(1001)
		change(f.svc.Config.Target("prod"))
		if err := f.svc.Sweep(ctx); err != nil {
			t.Fatal(err)
		}
		if no := f.gh.last(t); no.State != GateRejected || !strings.Contains(no.Comment, "gone from the approval service") {
			t.Errorf("%s: GitHub was told %+v", name, no)
		}
	}
	// A request that was granted under the old gate is not handed to a job of the new one.
	f := newGateFixture(t)
	r, _ := f.ask("1")
	f.approve(r)
	f.svc.Config.Target("prod").Gate = &TargetGate{Environment: "staging"}
	_, _, err := f.svc.Claim(ctx, f.applyJob("1", map[string]any{"environment": "staging"}), ClaimInput{Target: "prod", PlanSHA256: r.PlanSHA256})
	if status(err) != 409 || !strings.Contains(err.Error(), "gate of target prod changed") {
		t.Fatalf("a claim from the target's new environment: %v", err)
	}
}

// What the store holds is not taken on trust where a request is handed over or a job let go.
func TestGateReadsNothingOffAnotherRequest(t *testing.T) {
	ctx := context.Background()
	// The run's link names a request of another target, which is granted.
	f := newGateFixture(t)
	in := planInput(t, "../../examples/gcp-app/plan-create.json")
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
		t.Fatalf("a link to another target's request: %q, GitHub was told %q", got, f.gh.answers())
	}
	if _, _, err := f.svc.Claim(ctx, f.applyJob("1", nil), ClaimInput{Target: "prod", PlanSHA256: other.PlanSHA256}); status(err) != 404 {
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

	// A job took the request over before GitHub ever asked, where the environment had no rule
	// yet. When the rule is there and the job is run again alone, it is rejected.
	f = newGateFixture(t)
	r, _ = f.ask("1")
	f.approve(r)
	if _, _, err := f.svc.Claim(ctx, f.applyJob("1", nil), ClaimInput{Target: "prod", PlanSHA256: r.PlanSHA256}); err != nil {
		t.Fatal(err)
	}
	if got := f.asked(1001); got != GateRejected {
		t.Fatalf("asked about a run whose request a job took before: %q", got)
	}
	if no := f.gh.last(t); !strings.Contains(no.Comment, "taken by a job of an earlier attempt") {
		t.Fatalf("the rejection: %q", no.Comment)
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
	ev.Environment = "staging"
	if got, err := f.svc.GateAsked(ctx, ev); err != nil || got != GateRejected {
		t.Fatalf("an unknown environment: %q %v", got, err)
	}
	if no := f.gh.last(t); no.State != GateRejected || no.Env != "staging" || !strings.Contains(no.Comment, "no target") {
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
	cur, _ := f.svc.Get(ctx, r.ID)
	if !cur.Gate.Claimed.IsZero() || cur.PollHash != r.PollHash {
		t.Fatalf("a refused claim changed the request: %+v", cur.Gate)
	}
	if _, _, err := f.svc.Claim(ctx, f.applyJob("1", nil), in); err != nil {
		t.Fatalf("the claim of the right job: %v", err)
	}

	// An apply request always carries the digest of its plan, so there is always one to hold
	// the claiming job's plan against.
	f = newGateFixture(t)
	plan := planInput(t, "../../examples/gcp-app/plan-create.json")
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

// What a target with a gate has to look like.
func TestGateConfig(t *testing.T) {
	if _, err := ParseConfig([]byte(strings.ReplaceAll(gateConfig, "ISSUER", "https://issuer.example"))); err != nil {
		t.Fatalf("the configuration of these tests: %v", err)
	}
	for name, tc := range map[string]struct{ old, new, want string }{
		"no events from GitHub":       {"  webhook: true\n", "", "webhook: true"},
		"no GitHub App":               {"github:\n  app_id: \"12345\"\n  installation_id: 42\n  client_id: Iv1.client\n  webhook: true\n", "", "github app"},
		"no environment":              {"environment: production", "environment: \"\"", "environment"},
		"an environment with a break": {"environment: production", "environment: \"pro\\nduction\"", "environment"},
		"an environment with a space": {"environment: production", "environment: \" production\"", "environment"},
		"a repository pattern":        {"      repository: acme/infra\n      ref: refs/heads/*\n", "      repository: acme/*\n      ref: refs/heads/*\n", "one repository"},
		"no repository":               {"      repository: acme/infra\n      ref: refs/heads/*\n", "      repository_owner: acme\n", "one repository"},
		"the subject pinned":          {"      ref: refs/heads/*\n", "      sub: repo:acme/infra:ref:refs/heads/main\n", "cannot pin the claim sub"},
		"the environment pinned":      {"      ref: refs/heads/*\n", "      environment: production\n", "cannot pin the claim environment"},
		"with require_lock":           {"    approvals: 1\n    gate:", "    approvals: 1\n    require_lock: true\n    gate:", "require_lock"},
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
	prod.Gate.Environment = "staging"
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
	notes := policyNotes(&cfg.Policy, &next.Policy)
	found := false
	for _, n := range notes {
		if strings.Contains(n.Text, "gate the GitHub environment production → none") {
			found = !n.Weakens
		}
	}
	if !found {
		t.Errorf("the comparison of the two policies: %+v", notes)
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
	ask := func(f *gateFixture) (*Request, string) {
		t.Helper()
		in := planInput(t, "../../examples/gcp-app/plan-create.json")
		in.PlanSHA256 = hex.EncodeToString(sum[:])
		r, poll, err := f.svc.Create(ctx, f.planJob("1", nil), in)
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
	r, poll := ask(f)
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
	if cur, _ := f.svc.Get(ctx, r.ID); ApprovalHash(cur) != r.Hash {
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
	_, ver, _ := f.svc.Store.Get(ctx, gatePlanKey("prod", r.ID))
	swapped, _ := keys.SealBytes([]byte("another plan"), "gate-plan:"+r.ID)
	if _, err := f.svc.Store.Put(ctx, gatePlanKey("prod", r.ID), swapped, ver); err != nil {
		t.Fatal(err)
	}
	if got, _, err := f.svc.KeptPlan(ctx, keys, r.ID, mine); err == nil {
		t.Errorf("a plan with another digest was handed out: %q", got)
	}
	// One sealed for another request does not open here.
	elsewhere, _ := keys.SealBytes(plan, "gate-plan:another-request")
	_, ver, _ = f.svc.Store.Get(ctx, gatePlanKey("prod", r.ID))
	if _, err := f.svc.Store.Put(ctx, gatePlanKey("prod", r.ID), elsewhere, ver); err != nil {
		t.Fatal(err)
	}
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

	// However a request ends, its plan goes.
	for name, end := range map[string]func(f *gateFixture, r *Request, poll string){
		"denied": func(f *gateFixture, r *Request, _ string) {
			if _, err := f.svc.Decide(ctx, r.ID, Decision{Approver: "bob", Method: "passkey"}, false, r.Hash); err != nil {
				t.Fatal(err)
			}
		},
		"nobody decided": func(f *gateFixture, r *Request, _ string) {
			f.now = f.now.Add(31 * time.Minute)
			if err := f.svc.Sweep(ctx); err != nil {
				t.Fatal(err)
			}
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
			in := planInput(t, "../../examples/gcp-app/plan-create.json")
			if _, _, err := f.svc.Create(ctx, f.planJob("2", nil), in); err != nil {
				t.Fatal(err)
			}
			// The earlier request is ended on the way of the new one. Its plan goes at the
			// next sweep at the latest.
			if err := f.svc.Sweep(ctx); err != nil {
				t.Fatal(err)
			}
		},
	} {
		f := newGateFixture(t)
		r, poll := ask(f)
		if _, err := f.svc.KeepPlan(ctx, keys, r.ID, poll, plan); err != nil {
			t.Fatal(err)
		}
		end(f, r, poll)
		if cur, _ := f.svc.Get(ctx, r.ID); !Final(cur.Status) || kept(f, r) != nil {
			t.Errorf("%s: the request is %s and its plan is kept: %v", name, cur.Status, kept(f, r) != nil)
		}
	}

	// A request that does not go through a gate keeps no plan here.
	f = newGateFixture(t)
	in := planInput(t, "../../examples/gcp-app/plan-create.json")
	in.Target, in.PlanSHA256 = "plain", hex.EncodeToString(sum[:])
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
	r, poll = ask(f)
	if _, err := f.svc.Done(ctx, r.ID, poll); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.KeepPlan(ctx, keys, r.ID, poll, plan); status(err) != 409 || kept(f, r) != nil {
		t.Errorf("a plan for a request that has ended: %v, kept %v", err, kept(f, r) != nil)
	}
}

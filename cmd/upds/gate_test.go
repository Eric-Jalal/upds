package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Eric-Jalal/upds/internal/broker"
	"github.com/Eric-Jalal/upds/internal/github"
)

const gateLoopSettings = `github: {app_id: "1", installation_id: 42, client_id: Iv1.client, webhook: true}
`

const gateLoopTargets = `targets:
  - name: prod
    platform: gcp
    gcp: {project: my-project, member: "serviceAccount:apply@my-project.iam.gserviceaccount.com"}
    claims: {repository: acme/infra}
    gate: {environment: production}
  - name: plain
    platform: gcp
    gcp: {project: my-project, member: "serviceAccount:other@my-project.iam.gserviceaccount.com"}
    claims: {repository: acme/infra}
`

// heldJobs stands in for GitHub: it takes what the service tells it about the jobs it holds.
type heldJobs struct {
	mu   sync.Mutex
	told []string
}

func (h *heldJobs) CallbackRun(callback, repo string) (int64, error) {
	return (&github.App{API: "https://api.github.test"}).CallbackRun(callback, repo)
}

func (h *heldJobs) RunAttempt(context.Context, string, int64) (int, error) { return 1, nil }

func (h *heldJobs) ReviewDeployment(_ context.Context, _ string, _ int64, _, state, _ string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if state == "" {
		state = "note"
	}
	h.told = append(h.told, state)
	return nil
}

func (h *heldJobs) all() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return strings.Join(h.told, " ")
}

// The two jobs of a workflow with a gate, as GitHub's tokens tell them apart.
var (
	jobThatPlans   = map[string]any{"run_attempt": "1", "repository_id": "9"}
	jobThatApplies = map[string]any{"run_attempt": "1", "repository_id": "9", "environment": "production", "sub": "repo:acme/infra:environment:production"}
)

type gateLoop struct {
	*loop
	github   *heldJobs
	planFile string
	dir      string
}

func newGateLoop(t *testing.T) *gateLoop {
	t.Helper()
	l := newLoopWith(t, false, gateLoopTargets, gateLoopSettings)
	g := &gateLoop{loop: l, github: &heldJobs{}, dir: t.TempDir()}
	l.svc.Deployments = g.github
	g.planFile = filepath.Join(g.dir, "tf.plan")
	if err := os.WriteFile(g.planFile, []byte("a saved plan"), 0o600); err != nil {
		t.Fatal(err)
	}
	return g
}

// asks runs the step of the job that plans: upds request --gate.
func (g *gateLoop) asks(target string, more ...string) (string, error) {
	g.job.Store(&jobThatPlans)
	var out bytes.Buffer
	// The step does not wait. If it ever did, it would give up after five seconds here.
	args := append([]string{"../../examples/gcp-app/plan-create.json", "--plan-file", g.planFile, "--gate", "--wait", "5s", "--broker", g.ts.URL, "--target", target}, more...)
	err := cmdRequest(args, &out)
	return out.String(), err
}

// githubAsks is GitHub's question about the job it holds for run 99.
func (g *gateLoop) githubAsks() string {
	g.t.Helper()
	answer, err := g.svc.GateAsked(context.Background(), broker.GateEvent{Delivery: "d1", Installation: 42, Repository: "acme/infra", Environment: "production",
		Callback: "https://api.github.test/repos/acme/infra/actions/runs/99/deployment_protection_rule", Deployment: 1})
	if err != nil {
		g.t.Fatal(err)
	}
	return answer
}

// command prepares the command of the job that applies: this test binary, which leaves a mark
// when it ran. It is called by the test itself, before the job's step is started.
func (g *gateLoop) command() (marker string) {
	marker = filepath.Join(g.t.TempDir(), "ran")
	g.t.Setenv("UPDS_TEST_COMMAND_EXIT", "0")
	g.t.Setenv("UPDS_TEST_MARKER", marker)
	return marker
}

// claims runs the step of the job that applies: upds run --claim -- the command. It says
// whether the command ran.
func (g *gateLoop) claims(job map[string]any, marker, planFile string) (out string, ran bool, err error) {
	g.job.Store(&job)
	var buf bytes.Buffer
	args := []string{"--claim", "--plan-file", planFile, "--broker", g.ts.URL, "--target", "prod", "--wait-iam", "0", "--wait", "1m",
		"-o", filepath.Join(g.dir, "apply-job.json"), "--", os.Args[0]}
	err = cmdRun(args, &buf)
	_, serr := os.Stat(marker)
	return buf.String(), serr == nil, err
}

// applies is the job that applies on a runner that holds the plan file already.
func (g *gateLoop) applies(job map[string]any) (out string, ran bool, err error) {
	return g.claims(job, g.command(), g.planFile)
}

// appliesFresh is the job that applies on a fresh runner: it holds no plan, and names where the
// one the approval service keeps is to be put.
func (g *gateLoop) appliesFresh(job map[string]any) (out string, ran bool, planFile string, err error) {
	planFile = filepath.Join(g.t.TempDir(), "tf.plan")
	out, ran, err = g.claims(job, g.command(), planFile)
	return out, ran, planFile, err
}

func (g *gateLoop) theRequest() *broker.Request {
	g.t.Helper()
	keys, _ := g.svc.Store.List(context.Background(), "requests/")
	if len(keys) != 1 {
		g.t.Fatalf("%d requests at the service", len(keys))
	}
	r, err := g.svc.Get(context.Background(), strings.TrimSuffix(strings.TrimPrefix(keys[0], "requests/"), ".json"))
	if err != nil {
		g.t.Fatal(err)
	}
	return r
}

// The whole way through the tool: the job that plans asks and ends, GitHub holds the job that
// applies, a person approves, and the job that applies takes the request over, runs its command
// and ends the grant.
func TestGateTheJobThatAppliesTakesTheRequestOver(t *testing.T) {
	g := newGateLoop(t)
	// A record of the plan's reads, as upds request --phase plan leaves it in the job.
	planRecord := filepath.Join(g.dir, "plan-job.json")
	const before = `{"broker":"https://elsewhere.example","id":"reads","poll_token":"p"}` + "\n"
	if err := os.WriteFile(planRecord, []byte(before), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := g.asks("prod", "-o", planRecord)
	if err != nil {
		t.Fatalf("upds request --gate: %v\n%s", err, out)
	}
	// It came back with nobody deciding, said where to approve, and kept nothing of the request.
	// The saved plan went to the approval service.
	if !strings.Contains(out, "approve on your phone: "+g.ts.URL+"/r/") || !strings.Contains(out, "not waiting here") || !strings.Contains(out, "environment production") ||
		!strings.Contains(out, "keeps the plan") {
		t.Fatalf("output:\n%s", out)
	}
	if raw, _ := os.ReadFile(planRecord); string(raw) != before {
		t.Fatalf("the record of the job that plans was changed:\n%s", raw)
	}
	r := g.theRequest()
	if r.Status != broker.StatusPending || r.Gate == nil || r.PlanSHA256 == "" || r.Gate.PlanKept != int64(len("a saved plan")) {
		t.Fatalf("the request: %s %+v", r.Status, r.Gate)
	}
	if strings.Contains(out, r.PollHash) {
		t.Fatal("the output holds the request's poll digest")
	}

	if got := g.githubAsks(); got != broker.GateWaiting {
		t.Fatalf("GitHub asks while the request waits: %q", got)
	}
	g.decide("approve", make(chan error))
	if got := g.github.all(); got != "note approved" {
		t.Fatalf("GitHub was told %q", got)
	}

	// The job that applies runs on a fresh runner: no artifact carried the plan to it. It gets
	// the plan from the approval service, for itself alone.
	out, ran, fetched, err := g.appliesFresh(jobThatApplies)
	if err != nil || !ran {
		t.Fatalf("upds run --claim: %v, command ran: %v\n%s", err, ran, out)
	}
	for _, want := range []string{"took over request " + r.ID, "the approved plan " + r.PlanSHA256[:12] + " is in " + fetched, "granted", "request " + r.ID + " is revoked"} {
		if !strings.Contains(out, want) {
			t.Errorf("the output lacks %q:\n%s", want, out)
		}
	}
	if raw, err := os.ReadFile(fetched); err != nil || string(raw) != "a saved plan" {
		t.Fatalf("the plan the job got: %q %v", raw, err)
	}
	if info, err := os.Stat(fetched); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the plan the job got is readable by others: %v", info.Mode().Perm())
	}
	// The plan is gone from the service once the job is done.
	if keys, _ := g.svc.Store.List(context.Background(), "plans/"); len(keys) != 0 {
		t.Fatalf("plans still kept after the job was done: %v", keys)
	}
	if g.granter.granted != 1 || g.granter.revoked != 1 {
		t.Fatalf("granted %d, revoked %d", g.granter.granted, g.granter.revoked)
	}
	if _, err := os.Stat(filepath.Join(g.dir, "apply-job.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the record of the job that applies is still there after the grant was ended: %v", err)
	}
	if got := g.theRequest(); got.Status != broker.StatusRevoked || got.Gate.Claimed.IsZero() {
		t.Fatalf("the request in the end: %s %+v", got.Status, got.Gate)
	}
}

// What the job that applies is refused, and that its command then does not run.
func TestGateClaimThatIsRefusedRunsNothing(t *testing.T) {
	for name, tc := range map[string]struct {
		job      map[string]any
		tamper   bool
		want     string
		granted  bool
		approved bool
	}{
		"the plan file was changed":     {job: jobThatApplies, tamper: true, want: "not the plan", approved: true},
		"a job outside the environment": {job: jobThatPlans, want: "does not run in the GitHub environment production", approved: true},
		"a job of another run":          {job: map[string]any{"run_attempt": "1", "repository_id": "9", "environment": "production", "run_id": "100"}, want: "has made no request", approved: true},
		"a job in another environment":  {job: map[string]any{"run_attempt": "1", "repository_id": "9", "environment": "staging"}, want: "does not run in the GitHub environment production", approved: true},
		"a request that was denied":     {job: jobThatApplies, want: "is denied"},
	} {
		t.Run(name, func(t *testing.T) {
			g := newGateLoop(t)
			if out, err := g.asks("prod"); err != nil {
				t.Fatalf("upds request --gate: %v\n%s", err, out)
			}
			if tc.approved {
				g.decide("approve", make(chan error))
			} else {
				g.decide("deny", make(chan error))
			}
			if tc.tamper {
				if err := os.WriteFile(g.planFile, []byte("another plan"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			out, ran, err := g.applies(tc.job)
			if err == nil || ran || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("upds run --claim: %v, command ran: %v\n%s", err, ran, out)
			}
			if _, serr := os.Stat(filepath.Join(g.dir, "apply-job.json")); !errors.Is(serr, os.ErrNotExist) {
				t.Errorf("a refused claim left a record: %v", serr)
			}
			if got := g.theRequest(); !got.Gate.Claimed.IsZero() {
				t.Errorf("a refused claim took the request: %+v", got.Gate)
			}
		})
	}
}

// Where GitHub does not hold the job, because the environment has no rule of the approval
// service, the job that applies starts at once. It takes the request over all the same and
// waits itself: no grant is made before the approval either way.
func TestGateClaimBeforeTheApprovalWaits(t *testing.T) {
	g := newGateLoop(t)
	if out, err := g.asks("prod"); err != nil {
		t.Fatalf("upds request --gate: %v\n%s", err, out)
	}
	type result struct {
		out string
		ran bool
		err error
	}
	done := make(chan result, 1)
	ended := make(chan error, 1)
	marker := g.command()
	go func() {
		out, ran, err := g.claims(jobThatApplies, marker, g.planFile)
		done <- result{out, ran, err}
		ended <- err
	}()
	// The approver decides after the job took the request over, so that the job is seen to
	// wait for the decision.
	for i := 0; i < 600 && g.theRequest().Gate.Claimed.IsZero(); i++ {
		time.Sleep(50 * time.Millisecond)
	}
	if g.granter.granted != 0 {
		t.Fatal("a grant was made before the approval")
	}
	g.decide("approve", ended)
	res := <-done
	if res.err != nil || !res.ran || !strings.Contains(res.out, "the request is not decided yet, so this job waits here") || !strings.Contains(res.out, "approved by bob") {
		t.Fatalf("upds run --claim before the approval: %v, command ran: %v\n%s", res.err, res.ran, res.out)
	}
	if g.granter.granted != 1 || g.granter.revoked != 1 {
		t.Fatalf("granted %d, revoked %d", g.granter.granted, g.granter.revoked)
	}
}

// What the two flags are not for.
func TestGateFlags(t *testing.T) {
	g := newGateLoop(t)
	// A target with no gate: nothing would start the job that applies. The service says so and
	// makes no request.
	out, err := g.asks("plain")
	if err == nil || !strings.Contains(err.Error(), "has no gate") {
		t.Fatalf("upds request --gate for a target with no gate: %v\n%s", err, out)
	}
	if keys, _ := g.svc.Store.List(context.Background(), "requests/"); len(keys) != 0 {
		t.Fatalf("a request was made for a target with no gate: %v", keys)
	}

	base := []string{"--broker", g.ts.URL, "--target", "prod", "--plan-file", g.planFile}
	plan := "../../examples/gcp-app/plan-create.json"
	for name, tc := range map[string]struct {
		run  bool
		args []string
		want string
	}{
		"both flags":                  {false, append([]string{plan, "--gate", "--claim"}, base...), "One job does one of the two"},
		"a gate for the plan's reads": {false, append([]string{"--phase", "plan", "--gate"}, base...), "are for the apply"},
		"a claim with a plan":         {false, append([]string{plan, "--claim"}, base...), "Give no plan JSON"},
		"a claim with no plan file":   {false, []string{"--claim", "--broker", g.ts.URL, "--target", "prod"}, "needs --plan-file"},
		"a gate with no plan file":    {false, []string{plan, "--gate", "--broker", g.ts.URL, "--target", "prod"}, "--gate needs --plan-file"},
		"a run that only asks":        {true, append(append([]string{plan, "--gate"}, base...), "--", os.Args[0]), "nothing to run"},
	} {
		var buf bytes.Buffer
		var err error
		if tc.run {
			err = cmdRun(tc.args, &buf)
		} else {
			err = cmdRequest(tc.args, &buf)
		}
		var ec exitCode
		if !errors.As(err, &ec) || ec.code != exitUsage || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v\n%s", name, err, buf.String())
		}
	}
	// None of these reached the service.
	if keys, _ := g.svc.Store.List(context.Background(), "requests/"); len(keys) != 0 {
		t.Fatalf("%d requests at the service", len(keys))
	}

	// Without --gate, a request for a target with a gate is the job's own and waits as ever.
	g = newGateLoop(t)
	g.job.Store(&jobThatPlans)
	var buf bytes.Buffer
	done := make(chan error, 1)
	rec := filepath.Join(g.dir, "request.json")
	go func() {
		done <- cmdRequest([]string{plan, "--plan-file", g.planFile, "--broker", g.ts.URL, "--target", "prod", "--wait", "1m", "--wait-iam", "0", "-o", rec}, &buf)
	}()
	g.decide("approve", done)
	if err := <-done; err != nil || !strings.Contains(buf.String(), "granted") || strings.Contains(buf.String(), "not waiting here") {
		t.Fatalf("upds request without --gate: %v\n%s", err, buf.String())
	}
	if _, err := os.Stat(rec); err != nil {
		t.Fatalf("the record of a request that waits here: %v", err)
	}
	if r := g.theRequest(); r.Gate != nil {
		t.Fatalf("a request that did not ask for the gate goes through it: %+v", r.Gate)
	}
}

// An approval service from before gates makes a request that waits for its own job. With --gate
// that would be a request nobody waits for: it is taken back, and the step fails.
func TestGateWithAServiceThatKnowsNoGates(t *testing.T) {
	// Not as a job of GitHub Actions, where the tool also prints a line that hides its token
	// in the log: the test is run by one.
	t.Setenv("GITHUB_ACTIONS", "")
	b := newTestBroker(t, "pending")
	dir := t.TempDir()
	token, planFile := filepath.Join(dir, "token"), filepath.Join(dir, "tf.plan")
	for file, text := range map[string]string{token: "the-runner-token\n", planFile: "a saved plan"} {
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	err := cmdRequest([]string{"../../internal/derive/testdata/kubernetes-plan.json", "--plan-file", planFile, "--gate", "--broker", b.srv.URL, "--target", "prod",
		"--token-file", token, "-o", filepath.Join(dir, "request.json")}, &out)
	if err == nil || !strings.Contains(err.Error(), "made no request for the gate") || !strings.Contains(err.Error(), "The request was withdrawn. ") {
		t.Fatalf("upds request --gate with a service that knows no gates: %v\n%s", err, out.String())
	}
	if b.done != 1 {
		t.Fatalf("the request was taken back %d times", b.done)
	}
	// The service was told that the request is for the gate.
	if b.created["gate"] != true {
		t.Fatalf("the request did not say that it is for the gate: %v", b.created)
	}
	if _, serr := os.Stat(filepath.Join(dir, "request.json")); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("a record was left: %v", serr)
	}
}

// What can go wrong with the plan on its way through the approval service.
func TestGateThePlanOnItsWay(t *testing.T) {
	// The service does not take the plan: the request is taken back, and the step fails.
	g := newGateLoop(t)
	g.svc.Store = &refusingPlans{Store: g.svc.Store}
	out, err := g.asks("prod")
	if err == nil || !strings.Contains(err.Error(), "did not take the saved plan, and the request was withdrawn") {
		t.Fatalf("upds request --gate when the plan cannot be kept: %v\n%s", err, out)
	}
	if r := g.theRequest(); r.Status != broker.StatusWithdrawn {
		t.Fatalf("the request whose plan could not be kept is %s", r.Status)
	}

	// The request cannot be taken back either. The step says so: the request still stands,
	// and somebody could still approve it.
	g = newGateLoop(t)
	g.svc.Store = &refusingPlans{Store: g.svc.Store, thenRequests: true}
	out, err = g.asks("prod")
	if err == nil || !strings.Contains(err.Error(), "did not take the saved plan, and the request could not be withdrawn (") || strings.Contains(err.Error(), "was withdrawn") {
		t.Fatalf("upds request --gate when the plan cannot be kept and the request not withdrawn: %v\n%s", err, out)
	}
	if r := g.theRequest(); r.Status != broker.StatusPending {
		t.Fatalf("the request that could not be withdrawn is %s", r.Status)
	}

	// The job that applies holds no plan and the service keeps none: nothing is handed over.
	g = newGateLoop(t)
	if out, err := g.asks("prod"); err != nil {
		t.Fatalf("upds request --gate: %v\n%s", err, out)
	}
	g.decide("approve", make(chan error))
	r := g.theRequest()
	if err := g.svc.Store.Delete(context.Background(), "plans/prod/gate-"+r.ID+".bin"); err != nil {
		t.Fatal(err)
	}
	out, ran, fetched, err := g.appliesFresh(jobThatApplies)
	if err == nil || ran || !strings.Contains(err.Error(), "could not be fetched") {
		t.Fatalf("upds run --claim when the plan is gone: %v, command ran: %v\n%s", err, ran, out)
	}
	if _, serr := os.Stat(fetched); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("a plan file was written: %v", serr)
	}
	// The request was taken over, so it is ended: no grant is left behind.
	if got := g.theRequest(); got.Status != broker.StatusRevoked || g.granter.revoked != 1 {
		t.Fatalf("the request after a claim whose plan was gone: %s, %d revoked", got.Status, g.granter.revoked)
	}
}

// refusingPlans is a store that keeps no plan. With thenRequests it writes no request either,
// once it has refused a plan.
type refusingPlans struct {
	broker.Store
	thenRequests bool
	refused      atomic.Bool
}

func (s *refusingPlans) Put(ctx context.Context, key string, value []byte, ifVersion string) (string, error) {
	if strings.HasPrefix(key, "plans/") {
		s.refused.Store(true)
		return "", errors.New("the store is full")
	}
	if s.thenRequests && s.refused.Load() && strings.HasPrefix(key, "requests/") {
		return "", errors.New("the store is full")
	}
	return s.Store.Put(ctx, key, value, ifVersion)
}

// The job that applies in three steps, as a workflow writes it: take the request over, run the
// command, and end the grant in a step that always runs.
func TestGateClaimThenDone(t *testing.T) {
	g := newGateLoop(t)
	if out, err := g.asks("prod"); err != nil {
		t.Fatalf("upds request --gate: %v\n%s", err, out)
	}
	g.decide("approve", make(chan error))
	g.job.Store(&jobThatApplies)
	work := t.TempDir()
	planFile, record := filepath.Join(work, "tf.plan"), filepath.Join(work, "request.json")
	var out bytes.Buffer
	err := cmdRequest([]string{"--claim", "--plan-file", planFile, "--broker", g.ts.URL, "--target", "prod", "--wait-iam", "0", "--wait", "1m", "-o", record}, &out)
	if err != nil || !strings.Contains(out.String(), "took over request") || !strings.Contains(out.String(), "granted") {
		t.Fatalf("upds request --claim: %v\n%s", err, out.String())
	}
	if raw, err := os.ReadFile(planFile); err != nil || string(raw) != "a saved plan" {
		t.Fatalf("the plan the job got: %q %v", raw, err)
	}
	r := g.theRequest()
	if r.Status != broker.StatusGranted || r.Gate.Claimed.IsZero() {
		t.Fatalf("the request after the claim: %s %+v", r.Status, r.Gate)
	}
	// The record the claim left is the job's own: upds done ends the grant with it.
	out.Reset()
	if err := cmdDone([]string{"--record", record}, &out); err != nil || !strings.Contains(out.String(), "is revoked") {
		t.Fatalf("upds done: %v\n%s", err, out.String())
	}
	if g.granter.granted != 1 || g.granter.revoked != 1 {
		t.Fatalf("granted %d, revoked %d", g.granter.granted, g.granter.revoked)
	}
	// A plan file that is there is never written over: the job names it, and it is held
	// against the approved one.
	g = newGateLoop(t)
	if out, err := g.asks("prod"); err != nil {
		t.Fatalf("upds request --gate: %v\n%s", err, out)
	}
	g.decide("approve", make(chan error))
	g.job.Store(&jobThatApplies)
	stale := filepath.Join(t.TempDir(), "tf.plan")
	if err := os.WriteFile(stale, []byte("a plan left on the runner"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	err = cmdRequest([]string{"--claim", "--plan-file", stale, "--broker", g.ts.URL, "--target", "prod", "--wait-iam", "0", "-o", filepath.Join(work, "second.json")}, &out)
	if err == nil || !strings.Contains(err.Error(), "not the plan") {
		t.Fatalf("upds request --claim with a plan left on the runner: %v\n%s", err, out.String())
	}
	if raw, _ := os.ReadFile(stale); string(raw) != "a plan left on the runner" {
		t.Fatalf("the plan file on the runner was written over: %q", raw)
	}
}

// The job that applies holds the plan it gets against the digest that was approved, whatever
// the service sends: a plan with another digest is not written and nothing runs.
func TestGateFetchedPlanIsHeldAgainstTheApprovedOne(t *testing.T) {
	// Not as a job of GitHub Actions, where the tool also prints a line that hides its token
	// in the log: the test is run by one.
	t.Setenv("GITHUB_ACTIONS", "")
	approved := sha256.Sum256([]byte("the approved plan"))
	ended := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/gate/claim":
			json.NewEncoder(w).Encode(map[string]any{"id": "req1", "poll_token": "poll1", "status": "granted", "platform": "gcp",
				"permissions": []string{"pubsub.topics.create"}, "grantee": "serviceAccount:apply@p.iam.gserviceaccount.com",
				"plan_sha256": hex.EncodeToString(approved[:])})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/requests/req1/plan":
			w.Header().Set("X-Plan-SHA256", hex.EncodeToString(approved[:])) // what the service says
			w.Write([]byte("another plan"))                                  // what it sends
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/requests/req1":
			// A tool that went on would find its grant made, and run the command.
			json.NewEncoder(w).Encode(map[string]any{"status": "granted", "platform": "kubernetes", "granted": []string{"x"}, "expires": "2027-01-12T10:35:00Z"})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/requests/req1/done":
			ended++
			json.NewEncoder(w).Encode(map[string]any{"status": "revoked"})
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	token := filepath.Join(dir, "token")
	if err := os.WriteFile(token, []byte("the-runner-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	marker, planFile := filepath.Join(dir, "ran"), filepath.Join(dir, "tf.plan")
	t.Setenv("UPDS_TEST_COMMAND_EXIT", "0")
	t.Setenv("UPDS_TEST_MARKER", marker)
	var out bytes.Buffer
	err := cmdRun([]string{"--claim", "--plan-file", planFile, "--broker", srv.URL, "--target", "prod", "--token-file", token, "--wait-iam", "0",
		"-o", filepath.Join(dir, "request.json"), "--", os.Args[0]}, &out)
	if err == nil || !strings.Contains(err.Error(), "Nothing is run") {
		t.Fatalf("a plan with another digest than the approved one: %v\n%s", err, out.String())
	}
	if _, serr := os.Stat(marker); !errors.Is(serr, os.ErrNotExist) {
		t.Fatal("the command ran")
	}
	if _, serr := os.Stat(planFile); !errors.Is(serr, os.ErrNotExist) {
		t.Fatal("the plan with another digest was written")
	}
	if ended != 1 {
		t.Fatalf("the request that was taken over was ended %d times", ended)
	}
}

// A plan the job got from the service is held to the approved digest again right before the
// command starts, as a plan the job brought is: the approval may have taken long, and the file
// lay on the runner all that time.
func TestGateFetchedPlanIsCheckedAgainBeforeTheCommand(t *testing.T) {
	g := newGateLoop(t)
	if out, err := g.asks("prod"); err != nil {
		t.Fatalf("upds request --gate: %v\n%s", err, out)
	}
	// The job that applies was not held. It takes the request over, gets the plan, and waits.
	planFile := filepath.Join(t.TempDir(), "tf.plan")
	marker := g.command()
	type result struct {
		out string
		ran bool
		err error
	}
	done, ended := make(chan result, 1), make(chan error, 1)
	go func() {
		out, ran, err := g.claims(jobThatApplies, marker, planFile)
		done <- result{out, ran, err}
		ended <- err
	}()
	fetched := false
	for i := 0; i < 600 && !fetched; i++ {
		_, err := os.Stat(planFile)
		fetched = err == nil
		time.Sleep(50 * time.Millisecond)
	}
	if !fetched {
		t.Fatal("the job got no plan")
	}
	// Something on the runner changes the plan while the job waits for the approval.
	if err := os.WriteFile(planFile, []byte("a plan that was changed on the runner"), 0o600); err != nil {
		t.Fatal(err)
	}
	g.decide("approve", ended)
	res := <-done
	if res.err == nil || res.ran || !strings.Contains(res.err.Error(), "changed while the request waited") {
		t.Fatalf("a plan that changed after the job got it: %v, command ran: %v\n%s", res.err, res.ran, res.out)
	}
	// The grant that was made for the job is ended.
	if g.granter.granted != 1 || g.granter.revoked != 1 {
		t.Fatalf("granted %d, revoked %d", g.granter.granted, g.granter.revoked)
	}
}

// The answer to a claim may be lost on its way: the service took the claim, and the job never
// heard. The tool asks again with the digest of the same token, which it made up itself, so the
// request is its own either way. What the service refuses is its answer, and is not asked again.
func TestGateClaimIsAskedAgainWhenNoAnswerComes(t *testing.T) {
	// Not as a job of GitHub Actions, where the tool also prints a line that hides its token
	// in the log: the test is run by one.
	t.Setenv("GITHUB_ACTIONS", "")
	old := claimPause
	claimPause = 10 * time.Millisecond
	defer func() { claimPause = old }()

	var mu sync.Mutex
	var hashes []string
	lose, refuse := 1, false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/gate/claim":
			var body map[string]string
			json.NewDecoder(r.Body).Decode(&body)
			hashes = append(hashes, body["poll_hash"])
			if refuse {
				w.WriteHeader(409)
				json.NewEncoder(w).Encode(map[string]string{"error": "the request of this run was taken by a job already"})
				return
			}
			if lose > 0 {
				// The claim is taken, and the answer never reaches the job.
				lose--
				conn, _, err := w.(http.Hijacker).Hijack()
				if err == nil {
					conn.Close()
				}
				return
			}
			// As the service does: the answer names the plan that was approved, which here is
			// the plan the job said it holds.
			json.NewEncoder(w).Encode(map[string]any{"id": "req1", "status": "granted", "platform": "kubernetes",
				"permissions": []string{"apps/deployments:patch@shop#web"}, "grantee": "User:ci", "plan_sha256": body["plan_sha256"]})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/requests/req1":
			// The request answers to the token whose digest the claim carried.
			sum := sha256.Sum256([]byte(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")))
			if len(hashes) == 0 || hex.EncodeToString(sum[:]) != hashes[0] {
				w.WriteHeader(404)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"status": "granted", "platform": "kubernetes", "granted": []string{"x"}, "expires": "2027-01-12T10:35:00Z"})
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	token, planFile := filepath.Join(dir, "token"), filepath.Join(dir, "tf.plan")
	for file, text := range map[string]string{token: "the-runner-token\n", planFile: "a saved plan"} {
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"--claim", "--plan-file", planFile, "--broker", srv.URL, "--target", "prod", "--token-file", token, "--wait-iam", "0", "--wait", "20s",
		"-o", filepath.Join(dir, "request.json")}
	var out bytes.Buffer
	if err := cmdRequest(args, &out); err != nil || !strings.Contains(out.String(), "took over request req1") || !strings.Contains(out.String(), "granted") {
		t.Fatalf("a claim whose first answer was lost: %v\n%s", err, out.String())
	}
	mu.Lock()
	sent := append([]string(nil), hashes...)
	mu.Unlock()
	if len(sent) != 2 || len(sent[0]) != 64 || sent[0] != sent[1] {
		t.Fatalf("the claims that were sent carry the digests %v", sent)
	}
	// The token the tool kept is the one whose digest it sent, and nothing else was kept.
	var rec requestRecord
	raw, _ := os.ReadFile(filepath.Join(dir, "request.json"))
	json.Unmarshal(raw, &rec)
	sum := sha256.Sum256([]byte(rec.PollToken))
	if rec.ID != "req1" || hex.EncodeToString(sum[:]) != sent[0] || strings.Contains(out.String(), rec.PollToken) {
		t.Fatalf("the record the claim left: id %q, and its token's digest is not the one that was sent, or the token is in the output", rec.ID)
	}
	// Another claim, of another job with a record of its own, makes another token up.
	mu.Lock()
	hashes, refuse = nil, true
	mu.Unlock()
	out.Reset()
	args[len(args)-1] = filepath.Join(dir, "another-job.json")
	err := cmdRequest(args, &out)
	mu.Lock()
	defer mu.Unlock()
	if err == nil || !strings.Contains(err.Error(), "taken by a job already") || len(hashes) != 1 || hashes[0] == sent[0] {
		t.Fatalf("a claim the service refuses: %v, sent %d times", err, len(hashes))
	}
}

// A service that fails each time is asked three times, and then the step fails. Whether it took
// the claim is not known, so the record keeps the token the claim was made with.
func TestGateClaimGivesUp(t *testing.T) {
	// Not as a job of GitHub Actions, where the tool also prints a line that hides its token
	// in the log: the test is run by one.
	t.Setenv("GITHUB_ACTIONS", "")
	old := claimPause
	claimPause = 10 * time.Millisecond
	defer func() { claimPause = old }()
	asked := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		w.WriteHeader(503)
	}))
	defer srv.Close()
	dir := t.TempDir()
	token, planFile := filepath.Join(dir, "token"), filepath.Join(dir, "tf.plan")
	for file, text := range map[string]string{token: "the-runner-token\n", planFile: "a saved plan"} {
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	err := cmdRequest([]string{"--claim", "--plan-file", planFile, "--broker", srv.URL, "--target", "prod", "--token-file", token, "-o", filepath.Join(dir, "request.json")}, &out)
	if err == nil || asked != claimTries {
		t.Fatalf("a claim to a service that fails: %v, asked %d times", err, asked)
	}
	if !strings.Contains(err.Error(), "may have been taken") || !strings.Contains(err.Error(), "upds done") {
		t.Fatalf("what the step says: %v", err)
	}
	rec, rerr := readRecord(filepath.Join(dir, "request.json"))
	if rerr != nil || rec.ID != "" || rec.PollToken != "" || len(rec.Trying) != 1 || rec.Claimed != "prod" || rec.Broker != srv.URL {
		t.Fatalf("the record of a claim that got no answer: %+v %v", rec, rerr)
	}
}

// Only the jobs that failed are run again: the job that plans keeps what it did, and the job
// that applies runs in a later attempt. It takes the request the earlier attempt made.
func TestGateJobOfALaterAttemptTakesTheRequest(t *testing.T) {
	g := newGateLoop(t)
	if out, err := g.asks("prod"); err != nil {
		t.Fatalf("upds request --gate: %v\n%s", err, out)
	}
	g.decide("approve", make(chan error))
	later := map[string]any{"run_attempt": "2", "repository_id": "9", "environment": "production", "sub": "repo:acme/infra:environment:production"}
	out, ran, _, err := g.appliesFresh(later)
	if err != nil || !ran || !strings.Contains(out, "took over request") {
		t.Fatalf("upds run --claim by a job of a later attempt: %v, command ran: %v\n%s", err, ran, out)
	}
	if r := g.theRequest(); r.Status != broker.StatusRevoked || r.Gate.ClaimedBy["run_attempt"] != "2" {
		t.Fatalf("the request in the end: %s %+v", r.Status, r.Gate)
	}
}

// What a claim does with the record the job already has.
//
// A request the job made itself, such as for the reads of a plan, is not written over: its grant
// would stay with nobody left to end it. And it is not ended by the claim: a claim that is
// refused has changed nothing. The job ends it with upds done.
//
// A request the job took over before is taken again, not ended: a step that is run again, or
// upds run after upds request, holds the same request with the same poll token.
func TestGateClaimAndTheRecordTheJobHolds(t *testing.T) {
	g := newGateLoop(t)
	if out, err := g.asks("prod"); err != nil {
		t.Fatalf("upds request --gate: %v\n%s", err, out)
	}
	g.decide("approve", make(chan error))
	gated := g.theGatedRequest()

	// The job that applies asks for the reads of a plan, and is granted them.
	g.job.Store(&jobThatApplies)
	work := t.TempDir()
	record, planFile := filepath.Join(work, "request.json"), filepath.Join(work, "tf.plan")
	var out bytes.Buffer
	done := make(chan error, 1)
	go func() {
		done <- cmdRequest([]string{"--phase", "plan", "--types-from", "../../examples/gcp-app", "--broker", g.ts.URL, "--target", "prod",
			"--wait", "1m", "--wait-iam", "0", "-o", record}, &out)
	}()
	g.decide("approve", done)
	if err := <-done; err != nil {
		t.Fatalf("the reads of a plan: %v\n%s", err, out.String())
	}
	read := func() (rec requestRecord, raw []byte) {
		t.Helper()
		raw, err := os.ReadFile(record)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &rec); err != nil {
			t.Fatal(err)
		}
		return rec, raw
	}
	reads, readsRaw := read()
	if reads.ID == "" || reads.ID == gated.ID || reads.Claimed != "" || g.granter.granted != 2 {
		t.Fatalf("the record of the reads: %+v, %d grants", reads, g.granter.granted)
	}
	claim := func() error {
		out.Reset()
		return cmdRequest([]string{"--claim", "--plan-file", planFile, "--broker", g.ts.URL, "--target", "prod", "--wait", "1m", "--wait-iam", "0", "-o", record}, &out)
	}

	// A claim does not write over the record of the reads, and ends nothing.
	err := claim()
	var ec exitCode
	if !errors.As(err, &ec) || ec.code != exitUsage || !strings.Contains(err.Error(), "holds request "+reads.ID) || !strings.Contains(err.Error(), "upds done") {
		t.Fatalf("a claim over the record of the job's own request: %v", err)
	}
	if _, raw := read(); !bytes.Equal(raw, readsRaw) || g.granter.revoked != 0 {
		t.Fatalf("the refused claim changed something: %d grants taken away, record\n%s", g.granter.revoked, raw)
	}
	if cur, _ := g.svc.Get(context.Background(), gated.ID); !cur.Gate.Claimed.IsZero() {
		t.Fatal("the refused claim took the request of the run")
	}
	// The job ends its reads, and then takes the request of the run over.
	out.Reset()
	if err := cmdDone([]string{"--record", record}, &out); err != nil || g.granter.revoked != 1 {
		t.Fatalf("upds done for the reads: %v, %d revoked\n%s", err, g.granter.revoked, out.String())
	}
	if err := claim(); err != nil {
		t.Fatalf("upds request --claim: %v\n%s", err, out.String())
	}
	taken, _ := read()
	if taken.ID != gated.ID || taken.Claimed != "prod" || taken.PollToken == "" {
		t.Fatalf("the record after the claim: %+v", taken)
	}

	// The step is run again: the same request, the same token, and nothing was ended.
	if err := claim(); err != nil {
		t.Fatalf("the claim a second time: %v\n%s", err, out.String())
	}
	again, _ := read()
	if !reflect.DeepEqual(again, taken) || g.granter.revoked != 1 {
		t.Fatalf("the claim a second time: record %+v, was %+v, %d grants taken away", again, taken, g.granter.revoked)
	}
	if cur, _ := g.svc.Get(context.Background(), gated.ID); cur.Status != broker.StatusGranted {
		t.Fatalf("after the claim a second time the request is %s", cur.Status)
	}
	// The claim again is for the approved plan only. A step wrote another file over the plan:
	// the service refuses, nothing is ended, and with the plan back the job goes on.
	approvedPlan, err := os.ReadFile(planFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(planFile, []byte("another plan, which nobody approved"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := claim(); err == nil || !strings.Contains(err.Error(), "is not the plan the request was made for") {
		t.Fatalf("the claim again with another plan in hand: %v\n%s", err, out.String())
	}
	if cur, _ := g.svc.Get(context.Background(), gated.ID); cur.Status != broker.StatusGranted || g.granter.revoked != 1 {
		t.Fatalf("after the refused claim the request is %s, %d grants taken away", cur.Status, g.granter.revoked)
	}
	if kept, _ := read(); !reflect.DeepEqual(kept, taken) {
		t.Fatalf("the refused claim changed the record: %+v", kept)
	}
	if err := os.WriteFile(planFile, approvedPlan, 0o600); err != nil {
		t.Fatal(err)
	}

	// A request the job makes for another target does not write over the one it took over: the
	// approval service does not chain the two, and the grant of the first would stay behind.
	out.Reset()
	err = cmdRequest([]string{"../../examples/gcp-app/plan-create.json", "--plan-file", planFile, "--broker", g.ts.URL, "--target", "plain", "--wait", "5s", "-o", record}, &out)
	if !errors.As(err, &ec) || ec.code != exitUsage || !strings.Contains(err.Error(), "which was taken over for target prod") {
		t.Fatalf("a request for another target over the record of the one the job took over: %v\n%s", err, out.String())
	}
	if kept, _ := read(); !reflect.DeepEqual(kept, taken) {
		t.Fatalf("the refused request changed the record: %+v", kept)
	}
	if keys, _ := g.svc.Store.List(context.Background(), "requests/"); len(keys) != 2 {
		t.Fatalf("the refused request reached the service: %d requests there", len(keys))
	}

	// And upds run after upds request runs its command under that same request, and ends it.
	marker := g.command()
	out.Reset()
	if err := cmdRun([]string{"--claim", "--plan-file", planFile, "--broker", g.ts.URL, "--target", "prod", "--wait", "1m", "--wait-iam", "0", "-o", record, "--", os.Args[0]}, &out); err != nil {
		t.Fatalf("upds run --claim after upds request --claim: %v\n%s", err, out.String())
	}
	if _, err := os.Stat(marker); err != nil || g.granter.revoked != 2 {
		t.Fatalf("the command ran: %v, %d grants taken away\n%s", err == nil, g.granter.revoked, out.String())
	}
	if cur, _ := g.svc.Get(context.Background(), gated.ID); cur.Status != broker.StatusRevoked {
		t.Fatalf("after upds run the request is %s", cur.Status)
	}

	// A request the job took over for another target is not this target's: the claim is
	// refused before anything is sent, and the record stays.
	elsewhere := fmt.Sprintf(`{"broker":%q,"id":"taken-for-stage","poll_token":"p","claimed":"stage"}`+"\n", g.ts.URL)
	if err := os.WriteFile(record, []byte(elsewhere), 0o600); err != nil {
		t.Fatal(err)
	}
	before, _ := g.svc.Store.List(context.Background(), "requests/")
	err = claim()
	if !errors.As(err, &ec) || ec.code != exitUsage || !strings.Contains(err.Error(), "took over for target stage") || !strings.Contains(err.Error(), "upds done") {
		t.Fatalf("a claim over the record of a request taken over for another target: %v", err)
	}
	if raw, _ := os.ReadFile(record); string(raw) != elsewhere {
		t.Fatalf("the record of the other target's request was changed:\n%s", raw)
	}
	if after, _ := g.svc.Store.List(context.Background(), "requests/"); len(after) != len(before) {
		t.Fatalf("the refused claim reached the service")
	}

	// A record of another approval service is not written over, and not ended from here.
	const other = `{"broker":"https://elsewhere.example","id":"theirs","poll_token":"p"}` + "\n"
	if err := os.WriteFile(record, []byte(other), 0o600); err != nil {
		t.Fatal(err)
	}
	err = claim()
	if !errors.As(err, &ec) || ec.code != exitUsage || !strings.Contains(err.Error(), "another approval service") {
		t.Fatalf("a claim over the record of another approval service: %v", err)
	}
	if raw, _ := os.ReadFile(record); string(raw) != other {
		t.Fatalf("the record of another approval service was changed:\n%s", raw)
	}
}

// A record of a request that an earlier run took over may lie where this job keeps its own: a
// machine that runs jobs one after another, and a job that never ended its request. The claim
// takes this run's request, and ends the one that was left: its token is here and its job gone.
func TestGateClaimEndsWhatAnEarlierRunLeft(t *testing.T) {
	g := newGateLoop(t)
	if out, err := g.asks("prod"); err != nil {
		t.Fatalf("upds request --gate: %v\n%s", err, out)
	}
	g.decide("approve", make(chan error))
	gated := g.theGatedRequest()
	g.job.Store(&jobThatApplies)
	work := t.TempDir()
	record, planFile := filepath.Join(work, "request.json"), filepath.Join(work, "tf.plan")
	var out bytes.Buffer
	// What was left: a granted request of this approval service, marked as taken over for
	// the target. A request for a plan's reads stands in for it here.
	done := make(chan error, 1)
	go func() {
		done <- cmdRequest([]string{"--phase", "plan", "--types-from", "../../examples/gcp-app", "--broker", g.ts.URL, "--target", "prod",
			"--wait", "1m", "--wait-iam", "0", "-o", record}, &out)
	}()
	g.decide("approve", done)
	if err := <-done; err != nil {
		t.Fatalf("the request that stands in for the one left: %v\n%s", err, out.String())
	}
	var left requestRecord
	raw, _ := os.ReadFile(record)
	json.Unmarshal(raw, &left)
	left.Claimed = "prod"
	if err := writeRequestRecord(record, left); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := cmdRequest([]string{"--claim", "--plan-file", planFile, "--broker", g.ts.URL, "--target", "prod", "--wait", "1m", "--wait-iam", "0", "-o", record}, &out); err != nil {
		t.Fatalf("upds request --claim: %v\n%s", err, out.String())
	}
	var taken requestRecord
	raw, _ = os.ReadFile(record)
	json.Unmarshal(raw, &taken)
	if taken.ID != gated.ID || taken.Claimed != "prod" {
		t.Fatalf("the record after the claim: %+v", taken)
	}
	if !strings.Contains(out.String(), "request "+left.ID+", which an earlier run left") || g.granter.revoked != 1 {
		t.Fatalf("the request that was left was not ended (%d grants taken away):\n%s", g.granter.revoked, out.String())
	}
	if cur, _ := g.svc.Get(context.Background(), left.ID); cur.Status != broker.StatusRevoked {
		t.Fatalf("the request that was left is %s", cur.Status)
	}
	if cur, _ := g.svc.Get(context.Background(), gated.ID); cur.Status != broker.StatusGranted {
		t.Fatalf("the request that was taken over is %s", cur.Status)
	}
}

// theGatedRequest is the one request at the service that goes through a gate.
func (g *gateLoop) theGatedRequest() *broker.Request {
	g.t.Helper()
	keys, _ := g.svc.Store.List(context.Background(), "requests/")
	var found *broker.Request
	for _, key := range keys {
		r, err := g.svc.Get(context.Background(), strings.TrimSuffix(strings.TrimPrefix(key, "requests/"), ".json"))
		if err == nil && r.Gate != nil {
			if found != nil {
				g.t.Fatal("more than one request at a gate")
			}
			found = r
		}
	}
	if found == nil {
		g.t.Fatal("no request at a gate")
	}
	return found
}

// The tool looks at the plan itself as well: what it is about to run under has to be the plan
// the service says was approved. A service that tells a job its request for another plan, or
// does not say which plan was approved, gets nothing run, and the request is ended.
func TestGateClaimLooksAtThePlanItself(t *testing.T) {
	t.Setenv("GITHUB_ACTIONS", "")
	for name, approved := range map[string]string{
		"another plan was approved":        strings.Repeat("0", 64),
		"the service names no plan at all": "",
	} {
		var mu sync.Mutex
		done := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/api/v1/gate/claim":
				json.NewEncoder(w).Encode(map[string]any{"id": "req1", "status": "granted", "platform": "kubernetes",
					"permissions": []string{"apps/deployments:patch@shop#web"}, "grantee": "User:ci", "plan_sha256": approved})
			case r.Method == http.MethodPost && r.URL.Path == "/api/v1/requests/req1/done":
				done++
				json.NewEncoder(w).Encode(map[string]any{"status": "revoked"})
			default:
				w.WriteHeader(404)
			}
		}))
		dir := t.TempDir()
		token, planFile, marker := filepath.Join(dir, "token"), filepath.Join(dir, "tf.plan"), filepath.Join(dir, "ran")
		for file, text := range map[string]string{token: "the-runner-token\n", planFile: "a plan nobody approved"} {
			if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		t.Setenv("UPDS_TEST_COMMAND_EXIT", "0")
		t.Setenv("UPDS_TEST_MARKER", marker)
		var out bytes.Buffer
		err := cmdRun([]string{"--claim", "--plan-file", planFile, "--broker", srv.URL, "--target", "prod", "--token-file", token, "--wait-iam", "0",
			"-o", filepath.Join(dir, "request.json"), "--", os.Args[0]}, &out)
		srv.Close()
		if err == nil || !strings.Contains(err.Error(), "Nothing is run") {
			t.Errorf("%s: upds run --claim: %v\n%s", name, err, out.String())
		}
		if _, serr := os.Stat(marker); !errors.Is(serr, os.ErrNotExist) {
			t.Errorf("%s: the command ran", name)
		}
		if done != 1 {
			t.Errorf("%s: the request was ended %d times", name, done)
		}
	}
}

// A file is written whole or not at all, for its owner alone, and never over another.
func TestWriteWhole(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tf.plan")
	if err := writeWhole(path, []byte("the plan")); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != "the plan" {
		t.Fatalf("the file: %q %v", got, err)
	}
	if info, err := os.Stat(path); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o600) {
		t.Fatalf("the file is for more than its owner: %v %v", info.Mode(), err)
	}
	// Not over a file that is there, and nothing is left beside it.
	if err := writeWhole(path, []byte("another plan")); err == nil {
		t.Fatal("a file that was there was written over")
	}
	if got, _ := os.ReadFile(path); string(got) != "the plan" {
		t.Fatalf("the file that was there now holds %q", got)
	}
	// Nowhere to write: nothing appears under the name.
	missing := filepath.Join(dir, "no-such-folder", "tf.plan")
	if err := writeWhole(missing, []byte("the plan")); err == nil {
		t.Fatal("a file was written into a folder that is not there")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "tf.plan" {
		names := []string{}
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("what is left in the folder: %v %v", names, err)
	}
}

// A rule of the policy may decide a request for the gate at once, and the grant may fail. The
// step says that, and sends no plan after a request that has ended.
func TestGateRequestThatFailedWhenItWasMade(t *testing.T) {
	t.Setenv("GITHUB_ACTIONS", "")
	var mu sync.Mutex
	var calls []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, r.Method+" "+r.URL.Path)
		if r.Method == http.MethodPost && r.URL.Path == "/api/v1/requests" {
			json.NewEncoder(w).Encode(map[string]any{"id": "req1", "poll_token": "poll1", "status": "failed", "error": "the quota of bindings is used up",
				"gate": map[string]any{"environment": "production"}, "permissions": []string{"apps/deployments:patch@shop#web"}, "platform": "kubernetes", "risky": 0, "grantee": "User:ci"})
			return
		}
		w.WriteHeader(404)
	}))
	defer srv.Close()
	dir := t.TempDir()
	token, planFile := filepath.Join(dir, "token"), filepath.Join(dir, "tf.plan")
	for file, text := range map[string]string{token: "the-runner-token\n", planFile: "a saved plan"} {
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	err := cmdRequest([]string{"../../internal/derive/testdata/kubernetes-plan.json", "--plan-file", planFile, "--gate", "--broker", srv.URL, "--target", "prod",
		"--token-file", token, "-o", filepath.Join(dir, "request.json")}, &out)
	if err == nil || !strings.Contains(err.Error(), "approved, but the broker could not grant: the quota of bindings is used up") {
		t.Fatalf("upds request --gate for a request whose grant failed at once: %v\n%s", err, out.String())
	}
	if len(calls) != 1 {
		t.Fatalf("the service was called %v", calls)
	}
}

// A saved plan the approval service could not keep is said before anybody is asked to approve.
func TestGatePlanTooLargeToKeep(t *testing.T) {
	if maxKeptPlan != broker.MaxKeptPlan {
		t.Fatalf("the tool takes %d bytes for the largest plan the service keeps, and the service keeps %d", maxKeptPlan, broker.MaxKeptPlan)
	}
	g := newGateLoop(t)
	if err := os.WriteFile(g.planFile, make([]byte, maxKeptPlan+1), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := g.asks("prod")
	var ec exitCode
	if !errors.As(err, &ec) || ec.code != exitUsage || !strings.Contains(err.Error(), "keeps a plan of up to 31 MiB") {
		t.Fatalf("upds request --gate with a plan too large to keep: %v\n%s", err, out)
	}
	if keys, _ := g.svc.Store.List(context.Background(), "requests/"); len(keys) != 0 {
		t.Fatalf("a request was made all the same: %v", keys)
	}
	// A plan of exactly that size goes through.
	if err := os.WriteFile(g.planFile, make([]byte, maxKeptPlan), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := g.asks("prod"); err != nil {
		t.Fatalf("upds request --gate with the largest plan the service keeps: %v\n%s", err, out)
	}

	// The limit is the gate's alone. A job that waits itself keeps its plan and sends only the
	// plan's SHA-256, so its plan may be as large as it likes.
	g = newGateLoop(t)
	if err := os.WriteFile(g.planFile, make([]byte, maxKeptPlan+1), 0o600); err != nil {
		t.Fatal(err)
	}
	g.job.Store(&jobThatPlans)
	var said bytes.Buffer
	done := make(chan error, 1)
	go func() {
		done <- cmdRequest([]string{"../../examples/gcp-app/plan-create.json", "--plan-file", g.planFile, "--broker", g.ts.URL, "--target", "prod",
			"--wait", "1m", "--wait-iam", "0", "-o", filepath.Join(t.TempDir(), "request.json")}, &said)
	}()
	g.decide("approve", done)
	if err := <-done; err != nil {
		t.Fatalf("upds request without --gate and with a plan larger than the service keeps: %v\n%s", err, said.String())
	}
	if r := g.theRequest(); r.Gate != nil || r.Status != broker.StatusGranted {
		t.Fatalf("the request of a job that waits itself: %s, at a gate %v", r.Status, r.Gate != nil)
	}
}

// flakyWay is a way to the service that loses answers: what it is asked to lose is done by the
// service all the same.
type flakyWay struct {
	*httptest.Server
	mu sync.Mutex
	// lose says for a call whether its answer is lost, after the service has done its work,
	// and fail whether it gets a 503 and never reaches the service.
	lose, fail func(method, path string) bool
	calls      []string
}

func (g *gateLoop) flakyWay() *flakyWay {
	w := &flakyWay{}
	w.Server = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		w.mu.Lock()
		lose, fail := w.lose != nil && w.lose(r.Method, r.URL.Path), w.fail != nil && w.fail(r.Method, r.URL.Path)
		w.calls = append(w.calls, r.Method+" "+r.URL.Path)
		w.mu.Unlock()
		if fail {
			rw.WriteHeader(503)
			return
		}
		body, _ := io.ReadAll(r.Body)
		req, _ := http.NewRequest(r.Method, g.ts.URL+r.URL.Path, bytes.NewReader(body))
		req.Header = r.Header
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			g.t.Error(err)
			return
		}
		defer res.Body.Close()
		if lose {
			if conn, _, err := rw.(http.Hijacker).Hijack(); err == nil {
				conn.Close()
			}
			return
		}
		for k, v := range res.Header {
			rw.Header()[k] = v
		}
		rw.WriteHeader(res.StatusCode)
		io.Copy(rw, res.Body)
	}))
	g.t.Cleanup(w.Close)
	return w
}

// first returns a function that is true the first n times it is asked about a call.
func first(n int, method, path string) func(string, string) bool {
	return func(m, p string) bool {
		if m != method || !strings.HasSuffix(p, path) || n == 0 {
			return false
		}
		n--
		return true
	}
}

// quick takes the pause out of the tool's tries.
func quick(t *testing.T) {
	old := claimPause
	claimPause = time.Millisecond
	t.Cleanup(func() { claimPause = old })
}

// A record in the job's folder may be somebody else's work: a file that was merged into the
// repository. Its token must never become the one the run's request answers to. Whoever knows it
// could get the saved plan from anywhere, and end the grant.
func TestGateClaimTakesNoTokenItFound(t *testing.T) {
	const planted = "a token somebody else knows"
	for name, record := range map[string]requestRecord{
		"as a request that was taken over": {ID: "x", PollToken: planted, Claimed: "prod"},
		"as a claim that got no answer":    {Trying: []string{planted}, Claimed: "prod"},
		"as both":                          {ID: "x", PollToken: planted, Trying: []string{planted}, Claimed: "prod"},
	} {
		t.Run(name, func(t *testing.T) {
			quick(t)
			g := newGateLoop(t)
			if out, err := g.asks("prod"); err != nil {
				t.Fatalf("upds request --gate: %v\n%s", err, out)
			}
			g.decide("approve", make(chan error))
			gated := g.theGatedRequest()
			g.job.Store(&jobThatApplies)
			work := t.TempDir()
			file, planFile := filepath.Join(work, "request.json"), filepath.Join(work, "tf.plan")
			record.Broker = g.ts.URL
			if err := writeRequestRecord(file, record); err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			if err := cmdRequest([]string{"--claim", "--plan-file", planFile, "--broker", g.ts.URL, "--target", "prod", "--wait", "1m", "--wait-iam", "0", "-o", file}, &out); err != nil {
				t.Fatalf("upds request --claim: %v\n%s", err, out.String())
			}
			for _, call := range [][2]string{{http.MethodGet, "/plan"}, {http.MethodGet, ""}, {http.MethodPost, "/done"}} {
				req, _ := http.NewRequest(call[0], g.ts.URL+"/api/v1/requests/"+gated.ID+call[1], nil)
				req.Header.Set("Authorization", "Bearer "+planted)
				res, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				res.Body.Close()
				if res.StatusCode != 404 {
					t.Errorf("%s %s with the token from the file: HTTP %d", call[0], call[1], res.StatusCode)
				}
			}
			rec, err := readRecord(file)
			if err != nil || rec.ID != gated.ID || rec.PollToken == planted || len(rec.Trying) != 0 {
				t.Fatalf("the record after the claim: %+v %v", rec, err)
			}
			if cur, _ := g.svc.Get(context.Background(), gated.ID); cur.Status != broker.StatusGranted {
				t.Fatalf("the request is %s", cur.Status)
			}
		})
	}
}

// The service takes the claim, and no answer reaches the job, however often it asks. The record
// has the token the claim was made with. So the step that is run again gets the request back, and
// upds done finds the request and ends it.
func TestGateClaimWhoseAnswersAreAllLost(t *testing.T) {
	for name, next := range map[string]string{"the step is run again": "claim", "the job ends it": "done"} {
		t.Run(name, func(t *testing.T) {
			quick(t)
			g := newGateLoop(t)
			if out, err := g.asks("prod"); err != nil {
				t.Fatalf("upds request --gate: %v\n%s", err, out)
			}
			g.decide("approve", make(chan error))
			gated := g.theGatedRequest()
			g.job.Store(&jobThatApplies)
			way := g.flakyWay()
			way.lose = first(claimTries, http.MethodPost, "/gate/claim")
			work := t.TempDir()
			file, planFile := filepath.Join(work, "request.json"), filepath.Join(work, "tf.plan")
			var out bytes.Buffer
			claim := func() error {
				out.Reset()
				return cmdRequest([]string{"--claim", "--plan-file", planFile, "--broker", way.URL, "--audience", g.ts.URL, "--target", "prod", "--wait", "1m", "--wait-iam", "0", "-o", file}, &out)
			}
			if err := claim(); err == nil || !strings.Contains(err.Error(), "may have been taken") {
				t.Fatalf("a claim whose answers are all lost: %v\n%s", err, out.String())
			}
			if cur, _ := g.svc.Get(context.Background(), gated.ID); cur.Gate.Claimed.IsZero() {
				t.Fatal("the service did not take the claim, so the next lines say nothing")
			}
			if next == "claim" {
				if err := claim(); err != nil {
					t.Fatalf("the step run again: %v\n%s", err, out.String())
				}
				rec, err := readRecord(file)
				if err != nil || rec.ID != gated.ID || rec.PollToken == "" || len(rec.Trying) != 0 {
					t.Fatalf("the record after the step was run again: %+v %v", rec, err)
				}
				if got, _ := os.ReadFile(planFile); string(got) != "a saved plan" {
					t.Fatalf("the plan the job got: %q", got)
				}
			}
			out.Reset()
			if err := cmdDone([]string{"--record", file}, &out); err != nil || !strings.Contains(out.String(), "request "+gated.ID+" is revoked") {
				t.Fatalf("upds done: %v\n%s", err, out.String())
			}
			if cur, _ := g.svc.Get(context.Background(), gated.ID); cur.Status != broker.StatusRevoked || g.granter.revoked != 1 {
				t.Fatalf("the request in the end is %s, %d grants taken away", cur.Status, g.granter.revoked)
			}
			if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("the record is left: %v", err)
			}
		})
	}
}

// The claim never reached the service. upds done asks, hears that nothing is held, and says so.
// Where it cannot ask, it says that, keeps the record and fails: a request may be held.
func TestGateDoneAfterAClaimThatNeverArrived(t *testing.T) {
	quick(t)
	g := newGateLoop(t)
	if out, err := g.asks("prod"); err != nil {
		t.Fatalf("upds request --gate: %v\n%s", err, out)
	}
	g.decide("approve", make(chan error))
	gated := g.theGatedRequest()
	g.job.Store(&jobThatApplies)
	way := g.flakyWay()
	way.fail = func(string, string) bool { return true }
	work := t.TempDir()
	file := filepath.Join(work, "request.json")
	var out bytes.Buffer
	if err := cmdRequest([]string{"--claim", "--plan-file", filepath.Join(work, "tf.plan"), "--broker", way.URL, "--audience", g.ts.URL, "--target", "prod", "-o", file}, &out); err == nil {
		t.Fatal("a claim the service never saw was taken")
	}
	out.Reset()
	if err := cmdDone([]string{"--record", file}, &out); err == nil || !strings.Contains(err.Error(), "could not be asked") {
		t.Fatalf("upds done while the service is away: %v\n%s", err, out.String())
	}
	if rec, err := readRecord(file); err != nil || len(rec.Trying) != 1 {
		t.Fatalf("the record after upds done failed: %+v %v", rec, err)
	}
	way.mu.Lock()
	way.fail = nil
	way.mu.Unlock()
	out.Reset()
	if err := cmdDone([]string{"--record", file}, &out); err != nil || !strings.Contains(out.String(), "holds no request") {
		t.Fatalf("upds done for a claim that never arrived: %v\n%s", err, out.String())
	}
	if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the record is left: %v", err)
	}
	// Nothing was taken by asking: the request is there for the job.
	if cur, _ := g.svc.Get(context.Background(), gated.ID); !cur.Gate.Claimed.IsZero() || cur.Status != broker.StatusGranted {
		t.Fatalf("the request after all that: %s, taken %v", cur.Status, cur.Gate.Claimed)
	}
}

// A request is taken once. So before the job takes it, it is made sure that its record and the
// plan can be written, and the plan is fetched more than once if it has to be.
func TestGateClaimIsNotSpentForNothing(t *testing.T) {
	start := func(t *testing.T) (*gateLoop, *flakyWay, string, func(planFile, record string) (string, bool, error)) {
		quick(t)
		g := newGateLoop(t)
		if out, err := g.asks("prod"); err != nil {
			t.Fatalf("upds request --gate: %v\n%s", err, out)
		}
		g.decide("approve", make(chan error))
		g.job.Store(&jobThatApplies)
		way, work := g.flakyWay(), t.TempDir()
		if err := os.WriteFile(filepath.Join(work, "a-file"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(work, "locked"), 0o500); err != nil {
			t.Fatal(err)
		}
		return g, way, work, func(planFile, record string) (string, bool, error) {
			marker := g.command()
			var out bytes.Buffer
			err := cmdRun([]string{"--claim", "--plan-file", filepath.Join(work, planFile), "--broker", way.URL, "--audience", g.ts.URL, "--target", "prod", "--wait", "1m", "--wait-iam", "0",
				"-o", filepath.Join(work, record), "--", os.Args[0]}, &out)
			_, serr := os.Stat(marker)
			return out.String(), serr == nil, err
		}
	}
	for name, c := range map[string]struct{ plan, record, want string }{
		"the plan's folder is a file":         {"a-file/tf.plan", "request.json", ""},
		"the plan's folder is locked":         {"locked/tf.plan", "request.json", "so nothing is taken over"},
		"the record's folder is a file":       {"tf.plan", "a-file/request.json", ""},
		"the record's folder is locked":       {"tf.plan", "locked/request.json", "so nothing is taken over"},
		"the record's place is a folder":      {"tf.plan", "locked", ""},
		"the plan's place is a folder itself": {"locked", "request.json", ""},
	} {
		t.Run(name, func(t *testing.T) {
			if strings.Contains(c.plan+c.record, "locked/") && (runtime.GOOS == "windows" || os.Getuid() == 0) {
				t.Skip("no folder is locked for this user")
			}
			g, _, work, run := start(t)
			if out, ran, err := run(c.plan, c.record); err == nil || ran || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("upds run --claim: %v, command ran: %v\n%s", err, ran, out)
			}
			if cur := g.theGatedRequest(); !cur.Gate.Claimed.IsZero() || cur.Status != broker.StatusGranted {
				t.Fatalf("the approval was used up: the request is %s, taken %v", cur.Status, cur.Gate.Claimed)
			}
			if _, err := os.Stat(filepath.Join(work, "request.json")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("a record is left: %v", err)
			}
		})
	}
	t.Run("the plan's folder is not there", func(t *testing.T) {
		_, _, work, run := start(t)
		if out, ran, err := run("out/deep/tf.plan", "request.json"); err != nil || !ran {
			t.Fatalf("upds run --claim: %v, command ran: %v\n%s", err, ran, out)
		}
		if got, err := os.ReadFile(filepath.Join(work, "out/deep/tf.plan")); err != nil || string(got) != "a saved plan" {
			t.Fatalf("the plan: %q %v", got, err)
		}
	})
	for name, set := range map[string]func(*flakyWay){
		"the plan gets a 503 twice":    func(w *flakyWay) { w.fail = first(2, http.MethodGet, "/plan") },
		"the plan's answers break off": func(w *flakyWay) { w.lose = first(2, http.MethodGet, "/plan") },
	} {
		t.Run(name, func(t *testing.T) {
			_, way, _, run := start(t)
			set(way)
			if out, ran, err := run("tf.plan", "request.json"); err != nil || !ran {
				t.Fatalf("upds run --claim: %v, command ran: %v\n%s", err, ran, out)
			}
		})
	}
}

// A job that took a request over and then makes one itself for the same target has the two
// chained by the service, as any two requests of one job: once the later one is granted, the
// grant of the earlier one is taken away.
func TestGateTakenRequestIsChainedToTheJobsNext(t *testing.T) {
	g := newGateLoop(t)
	if out, err := g.asks("prod"); err != nil {
		t.Fatalf("upds request --gate: %v\n%s", err, out)
	}
	g.decide("approve", make(chan error))
	gated := g.theGatedRequest()
	g.job.Store(&jobThatApplies)
	work := t.TempDir()
	record := filepath.Join(work, "request.json")
	var out bytes.Buffer
	if err := cmdRequest([]string{"--claim", "--plan-file", filepath.Join(work, "tf.plan"), "--broker", g.ts.URL, "--target", "prod", "--wait", "1m", "--wait-iam", "0", "-o", record}, &out); err != nil {
		t.Fatalf("upds request --claim: %v\n%s", err, out.String())
	}
	out.Reset()
	done := make(chan error, 1)
	go func() {
		done <- cmdRequest([]string{"../../examples/gcp-app/plan-create.json", "--plan-file", g.planFile, "--broker", g.ts.URL, "--target", "prod", "--wait", "1m", "--wait-iam", "0", "-o", record}, &out)
	}()
	g.decide("approve", done)
	if err := <-done; err != nil {
		t.Fatalf("the job's own request after the one it took over: %v\n%s", err, out.String())
	}
	if cur, _ := g.svc.Get(context.Background(), gated.ID); cur.Status != broker.StatusRevoked || g.granter.revoked != 1 {
		t.Fatalf("the request the job took over is %s, %d grants taken away", cur.Status, g.granter.revoked)
	}
	out.Reset()
	if err := cmdDone([]string{"--record", record}, &out); err != nil || g.granter.revoked != 2 {
		t.Fatalf("upds done: %v, %d grants taken away\n%s", err, g.granter.revoked, out.String())
	}
}

// The step that asks is told to stop while the service takes its plan. Nothing of the request
// stays in the job by which it could be taken back later, so it is taken back now.
func TestGateStopWhileThePlanIsSent(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no signal can be sent to a process here")
	}
	g := newGateLoop(t)
	way := g.flakyWay()
	way.fail = func(method, path string) bool {
		if method == http.MethodPost && strings.HasSuffix(path, "/plan") {
			me, _ := os.FindProcess(os.Getpid())
			me.Signal(os.Interrupt)
			time.Sleep(200 * time.Millisecond) // until the tool has seen it
		}
		return false
	}
	g.job.Store(&jobThatPlans)
	var out bytes.Buffer
	err := cmdRequest([]string{"../../examples/gcp-app/plan-create.json", "--plan-file", g.planFile, "--gate", "--broker", way.URL, "--audience", g.ts.URL, "--target", "prod",
		"-o", filepath.Join(t.TempDir(), "request.json")}, &out)
	var ec exitCode
	if !errors.As(err, &ec) || ec.code != exitDenied || !strings.Contains(err.Error(), "stopped while the plan was sent; the request was withdrawn") {
		t.Fatalf("upds request --gate that was told to stop: %v\n%s", err, out.String())
	}
	if r := g.theRequest(); r.Status != broker.StatusWithdrawn {
		t.Fatalf("the request is %s", r.Status)
	}
}

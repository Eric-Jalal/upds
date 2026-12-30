package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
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
	args := append([]string{"../../examples/gcp-app/plan-create.json", "--plan-file", g.planFile, "--gate", "--broker", g.ts.URL, "--target", target}, more...)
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
func (g *gateLoop) claims(job map[string]any, marker string) (out string, ran bool, err error) {
	g.job.Store(&job)
	var buf bytes.Buffer
	args := []string{"--claim", "--plan-file", g.planFile, "--broker", g.ts.URL, "--target", "prod", "--wait-iam", "0", "--wait", "1m",
		"-o", filepath.Join(g.dir, "apply-job.json"), "--", os.Args[0]}
	err = cmdRun(args, &buf)
	_, serr := os.Stat(marker)
	return buf.String(), serr == nil, err
}

func (g *gateLoop) applies(job map[string]any) (out string, ran bool, err error) {
	return g.claims(job, g.command())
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
	if !strings.Contains(out, "approve on your phone: "+g.ts.URL+"/r/") || !strings.Contains(out, "not waiting here") || !strings.Contains(out, "environment production") {
		t.Fatalf("output:\n%s", out)
	}
	if raw, _ := os.ReadFile(planRecord); string(raw) != before {
		t.Fatalf("the record of the job that plans was changed:\n%s", raw)
	}
	r := g.theRequest()
	if r.Status != broker.StatusPending || r.Gate == nil || r.PlanSHA256 == "" {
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

	out, ran, err := g.applies(jobThatApplies)
	if err != nil || !ran {
		t.Fatalf("upds run --claim: %v, command ran: %v\n%s", err, ran, out)
	}
	for _, want := range []string{"took over request " + r.ID, "granted", "request " + r.ID + " is revoked"} {
		if !strings.Contains(out, want) {
			t.Errorf("the output lacks %q:\n%s", want, out)
		}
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
		"the plan file was changed":           {job: jobThatApplies, tamper: true, want: "not the plan", approved: true},
		"a job outside the environment":       {job: jobThatPlans, want: "does not run in the GitHub environment production", approved: true},
		"a job of a later attempt of the run": {job: map[string]any{"run_attempt": "2", "repository_id": "9", "environment": "production"}, want: "attempt 1", approved: true},
		"a job of another run":                {job: map[string]any{"run_attempt": "1", "repository_id": "9", "environment": "production", "run_id": "100"}, want: "has made no request", approved: true},
		"a job in another environment":        {job: map[string]any{"run_attempt": "1", "repository_id": "9", "environment": "staging"}, want: "does not run in the GitHub environment production", approved: true},
		"a request that was denied":           {job: jobThatApplies, want: "is denied"},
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
		out, ran, err := g.claims(jobThatApplies, marker)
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
	// A target with no gate: nothing would start the job that applies. Said, and taken back.
	out, err := g.asks("plain")
	if err == nil || !strings.Contains(err.Error(), "has no gate") || !strings.Contains(err.Error(), "withdrawn") {
		t.Fatalf("upds request --gate for a target with no gate: %v\n%s", err, out)
	}
	if r := g.theRequest(); r.Status != broker.StatusWithdrawn {
		t.Fatalf("the request for a target with no gate is %s", r.Status)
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
	if keys, _ := g.svc.Store.List(context.Background(), "requests/"); len(keys) != 1 {
		t.Fatalf("%d requests at the service", len(keys))
	}

	// Without --gate, a request for a target with a gate waits as ever, and says what the
	// flag would do.
	g = newGateLoop(t)
	g.job.Store(&jobThatPlans)
	var buf bytes.Buffer
	done := make(chan error, 1)
	rec := filepath.Join(g.dir, "request.json")
	go func() {
		done <- cmdRequest([]string{plan, "--plan-file", g.planFile, "--broker", g.ts.URL, "--target", "prod", "--wait", "1m", "--wait-iam", "0", "-o", rec}, &buf)
	}()
	g.decide("approve", done)
	if err := <-done; err != nil || !strings.Contains(buf.String(), "With --gate this job would not wait here") || !strings.Contains(buf.String(), "granted") {
		t.Fatalf("upds request without --gate: %v\n%s", err, buf.String())
	}
	if _, err := os.Stat(rec); err != nil {
		t.Fatalf("the record of a request that waits here: %v", err)
	}
}

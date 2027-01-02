package broker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Eric-Jalal/upds/internal/github"
	"github.com/Eric-Jalal/upds/internal/grant"
)

// A model of everything around a gate: GitHub with its runs and the jobs it holds, people, a
// clock that only goes forward, two instances of the service on one store, and bad luck. The
// test drives the real service through random sequences of what can happen, and looks at rules
// that have to hold whatever happens.
//
// A step of a sequence can have another step happen in its middle, at the other instance: right
// before any one of the calls it makes to the store, the cloud or GitHub. And a step can have
// calls of its own fail, before or after they did their work. So what two callers or a stop at
// the wrong moment can do to each other is tried out and not thought out.
//
// What GitHub does where its pages do not say is not assumed either. Each sequence draws an
// answer: whether a job that is run again has a deployment of its own, whether GitHub minds an
// answer nothing waits for, whether it says which attempt a run is in.
//
// A sequence that breaks a rule is made as short as it gets before it is shown. By itself the
// test runs a few hundred sequences. UPDS_GATE_MODEL_RUNS makes it run as many as it says, and
// UPDS_GATE_MODEL_SEED begins at another one.

// modelOp is one step.
type modelOp struct {
	Kind string
	// Run is which of the two runs the step is about, N what the kind makes of it, and Inst
	// which instance of the service takes it.
	Run, N, Inst int
	// Mid happens in the middle: right before this step's call number At.
	At  int
	Mid *modelOp
	// Fail makes the calls from number FailAt on fail, Fails of them: "before" they did their
	// work, or "after" it, when only their answer was lost.
	Fail          string
	FailAt, Fails int
	// Lost has GitHub take an answer without the service hearing of it.
	Lost bool
}

func (o *modelOp) String() string {
	s := fmt.Sprintf("%s run=%d n=%d at instance %d", o.Kind, o.Run, o.N, o.Inst)
	if o.Fail != "" {
		s += fmt.Sprintf(", its calls %d to %d fail %s their work", o.FailAt, o.FailAt+o.Fails-1, o.Fail)
	}
	if o.Lost {
		s += ", GitHub's answer is lost"
	}
	if o.Mid != nil {
		s += fmt.Sprintf(", and before its call %d: [%s]", o.At, o.Mid)
	}
	return s
}

// modelJob is a job that applies, as GitHub sees it.
type modelJob struct {
	run     *modelRun
	attempt int
	// state: held (at the environment), running, rejected, cancelled, over.
	state string
	event GateEvent
	// taken: the service has taken the event about this job.
	taken bool
	// poll is the token the job made up for its claim, and claimed the request it holds.
	poll, claimed string
}

// modelAsk is a request the job that plans made, as that job knows it.
type modelAsk struct {
	id, poll, hash string
	plan           []byte
}

type modelRun struct {
	id      int64
	attempt int
	jobs    []*modelJob // of every attempt
	asks    []*modelAsk
	// unsaid: GitHub was asked about the run's attempt and did not say it.
	unsaid bool
}

// now returns the jobs of the run's current attempt.
func (r *modelRun) now() []*modelJob {
	var out []*modelJob
	for _, j := range r.jobs {
		if j.attempt == r.attempt {
			out = append(out, j)
		}
	}
	return out
}

// modelMode is how this sequence's GitHub behaves where its pages do not say.
type modelMode struct {
	// SameDeployment: a job that is run again is asked about with the deployment of before.
	SameDeployment bool
	// Strict: an answer nothing waits for is refused, and not taken in silence.
	Strict bool
	// Silent: GitHub does not say which attempt a run is in.
	Silent bool
}

type gateModel struct {
	fix   *gateFixture
	mode  modelMode
	inst  [2]*Service
	store Store // the store itself, past the trouble the instances have with it
	clock time.Time
	runs  [2]*modelRun

	githubDown, cloudDown bool
	live                  map[string]time.Time // the grants that exist in the cloud, and their ends
	deployments           int64
	deliveries            int

	steps  []*modelStep // the step under way, and the one in its middle
	broken string       // the first rule that was broken
	trace  []string
}

type modelStep struct {
	op    *modelOp
	calls int
	// before is what was true of each run before something happened in the middle.
	before map[int64]modelTruth
	mid    bool
}

// modelTruth is what the store says about a run at one moment.
type modelTruth struct {
	mayStart bool // a grant is made and has time left, its plan is kept, and no job has taken it
	alive    bool // the run has a request that may still serve the job that waits
	asked    bool // the run has a request at all
}

func newGateModel(fix *gateFixture, mode modelMode) *gateModel {
	w := &gateModel{fix: fix, mode: mode, store: NewMemory(), clock: time.Date(2027, 1, 4, 9, 0, 0, 0, time.UTC), live: map[string]time.Time{}}
	for i := range w.runs {
		w.runs[i] = &modelRun{id: int64(777 + i), attempt: 1}
	}
	for i := range w.inst {
		w.inst[i] = &Service{Config: fix.svc.Config, Registry: fix.svc.Registry, Verifiers: fix.svc.Verifiers,
			Store: &modelStore{w}, Granter: &modelCloud{w}, Deployments: &modelGitHub{w},
			// The clock moves on a little each time it is read: of two things, one is later.
			Now: func() time.Time { w.clock = w.clock.Add(time.Millisecond); return w.clock },
			Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	}
	return w
}

func (w *gateModel) breaks(format string, a ...any) {
	if w.broken == "" {
		w.broken = fmt.Sprintf(format, a...)
		w.say("BROKEN: %s", w.broken)
	}
}

func (w *gateModel) say(format string, a ...any) {
	w.trace = append(w.trace, strings.Repeat("    ", len(w.steps))+fmt.Sprintf(format, a...))
}

// call is asked before every call the service makes to the store, the cloud or GitHub. It lets
// what happens in the middle of the step happen, and says how the call fails, if it does.
func (w *gateModel) call() (fail string) {
	if len(w.steps) == 0 {
		return ""
	}
	st := w.steps[len(w.steps)-1]
	st.calls++
	if st.op.Mid != nil && !st.mid && st.calls == st.op.At {
		// At the other instance, always: this one waits for nobody while it is in a step.
		st.mid = true
		st.before = w.truths()
		mid := *st.op.Mid
		mid.Inst = 1 - st.op.Inst
		w.do(&mid)
	}
	if st.op.Fail != "" && st.calls >= st.op.FailAt && st.calls < st.op.FailAt+st.op.Fails {
		return st.op.Fail
	}
	return ""
}

var errModel = errors.New("the model's bad luck")

type modelStore struct{ w *gateModel }

func (s *modelStore) Get(ctx context.Context, key string) ([]byte, string, error) {
	if s.w.call() != "" {
		return nil, "", errModel
	}
	return s.w.store.Get(ctx, key)
}

func (s *modelStore) Put(ctx context.Context, key string, value []byte, ifVersion string) (string, error) {
	fail := s.w.call()
	if fail == "before" {
		return "", errModel
	}
	ver, err := s.w.store.Put(ctx, key, value, ifVersion)
	if fail == "after" {
		return "", errModel
	}
	return ver, err
}

func (s *modelStore) Delete(ctx context.Context, key string) error {
	fail := s.w.call()
	if fail == "before" {
		return errModel
	}
	err := s.w.store.Delete(ctx, key)
	if fail == "after" {
		return errModel
	}
	return err
}

func (s *modelStore) List(ctx context.Context, prefix string) ([]string, error) {
	if s.w.call() != "" {
		return nil, errModel
	}
	return s.w.store.List(ctx, prefix)
}

// modelCloud makes and takes away grants by the model's clock.
type modelCloud struct{ w *gateModel }

func (c *modelCloud) Grant(_ context.Context, t *Target, r *Request) (*grant.Record, error) {
	c.w.call()
	if c.w.cloudDown {
		return nil, errModel
	}
	rec := &grant.Record{ID: "g" + r.ID, Platform: t.Platform, Member: r.Grantee, Permissions: r.Permissions,
		Created: c.w.clock, Expires: c.w.clock.Add(time.Duration(r.TTL) * time.Second)}
	c.w.live[rec.ID] = rec.Expires
	return rec, nil
}

func (c *modelCloud) Revoke(_ context.Context, rec *grant.Record) error {
	c.w.call()
	delete(c.w.live, rec.ID)
	return nil
}

// modelGitHub is what the service sees of GitHub.
type modelGitHub struct{ w *gateModel }

func (g *modelGitHub) CallbackRun(callback, repo string) (int64, error) {
	return (&github.App{API: "https://api.github.test"}).CallbackRun(callback, repo)
}

func (g *modelGitHub) RunAttempt(_ context.Context, _ string, run int64) (int, error) {
	g.w.call()
	if g.w.githubDown || g.w.mode.Silent {
		g.w.run(run).unsaid = true
		return 0, errModel
	}
	return g.w.run(run).attempt, nil
}

// ReviewDeployment takes an answer for a run at the environment. It is for every job of the run
// that waits there.
func (g *modelGitHub) ReviewDeployment(_ context.Context, _ string, id int64, _, state, comment string) error {
	w := g.w
	before, had := modelTruth{}, false
	w.call()
	if st := w.steps; len(st) > 0 && st[len(st)-1].before != nil {
		before, had = st[len(st)-1].before[id], true
	}
	if w.githubDown {
		w.say("GitHub is away and takes nothing (%s)", orWord(state, "a note"))
		return errModel
	}
	if state == "" {
		w.say("GitHub shows a note for run %d: %s", id, comment)
		return nil
	}
	now, run := w.truths()[id], w.run(id)
	w.say("GitHub is told %s for run %d: %s", state, id, comment)
	// What is told is right for what the store says now, or for what it said before something
	// else happened in the middle of this step.
	switch state {
	case GateApproved:
		if !now.mayStart && (!had || !before.mayStart) {
			w.breaks("GitHub is told to start the job of run %d, and there is no grant with a plan for it", id)
		}
	case GateRejected:
		if now.alive && (!had || before.alive) {
			w.breaks("GitHub is told to reject the job of run %d, and the run has a request that could still serve it (%s)", id, comment)
		}
		var gate Gate
		if _, err := getJSON(context.Background(), w.store, gateKey("prod", strconv.FormatInt(id, 10)), &gate); err == nil {
			// (If something else happened in the middle, the gate may be of a later question by now.)
			if !now.asked && !had && w.clock.Sub(gate.Asked) < time.Duration(w.inst[0].Config.ApprovalWindow) {
				w.breaks("GitHub is told to reject the job of run %d, which waits for a request since %s only", id, w.clock.Sub(gate.Asked))
			}
			// A question that comes only after the job took its request cannot be told from a
			// question about another job of the run. One that came before can, where the run
			// has no second job at the gate and GitHub always said which attempt it is in.
			linked := w.linked(run)
			for _, j := range run.now() {
				if j.state == "running" && linked != nil && j.claimed == linked.ID && j.event.Delivery == gate.Delivery && gate.Asked.Before(linked.Gate.Claimed) &&
					len(run.now()) == 1 && !run.unsaid {
					w.breaks("GitHub is told to reject the job of run %d that runs and has taken its request", id)
				}
			}
		}
	}
	took := false
	for _, j := range run.now() {
		if j.state == "held" {
			took = true
			j.state = map[string]string{GateApproved: "running", GateRejected: "rejected"}[state]
		}
	}
	if !took && w.mode.Strict {
		return errors.New("github: nothing waits for this")
	}
	if st := w.steps; len(st) > 0 && st[len(st)-1].op.Lost {
		w.say("its answer is lost")
		return errModel
	}
	return nil
}

func orWord(s, other string) string {
	if s == "" {
		return other
	}
	return s
}

func (w *gateModel) run(id int64) *modelRun { return w.runs[id-777] }

// linked is the request of a run, read from the store itself.
func (w *gateModel) linked(run *modelRun) *Request {
	var link runLink
	if _, err := getJSON(context.Background(), w.store, gateRunKey("prod", run.id), &link); err != nil {
		return nil
	}
	var r Request
	if _, err := getJSON(context.Background(), w.store, "requests/"+link.Request+".json", &r); err != nil {
		return nil
	}
	return &r
}

func (w *gateModel) truths() map[int64]modelTruth {
	out := map[int64]modelTruth{}
	for _, run := range w.runs {
		r := w.linked(run)
		if r == nil || r.Gate == nil {
			out[run.id] = modelTruth{}
			continue
		}
		// (A grant that is about to end serves no job that has not begun.)
		over := r.Status == StatusGranted && r.Grant != nil && r.Grant.Expires.Sub(w.clock) < leastLeft
		free := r.Gate.Claimed.IsZero() && !Final(r.Status) && !over
		out[run.id] = modelTruth{asked: true, alive: free, mayStart: free && r.Status == StatusGranted && r.Gate.PlanKept > 0}
	}
	return out
}

// do takes one step. A step that means nothing in the state the world is in does nothing.
func (w *gateModel) do(op *modelOp) {
	if w.broken != "" {
		return
	}
	w.clock = w.clock.Add(time.Second)
	w.say("%s", op)
	w.steps = append(w.steps, &modelStep{op: op})
	defer func() {
		w.steps = w.steps[:len(w.steps)-1]
		if len(w.steps) == 0 {
			w.untouched()
		}
	}()
	ctx, svc, run := context.Background(), w.inst[op.Inst], w.runs[op.Run]
	switch op.Kind {
	case "ask":
		// The job that plans asks at the gate. Most often for the plan of this attempt. One
		// in four asks is another job's, for another plan.
		plan := []byte(fmt.Sprintf("the saved plan of attempt %d", run.attempt))
		if op.N%4 == 3 {
			plan = []byte("the saved plan of another job")
		}
		in := planOf(w.fix.t, topic)
		in.Gate, in.PlanSHA256 = true, shaOf(plan)
		r, poll, err := svc.Create(ctx, w.fix.planJob(strconv.Itoa(run.attempt), map[string]any{"run_id": strconv.FormatInt(run.id, 10)}), in)
		w.say("-> %s", outcome(r, err))
		if err == nil {
			run.asks = append(run.asks, &modelAsk{id: r.ID, poll: poll, hash: r.Hash, plan: plan})
		}
	case "keep":
		// The job that asked sends its plan. If that fails it takes its request back.
		if len(run.asks) == 0 {
			return
		}
		a := run.asks[len(run.asks)-1]
		r, err := svc.KeepPlan(ctx, w.fix.keys, a.id, a.poll, a.plan)
		w.say("-> %s", outcome(r, err))
		if err != nil {
			_, derr := svc.Done(ctx, a.id, a.poll)
			w.say("-> the request is taken back: %v", derr)
		}
	case "hold":
		// A job that applies reaches the environment, and GitHub asks. The event may come late.
		// One in four is a second job of the run at the same environment, which is rejected
		// when the first one has the request. Not while the first one runs and has taken no
		// request yet: which of the two then takes it the service cannot tell, and the guide
		// says so.
		if here := run.now(); len(here) > 1 || (len(here) == 1 && (op.N%4 != 3 || here[0].state == "running" && here[0].claimed == "")) {
			return
		}
		w.deliveries++
		if !w.mode.SameDeployment || w.deployments == 0 {
			w.deployments++
		}
		j := &modelJob{run: run, attempt: run.attempt, state: "held", event: GateEvent{
			Delivery: fmt.Sprintf("delivery-%d", w.deliveries), Installation: 42, Repository: "acme/infra", Environment: "production",
			Callback:   fmt.Sprintf("https://api.github.test/repos/acme/infra/actions/runs/%d/deployment_protection_rule", run.id),
			Deployment: run.id*1000 + w.deployments}}
		run.jobs = append(run.jobs, j)
		if op.N%5 != 4 {
			w.deliver(svc, j)
		}
	case "deliver":
		// An event that came late, or one that somebody has GitHub send again.
		if len(run.jobs) > 0 {
			w.deliver(svc, run.jobs[op.N%len(run.jobs)])
		}
	case "decide":
		for i := len(run.asks) - 1; i >= 0; i-- {
			a := run.asks[i]
			var r Request
			if _, err := getJSON(ctx, w.store, "requests/"+a.id+".json", &r); err != nil || r.Status != StatusPending {
				continue
			}
			out, err := svc.Decide(ctx, a.id, Decision{Approver: "bob", Method: "passkey", At: w.clock}, op.N%5 != 4, a.hash)
			w.say("-> %s", outcome(out, err))
			return
		}
	case "time":
		w.clock = w.clock.Add([]time.Duration{10 * time.Second, time.Minute, 9 * time.Minute, 29 * time.Minute, 61 * time.Minute, 2 * time.Hour}[op.N%6])
	case "sweep":
		if op.N%3 == 2 {
			did, err := svc.SweepIfDue(ctx, 30*time.Second)
			w.say("-> swept %v, %v", did, err)
		} else {
			w.say("-> %v", svc.Sweep(ctx))
		}
	case "claim":
		for _, j := range run.now() {
			if j.state == "running" {
				w.claim(svc, j, op.N)
				return
			}
		}
	case "finish":
		// A job that runs ends. If it holds a request, it ends that one.
		for _, j := range run.now() {
			if j.state == "running" {
				j.state = "over"
				if j.claimed != "" {
					r, err := svc.Done(ctx, j.claimed, j.poll)
					w.say("-> %s", outcome(r, err))
					// A grant that is being made right now is taken away as soon as it is there.
					if _, there := w.live["g"+j.claimed]; err == nil && Final(r.Status) && there {
						w.breaks("the job of run %d ended its request and its grant is still there", run.id)
					}
				}
				return
			}
		}
	case "rerun":
		// A run is started again once nothing of it waits or runs. Whether the job that plans
		// runs again too shows in whether it asks.
		for _, j := range run.now() {
			if j.state == "held" || j.state == "running" {
				return
			}
		}
		if len(run.now()) > 0 && run.attempt < 4 {
			run.attempt++
		}
	case "pass":
		// Somebody with the right lets what waits pass the environment's rules: every job of
		// the run that waits there.
		for _, j := range run.now() {
			if j.state == "held" {
				j.state = "running"
			}
		}
	case "cancel":
		for _, j := range run.now() {
			if j.state == "held" {
				j.state = "cancelled"
				return
			}
		}
	case "github":
		w.githubDown = !w.githubDown
	case "cloud":
		w.cloudDown = !w.cloudDown
	}
}

func shaOf(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func outcome(r *Request, err error) string {
	switch {
	case err != nil:
		return "refused or failed: " + err.Error()
	case r == nil:
		return "no request"
	}
	return fmt.Sprintf("request %.6s is %s", r.ID, r.Status)
}

func (w *gateModel) deliver(svc *Service, j *modelJob) {
	got, err := svc.GateAsked(context.Background(), j.event)
	w.say("-> the event about the job of attempt %d (%s): %s %v", j.attempt, j.event.Delivery, got, err)
	// GitHub shows a delivery that failed as failed, and somebody sends it again (the finale).
	j.taken = err == nil
}

// claim is a job that runs and takes its run's request over, or asks for it again.
func (w *gateModel) claim(svc *Service, j *modelJob, n int) {
	ctx := context.Background()
	if j.poll == "" {
		j.poll = newToken(32)
	}
	in := ClaimInput{Target: "prod", PollHash: digest(j.poll)}
	linked := w.linked(j.run)
	if j.claimed != "" && (linked == nil || linked.ID != j.claimed) {
		return // a job applies once: it takes one request, and no second one
	}
	switch {
	case n%5 == 4:
		in.PlanSHA256 = shaOf([]byte("a plan nobody asked for"))
	case n%5 >= 2 && linked != nil:
		in.PlanSHA256 = linked.PlanSHA256
	}
	token := w.fix.applyJob(strconv.Itoa(j.attempt), map[string]any{"run_id": strconv.FormatInt(j.run.id, 10)})
	before := w.clock
	r, err := svc.Claim(ctx, token, in)
	w.say("-> claim with plan %.6s: %s", orWord(in.PlanSHA256, "(none)"), outcome(r, err))
	if err != nil {
		return
	}
	j.claimed = r.ID
	switch {
	case r.Run["run_id"] != strconv.FormatInt(j.run.id, 10):
		w.breaks("a job of run %d was given the request of run %s", j.run.id, r.Run["run_id"])
	case attemptOf(r.Run["run_attempt"]) > j.attempt:
		w.breaks("a job of attempt %d was given the request of attempt %s", j.attempt, r.Run["run_attempt"])
	case in.PlanSHA256 != "" && in.PlanSHA256 != r.PlanSHA256:
		w.breaks("a job was given a request for another plan than it holds")
	case Final(r.Status) || (r.Grant != nil && r.Grant.Expires.Before(before)):
		w.breaks("a job was given a request that is %s, with a grant that is over", r.Status)
	}
	for _, run := range w.runs {
		for _, other := range run.jobs {
			if other != j && other.claimed == r.ID {
				w.breaks("request %.6s was given to two jobs", r.ID)
			}
		}
	}
	// The plan is the claiming job's alone, and it is the plan that was approved.
	if plan, sum, err := svc.KeptPlan(ctx, w.fix.keys, r.ID, j.poll); err == nil && (shaOf(plan) != r.PlanSHA256 || sum != r.PlanSHA256) {
		w.breaks("the job was handed another plan than the approved one")
	}
	for _, a := range j.run.asks {
		if a.id == r.ID {
			if _, _, err := svc.KeptPlan(ctx, w.fix.keys, a.id, a.poll); err == nil {
				w.breaks("the job that asked was handed the plan after another job took the request")
			}
		}
	}
}

// untouched looks at the requests jobs hold. One that a job holds and works under is ended by
// that job, by a person who denies it, or by the clock, and by nobody else: an apply would lose
// its rights half-way.
func (w *gateModel) untouched() {
	for _, run := range w.runs {
		for _, j := range run.jobs {
			if j.state != "running" || j.claimed == "" {
				continue
			}
			var r Request
			if _, err := getJSON(context.Background(), w.store, "requests/"+j.claimed+".json", &r); err != nil {
				continue
			}
			over := r.Grant != nil && !w.clock.Before(r.Grant.Expires)
			if r.Status == StatusSuperseded || r.Status == StatusWithdrawn || (r.Status == StatusRevoked && !over) {
				w.breaks("a job of run %d runs under request %.6s, and somebody else ended it: %s", run.id, r.ID, r.Events[len(r.Events)-1].What)
			}
		}
	}
}

// settled looks at what has to be true after a sweep that nothing disturbed: GitHub was told
// whatever could be told.
func (w *gateModel) settled() {
	if w.githubDown || w.broken != "" {
		return
	}
	for _, run := range w.runs {
		truth, r := w.truths()[run.id], w.linked(run)
		for _, j := range run.now() {
			if j.state != "held" || !j.taken {
				continue
			}
			var g Gate
			if _, err := getJSON(context.Background(), w.store, gateKey("prod", strconv.FormatInt(run.id, 10)), &g); err != nil {
				w.breaks("the service took GitHub's question about run %d and has no record of it", run.id)
				return
			}
			if g.Answer == GateDropped {
				continue // given up in the open: GitHub took no answer for as long as one is tried
			}
			switch {
			case truth.mayStart:
				w.breaks("the job of run %d is still held after a sweep, and its request is granted", run.id)
			case r == nil || r.Gate.Claimed.IsZero():
				if r != nil && Final(r.Status) && !r.Ended.Before(g.Asked) {
					w.breaks("the job of run %d is still held after a sweep, and its request is %s", run.id, r.Status)
				}
			case g.Attempt > 0 && attemptOf(r.Gate.ClaimedBy["run_attempt"]) == g.Attempt:
				// Where GitHub did not say the attempt, such a job is waited out.
				w.breaks("the job of run %d is still held after a sweep, and another job of its attempt has the request", run.id)
			}
		}
	}
	marks, _ := w.store.List(context.Background(), "gate-open/")
	open := map[string]bool{}
	for _, key := range marks {
		open[strings.TrimPrefix(key, "gate-open/")] = true
	}
	gates, _ := w.store.List(context.Background(), "gate/")
	for _, key := range gates {
		var g Gate
		if _, err := getJSON(context.Background(), w.store, key, &g); err != nil {
			continue
		}
		name := strings.TrimSuffix(strings.TrimPrefix(key, "gate/"), ".json")
		if g.Answer == "" && !open[name+"/"+g.Asking] && w.took(g.Delivery) {
			w.breaks("the gate %s has no answer, and no sweep looks at it", name)
		}
		if g.Answer != "" && open[name+"/"+g.Asking] {
			w.breaks("the gate %s has its answer, and every sweep still looks at it", name)
		}
	}
}

// leftPlans looks for plans that are kept for requests that have ended. A plan goes with its
// request's end, or within the hour where that could not be.
func (w *gateModel) leftPlans() {
	plans, _ := w.store.List(context.Background(), "plans/")
	for _, key := range plans {
		id := strings.TrimSuffix(strings.TrimPrefix(key, "plans/prod/gate-"), ".bin")
		var r Request
		if _, err := getJSON(context.Background(), w.store, "requests/"+id+".json", &r); err != nil || Final(r.Status) {
			w.breaks("the plan of request %.6s is still kept, and the request is %s %v", id, r.Status, err)
		}
	}
}

// took reports whether the service took the event of a delivery. One it could not write down it
// answers with an error: GitHub then shows the delivery as failed, and the log says so.
func (w *gateModel) took(delivery string) bool {
	for _, run := range w.runs {
		for _, j := range run.jobs {
			if j.event.Delivery == delivery {
				return j.taken
			}
		}
	}
	return false
}

// finale ends the bad luck and lets time pass. Nothing may be left waiting then.
func (w *gateModel) finale() {
	if w.broken != "" {
		return
	}
	w.say("the finale: GitHub, the cloud and the store are well, and time passes")
	w.githubDown, w.cloudDown = false, false
	ctx := context.Background()
	for _, run := range w.runs {
		for _, j := range run.now() {
			if !j.taken && j.state == "held" {
				w.deliver(w.inst[0], j) // somebody has GitHub send the event that did not arrive
			}
		}
	}
	// Every request ends by itself within the approval window and the longest grant.
	for i := 0; i < 30; i++ {
		w.clock = w.clock.Add(10 * time.Minute)
		if err := w.inst[i%2].Sweep(ctx); err != nil {
			w.breaks("a sweep that nothing disturbs fails: %v", err)
		}
		w.settled()
		for _, run := range w.runs {
			for _, j := range run.now() {
				if j.state == "running" {
					w.claim(w.inst[i%2], j, 0)
					if j.claimed != "" {
						if _, err := w.inst[i%2].Done(ctx, j.claimed, j.poll); err != nil {
							w.breaks("a job cannot end the request it took: %v", err)
						}
					}
					j.state = "over"
				}
			}
		}
		if w.broken != "" {
			return
		}
	}
	for _, run := range w.runs {
		for _, j := range run.now() {
			var g Gate
			_, err := getJSON(ctx, w.store, gateKey("prod", strconv.FormatInt(run.id, 10)), &g)
			if j.state == "held" && (err != nil || g.Answer != GateDropped) {
				w.breaks("the job of run %d attempt %d waits for good: the gate says %q %v", run.id, j.attempt, g.Answer, err)
			}
		}
	}
	w.leftPlans()
	for id, ends := range w.live {
		if w.clock.Before(ends) {
			w.breaks("grant %.7s is still there when everything is over", id)
		}
	}
}

// playGate runs a sequence in a new world. One that does not end has found two callers that wait
// for each other.
func playGate(fix *gateFixture, mode modelMode, ops []*modelOp) *gateModel {
	w := newGateModel(fix, mode)
	watch := time.AfterFunc(time.Minute, func() { panic(fmt.Sprintf("a sequence does not end: %+v %v", mode, ops)) })
	defer watch.Stop()
	for _, op := range ops {
		w.do(op)
		if op.Kind == "sweep" && op.N%3 != 2 && op.Mid == nil && op.Fail == "" && !op.Lost {
			w.settled()
		}
	}
	w.finale()
	return w
}

// modelKinds are the steps, each as often as it stands here.
var modelKinds = strings.Fields("ask ask ask keep keep keep hold hold hold deliver decide decide decide time time time sweep sweep sweep " +
	"claim claim claim finish finish rerun rerun pass cancel github cloud")

func randomOp(rng *rand.Rand, nested bool) *modelOp {
	op := &modelOp{Kind: modelKinds[rng.IntN(len(modelKinds))], N: rng.IntN(60), Inst: rng.IntN(2)}
	if rng.IntN(5) == 0 {
		op.Run = 1
	}
	if nested {
		return op
	}
	if rng.IntN(3) == 0 {
		op.At, op.Mid = 1+rng.IntN(24), randomOp(rng, true)
		if rng.IntN(4) != 0 {
			op.Mid.Run = op.Run
		}
	}
	if rng.IntN(6) == 0 {
		op.Fail = []string{"before", "after"}[rng.IntN(2)]
		op.FailAt, op.Fails = 1+rng.IntN(20), []int{1, 1, 2, 4, 1000}[rng.IntN(5)]
	}
	op.Lost = rng.IntN(12) == 0
	return op
}

// shorter takes out of a sequence whatever it does not need to break a rule.
func shorter(fix *gateFixture, mode modelMode, ops []*modelOp) []*modelOp {
	fails := func(try []*modelOp) bool { return playGate(fix, mode, try).broken != "" }
	for changed := true; changed; {
		changed = false
		for size := len(ops) / 2; size >= 1; size /= 2 {
			for i := 0; i+size <= len(ops); {
				try := append(append([]*modelOp{}, ops[:i]...), ops[i+size:]...)
				if fails(try) {
					ops, changed = try, true
				} else {
					i += size
				}
			}
		}
		for i, op := range ops {
			for _, simpler := range []func(*modelOp){
				func(o *modelOp) { o.Mid = nil }, func(o *modelOp) { o.Fail = "" }, func(o *modelOp) { o.Lost = false },
				func(o *modelOp) { o.Fails = 1 }, func(o *modelOp) { o.Inst = 0 }, func(o *modelOp) { o.Run = 0 },
			} {
				plain := *op
				simpler(&plain)
				if plain == *op {
					continue
				}
				try := append([]*modelOp{}, ops...)
				try[i] = &plain
				if fails(try) {
					ops, op, changed = try, &plain, true
				}
			}
		}
	}
	return ops
}

// TestGateModel looks for a sequence that breaks a rule of the gate:
//
//   - GitHub is told to start a job only for a grant that is made and has time left, whose plan
//     is kept, and which no job has taken. It is told to reject a job only if the run has no
//     request that could still serve it. A job that has taken its request is never rejected.
//   - A request is given to one job, of its own run, of its attempt or a later one, and only
//     for the plan that was approved. The plan goes to that job alone. While the job runs,
//     nobody else ends the request.
//   - After a sweep that nothing disturbs, no job waits whose request is decided, and every gate
//     with no answer is looked at by the next sweep and no other is.
//   - When the bad luck is over and time has passed, no job waits, no grant is left, and no plan
//     is kept for a request that has ended.
func TestGateModel(t *testing.T) {
	runs, seed := 250, uint64(1)
	if testing.Short() {
		runs = 50
	}
	if s := os.Getenv("UPDS_GATE_MODEL_RUNS"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil {
			t.Fatal(err)
		}
		runs = n
	}
	if s := os.Getenv("UPDS_GATE_MODEL_SEED"); s != "" {
		n, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		seed = n
	}
	// The pauses between two tries are not what is looked at here.
	event, update := eventPause, updatePause
	eventPause, updatePause = 0, 0
	defer func() { eventPause, updatePause = event, update }()
	fix := newGateFixture(t)
	for i := 0; i < runs; i++ {
		rng := rand.New(rand.NewPCG(seed+uint64(i), 0))
		mode := modelMode{SameDeployment: rng.IntN(3) == 0, Strict: rng.IntN(2) == 0, Silent: rng.IntN(5) == 0}
		ops := make([]*modelOp, 10+rng.IntN(40))
		for j := range ops {
			ops[j] = randomOp(rng, false)
		}
		if playGate(fix, mode, ops).broken == "" {
			continue
		}
		ops = shorter(fix, mode, ops)
		w := playGate(fix, mode, ops)
		t.Fatalf("seed %d, %+v: %s\n%s", seed+uint64(i), mode, w.broken, strings.Join(w.trace, "\n"))
	}
}

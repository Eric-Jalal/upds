package broker

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"strconv"
	"strings"
	"time"
)

// A gate: GitHub holds the job that applies.
//
// Without a gate the job that asks waits for the approval on a runner. With one, a workflow has
// two jobs. The first plans and asks, and ends. The second names a GitHub environment whose
// deployment protection rule is the broker's GitHub App, so GitHub does not start it, and no
// runner waits. GitHub asks the app about the job with a deployment_protection_rule event. The
// broker answers when the request of that run is decided: approved once the grant is made,
// rejected when the request ends in any other way. The job that then starts takes the request
// over with its own token (Claim), which shows that GitHub let it into the environment.
//
// Nothing here decides a grant. A grant is made by approvals of the request, as without a gate.
// The event only says that a job waits, and an event that is forged or sent again can at most
// make the broker tell GitHub what the request's state already is.
//
// A request goes through its target's gate only when it asks to (CreateInput.Gate). A request
// that does not is waited for by the job that made it, as on a target with no gate.

// Deployments answers GitHub's deployment protection rule. The GitHub App client is one.
type Deployments interface {
	// CallbackRun reads the workflow run out of an event's callback address, which has to be
	// this GitHub's own address for that repository.
	CallbackRun(callback, repo string) (int64, error)
	// ReviewDeployment answers for a run and an environment: approved, rejected, or with no
	// state a status report that leaves the job waiting.
	ReviewDeployment(ctx context.Context, repo string, run int64, environment, state, comment string) error
}

// What GitHub is told about a gate, and the words the broker keeps for itself.
const (
	GateApproved = "approved"
	GateRejected = "rejected"
	// GateWaiting: nothing was told yet. GateDropped: the answer could not be delivered.
	// GatePassed: the job got through with no answer of this service on record.
	GateWaiting = "waiting"
	GateDropped = "dropped"
	GatePassed  = "passed"
)

// How long an answer GitHub does not take is tried again, from the first try that failed. The
// sweep tries each time it comes by. A rejection is given up sooner: a job that is rejected is
// most often one that somebody cancelled, and GitHub then has nothing to take the answer for.
// The time is counted, not the tries: several instances of the service each sweep.
const (
	gateApprovalPatience  = time.Hour
	gateRejectionPatience = 10 * time.Minute
)

// maxGateNotes is how often the status report of a waiting job is tried.
const maxGateNotes = 3

// Gate is GitHub's question about one workflow run at one environment, and what was answered.
type Gate struct {
	Target      string `json:"target"`
	Repository  string `json:"repository"`
	Environment string `json:"environment"`
	Run         int64  `json:"run"`
	// Asked is when GitHub asked. Deployment and Delivery tell one asking from the next: a
	// job that is run again is asked about again.
	Asked      time.Time `json:"asked"`
	Deployment int64     `json:"deployment,omitempty"`
	Delivery   string    `json:"delivery,omitempty"`
	// What the event said about the run. Nothing rests on these.
	SHA   string `json:"sha,omitempty"`
	Ref   string `json:"ref,omitempty"`
	Event string `json:"event,omitempty"`
	// Answer is what GitHub was told (approved, rejected), or dropped when the answer could
	// not be delivered, or passed when the job got through with no answer on record. Empty
	// while the job waits. Request is the request the answer came from.
	Answer   string    `json:"answer,omitempty"`
	Why      string    `json:"why,omitempty"`
	Answered time.Time `json:"answered,omitzero"`
	Request  string    `json:"request,omitempty"`
	// Noted is the request a status report was posted for, in this asking.
	Noted     string `json:"noted,omitempty"`
	NoteTries int    `json:"note_tries,omitempty"`
	// Failing is when GitHub first did not take this asking's answer, Tries how many answers
	// it did not take, and Error what it said last.
	Failing time.Time `json:"failing,omitzero"`
	Tries   int       `json:"tries,omitempty"`
	Error   string    `json:"error,omitempty"`
}

// sameAsking reports whether two records are of one question of GitHub's.
func sameAsking(a, b *Gate) bool {
	return a.Asked.Equal(b.Asked) && a.Deployment == b.Deployment && a.Delivery == b.Delivery
}

// RequestGate is on a request that goes through a gate.
type RequestGate struct {
	// Environment is the GitHub environment the job that applies waits at, and Run the
	// workflow run the request belongs to.
	Environment string `json:"environment"`
	Run         int64  `json:"run"`
	// Released is when GitHub was told to start the job.
	Released time.Time `json:"released,omitzero"`
	// Claimed is when the job that applies took the request over, and ClaimedBy what its
	// token said about it. A request is taken once.
	Claimed   time.Time         `json:"claimed,omitzero"`
	ClaimedBy map[string]string `json:"claimed_by,omitempty"`
	// PlanKept is the size in bytes of the saved plan the service keeps for the job that
	// applies. Zero: it keeps none, and that job brings the plan itself.
	PlanKept int64 `json:"plan_kept,omitempty"`
}

// runLink says which request is the one of a run, for a target with a gate.
type runLink struct {
	Request string `json:"request"`
	Attempt string `json:"attempt"`
}

func gateKey(target string, run int64) string     { return fmt.Sprintf("gate/%s/%d.json", target, run) }
func gateOpenKey(target string, run int64) string { return fmt.Sprintf("gate-open/%s/%d", target, run) }
func gateRunKey(target string, run int64) string {
	return fmt.Sprintf("gate-run/%s/%d.json", target, run)
}

// gatePlanKey is where the saved plan of a request at a gate is kept, sealed. It lies beside the
// plans of the comment flow, so that whatever clears those from the store clears these too.
func gatePlanKey(target, id string) string { return "plans/" + target + "/gate-" + id + ".bin" }

// runNumber reads GitHub's workflow run out of a token's claims.
func runNumber(run map[string]string) (int64, bool) {
	id := run["run_id"]
	if id == "" || len(id) > 18 || id[0] == '0' || strings.Trim(id, "0123456789") != "" {
		return 0, false
	}
	n, err := strconv.ParseInt(id, 10, 64)
	return n, err == nil
}

// sameRun reports whether a token speaks for the workflow run a request was made by.
func sameRun(r *Request, run map[string]string) bool {
	for _, claim := range []string{"iss", "repository", "run_id"} {
		if run[claim] == "" || run[claim] != r.Run[claim] {
			return false
		}
	}
	// A repository can be renamed and its name taken by another: the number stays.
	return run["repository_id"] == r.Run["repository_id"]
}

// runRequest reads which request is the one of a run at a target's gate: the version of the
// link, for a write that depends on it, and the request, if the link names one that is stored.
func (s *Service) runRequest(ctx context.Context, target string, run int64) (ver string, r *Request, err error) {
	var link runLink
	ver, err = getJSON(ctx, s.Store, gateRunKey(target, run), &link)
	if errors.Is(err, ErrNotFound) {
		return "", nil, nil
	} else if err != nil {
		return "", nil, err
	}
	r, err = s.Get(ctx, link.Request)
	var gone *Error
	if errors.As(err, &gone) && gone.Status == 404 {
		return ver, nil, nil // the request the link names was never stored
	}
	return ver, r, err
}

// rival says that a run has a request at the gate already, in the same attempt.
func rival(t *Target, earlier *Request) error {
	return refuse(409, "this run already has a request at the gate of target %s, and it is %s. One job of a run asks at a gate: give each job its own target, or let the jobs wait themselves by asking without --gate", t.Name, earlier.Status)
}

// gateCheck looks at a request that asks to go through its target's gate, before anything is
// written. The request has to be an apply, of a target with a gate, by a token that names
// GitHub's run, and its run has no other request at the gate in the same attempt. The request
// is marked as one of the gate. A request that does not ask is left as it is.
func (s *Service) gateCheck(ctx context.Context, t *Target, in CreateInput, r *Request) error {
	if !in.Gate {
		return nil
	}
	if t.Gate == nil {
		return refuse(422, "target %s has no gate, so nothing would start the job that applies. Ask without --gate and let this job wait, or give the target a gate in the approval service's policy", t.Name)
	}
	if r.Phase != PhaseApply {
		return refuse(400, "a gate is for the apply: the reads of a plan are waited for by the job that asks")
	}
	run, ok := runNumber(r.Run)
	if !ok || r.Run["run_attempt"] == "" || r.Run["repository"] == "" {
		return refuse(422, "target %s has a gate, which goes by GitHub's workflow run: this token names no repository, run_id and run_attempt", t.Name)
	}
	_, earlier, err := s.runRequest(ctx, t.Name, run)
	if err != nil {
		return err
	}
	if earlier != nil && !Final(earlier.Status) && earlier.Run["run_attempt"] == r.Run["run_attempt"] {
		return rival(t, earlier)
	}
	r.Gate = &RequestGate{Environment: t.Gate.Environment, Run: run}
	return nil
}

// gateJoin makes a request that is stored the request of its run, and ends the one an earlier
// attempt of the run left behind, with its grant. It comes after the request is stored: a
// request that could not be made ends nothing and is named by no link.
func (s *Service) gateJoin(ctx context.Context, t *Target, r *Request) error {
	key := gateRunKey(t.Name, r.Gate.Run)
	for try := 0; try < 8; try++ {
		ver, earlier, err := s.runRequest(ctx, t.Name, r.Gate.Run)
		if err != nil {
			return err
		}
		live := earlier != nil && earlier.ID != r.ID && !Final(earlier.Status)
		if live && earlier.Run["run_attempt"] == r.Run["run_attempt"] {
			return rival(t, earlier) // two jobs of the attempt asked at the same moment
		}
		if _, err := putJSON(ctx, s.Store, key, runLink{Request: r.ID, Attempt: r.Run["run_attempt"]}, ver); errors.Is(err, ErrConflict) {
			continue // another request of the run came in at the same moment: look again
		} else if err != nil {
			return err
		}
		if live {
			// The run was started again. What its earlier attempt left is ended. If that fails,
			// the new request stands all the same, and the earlier grant runs out by itself.
			left, err := s.leave(ctx, earlier.ID, StatusSuperseded, "the run was started again", "the run was started again")
			if err != nil {
				s.Log.Error("the request an earlier attempt left could not be ended", "event", "gate.left", "request", earlier.ID, "later", r.ID, "error", err.Error())
			}
			s.forgetPlanOf(ctx, left)
		}
		return nil
	}
	return refuse(409, "another request of this run for target %s is being made at the same moment", t.Name)
}

// gateTarget finds the target whose gate is an environment of a repository. GitHub takes the
// name of an environment without regard to case.
func gateTarget(p *Policy, repository, environment string) *Target {
	for _, t := range p.Targets {
		if t.Gate != nil && t.Claims["repository"] == repository && strings.EqualFold(t.Gate.Environment, environment) {
			return t
		}
	}
	return nil
}

// GateEvent is what a deployment_protection_rule event says: GitHub holds a job and asks.
type GateEvent struct {
	// Delivery is the event's own id (the header X-GitHub-Delivery).
	Delivery     string
	Installation int64
	Repository   string
	Environment  string
	// Callback is the event's deployment_callback_url. The run is read out of it.
	Callback   string
	Deployment int64
	SHA        string
	Ref        string
	Event      string
}

// eventText is what is kept of a text an event carries: bounded, and with nothing that could
// break a line of the log or the record.
func eventText(s string, limit int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if len(s) > limit {
		s = s[:limit]
	}
	return strings.ToValidUTF8(s, "")
}

// GateAsked takes GitHub's question about a job it holds, writes it down and answers it if the
// request of the run is decided already. It returns what was answered: approved, rejected,
// waiting, passed or dropped.
//
// The question is written down first, and waits for nothing to do so: GitHub does not send an
// event twice by itself, and a question that is not written down is a job that waits for good.
// The time GitHub gives for an event (ctx) is spent on the answer only.
func (s *Service) GateAsked(ctx context.Context, ev GateEvent) (string, error) {
	if s.Deployments == nil || s.Config.GitHub == nil {
		return "", refuse(404, "this approval service has no gate")
	}
	if ev.Installation != s.Config.GitHub.InstallationID {
		s.Log.Warn("an event of another installation of the app", "event", "gate.ignored", "installation", ev.Installation, "delivery", eventText(ev.Delivery, 64))
		return "", refuse(403, "this event is of another installation of the app")
	}
	if !repositoryName.MatchString(ev.Repository) || ev.Environment == "" || len(ev.Environment) > 255 {
		return "", refuse(400, "the event names no repository and environment")
	}
	run, err := s.Deployments.CallbackRun(ev.Callback, ev.Repository)
	if err != nil {
		s.Log.Warn("an event with a callback address that is not GitHub's", "event", "gate.refused", "repository", ev.Repository, "delivery", eventText(ev.Delivery, 64))
		return "", refuse(400, "%v", err)
	}
	// From here on what is written is written whether or not GitHub still listens.
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	p, err := s.Policy(wctx)
	if err != nil {
		return "", err
	}
	t := gateTarget(p, ev.Repository, ev.Environment)
	if t == nil {
		// The app is the rule of an environment no target has as its gate. Left unanswered,
		// the job would wait for good.
		const why = "upds: the approval service has no target with this repository and environment as its gate."
		s.Log.Warn("asked about an environment that is no target's gate", "event", "gate.unknown", "repository", ev.Repository,
			"environment", eventText(ev.Environment, 255), "run", run)
		if err := s.Deployments.ReviewDeployment(ctx, ev.Repository, run, ev.Environment, GateRejected, why); err != nil {
			s.Log.Error("the rejection of a job at an unknown environment did not reach GitHub", "event", "gate.failed", "repository", ev.Repository, "run", run, "error", err.Error())
			return "", err
		}
		return GateRejected, nil
	}
	// The environment is kept as GitHub wrote it, and GitHub is answered in its own spelling.
	// It is the target's gate, give or take the case of its letters.
	asked := Gate{
		Target: t.Name, Repository: ev.Repository, Environment: ev.Environment, Run: run, Asked: s.now(),
		Deployment: ev.Deployment, Delivery: eventText(ev.Delivery, 64),
		SHA: eventText(ev.SHA, 64), Ref: eventText(ev.Ref, 255), Event: eventText(ev.Event, 64),
	}
	key := gateKey(t.Name, run)
	again := false
	_, err = update(wctx, s.Store, key, func(g *Gate) error {
		// The same asking, delivered again: what is written stays, and so does its answer.
		again = (asked.Deployment != 0 && asked.Deployment == g.Deployment) || (asked.Delivery != "" && asked.Delivery == g.Delivery)
		if !again {
			*g = asked
		}
		return nil
	})
	if errors.Is(err, ErrNotFound) {
		_, err = putJSON(wctx, s.Store, key, asked, "")
		if errors.Is(err, ErrConflict) {
			err = nil // the same event, taken twice at one moment: one of the two wrote it
		}
	}
	if err == nil {
		// Marked as open for the sweep, also when the event comes again: the mark may be
		// missing if the service stopped between the two writes the first time. The mark of a
		// gate that has its answer is taken away again where the gate is settled.
		_, err = s.Store.Put(wctx, gateOpenKey(t.Name, run), []byte("{}"), "")
		if errors.Is(err, ErrConflict) {
			err = nil // open already
		}
	}
	if err != nil {
		return "", err
	}
	if !again {
		s.Log.Info("GitHub holds a job and asks", "event", "gate.asked", "target", t.Name, "repository", ev.Repository, "environment", asked.Environment,
			"run", run, "deployment", ev.Deployment, "delivery", asked.Delivery)
	}
	answer, err := s.settleGate(ctx, t.Name, run)
	if err != nil {
		// The question is written down, and the sweep tries the answer again: GitHub's event
		// has arrived, whatever became of the answer.
		s.Log.Error("a gate could not be answered now; the sweep tries again", "event", "gate.failed", "target", t.Name, "run", run, "error", err.Error())
		return GateWaiting, nil
	}
	return answer, nil
}

// settleRequest answers the gate a request goes through, if GitHub has asked, and deletes the
// plan kept for a request that has ended. It is called whenever a request may have changed its
// state. It never fails its caller: what could not be done now is done by the sweep.
func (s *Service) settleRequest(ctx context.Context, r *Request) {
	s.forgetPlanOf(ctx, r)
	if r == nil || r.Gate == nil || r.Kind == KindPolicy || s.Deployments == nil {
		return
	}
	// The caller's page or run may be gone by now. The answer is given all the same.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
	defer cancel()
	if _, err := s.settleGate(ctx, r.Target, r.Gate.Run); err != nil {
		s.Log.Error("a gate could not be answered now; the sweep tries again", "event", "gate.failed", "request", r.ID, "target", r.Target, "run", r.Gate.Run, "error", err.Error())
	}
}

// gateSlot is the place of a gate among the service's slots. One caller at a time settles the
// gates of a slot, so that one service does not send the same answer twice. Many gates share a
// slot, and a caller waits for one no longer than its own time allows. Nothing rests on the
// slots for being right: what is written is written on the condition that it is still the
// same asking, and several instances of the service have no slot in common at all.
func (s *Service) gateSlot(target string, run int64) chan struct{} {
	s.gateOnce.Do(func() {
		for i := range s.gateSlots {
			s.gateSlots[i] = make(chan struct{}, 1)
		}
	})
	h := fnv.New32a()
	fmt.Fprintf(h, "%s/%d", target, run)
	return s.gateSlots[h.Sum32()%uint32(len(s.gateSlots))]
}

// settleGate answers GitHub's question about a run, if it has asked and has no answer yet, and
// if the request of the run is decided.
func (s *Service) settleGate(ctx context.Context, target string, run int64) (string, error) {
	if s.Deployments == nil {
		return "", nil
	}
	slot := s.gateSlot(target, run)
	select {
	case slot <- struct{}{}:
		defer func() { <-slot }()
	case <-ctx.Done():
		return "", fmt.Errorf("another gate is being answered: %w", ctx.Err())
	}
	var g Gate
	if _, err := getJSON(ctx, s.Store, gateKey(target, run), &g); errors.Is(err, ErrNotFound) {
		return "", nil // GitHub has not asked about this run
	} else if err != nil {
		return "", err
	}
	if g.Answer != "" {
		_ = s.Store.Delete(context.WithoutCancel(ctx), gateOpenKey(target, run))
		return g.Answer, nil
	}
	p, err := s.Policy(ctx)
	if err != nil {
		return "", err
	}
	v, err := s.gateVerdict(ctx, p, &g)
	if err != nil {
		return "", err
	}
	switch {
	case v.state == "":
		s.noteGate(ctx, &g, v)
		return GateWaiting, nil
	case v.told:
		return s.writeAnswer(context.WithoutCancel(ctx), &g, v)
	}
	return s.answerGate(ctx, &g, v)
}

// gateVerdict is what to tell GitHub about a gate.
type gateVerdict struct {
	state   string   // approved, rejected, or passed. Empty: nothing to tell yet
	comment string   // what GitHub shows with the answer, or with the job while it waits
	request *Request // the request the verdict is taken from, if there is one
	// history is a line for the request's own history, written with a status report.
	history string
	// told: GitHub has the answer already, or needs none. It is only written down.
	told bool
}

// gateVerdict reads the verdict off the request of the gate's run.
//
// What goes to GitHub is shown on the page of the run, which for a public repository anyone can
// read. So it says the state in plain words, and names nobody and no permission.
func (s *Service) gateVerdict(ctx context.Context, p *Policy, g *Gate) (gateVerdict, error) {
	reject := func(r *Request, format string, a ...any) (gateVerdict, error) {
		return gateVerdict{state: GateRejected, comment: "upds: " + fmt.Sprintf(format, a...), request: r}, nil
	}
	t := p.Target(g.Target)
	if t == nil || t.Gate == nil || !strings.EqualFold(t.Gate.Environment, g.Environment) || t.Claims["repository"] != g.Repository {
		return reject(nil, "the target of this environment is gone from the approval service, or it has another gate now.")
	}
	const again = "Run the workflow again from the job that plans."
	window := time.Duration(s.Config.ApprovalWindow)
	late := s.now().Sub(g.Asked) > window
	none := func() (gateVerdict, error) {
		if late {
			return reject(nil, "no request for this run reached the approval service within %s. The job that plans asks with: upds request plan.json --plan-file tf.plan --gate", human(window))
		}
		return gateVerdict{}, nil // the job that asks may still be on its way
	}
	_, r, err := s.runRequest(ctx, g.Target, g.Run)
	if err != nil {
		return gateVerdict{}, err
	}
	if r == nil || r.Gate == nil || r.Target != g.Target || r.Gate.Run != g.Run || r.Run["repository"] != g.Repository {
		return none() // no request of this gate: nothing is read off anything else
	}
	// What happened to the request since GitHub asked this time, and what before.
	since := func(at time.Time) bool { return !at.IsZero() && !at.Before(g.Asked) }
	before := func(at time.Time) bool { return !at.IsZero() && at.Before(g.Asked) }
	switch {
	case since(r.Gate.Released):
		// GitHub was told to start the job, and that could not be written down here. It is
		// written down now, and nothing is told a second time.
		return gateVerdict{state: GateApproved, comment: "upds: the request of this run was approved and its grant is made.", request: r, told: true}, nil
	case since(r.Gate.Claimed):
		// The job runs, and took the request over, with no answer of this service on record:
		// someone with the right let it pass the environment's rules, or the answer was
		// delivered and nothing of it could be written. A job that runs is not rejected.
		return gateVerdict{state: GatePassed, comment: "the job that applies took the request over with no answer of this service on record", request: r, told: true}, nil
	case before(r.Gate.Released), before(r.Gate.Claimed), Final(r.Status) && before(r.Ended):
		// The request is of an earlier asking: it let a job go, was taken, or ended before
		// GitHub asked this time. The run was started again, and the job that plans may be on
		// its way to ask again, however the workflow orders its jobs. So this job waits for a
		// new request as long as a first one would be waited for.
		was := "is " + r.Status
		if !Final(r.Status) {
			was = "was used by a job of an earlier attempt"
		}
		if late {
			return reject(nil, "the request this run made earlier %s, and no new one reached the approval service within %s. %s", was, human(window), again)
		}
		note := fmt.Sprintf("upds: the request this run made earlier %s. This job waits for the job that plans to ask again, and is rejected if it has not within %s of the job's start.", was, human(window))
		return gateVerdict{comment: note, request: r}, nil
	}
	switch r.Status {
	case StatusGranted:
		if r.Grant != nil && s.now().After(r.Grant.Expires) {
			// The sweep has not come by yet to write it down.
			return reject(r, "the grant of this run's request ran out before the job started. %s", again)
		}
		return gateVerdict{state: GateApproved, comment: "upds: the request of this run was approved and its grant is made.", request: r}, nil
	case StatusPending, StatusGranting:
		note := fmt.Sprintf("upds: waiting for the approval of %d permissions on target %s. Review and approve: %s", len(r.Permissions), r.Target, s.ApproveURL(r.ID))
		history := fmt.Sprintf("GitHub holds the job that applies at the environment %s until this request is granted", g.Environment)
		return gateVerdict{comment: note, request: r, history: history}, nil
	case StatusDenied:
		return reject(r, "the request of this run was denied.")
	case StatusFailed:
		return reject(r, "the request of this run was approved, but the grant could not be made. The approval service's log says why.")
	case StatusExpired:
		if r.Grant != nil {
			return reject(r, "the grant of this run's request ran out before the job started. %s", again)
		}
		return reject(r, "nobody decided on the request of this run in time. %s", again)
	case StatusWithdrawn:
		return reject(r, "the request of this run was withdrawn.")
	case StatusSuperseded:
		return reject(r, "the request of this run was replaced by a later one, or its target changed. %s", again)
	}
	return reject(r, "the grant of this run's request has ended. %s", again)
}

// noteGate posts a status report for a job that waits, once for each request: the page of the
// run then says where to approve, or what the job waits for. A report that does not reach
// GitHub costs nothing but the hint.
func (s *Service) noteGate(ctx context.Context, g *Gate, v gateVerdict) {
	if v.request == nil || v.comment == "" || g.Noted == v.request.ID || g.NoteTries >= maxGateNotes {
		return
	}
	err := s.Deployments.ReviewDeployment(ctx, g.Repository, g.Run, g.Environment, "", v.comment)
	wctx := context.WithoutCancel(ctx)
	if _, uerr := update(wctx, s.Store, gateKey(g.Target, g.Run), func(x *Gate) error {
		switch {
		case !sameAsking(x, g):
		case err != nil:
			x.NoteTries++
		default:
			x.Noted = v.request.ID
		}
		return nil
	}); uerr != nil {
		s.Log.Warn("a gate's record could not be written", "event", "gate.unrecorded", "target", g.Target, "run", g.Run, "error", uerr.Error())
	}
	if err != nil {
		s.Log.Warn("the status report of a waiting job did not reach GitHub", "event", "gate.note_failed", "target", g.Target, "run", g.Run, "error", err.Error())
		return
	}
	s.Log.Info("GitHub holds the job", "event", "gate.waiting", "target", g.Target, "run", g.Run, "request", v.request.ID)
	if v.history != "" {
		s.gateEvent(wctx, v.request.ID, time.Time{}, v.history)
	}
}

// gateEvent writes a line into a request's history, once, and with a time, when GitHub was told
// to start its job.
func (s *Service) gateEvent(ctx context.Context, id string, released time.Time, what string) {
	if _, err := update(ctx, s.Store, "requests/"+id+".json", func(x *Request) error {
		if x.Gate != nil && !released.IsZero() {
			x.Gate.Released = released
		}
		for _, ev := range x.Events {
			if ev.What == what {
				return nil // written by an earlier try
			}
		}
		x.event(s.now(), what)
		return nil
	}); err != nil {
		s.Log.Warn("a request's history could not be written", "event", "gate.unrecorded", "request", id, "error", err.Error())
	}
}

// answerGate tells GitHub the verdict and writes down what became of it. An answer GitHub does
// not take is tried again by the sweep, and given up after a time.
func (s *Service) answerGate(ctx context.Context, g *Gate, v gateVerdict) (string, error) {
	err := s.Deployments.ReviewDeployment(ctx, g.Repository, g.Run, g.Environment, v.state, v.comment)
	// Whatever GitHub said is written down with time of its own. The caller's time may be
	// over by now, and an answer that was delivered and not written down would be given again,
	// or contradicted.
	wctx := context.WithoutCancel(ctx)
	if err == nil {
		return s.writeAnswer(wctx, g, v)
	}
	id := ""
	if v.request != nil {
		id = v.request.ID
	}
	now := s.now()
	patience := gateApprovalPatience
	if v.state == GateRejected {
		patience = gateRejectionPatience
	}
	dropped, told := false, ""
	if _, uerr := update(wctx, s.Store, gateKey(g.Target, g.Run), func(x *Gate) error {
		dropped, told = false, ""
		if !sameAsking(x, g) {
			return nil // GitHub has asked anew in the meantime: this try is not that asking's
		}
		if told = x.Answer; told != "" {
			// Another instance of the service delivered the answer in the meantime, and
			// GitHub has nothing left to take this one for.
			return nil
		}
		if x.Failing.IsZero() {
			x.Failing = now
		}
		x.Tries++
		x.Error = eventText(err.Error(), 300)
		if dropped = now.Sub(x.Failing) >= patience; dropped {
			x.Answer, x.Why, x.Answered, x.Request = GateDropped, "GitHub did not take the answer "+v.state, now, id
		}
		return nil
	}); uerr != nil {
		return "", errors.Join(err, uerr)
	}
	if told != "" {
		return told, nil
	}
	if dropped {
		_ = s.Store.Delete(wctx, gateOpenKey(g.Target, g.Run))
		level := slog.LevelError
		if v.state == GateRejected {
			level = slog.LevelWarn
		}
		s.Log.Log(wctx, level, "a gate is given up: GitHub did not take its answer. If the job still waits, it waits until someone cancels it or runs it again", "event", "gate.dropped",
			"target", g.Target, "repository", g.Repository, "run", g.Run, "answer", v.state, "request", id, "after", human(patience), "error", err.Error())
		return GateDropped, nil
	}
	return "", fmt.Errorf("telling GitHub %s for run %d of %s: %w", v.state, g.Run, g.Repository, err)
}

// writeAnswer writes down an answer GitHub has, in the request's history and in the gate, if
// the gate is still of the same asking.
func (s *Service) writeAnswer(ctx context.Context, g *Gate, v gateVerdict) (string, error) {
	id := ""
	if v.request != nil {
		id = v.request.ID
	}
	now := s.now()
	if id != "" {
		switch v.state {
		case GateApproved:
			s.gateEvent(ctx, id, now, fmt.Sprintf("GitHub was told to start the job that applies at the environment %s", g.Environment))
		case GateRejected:
			s.gateEvent(ctx, id, time.Time{}, fmt.Sprintf("GitHub was told to reject the job that waits at the environment %s", g.Environment))
		case GatePassed:
			s.gateEvent(ctx, id, time.Time{}, fmt.Sprintf("the job that applies got through the environment %s with no answer of this service on record", g.Environment))
		}
	}
	same := false
	if _, err := update(ctx, s.Store, gateKey(g.Target, g.Run), func(x *Gate) error {
		if same = sameAsking(x, g); same {
			x.Answer, x.Why, x.Answered, x.Request, x.Error = v.state, v.comment, now, id, ""
		}
		return nil
	}); err != nil {
		return "", err // told, and not written down: the next look finds it in the request
	}
	if !same {
		return GateWaiting, nil // GitHub has asked anew: that asking is looked at by itself
	}
	_ = s.Store.Delete(ctx, gateOpenKey(g.Target, g.Run))
	s.Log.Info("a gate has its answer", "event", "gate."+v.state, "target", g.Target, "repository", g.Repository, "environment", g.Environment,
		"run", g.Run, "request", id, "why", v.comment, "told_before", v.told)
	return v.state, nil
}

// sweepGates looks at every gate that has no answer yet: a request may have ended meanwhile, an
// answer may not have reached GitHub, or no request came for the run at all.
func (s *Service) sweepGates(ctx context.Context) error {
	if s.Deployments == nil {
		return nil
	}
	keys, err := s.Store.List(ctx, "gate-open/")
	if err != nil {
		return err
	}
	var errs []error
	for _, key := range keys {
		target, id, ok := strings.Cut(strings.TrimPrefix(key, "gate-open/"), "/")
		run, perr := strconv.ParseInt(id, 10, 64)
		if !ok || perr != nil {
			continue
		}
		// Each gate gets its own time: GitHub being slow for one does not hold up the rest
		// for long.
		one, cancel := context.WithTimeout(ctx, 15*time.Second)
		_, err := s.settleGate(one, target, run)
		cancel()
		if err != nil {
			errs = append(errs, fmt.Errorf("gate %s of run %d: %w", target, run, err))
		}
	}
	return errors.Join(errs...)
}

// ClaimInput is what the job that applies sends to take its run's request over.
type ClaimInput struct {
	Target string `json:"target"`
	// PlanSHA256 is the digest of the saved plan the job is about to apply. A job that holds
	// no plan leaves it out, and gets the plan the service keeps.
	PlanSHA256 string `json:"plan_sha256,omitempty"`
}

// KeepPlan keeps the saved plan of a request at a gate for the job that applies, sealed with the
// service's key. The asking job sends it, and proves the request with its poll token.
//
// A saved plan holds sensitive values in the clear. Kept here, it is not left as an artifact of
// the run: GitHub lets anyone with read access to a repository download its artifacts, and a
// public repository is read by everyone. And the job that applies gets the very bytes that were
// approved: the plan has to have the digest the request was made with, which is the digest the
// approval page shows.
func (s *Service) KeepPlan(ctx context.Context, keys *Keys, id, poll string, plan []byte) (*Request, error) {
	r, err := s.ForPipeline(ctx, id, poll)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(plan)
	switch {
	case r.Gate == nil:
		return nil, refuse(409, "this request does not go through a gate: its job holds the plan itself")
	case Final(r.Status):
		return nil, refuse(409, "this request is %s", r.Status)
	case !r.Gate.Claimed.IsZero():
		return nil, refuse(409, "this request was taken over by the job that applies")
	case subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(r.PlanSHA256)) != 1:
		return nil, refuse(409, "this is not the plan the request was made for (SHA-256 %s)", r.PlanSHA256)
	}
	sealed, err := keys.SealBytes(plan, "gate-plan:"+r.ID)
	if err != nil {
		return nil, err
	}
	// Written once. The same plan sent again finds it there.
	if _, err := s.Store.Put(ctx, gatePlanKey(r.Target, r.ID), sealed, ""); err != nil && !errors.Is(err, ErrConflict) {
		return nil, err
	}
	ended := false
	out, err := update(ctx, s.Store, "requests/"+r.ID+".json", func(x *Request) error {
		if ended = Final(x.Status); ended || x.Gate == nil || x.Gate.PlanKept > 0 {
			return nil
		}
		x.Gate.PlanKept = int64(len(plan))
		x.event(s.now(), "the saved plan is kept here, sealed, for the job that applies")
		return nil
	})
	if err != nil {
		return nil, err
	}
	if ended {
		// The request ended while the plan was on its way. Nobody will ask for the plan, and
		// whatever deletes the plans of ended requests may have come by already.
		if err := s.Store.Delete(context.WithoutCancel(ctx), gatePlanKey(r.Target, r.ID)); err != nil {
			s.Log.Warn("a kept plan could not be deleted", "event", "gate.plan_left", "request", r.ID, "error", err.Error())
		}
		return nil, refuse(409, "this request is %s", out.Status)
	}
	s.Log.Info("plan kept", "event", "gate.plan_kept", "request", r.ID, "target", r.Target, "bytes", len(plan))
	return out, nil
}

// KeptPlan hands the saved plan to the job that took the request over, with its digest. Only
// that job gets it: the poll token after a claim is the claiming job's.
func (s *Service) KeptPlan(ctx context.Context, keys *Keys, id, poll string) ([]byte, string, error) {
	r, err := s.ForPipeline(ctx, id, poll)
	if err != nil {
		return nil, "", err
	}
	switch {
	case r.Gate == nil || r.Gate.PlanKept == 0:
		return nil, "", refuse(404, "the approval service keeps no plan for this request")
	case r.Gate.Claimed.IsZero():
		return nil, "", refuse(403, "the plan is handed to the job that applies, once it has taken the request over")
	case Final(r.Status):
		return nil, "", refuse(409, "this request is %s", r.Status)
	}
	sealed, _, err := s.Store.Get(ctx, gatePlanKey(r.Target, r.ID))
	if errors.Is(err, ErrNotFound) {
		return nil, "", refuse(404, "the plan of this request is no longer kept")
	} else if err != nil {
		return nil, "", err
	}
	plan, err := keys.OpenBytes(sealed, "gate-plan:"+r.ID)
	if err != nil {
		return nil, "", err
	}
	if sum := sha256.Sum256(plan); hex.EncodeToString(sum[:]) != r.PlanSHA256 {
		return nil, "", fmt.Errorf("the plan kept for request %s does not have the request's digest", r.ID)
	}
	s.Log.Info("plan handed over", "event", "gate.plan_fetched", "request", r.ID, "target", r.Target, "bytes", len(plan))
	return plan, r.PlanSHA256, nil
}

// forgetPlanOf deletes the plan kept for a request that has ended. A plan is of no use to
// anyone then, and it holds sensitive values.
func (s *Service) forgetPlanOf(ctx context.Context, r *Request) {
	if r == nil || r.Gate == nil || r.Gate.PlanKept == 0 || !Final(r.Status) {
		return
	}
	if err := s.Store.Delete(context.WithoutCancel(ctx), gatePlanKey(r.Target, r.ID)); err != nil {
		s.Log.Warn("a kept plan could not be deleted", "event", "gate.plan_left", "request", r.ID, "error", err.Error())
	}
}

// Claim hands a run's request to the job that applies. The job proves with its own token that
// it belongs to the same run and attempt as the request, and that it runs in the gate's
// environment: GitHub puts the environment into the token of a job it let in. The plan the job
// holds has to be the one that was approved. The job gets a poll token of its own, and the one
// the asking job got stops working. A request is taken once.
func (s *Service) Claim(ctx context.Context, token string, in ClaimInput) (*Request, string, error) {
	claims, err := s.Verifiers.Verify(ctx, token)
	if err != nil {
		return nil, "", refuse(401, "%v", err)
	}
	run := flatten(claims)
	p, err := s.Policy(ctx)
	if err != nil {
		return nil, "", err
	}
	t := p.Target(in.Target)
	if t == nil {
		return nil, "", refuse(404, "no target %q", in.Target)
	}
	refused := func(status int, format string, a ...any) (*Request, string, error) {
		err := refuse(status, format, a...)
		s.Log.Warn("claim refused", "event", "request.claim_refused", "target", t.Name, "reason", err.Error(), "sub", run["sub"], "run", run["run_id"])
		return nil, "", err
	}
	if t.Gate == nil {
		return refused(404, "target %q has no gate: its requests are waited for by the job that asks", t.Name)
	}
	if ok, why := t.Matches(run); !ok {
		return refused(403, "this pipeline may not ask for target %q: %s", t.Name, why)
	}
	if !strings.EqualFold(run["environment"], t.Gate.Environment) {
		return refused(403, "this job does not run in the GitHub environment %s, the gate of target %s. Name it in the job (environment: %s)", t.Gate.Environment, t.Name, t.Gate.Environment)
	}
	number, ok := runNumber(run)
	if !ok {
		return refused(422, "this token names no workflow run (run_id)")
	}
	if in.PlanSHA256 != "" && !hexPattern(in.PlanSHA256) {
		return refused(400, "plan_sha256: the SHA-256 of the saved plan, in hexadecimal digits")
	}
	var link runLink
	if _, err := getJSON(ctx, s.Store, gateRunKey(t.Name, number), &link); errors.Is(err, ErrNotFound) {
		return refused(404, "this run has made no request at the gate of target %s. The job that plans asks with: upds request plan.json --plan-file tf.plan --gate", t.Name)
	} else if err != nil {
		return nil, "", err
	}
	poll := newToken(32)
	now := s.now()
	r, err := update(ctx, s.Store, "requests/"+link.Request+".json", func(r *Request) error {
		switch {
		case r.Gate == nil || r.Target != t.Name || !sameRun(r, run):
			return refuse(404, "this run has made no request at the gate of target %s", t.Name)
		case !strings.EqualFold(r.Gate.Environment, t.Gate.Environment):
			return refuse(409, "the gate of target %s changed after the request was made. Run the workflow again from the job that plans", t.Name)
		case r.Run["run_attempt"] != run["run_attempt"]:
			return refuse(409, "the request was made by attempt %s of this run, and this job is of attempt %s. Run the workflow again from the job that plans", r.Run["run_attempt"], run["run_attempt"])
		case Final(r.Status):
			return refuse(409, "the request of this run is %s. Run the workflow again from the job that plans", r.Status)
		case r.Status == StatusGranted && r.Grant != nil && now.After(r.Grant.Expires):
			return refuse(409, "the grant of this run's request has run out. Run the workflow again from the job that plans")
		case !r.Gate.Claimed.IsZero():
			return refuse(409, "the request of this run was taken by a job already. A request is taken once")
		case in.PlanSHA256 == "" && r.Gate.PlanKept == 0:
			return refuse(409, "the approval service keeps no plan for this request, so this job has to bring the saved plan and name its SHA-256")
		case in.PlanSHA256 != "" && subtle.ConstantTimeCompare([]byte(r.PlanSHA256), []byte(in.PlanSHA256)) != 1:
			return refuse(409, "the plan this job holds is not the plan the request was made for (SHA-256 %s). Nothing is handed over", r.PlanSHA256)
		}
		r.Gate.Claimed = now
		r.Gate.ClaimedBy = map[string]string{}
		for _, claim := range []string{"sub", "environment", "run_attempt", "job_workflow_ref", "runner_environment", "actor", "triggering_actor"} {
			if v := run[claim]; v != "" {
				r.Gate.ClaimedBy[claim] = v
			}
		}
		r.PollHash = digest(poll)
		r.event(now, fmt.Sprintf("taken over by the job that applies, in the environment %s", t.Gate.Environment))
		return nil
	})
	if errors.Is(err, ErrNotFound) {
		return refused(404, "this run has made no request at the gate of target %s", t.Name)
	}
	var e *Error
	if errors.As(err, &e) {
		return refused(e.Status, "%s", e.Msg)
	}
	if err != nil {
		return nil, "", err
	}
	s.Log.Info("request claimed", "event", "request.claimed", "request", r.ID, "target", t.Name, "run", number, "attempt", run["run_attempt"],
		"environment", t.Gate.Environment, "status", r.Status)
	return r, poll, nil
}

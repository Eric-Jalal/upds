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
	"regexp"
	"slices"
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
//
// A run can be started again, in whole or in part, and GitHub counts its attempts. A request
// stands for one apply: the first job of its run that takes it, of the attempt it was made in or
// a later one. What a job that is asked about may still use is read off the request and the
// attempt the job is of.
//
// The store has no transactions. Four things here are written in two steps. Each pair has an
// order, and something that makes up for a stop between the two.
//
//   - The request, then the link that makes it the request of its run (Create, gateJoin). A
//     request that could not be linked is withdrawn. A link names no request that is not stored.
//   - The gate, then the mark that keeps it open for the sweep (writeAsking). Each asking has a
//     mark of its own, so taking one away never touches another's. The mark is put each time
//     GitHub asks, also when it asks the same again. Where the service stops between the two,
//     GitHub's event has failed, and GitHub shows it as one that can be sent again. And a mark
//     of an earlier asking is handed on by the sweep before it goes.
//   - The saved plan, then the request's word that it is kept (KeepPlan). GitHub is told to
//     start the job only on that word, and a plan the request does not own up to is handed to
//     nobody. Whatever the request says, its end deletes the plan.
//   - The answer to GitHub, then its record: in the request first, with the asking it was given
//     to, then in the gate (answerGate, writeAnswer). An approval that is in the request and
//     not in the gate is written into the gate at the next look, and not told again. An answer
//     that is in neither is given again. A job that runs is not rejected because of that.

// Deployments answers GitHub's deployment protection rule. The GitHub App client is one.
type Deployments interface {
	// CallbackRun reads the workflow run out of an event's callback address, which has to be
	// this GitHub's own address for that repository.
	CallbackRun(callback, repo string) (int64, error)
	// RunAttempt says which attempt a workflow run is in.
	RunAttempt(ctx context.Context, repo string, run int64) (int, error)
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

// maxGateNotes is how often the status report of a waiting job is tried, for one request.
const maxGateNotes = 3

// noTarget stands where a gate's target would, for a question about an environment that is no
// target's gate. No target can have this name. The question is written down like any other, so
// that its rejection is tried again when GitHub does not take it the first time.
const noTarget = "_none"

// maxEarlier is how many deliveries of earlier questions a gate remembers.
const maxEarlier = 64

// How often writing an event down is tried, and the pause between two tries. An event that is
// not written down is a job that waits for good: GitHub does not send it again by itself.
const eventTries = 3

var eventPause = time.Second

// gateInline is how long a caller that changed a request waits for GitHub to be told: a person
// who approves, a run that asks or is done. What is not told by then is told by the sweep.
var gateInline = 5 * time.Second

// Gate is GitHub's question about one workflow run at one environment, and what was answered.
type Gate struct {
	Target      string `json:"target"`
	Repository  string `json:"repository"`
	Environment string `json:"environment"`
	Run         int64  `json:"run"`
	// Asking names this question of GitHub's among all others, also the earlier ones about
	// the same run: a job that is run again is asked about again. Asked is when it came, and
	// Delivery is how the same question is known when GitHub is made to send it twice. Earlier
	// has the deliveries of the questions before this one, the latest last: one of them that is
	// sent again is no new question either.
	Asking     string    `json:"asking"`
	Asked      time.Time `json:"asked"`
	Deployment int64     `json:"deployment,omitempty"`
	Delivery   string    `json:"delivery,omitempty"`
	Earlier    []string  `json:"earlier,omitempty"`
	// Attempt is the attempt of the run the held job is of, as GitHub said when it was asked.
	// Zero: GitHub did not say.
	Attempt int `json:"attempt,omitempty"`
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
	// Noted is the request a status report was posted for, in this asking. NoteFor is the
	// request the tries of a report are counted for, and NoteTries how many failed.
	Noted     string `json:"noted,omitempty"`
	NoteFor   string `json:"note_for,omitempty"`
	NoteTries int    `json:"note_tries,omitempty"`
	// Failing is when GitHub first did not take this asking's answer, FailingAs which answer
	// that was (approved or rejected), Tries how many times it did not take it, and Error what
	// it said last. An answer of the other kind is counted anew.
	Failing   time.Time `json:"failing,omitzero"`
	FailingAs string    `json:"failing_as,omitempty"`
	Tries     int       `json:"tries,omitempty"`
	Error     string    `json:"error,omitempty"`
}

// RequestGate is on a request that goes through a gate.
type RequestGate struct {
	// Environment is the GitHub environment the job that applies waits at, and Run the
	// workflow run the request belongs to.
	Environment string `json:"environment"`
	Run         int64  `json:"run"`
	// Released is when GitHub was told to start the job, ReleasedFor the asking that answer
	// was given to, and ReleasedAttempt the attempt of the run that asking was about, where
	// GitHub said it.
	Released        time.Time `json:"released,omitzero"`
	ReleasedFor     string    `json:"released_for,omitempty"`
	ReleasedAttempt int       `json:"released_attempt,omitempty"`
	// Claimed is when the job that applies took the request over, and ClaimedBy what its
	// token said about it. A request is taken once.
	Claimed   time.Time         `json:"claimed,omitzero"`
	ClaimedBy map[string]string `json:"claimed_by,omitempty"`
	// PlanKept is the size in bytes of the saved plan the service keeps for the job that
	// applies. Zero: it keeps none yet.
	PlanKept int64 `json:"plan_kept,omitempty"`
}

// runLink says which request is the one of a run, for a target with a gate.
type runLink struct {
	Request string `json:"request"`
	Attempt string `json:"attempt"`
}

// gateID names a gate among those kept under its target: the workflow run. Questions about
// environments that are no target's gate are all kept under one name, so theirs carries the
// environment too: a run may wait at several such environments at once.
func gateID(target string, run int64, environment string) string {
	if target != noTarget {
		return strconv.FormatInt(run, 10)
	}
	sum := sha256.Sum256([]byte(strings.ToLower(environment)))
	return fmt.Sprintf("%d.%x", run, sum[:6])
}

// gateIDPattern is what gateID writes.
var gateIDPattern = regexp.MustCompile(`^[1-9][0-9]{0,17}(\.[0-9a-f]{12})?$`)

func (g *Gate) id() string { return gateID(g.Target, g.Run, g.Environment) }

// where says in the words of a request's history which job a gate is about: the environment,
// and the attempt of the run where GitHub said it. A line of the history is written once, and a
// job that is run again is another attempt's, so what it was told gets a line of its own.
func (g *Gate) where() string {
	if g.Attempt > 0 {
		return fmt.Sprintf("the environment %s (attempt %d of the run)", g.Environment, g.Attempt)
	}
	return "the environment " + g.Environment
}

func gateKey(target, id string) string { return "gate/" + target + "/" + id + ".json" }
func gateOpenKey(target, id, asking string) string {
	return "gate-open/" + target + "/" + id + "/" + asking
}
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

// attemptOf reads the number of an attempt as GitHub's tokens write it. Zero: there is none.
func attemptOf(s string) int {
	if s == "" || len(s) > 6 || s[0] == '0' || strings.Trim(s, "0123456789") != "" {
		return 0
	}
	n, _ := strconv.Atoi(s)
	return n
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
//
// The link and the request are two reads, and the run may ask again between them. The earlier
// request then reads as ended, by the run's asking again, and is no longer the run's. The link
// is moved before the earlier request is ended, so it names the later one by then. So where the
// request has ended, the link is read once more.
func (s *Service) runRequest(ctx context.Context, target string, run int64) (ver string, r *Request, err error) {
	for ended := ""; ; ended = r.ID {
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
		if err != nil || !Final(r.Status) || r.ID == ended {
			return ver, r, err
		}
	}
}

// inTheWay says why a new request cannot become the request of its run while an earlier one of
// the run still lives. It answers nil when the earlier one gives way: it is ended then, with
// its grant, once the new one is stored.
//
// A request no job has taken gives way to the same run asking again: a later attempt, or the
// same job once more because the first answer never reached it, which is known by the same
// plan. It does not give way to another plan in the same attempt: that is a second job, and one
// job of a run asks at a gate. A request a job has taken gives way only to a later attempt
// than that job's.
func inTheWay(t *Target, earlier, r *Request) error {
	was, now := attemptOf(earlier.Run["run_attempt"]), attemptOf(r.Run["run_attempt"])
	switch {
	case earlier.Gate != nil && !earlier.Gate.Claimed.IsZero():
		if attemptOf(earlier.Gate.ClaimedBy["run_attempt"]) >= now {
			return refuse(409, "the request this run made at the gate of target %s was taken by a job of this attempt already. An approval stands for one apply", t.Name)
		}
	case was > now:
		return refuse(409, "a later attempt of this run has asked at the gate of target %s already", t.Name)
	case was == now && earlier.PlanSHA256 != r.PlanSHA256:
		return refuse(409, "this run already has a request at the gate of target %s, for another plan, and it is %s. One job of a run asks at a gate: give each job its own target, or let the jobs wait themselves by asking without --gate", t.Name, earlier.Status)
	}
	return nil
}

// gateCheck looks at a request that asks to go through its target's gate, before anything is
// written. The request has to be an apply, of a target with a gate, by a token that names
// GitHub's run, and no earlier request of its run is in its way. The request is marked as one of
// the gate. A request that does not ask is left as it is.
func (s *Service) gateCheck(ctx context.Context, t *Target, in CreateInput, r *Request) error {
	if !in.Gate {
		return nil
	}
	if t.Gate == nil {
		return refuse(422, "target %s has no gate, so nothing would start the job that applies. Ask without --gate and let this job wait, or give the target a gate in the approval service's policy", t.Name)
	}
	if s.Deployments == nil {
		// The policy in the store has the gate, and the service was started without the
		// events: GitHub's question would never arrive, and the job would wait until GitHub
		// gives it up, with a grant made for nobody.
		return refuse(422, "target %s has a gate, but this approval service takes no events from GitHub (github: webhook is off), so nothing would start the job that applies. Ask without --gate and let this job wait, or have the events turned on", t.Name)
	}
	if r.Phase != PhaseApply {
		return refuse(400, "a gate is for the apply: the reads of a plan are waited for by the job that asks")
	}
	run, ok := runNumber(r.Run)
	if !ok || attemptOf(r.Run["run_attempt"]) == 0 || r.Run["repository"] == "" {
		return refuse(422, "target %s has a gate, which goes by GitHub's workflow run: this token names no repository, run_id and run_attempt", t.Name)
	}
	_, earlier, err := s.runRequest(ctx, t.Name, run)
	if err != nil {
		return err
	}
	if earlier != nil && !Final(earlier.Status) {
		if err := inTheWay(t, earlier, r); err != nil {
			return err
		}
	}
	r.Gate = &RequestGate{Environment: t.Gate.Environment, Run: run}
	return nil
}

// gateJoin makes a request that is stored the request of its run, and ends the one the run made
// earlier, with its grant. It comes after the request is stored: a request that could not be
// made ends nothing and is named by no link.
func (s *Service) gateJoin(ctx context.Context, t *Target, r *Request) error {
	key := gateRunKey(t.Name, r.Gate.Run)
	for try := 0; try < 8; try++ {
		ver, earlier, err := s.runRequest(ctx, t.Name, r.Gate.Run)
		if err != nil {
			return err
		}
		live := earlier != nil && earlier.ID != r.ID && !Final(earlier.Status)
		if live {
			// Looked at again: another job of the run may have asked at the same moment.
			if err := inTheWay(t, earlier, r); err != nil {
				return err
			}
		}
		mine, err := putJSON(ctx, s.Store, key, runLink{Request: r.ID, Attempt: r.Run["run_attempt"]}, ver)
		if errors.Is(err, ErrConflict) {
			continue // another request of the run came in at the same moment: look again
		} else if err != nil {
			return err
		}
		if !live {
			return nil
		}
		// The run asked again. What it asked before is ended, if it still gives way: a job may
		// have taken it since it was looked at, and works under it now.
		var stays error
		left, err := s.leave(ctx, earlier.ID, StatusSuperseded, "the run asked again", "the run asked again", func(x *Request) error {
			stays = inTheWay(t, x, r)
			return stays
		})
		if stays != nil {
			// The earlier request stays the run's, and this one is refused. (A link that
			// another request has moved on by now is that request's matter.)
			if _, err := putJSON(ctx, s.Store, key, runLink{Request: earlier.ID, Attempt: earlier.Run["run_attempt"]}, mine); err != nil && !errors.Is(err, ErrConflict) {
				s.Log.Error("the request a job works under could not be made its run's again", "event", "gate.left", "request", earlier.ID, "later", r.ID, "error", err.Error())
			}
			return stays
		}
		if err != nil {
			// The new request stands all the same, and the earlier grant runs out by itself.
			s.Log.Error("the request a run made earlier could not be ended", "event", "gate.left", "request", earlier.ID, "later", r.ID, "error", err.Error())
		}
		s.forgetPlanOf(ctx, left)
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
// The time GitHub gives for an event (ctx) is spent on what GitHub is asked and told.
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
	// Which attempt of the run the held job is of. Without it the question is taken all the
	// same, and what cannot be told apart is waited out.
	attempt, err := s.Deployments.RunAttempt(ctx, ev.Repository, run)
	if err != nil {
		attempt = 0
		s.Log.Warn("GitHub did not say which attempt a run is in", "event", "gate.attempt_unknown", "repository", ev.Repository, "run", run, "error", err.Error())
	}
	// From here on what is written is written whether or not GitHub still listens, and it is
	// tried more than once: the service's own store may be away for a moment.
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	var target, id string
	for try := 0; ; try++ {
		if target, id, err = s.writeAsking(wctx, ev, run, attempt); err == nil || try+1 >= eventTries {
			break
		}
		s.Log.Warn("an event could not be written down, trying again", "event", "gate.unwritten", "repository", ev.Repository, "run", run, "error", err.Error())
		time.Sleep(eventPause)
	}
	if err != nil {
		s.Log.Error("an event could not be written down: its job waits until GitHub is made to send the event again", "event", "gate.lost", "repository", ev.Repository,
			"environment", eventText(ev.Environment, 255), "run", run, "delivery", eventText(ev.Delivery, 64), "error", err.Error())
		return "", err
	}
	answer, err := s.settleGate(ctx, target, id)
	if err != nil {
		// The question is written down, and the sweep tries the answer again: GitHub's event
		// has arrived, whatever became of the answer.
		s.Log.Warn("a gate could not be answered now; the sweep tries again", "event", "gate.failed", "target", target, "run", run, "error", err.Error())
		return GateWaiting, nil
	}
	return answer, nil
}

// writeAsking writes GitHub's question down, and marks it for the sweep. It returns the target
// the question is kept under, which is the target whose gate the environment is, or noTarget,
// and the gate's name there.
func (s *Service) writeAsking(ctx context.Context, ev GateEvent, run int64, attempt int) (string, string, error) {
	p, err := s.Policy(ctx)
	if err != nil {
		return "", "", err
	}
	target := noTarget
	if t := gateTarget(p, ev.Repository, ev.Environment); t != nil {
		target = t.Name
	} else {
		s.Log.Warn("asked about an environment that is no target's gate", "event", "gate.unknown", "repository", ev.Repository,
			"environment", eventText(ev.Environment, 255), "run", run)
	}
	// The environment is kept as GitHub wrote it, and GitHub is answered in its own spelling.
	// Where it is a target's gate, it is that gate give or take the case of its letters.
	asked := Gate{
		Target: target, Repository: ev.Repository, Environment: ev.Environment, Run: run,
		Asking: newToken(8), Asked: s.now(), Attempt: attempt,
		Deployment: ev.Deployment, Delivery: eventText(ev.Delivery, 64),
		SHA: eventText(ev.SHA, 64), Ref: eventText(ev.Ref, 255), Event: eventText(ev.Event, 64),
	}
	id := asked.id()
	key := gateKey(target, id)
	again := false
	write := func(g *Gate) error {
		// The same asking, delivered again: what is written stays, and so does its answer.
		// It is known by the delivery's id alone, which GitHub's pages say is one event's own
		// and stays when the event is sent again. The deployment is no such mark: nothing says
		// that a job that is run again has one of its own, and a question that is taken for an
		// earlier one is never answered.
		latest := asked.Delivery == g.Delivery
		again = asked.Delivery != "" && (latest || slices.Contains(g.Earlier, asked.Delivery))
		switch {
		case !again:
			earlier := g.Earlier
			if g.Delivery != "" {
				earlier = append(earlier, g.Delivery)
			}
			*g = asked
			g.Earlier = earlier[max(0, len(earlier)-maxEarlier):]
		case g.Answer == GateDropped:
			// A person had GitHub send the event again after the service gave the answer
			// up. The answer is tried anew, for as long as a first one.
			g.Asking = asked.Asking
			g.Answer, g.Why, g.Answered, g.Request = "", "", time.Time{}, ""
			g.Failing, g.FailingAs, g.Tries, g.Error = time.Time{}, "", 0, ""
		}
		if again && latest && g.Attempt == 0 {
			g.Attempt = asked.Attempt
		}
		return nil
	}
	stored := &asked
	for try := 0; try < 8; try++ {
		var g *Gate
		if g, err = update(ctx, s.Store, key, write); !errors.Is(err, ErrNotFound) {
			stored = g
			break
		}
		// The gate's first question. If another event of the same gate writes it at this very
		// moment, that one is no stand-in for this one: the gate is looked at again, as one
		// that is there, and this question is held against what the other wrote.
		if _, err = putJSON(ctx, s.Store, key, asked, ""); !errors.Is(err, ErrConflict) {
			break
		}
	}
	if err == nil {
		// Marked as open for the sweep, also when the event comes again: the mark may be
		// missing if the service stopped between the two writes the first time. The mark of an
		// asking that has its answer is taken away again where the gate is settled.
		_, err = s.Store.Put(ctx, gateOpenKey(target, id, stored.Asking), []byte("{}"), "")
		if errors.Is(err, ErrConflict) {
			err = nil // open already
		}
	}
	if err != nil {
		return "", "", err
	}
	if !again {
		s.Log.Info("GitHub holds a job and asks", "event", "gate.asked", "target", target, "repository", ev.Repository, "environment", asked.Environment,
			"run", run, "attempt", attempt, "deployment", ev.Deployment, "delivery", asked.Delivery)
	}
	return target, id, nil
}

// closeGate takes away the mark that keeps an asking of a gate open for the sweep, when it has its
// answer. Where that fails the mark stays, and a later sweep comes by again.
func (s *Service) closeGate(ctx context.Context, g *Gate) {
	_ = s.Store.Delete(context.WithoutCancel(ctx), gateOpenKey(g.Target, g.id(), g.Asking))
}

// settleRequest answers the gate a request goes through, if GitHub has asked, and deletes the
// plan kept for a request that has ended. It is called whenever a request may have changed its
// state. It never fails its caller, and holds it up for a short time only: what could not be
// done by then is done by the sweep.
func (s *Service) settleRequest(ctx context.Context, r *Request) {
	s.forgetPlanOf(ctx, r)
	if r == nil || r.Gate == nil || r.Kind == KindPolicy || s.Deployments == nil {
		return
	}
	// The caller's page or run may be gone by now. The answer is given all the same.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), gateInline)
	defer cancel()
	if _, err := s.settleGate(ctx, r.Target, strconv.FormatInt(r.Gate.Run, 10)); err != nil {
		// GitHub not taking an answer, and no time left to give one, are written down or
		// made up for by the sweep: expected states. Anything else is the service's own.
		level := slog.LevelError
		var waiting *notTold
		if errors.As(err, &waiting) || errors.Is(err, context.DeadlineExceeded) {
			level = slog.LevelWarn
		}
		s.Log.Log(ctx, level, "a gate could not be answered now; the sweep tries again", "event", "gate.failed", "request", r.ID, "target", r.Target, "run", r.Gate.Run, "error", err.Error())
	}
}

// gateSlot is the place of a gate among the service's slots. One caller at a time settles the
// gates of a slot, so that one service does not send the same answer twice. Many gates share a
// slot, and a caller waits for one no longer than its own time allows. Nothing rests on the
// slots for being right: what is written is written on the condition that it is still the
// same asking, and several instances of the service have no slot in common at all.
func (s *Service) gateSlot(target, id string) chan struct{} {
	s.gateOnce.Do(func() {
		for i := range s.gateSlots {
			s.gateSlots[i] = make(chan struct{}, 1)
		}
	})
	h := fnv.New32a()
	fmt.Fprintf(h, "%s/%s", target, id)
	return s.gateSlots[h.Sum32()%uint32(len(s.gateSlots))]
}

// settleGate answers GitHub's question about a run, if it has asked and has no answer yet, and
// if the request of the run is decided.
func (s *Service) settleGate(ctx context.Context, target, id string) (string, error) {
	if s.Deployments == nil {
		return "", nil
	}
	slot := s.gateSlot(target, id)
	select {
	case slot <- struct{}{}:
		defer func() { <-slot }()
	case <-ctx.Done():
		return "", fmt.Errorf("another gate is being answered: %w", ctx.Err())
	}
	var g Gate
	if _, err := getJSON(ctx, s.Store, gateKey(target, id), &g); errors.Is(err, ErrNotFound) {
		return "", nil // GitHub has not asked about this run
	} else if err != nil {
		return "", err
	}
	if g.Answer != "" {
		s.closeGate(ctx, &g)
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
	if g.Target == noTarget {
		// The app is the rule of an environment no target has as its gate. Left unanswered,
		// the job would wait for good.
		return reject(nil, "the approval service has no target with this repository and environment as its gate.")
	}
	t := p.Target(g.Target)
	if t == nil || t.Gate == nil || !strings.EqualFold(t.Gate.Environment, g.Environment) || t.Claims["repository"] != g.Repository {
		return reject(nil, "the target of this environment is gone from the approval service, or it has another gate now.")
	}
	const again = "Run the workflow again from the job that plans."
	window := time.Duration(s.Config.ApprovalWindow)
	late := s.now().Sub(g.Asked) > window
	_, r, err := s.runRequest(ctx, g.Target, g.Run)
	if err != nil {
		return gateVerdict{}, err
	}
	if r == nil || r.Gate == nil || r.Target != g.Target || r.Gate.Run != g.Run || r.Run["repository"] != g.Repository {
		// No request of this gate: nothing is read off anything else. The job that asks may
		// still be on its way.
		if late {
			return reject(nil, "no request for this run reached the approval service within %s. The job that plans asks with: upds request plan.json --plan-file tf.plan --gate", human(window))
		}
		return gateVerdict{}, nil
	}
	// awaitNew: the request cannot serve this job any more, and the run may ask again: it was
	// started again, in whole or in part. The job waits for a new request as long as a first
	// one is waited for, and the run's page says so.
	awaitNew := func(was string) (gateVerdict, error) {
		if late {
			return reject(nil, "the request this run made earlier %s, and no new one reached the approval service within %s. %s", was, human(window), again)
		}
		note := fmt.Sprintf("upds: the request this run made earlier %s. This job waits for the job that plans to ask again, and is rejected if it has not within %s of the job's start.", was, human(window))
		return gateVerdict{comment: note, request: r}, nil
	}
	// Which attempt the held job is of, the request was made in, and its taker was of.
	held, made := g.Attempt, attemptOf(r.Run["run_attempt"])
	since := func(at time.Time) bool { return !at.Before(g.Asked) }

	if g.Asking != "" && r.Gate.ReleasedFor == g.Asking {
		// GitHub was told to start the job for this very asking, and that could not be
		// written down in the gate. It is written down now, and nothing is told twice.
		return gateVerdict{state: GateApproved, comment: "upds: the request of this run was approved and its grant is made.", request: r, told: true}, nil
	}
	if !r.Gate.Claimed.IsZero() {
		taker := attemptOf(r.Gate.ClaimedBy["run_attempt"])
		// started: this service has it on record that GitHub was told to start a job for the
		// request, and not just a job of an attempt before the taker's.
		started := r.Gate.ReleasedFor != "" && (r.Gate.ReleasedAttempt == 0 || r.Gate.ReleasedAttempt >= taker)
		switch {
		case since(r.Gate.Claimed) && !started:
			// A job took the request after GitHub asked, and no start of it is on record:
			// someone with the right let the job pass the environment's rules, or the answer
			// was delivered and that was lost. The job runs. A job that runs is not rejected.
			return gateVerdict{state: GatePassed, comment: "the job that applies took the request over with no answer of this service on record", request: r, told: true}, nil
		case since(r.Gate.Claimed), held != 0 && taker == held:
			// Another job of the same attempt was let go for the request and took it.
			return reject(nil, "the request of this run was taken by another job of the run. One job of a run goes through a gate.")
		}
		return awaitNew("was used by a job of an earlier attempt")
	}
	if Final(r.Status) && !since(r.Ended) && (held == 0 || made < held) {
		// The request ended before GitHub asked, and it is an earlier attempt's, or GitHub
		// did not say which attempt the job is of.
		return awaitNew("is " + r.Status)
	}
	switch r.Status {
	case StatusGranted:
		if ok, _ := t.Matches(r.Run); !ok || !strings.EqualFold(r.Gate.Environment, g.Environment) {
			// The policy changed after the run asked: the gate is another environment now, or
			// the target takes other runs. Nobody approved a job here, and the claim of one
			// would be refused.
			return reject(nil, "the target changed after this run asked. %s", again)
		}
		if r.Grant != nil && s.now().After(r.Grant.Expires) {
			// The sweep has not come by yet to write it down.
			return reject(r, "the grant of this run's request ran out before the job started. %s", again)
		}
		if left, short := s.tooShort(r); short {
			return reject(r, "only %s of the grant of this run's request are left, and an apply would lose its rights half-way. %s Ask for a longer grant with --ttl", human(left), again)
		}
		if r.Gate.PlanKept == 0 {
			// The saved plan is still on its way from the job that asked. A job that
			// started now would find no plan to apply.
			return gateVerdict{}, nil
		}
		return gateVerdict{state: GateApproved, comment: "upds: the request of this run was approved and its grant is made.", request: r}, nil
	case StatusPending, StatusGranting:
		note := fmt.Sprintf("upds: waiting for the approval of %d permissions on target %s. Review and approve: %s", len(r.Permissions), r.Target, s.ApproveURL(r.ID))
		history := fmt.Sprintf("GitHub holds the job that applies at %s until this request is granted", g.where())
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
	if v.request == nil || v.comment == "" || g.Noted == v.request.ID || (g.NoteFor == v.request.ID && g.NoteTries >= maxGateNotes) || ctx.Err() != nil {
		return
	}
	err := s.Deployments.ReviewDeployment(ctx, g.Repository, g.Run, g.Environment, "", v.comment)
	wctx := context.WithoutCancel(ctx)
	if _, uerr := update(wctx, s.Store, gateKey(g.Target, g.id()), func(x *Gate) error {
		switch {
		case x.Asking != g.Asking:
			// GitHub has asked anew in the meantime: this report was not for that asking.
		case err != nil:
			if x.NoteFor != v.request.ID {
				x.NoteFor, x.NoteTries = v.request.ID, 0
			}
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
		s.gateEvent(wctx, v.request.ID, nil, v.history)
	}
}

// gateEvent writes a line into a request's history, once. With a gate it also writes down that
// GitHub was told to start the request's job, for that gate's asking.
func (s *Service) gateEvent(ctx context.Context, id string, started *Gate, what string) {
	if _, err := update(ctx, s.Store, "requests/"+id+".json", func(x *Request) error {
		if x.Gate != nil && started != nil {
			x.Gate.Released, x.Gate.ReleasedFor, x.Gate.ReleasedAttempt = s.now(), started.Asking, started.Attempt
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
	if err := ctx.Err(); err != nil {
		// No time was left to ask GitHub. That is not GitHub refusing, and does not count as it.
		return "", fmt.Errorf("no time left to answer GitHub: %w", err)
	}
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
	if _, uerr := update(wctx, s.Store, gateKey(g.Target, g.id()), func(x *Gate) error {
		dropped, told = false, ""
		if x.Asking != g.Asking {
			return nil // GitHub has asked anew in the meantime: this try is not that asking's
		}
		if told = x.Answer; told != "" {
			// Another instance of the service delivered the answer in the meantime, and
			// GitHub has nothing left to take this one for.
			return nil
		}
		if x.Failing.IsZero() || x.FailingAs != v.state {
			// The first failure of this answer. An answer of the other kind that failed
			// before does not use this one's time up.
			x.Failing, x.FailingAs, x.Tries = now, v.state, 0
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
		s.closeGate(wctx, g)
		level := slog.LevelError
		if v.state == GateRejected {
			level = slog.LevelWarn
		}
		s.Log.Log(wctx, level, "a gate is given up: GitHub did not take its answer. If the job still waits, it waits until someone cancels it, runs it again, or has GitHub send the event again", "event", "gate.dropped",
			"target", g.Target, "repository", g.Repository, "run", g.Run, "answer", v.state, "request", id, "after", human(patience), "error", err.Error())
		return GateDropped, nil
	}
	return "", &notTold{fmt.Errorf("telling GitHub %s for run %d of %s: %w", v.state, g.Run, g.Repository, err)}
}

// notTold is an answer GitHub did not take. It is written down in the gate and tried again by
// the sweep, so whoever gets it has nothing to mend.
type notTold struct{ error }

func (e *notTold) Unwrap() error { return e.error }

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
			// With the asking the answer was given to: a later asking of the run is not
			// taken for answered because of it.
			s.gateEvent(ctx, id, g, fmt.Sprintf("GitHub was told to start the job that applies at %s", g.where()))
		case GateRejected:
			s.gateEvent(ctx, id, nil, fmt.Sprintf("GitHub was told to reject the job that waits at %s", g.where()))
		case GatePassed:
			s.gateEvent(ctx, id, nil, fmt.Sprintf("the job that applies got through %s with no answer of this service on record", g.where()))
		}
	}
	same := false
	if _, err := update(ctx, s.Store, gateKey(g.Target, g.id()), func(x *Gate) error {
		if same = x.Asking == g.Asking; same {
			x.Answer, x.Why, x.Answered, x.Request, x.Error = v.state, v.comment, now, id, ""
		}
		return nil
	}); err != nil {
		return "", err // told, and not written down: the next look finds it in the request
	}
	if !same {
		return GateWaiting, nil // GitHub has asked anew: that asking is looked at by itself
	}
	s.closeGate(ctx, g)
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
	for _, key := range inTurn(keys, &s.gatesFrom) {
		if ctx.Err() != nil {
			s.gatesFrom = key
			errs = append(errs, fmt.Errorf("no time for the other gates: %w", ctx.Err()))
			break
		}
		name := strings.Split(strings.TrimPrefix(key, "gate-open/"), "/")
		if len(name) != 3 || !gateIDPattern.MatchString(name[1]) {
			_ = s.Store.Delete(ctx, key) // no mark of a gate: nothing would ever take it away
			continue
		}
		target, id := name[0], name[1]
		var g Gate
		switch _, err := getJSON(ctx, s.Store, gateKey(target, id), &g); {
		case errors.Is(err, ErrNotFound):
			_ = s.Store.Delete(ctx, key) // a mark whose gate is not there
			continue
		case err == nil && g.Asking != name[2]:
			// GitHub has asked anew since. That asking has a mark of its own, unless the
			// service stopped before it was put. So it is put now, and then this one can go.
			if g.Answer == "" {
				if _, err := s.Store.Put(ctx, gateOpenKey(target, id, g.Asking), []byte("{}"), ""); err != nil && !errors.Is(err, ErrConflict) {
					errs = append(errs, fmt.Errorf("gate %s of %s: %w", id, target, err))
					continue
				}
			}
			_ = s.Store.Delete(ctx, key)
		}
		// Each gate gets its own time: GitHub being slow for one does not hold up the rest
		// for long.
		one, cancel := context.WithTimeout(ctx, 15*time.Second)
		_, err := s.settleGate(one, target, id)
		cancel()
		var waiting *notTold
		switch {
		case errors.As(err, &waiting):
			// GitHub did not take an answer. That is written down in the gate and tried
			// again next time: an expected state, and no failure of the sweep.
			s.Log.Warn("GitHub did not take a gate's answer; the sweep tries again", "event", "gate.retry", "target", target, "gate", id, "error", err.Error())
		case err != nil:
			errs = append(errs, fmt.Errorf("gate %s of %s: %w", id, target, err))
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
	// PollHash is the SHA-256, in hexadecimal digits, of a poll token the job has made up for
	// this claim. The job keeps the token and the service never sees it here. So a job whose
	// claim was taken and whose answer was lost on the way asks again with the same digest and
	// is told the same, and no other job can. Left out, nothing is taken: the job only asks
	// for what it holds.
	PollHash string `json:"poll_hash,omitempty"`
	// Held are the digests of poll tokens the job has from claims before: by an earlier step,
	// or by a claim whose answer never came. They get the job back a request that such a token
	// has taken. They never take one. A job reads them from a file, and whoever can put a file
	// there must not be able to choose the token that a request answers to.
	Held []string `json:"held_hashes,omitempty"`
}

// maxHeld is how many tokens a claim may name as held.
const maxHeld = 10

// MaxKeptPlan is the largest saved plan the service keeps for a request at a gate, in bytes.
const MaxKeptPlan = maxPlanFile

// KeepPlan keeps the saved plan of a request at a gate for the job that applies, sealed with the
// service's key. The asking job sends it, and proves the request with its poll token.
//
// A saved plan holds sensitive values in the clear. Kept here, it is not left as an artifact of
// the run: GitHub lets anyone with read access to a repository download its artifacts, and a
// public repository is read by everyone. And the job that applies gets the very bytes that were
// approved: the plan has to have the digest the request was made with, which is the digest the
// approval page shows.
//
// GitHub is told to start the job only once the plan is kept: a job that started before would
// find no plan to apply.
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
		// The plan may be in the store while the request does not say so, or says so from
		// an earlier call. It is left where it is: nobody is handed a plan the request does
		// not own up to, and the request's end takes its plan with it whatever it says.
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
	// The request may be granted already, by a rule of the policy or by quick people, and
	// GitHub may have asked: the job was held back for the plan, and can go now.
	s.settleRequest(ctx, out)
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
// anyone then, and it holds sensitive values. Where that fails, the sweep comes by again: it
// keeps a request in its list until the plan is gone.
func (s *Service) forgetPlanOf(ctx context.Context, r *Request) error {
	// Whatever the request says of its plan: a plan may be in the store that the request
	// could not be told of.
	if r == nil || r.Gate == nil || !Final(r.Status) {
		return nil
	}
	err := s.Store.Delete(context.WithoutCancel(ctx), gatePlanKey(r.Target, r.ID))
	if err != nil {
		s.Log.Warn("a kept plan could not be deleted; the sweep tries again", "event", "gate.plan_left", "request", r.ID, "error", err.Error())
	}
	return err
}

// forgetLeftPlans deletes the plans that are still kept for a request that has ended, or that is
// not there. A plan goes when its request ends. This is for one whose deleting failed then and
// one that came when its request had ended already, where the service stopped before it could
// take the plan out again.
func (s *Service) forgetLeftPlans(ctx context.Context) error {
	keys, err := s.Store.List(ctx, "plans/")
	if err != nil {
		return err
	}
	var errs []error
	for _, key := range keys {
		_, name, _ := strings.Cut(strings.TrimPrefix(key, "plans/"), "/")
		id, ours := strings.CutPrefix(strings.TrimSuffix(name, ".bin"), "gate-")
		if !ours {
			continue // a plan of the comment flow, which goes with the next one or its lock
		}
		r, err := s.Get(ctx, id)
		var gone *Error
		switch {
		case errors.As(err, &gone) && gone.Status == 404, err == nil && Final(r.Status):
			if err := s.Store.Delete(ctx, key); err != nil {
				s.Log.Warn("a plan that was left could not be deleted; tried again in an hour", "event", "gate.plan_left", "request", id, "error", err.Error())
			}
		case err != nil:
			errs = append(errs, fmt.Errorf("%s: %w", key, err))
		}
	}
	return errors.Join(errs...)
}

// leastLeft is how much of a grant has to be left for a job to start with it.
const leastLeft = 5 * time.Minute

// tooShort reports a grant that has too little time left for a job to begin with it, and how
// much that is. A grant's time runs from the approval. At a gate the job starts some time after
// that: it waits for a runner, or behind another job, or GitHub does not take the answer at once.
// How long an apply takes nobody here knows. One that begins in the last minutes of its grant
// loses its rights in the middle, and leaves a change half made.
func (s *Service) tooShort(r *Request) (time.Duration, bool) {
	if r.Status != StatusGranted || r.Grant == nil {
		return 0, false
	}
	least := min(leastLeft, time.Duration(r.TTL)*time.Second/2)
	left := r.Grant.Expires.Sub(s.now())
	return max(left, 0).Round(time.Second), left < least
}

// Claim hands a run's request to the job that applies. The job proves with its own token that
// it belongs to the run of the request, to the attempt the request was made in or a later one,
// and that it runs in the gate's environment: GitHub puts the environment into the token of a
// job it let in. The plan the job holds has to be the one that was approved. From then on the
// request answers to the poll token the job made up, and the one of the asking job stops
// working. A request is taken once.
//
// A later attempt may take the request because GitHub runs only some jobs again when asked to:
// the job that plans keeps what it did, and the job that applies is new.
func (s *Service) Claim(ctx context.Context, token string, in ClaimInput) (*Request, error) {
	claims, err := s.Verifiers.Verify(ctx, token)
	if err != nil {
		return nil, refuse(401, "%v", err)
	}
	run := flatten(claims)
	p, err := s.Policy(ctx)
	if err != nil {
		return nil, err
	}
	t := p.Target(in.Target)
	if t == nil {
		return nil, refuse(404, "no target %q", in.Target)
	}
	refused := func(status int, format string, a ...any) (*Request, error) {
		err := refuse(status, format, a...)
		s.Log.Warn("claim refused", "event", "request.claim_refused", "target", t.Name, "reason", err.Error(), "sub", run["sub"], "run", run["run_id"])
		return nil, err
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
	if (in.PollHash == "" && len(in.Held) == 0) || (in.PollHash != "" && !hexPattern(in.PollHash)) {
		return refused(400, "poll_hash: the SHA-256, in hexadecimal digits, of a poll token the job makes up and keeps")
	}
	if len(in.Held) > maxHeld || slices.ContainsFunc(in.Held, func(h string) bool { return !hexPattern(h) }) {
		return refused(400, "held_hashes: the SHA-256, in hexadecimal digits, of up to %d poll tokens the job has from claims before", maxHeld)
	}
	var link runLink
	if _, err := getJSON(ctx, s.Store, gateRunKey(t.Name, number), &link); errors.Is(err, ErrNotFound) {
		return refused(404, "this run has made no request at the gate of target %s. The job that plans asks with: upds request plan.json --plan-file tf.plan --gate", t.Name)
	} else if err != nil {
		return nil, err
	}
	now := s.now()
	again := false
	// The plan the job holds is the plan that was approved, or the job holds none and the
	// service keeps one for it. Looked at every time a job is told that the request is its
	// own: also when it asks again, because it may hold another file by then.
	thePlan := func(r *Request) error {
		switch {
		case in.PlanSHA256 == "" && r.Gate.PlanKept == 0:
			return refuse(409, "the approval service keeps no plan for this request, so this job has to bring the saved plan and name its SHA-256")
		case in.PlanSHA256 != "" && subtle.ConstantTimeCompare([]byte(r.PlanSHA256), []byte(in.PlanSHA256)) != 1:
			return refuse(409, "the plan this job holds is not the plan the request was made for (SHA-256 %s). Nothing is handed over. A runner that keeps its files between jobs may hold the plan of an earlier run: with that file gone, the job gets the approved plan from here", r.PlanSHA256)
		}
		return nil
	}
	// The request answers to a token of this job already.
	holds := func(r *Request) bool {
		for _, h := range append([]string{in.PollHash}, in.Held...) {
			if h != "" && subtle.ConstantTimeCompare([]byte(r.PollHash), []byte(h)) == 1 {
				return true
			}
		}
		return false
	}
	r, err := update(ctx, s.Store, "requests/"+link.Request+".json", func(r *Request) error {
		again = false
		made, mine := attemptOf(r.Run["run_attempt"]), attemptOf(run["run_attempt"])
		switch {
		case r.Gate == nil || r.Target != t.Name || !sameRun(r, run):
			return refuse(404, "this run has made no request at the gate of target %s", t.Name)
		case !strings.EqualFold(r.Gate.Environment, t.Gate.Environment):
			return refuse(409, "the gate of target %s changed after the request was made. Run the workflow again from the job that plans", t.Name)
		case mine == 0 || mine < made:
			return refuse(409, "the request was made by attempt %d of this run, and this job is of attempt %s. Run the workflow again from the job that plans", made, run["run_attempt"])
		case Final(r.Status):
			return refuse(409, "the request of this run is %s. Run the workflow again from the job that plans", r.Status)
		case r.Status == StatusGranted && r.Grant != nil && now.After(r.Grant.Expires):
			return refuse(409, "the grant of this run's request has run out. Run the workflow again from the job that plans")
		case r.EndRequested:
			return refuse(409, "the request of this run is being ended. Run the workflow again from the job that plans")
		case !r.Gate.Claimed.IsZero() && holds(r):
			// The job that took the request asks again: the answer to its claim never
			// reached it, or one of its steps is run again. It is told the same once more,
			// and nothing changes.
			if err := thePlan(r); err != nil {
				return err
			}
			again = true
			return nil
		case !r.Gate.Claimed.IsZero():
			return refuse(409, "the request of this run was taken by a job already. A request is taken once")
		case in.PollHash == "":
			return refuse(404, "this job has not taken the request of its run")
		}
		if left, short := s.tooShort(r); short {
			return refuse(409, "only %s of the grant of this run's request are left, and an apply would lose its rights half-way. Run the workflow again from the job that plans, and ask for a longer grant with --ttl: its time runs from the approval, also while the job waits for a runner", human(left))
		}
		if err := thePlan(r); err != nil {
			return err
		}
		r.Gate.Claimed = now
		r.Gate.ClaimedBy = map[string]string{}
		for _, claim := range []string{"sub", "environment", "run_attempt", "job_workflow_ref", "runner_environment", "actor", "triggering_actor"} {
			if v := run[claim]; v != "" {
				r.Gate.ClaimedBy[claim] = v
			}
		}
		r.PollHash = in.PollHash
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
		return nil, err
	}
	s.Log.Info("request claimed", "event", "request.claimed", "request", r.ID, "target", t.Name, "run", number, "attempt", run["run_attempt"],
		"environment", t.Gate.Environment, "status", r.Status, "again", again)
	return r, nil
}

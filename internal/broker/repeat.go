package broker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The repeat rule.
//
// Approval by a person for every apply does not scale: a team that applies three hundred times
// a day would ask its approvers three hundred times a day, and people who are asked that often
// stop reading. Most of those applies need permissions the same target was approved for the day
// before. A target can therefore say that a request is granted without a person when everything
// it asks for was approved by people for this target a short while ago:
//
//	repeat_within: 168h
//
// It is off unless a target turns it on, and it is narrow on purpose:
//
//   - only for an apply whose permissions hold nothing risky and whose plan destroys nothing,
//   - only when all of its permissions were in one earlier request, not gathered from several,
//   - only for the same pipeline that people approved for: the same issuer and subject, the
//     same repository and branch, the same of every claim the target restricts, and on a
//     target that works by pull request comments the same pull request,
//   - only for a grant that lasts no longer than the one they approved,
//   - only when people approved that request, as many of them as the target asks for today and
//     each of them still an approver of the target,
//   - only while the target is what it was when they approved,
//   - and a grant made by this rule is not itself something to repeat: after the window, a
//     person is asked again.
//
// What the rule does not look at is the plan. People approved a set of permissions for a change
// they could see. A repeat gives the same permissions, or fewer, to a change nobody at the
// approval service looked at. That is the trade the rule makes, and why it is the target's own
// choice.

// MaxRepeat is the longest a target may let an approval stand for later requests.
const MaxRepeat = 30 * 24 * time.Hour

// What is kept per target is bounded, whatever the number of applies: a target asks for few
// different sets of permissions, and of each set only the latest approvals matter.
const (
	maxKeptSets        = 200
	maxKeptApprovals   = 64  // of one set, over all pipelines
	maxKeptPerPipeline = 2   // of one set, for one pipeline of one state of the target
	maxKeptDenials     = 200 // the latest denial of each pipeline
)

// kept is what the service keeps of the approvals people gave for one target, for the repeat
// rule. It is one document per target, so that looking for a repeat is one read.
type kept struct {
	Sets []keptSet `json:"sets"`
	// Denials are the pipelines of which a person denied a request, each with when. An
	// approval that was decided before the denial does not stand, also when its grant is made
	// after it.
	Denials []keptDenial `json:"denials,omitempty"`
}

// keptDenial is the last time a person denied a request of a pipeline.
type keptDenial struct {
	Who string    `json:"who"` // the pipeline, by its token's claims alone (pipeline.Proven)
	At  time.Time `json:"at"`
}

// keptSet is one set of permissions people approved, with the latest approvals of it.
type keptSet struct {
	Digest      string         `json:"digest"`
	Permissions []string       `json:"permissions"` // sorted
	Approvals   []keptApproval `json:"approvals"`   // the newest first
}

// keptApproval is one request people approved and whose grant was made.
type keptApproval struct {
	Request string    `json:"request"`
	At      time.Time `json:"at"` // when the grant was made
	// Decided is when the first of its approvers decided. The time an approval stands counts
	// from then, as its page said. A person who denies a request of the pipeline after that
	// ends the approval, also when its grant is made later.
	Decided time.Time `json:"decided"`
	// Starter is who started the run, in the claims that say so. A target that asks for an
	// approver other than the starter does not count an approver who started the run they
	// approved, also when the target did not ask for that yet when they approved.
	Starter map[string]string `json:"starter,omitempty"`
	// Target is the target's digest when the request was made. A target that changed since is
	// another target.
	Target string `json:"target"`
	// Who says which pipeline asked, and Proven the same by its token's claims alone: two
	// digests (see pipeline).
	Who       string   `json:"who"`
	Proven    string   `json:"proven"`
	TTL       int64    `json:"ttl"`       // seconds the grant was approved for
	Approvers []string `json:"approvers"` // people, never the policy
	// Enrolled says, for each approver, which enrolment under that name approved: a digest of
	// the enrolment's own random handle. A name that is given to another person later, with a
	// new enrolment, is not the one who approved.
	Enrolled map[string]string `json:"enrolled,omitempty"`
	// Within is how long the approval stands, in seconds: what the request's page told the
	// approvers, which is the target's repeat_within when the request was made, or the target's
	// repeat_within when the grant was made if that was shorter. An approval does not come to
	// stand for longer when the rule changes.
	Within int64 `json:"within"`
}

func keptKey(target string) string { return "approved/" + target + ".json" }

// Claims that number a run: they differ for every run of a pipeline, and say nothing else. A
// target may restrict run_id so that a grant can go to one run, and that run is then still a
// run of the same pipeline. The commit and the machine a run happened to get are among them.
var countClaims = map[string]bool{"run_id": true, "run_number": true, "run_attempt": true, "sha": true, "jti": true, "iat": true, "exp": true,
	"nbf": true, "pipeline_id": true, "job_id": true, "workflow_sha": true, "job_workflow_sha": true, "check_run_id": true, "ci_config_sha": true,
	"runner_id": true, "build_number": true, "build_commit": true, "agent_id": true}

// Claims that say which person started a run, and what that person is. Who starts a run of a
// pipeline does not make it another pipeline, unless the grant itself goes to that person (see
// pipelineItems).
var personClaims = map[string]bool{"actor": true, "actor_id": true, "user_login": true, "user_id": true, "user_email": true, "build_creator": true,
	"user_access_level": true, "user_identities": true, "groups_direct": true}

// Details a runner reports that say which pipeline a run belongs to. They are the runner's word
// and prove nothing. They only narrow: a repeat for another branch than the one people approved
// is not a repeat, also when the branch is all the service knows of it. The pull request is
// among them: a runner with one token for every pull request, such as an Atlantis server, says
// which one a run is for, and what people approved for one does not stand for another.
var pipelineReported = []string{"repository", "pull_request", "branch", "project", "workspace"}

// pipeline says which pipeline a request comes from, as two digests: of everything that is
// compared, and of the part of it that the token proves.
type pipeline struct {
	All    string
	Proven string
}

// pipelineOf says which pipeline a request comes from.
func pipelineOf(t *Target, r *Request) pipeline {
	items := pipelineItems(t, r)
	return pipeline{All: digest(pipelineKey(items)), Proven: digest(pipelineKey(proven(items)))}
}

// pipelineItems lists what says which pipeline a request comes from.
//
// It is every claim of the run's token, except the ones that number a run and the ones that say
// who started it. A list of what to leave out, and not of what to take: issuers name the branch
// and the workflow in claims of their own, and a claim this code has never heard of has to
// narrow what counts as the same pipeline, never widen it. Where an issuer puts something that
// differs from run to run into a claim that is not left out here, every run is a pipeline of
// its own to the rule, and a person is asked every time.
func pipelineItems(t *Target, r *Request) map[string]string {
	who := map[string]string{}
	for claim, v := range r.Run {
		if !countClaims[claim] && !personClaims[claim] {
			who[claim] = v
		}
	}
	for claim := range t.Claims {
		if _, ok := who[claim]; !ok && !countClaims[claim] && !personClaims[claim] {
			who[claim] = ""
		}
	}
	// Who the grant goes to. A target may build the grantee from the run's claims. Built from
	// the run's number, the grantee is that one run, which is the same pipeline every time.
	// Built from anything else, such as who started the run, it is another identity each time,
	// and what people approved for one must not go to another.
	for _, claim := range granteeClaims(t) {
		if !countClaims[claim] {
			who["grantee:"+claim] = r.Run[claim]
		}
	}
	for _, detail := range pipelineReported {
		if v := r.Reported[detail]; v != "" {
			who["reported:"+detail] = v
		}
		if slices.Contains(r.ReportedDropped, detail) {
			// The runner said something here that the service did not take, for its shape.
			// What it was is not known, so the run is like no other: it is no repeat, and
			// its own approval stands for no other run.
			who["reported:"+detail] = "not taken, in request " + r.ID
		}
	}
	// A target that works by pull request comments: the token of a comment's run names no pull
	// request, and is the same for every one of them. The pull request a request belongs to is
	// the one that holds the target's lock, and each pull request is unmerged code of its own.
	// What people approved for one does not stand for another.
	if r.PR > 0 {
		who["lock:pr"] = strconv.Itoa(r.PR)
	}
	return who
}

// granteeClaims are the claims a target builds the grantee from.
func granteeClaims(t *Target) []string {
	template := ""
	switch {
	case t.Platform == "gcp" && t.GCP != nil:
		template = t.GCP.Member
	case t.Platform == "kubernetes" && t.Kubernetes != nil:
		template = t.Kubernetes.Subject
	}
	var claims []string
	for _, m := range placeholderPattern.FindAllStringSubmatch(template, -1) {
		claims = append(claims, m[1])
	}
	return claims
}

// pipelineKey is which pipeline asked, as one text.
func pipelineKey(who map[string]string) string {
	keys := slices.Sorted(maps.Keys(who))
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k + "=" + who[k] + "\x00")
	}
	return b.String()
}

// forgetPipeline takes back what is kept of a pipeline's approvals for a target. A person who
// denies a request of a pipeline has seen something they did not like. What the same pipeline
// was approved for before must not go on being granted without a person after that.
//
// The pipeline is told by its token's claims alone here. What a runner reports about a run is
// the runner's choice: it may narrow a repeat, and it must not narrow a take-back. The same
// goes for the pull request: a denial on one pull request ends what stands for every pull
// request of the pipeline.
//
// The time of the denial is written down too. An approval of the pipeline that was decided
// before it, and whose grant is still being made, is not kept when that grant is made.
func (s *Service) forgetPipeline(ctx context.Context, t *Target, r *Request) error {
	who, now := pipelineOf(t, r).Proven, s.now()
	return s.changeKept(ctx, t.Name, func(k *kept) {
		for i := range k.Sets {
			k.Sets[i].Approvals = slices.DeleteFunc(k.Sets[i].Approvals, func(a keptApproval) bool { return a.Proven == who })
		}
		k.Denials = slices.DeleteFunc(k.Denials, func(d keptDenial) bool { return d.Who == who })
		k.Denials = append(k.Denials, keptDenial{Who: who, At: now})
	})
}

// deniedSince reports whether a person denied a request of a pipeline, told by its token's
// claims alone, after an approval of it was decided. An approval with no time of decision
// counts as decided before everything.
func deniedSince(k *kept, proven string, decided time.Time) bool {
	return slices.ContainsFunc(k.Denials, func(d keptDenial) bool { return d.Who == proven && decided.Before(d.At) })
}

// starterOf is who started a run, in the claims that say so, with the issuer they are from.
func starterOf(r *Request) map[string]string {
	starter := map[string]string{}
	for claim := range personClaims {
		if v := r.Run[claim]; v != "" {
			starter[claim] = v
		}
	}
	if len(starter) > 0 && r.Run["iss"] != "" {
		starter["iss"] = r.Run["iss"]
	}
	return starter
}

// enrolment says which enrolment an approver's name stands for now: a digest of the random
// handle the enrolment got when it was made. It is "" for a name with no enrolment. When the
// record cannot be read, it is a value that equals nothing, so that an approval is never laid
// at the door of an enrolment that could not be told.
func (s *Service) enrolment(ctx context.Context, name string) string {
	a, err := loadApprover(ctx, s.Store, name)
	if err != nil {
		return "unread " + newToken(8)
	}
	return enrolmentOf(a)
}

func enrolmentOf(a *Approver) string {
	if a == nil || len(a.Handle) == 0 {
		return ""
	}
	return digest("upds-enrolment\x00" + string(a.Handle))[:32]
}

// decidedAt is when the first person approved a request.
func decidedAt(r *Request) (first time.Time) {
	for _, d := range r.Approvals {
		if d.Approver != "policy" && (first.IsZero() || d.At.Before(first)) {
			first = d.At
		}
	}
	return first
}

// proven is which pipeline asked by what its token says alone: without what the runner reported
// and without the pull request, which no token names.
func proven(who map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range who {
		if !strings.HasPrefix(k, "reported:") && !strings.HasPrefix(k, "lock:") {
			out[k] = v
		}
	}
	return out
}

// people returns the approvers of a request who are persons.
func people(r *Request) (names []string) {
	for _, d := range r.Approvals {
		if d.Approver != "policy" {
			names = append(names, d.Approver)
		}
	}
	return names
}

func setDigest(sorted []string) string {
	sum := sha256.Sum256([]byte(strings.Join(sorted, "\n")))
	return hex.EncodeToString(sum[:])
}

// remember writes down that people approved an apply and that its grant was made, so that a
// later request for the same permissions or fewer may be granted as a repeat. A grant made by a
// rule is not written down: a repeat must not stand in for an approval.
func (s *Service) remember(ctx context.Context, t *Target, r *Request) {
	names := people(r)
	if len(names) == 0 || !repeatable(r) {
		// Only an approval of a request that could itself be a repeat stands: one with
		// nothing risky and nothing destroyed. The approvers of such a request are told on the
		// page that their yes stands. Those of a risky one are not, so theirs does not, not
		// even for its plain part.
		return
	}
	// An approval stands for as long as its page said, and no longer than the target lets it
	// stand now. The page says what the request wrote down when it was made. With the rule off
	// then or now, nothing stands and nothing is kept: off is off.
	within := min(r.StandsFor, int64(time.Duration(t.RepeatWithin)/time.Second))
	if within <= 0 {
		return
	}
	perms := append([]string{}, r.Permissions...)
	sort.Strings(perms)
	who := pipelineOf(t, r)
	a := keptApproval{Request: r.ID, At: s.now(), Decided: decidedAt(r), Starter: starterOf(r), Target: r.TargetDigest, Who: who.All, Proven: who.Proven,
		TTL: r.TTL, Approvers: names, Enrolled: map[string]string{}, Within: within}
	for _, name := range names {
		a.Enrolled[name] = s.enrolment(ctx, name)
	}
	err := s.changeKept(ctx, t.Name, func(k *kept) {
		if deniedSince(k, a.Proven, a.Decided) {
			// A person denied a request of this pipeline while this grant was being made.
			// The approval was decided before that, and the denial ended it.
			return
		}
		digest := setDigest(perms)
		i := slices.IndexFunc(k.Sets, func(set keptSet) bool { return set.Digest == digest })
		if i < 0 {
			k.Sets = append(k.Sets, keptSet{Digest: digest, Permissions: perms})
			i = len(k.Sets) - 1
		}
		k.Sets[i].Approvals = append([]keptApproval{a}, k.Sets[i].Approvals...)
	})
	if err != nil {
		// The grant stands. Only a later repeat is lost, and a person is asked then.
		s.Log.Warn("an approval could not be kept for the repeat rule", "event", "repeat.unrecorded", "request", r.ID, "error", err.Error())
	}
}

// changeKept changes what is kept for a target and writes it back within its bounds: nothing
// older than any target may let an approval stand, a few approvals per set, and the sets that
// were approved last.
func (s *Service) changeKept(ctx context.Context, target string, change func(*kept)) error {
	for attempt := 0; attempt < 12; attempt++ {
		var k kept
		unreadable := false
		raw, ver, err := s.Store.Get(ctx, keptKey(target))
		switch {
		case errors.Is(err, ErrNotFound):
			ver = ""
		case err != nil:
			return err // the store is away: nothing can be said, and nothing is changed
		default:
			if jerr := json.Unmarshal(raw, &k); jerr != nil {
				// What is there is no record. Nothing can be told from it, so nothing of it
				// stands, and it is replaced. Left as it is, it would stop every denial of
				// the target while approvals went on.
				s.Log.Warn("what is kept for the repeat rule cannot be read and is replaced", "event", "repeat.unreadable", "target", target, "error", jerr.Error())
				k, unreadable = kept{}, true
			}
		}
		before, _ := json.Marshal(k)
		change(&k)
		s.trim(&k)
		after, _ := json.Marshal(k)
		switch {
		case unreadable:
			// written whatever the change was
		case len(k.Sets) == 0 && len(k.Denials) == 0 && ver == "":
			return nil // nothing was there and nothing is to be kept
		case string(before) == string(after):
			return nil // nothing changed
		}
		// A record with nothing left in it is written as that, under the version that was
		// read, like every other change. Removing it instead could remove what another writer
		// put there in the same moment.
		if _, err := putJSON(ctx, s.Store, keptKey(target), &k, ver); err == nil {
			return nil
		} else if !errors.Is(err, ErrConflict) {
			return err
		}
		// Several writers on one target's record: approvals, denials and the cleanup, on
		// several instances. They spread out by a random pause that grows, as update does.
		time.Sleep(time.Duration(rand.Int64N(int64(attempt+1)*int64(15*time.Millisecond))) + time.Millisecond)
	}
	return ErrConflict
}

// trim holds what is kept for a target to its bounds.
func (s *Service) trim(k *kept) {
	now := s.now()
	sets := k.Sets[:0]
	for _, set := range k.Sets {
		set.Approvals = slices.DeleteFunc(set.Approvals, func(a keptApproval) bool { return now.Sub(a.At) > MaxRepeat })
		// The newest first, and of each pipeline the newest few: the approvals of eight feature
		// branches must not push out the one of the main branch.
		sort.SliceStable(set.Approvals, func(i, j int) bool { return set.Approvals[i].At.After(set.Approvals[j].At) })
		perPipeline := map[string]int{}
		set.Approvals = slices.DeleteFunc(set.Approvals, func(a keptApproval) bool {
			key := a.Target + "\x00" + a.Who
			perPipeline[key]++
			return perPipeline[key] > maxKeptPerPipeline
		})
		if len(set.Approvals) > maxKeptApprovals {
			set.Approvals = set.Approvals[:maxKeptApprovals]
		}
		if len(set.Approvals) > 0 {
			sets = append(sets, set)
		}
	}
	// The sets approved last come first, and the ones beyond the bound go.
	sort.SliceStable(sets, func(i, j int) bool { return sets[i].Approvals[0].At.After(sets[j].Approvals[0].At) })
	if len(sets) > maxKeptSets {
		sets = sets[:maxKeptSets]
	}
	k.Sets = sets
	// A denial matters for as long as an approval decided before it could still stand.
	k.Denials = slices.DeleteFunc(k.Denials, func(d keptDenial) bool { return now.Sub(d.At) > MaxRepeat })
	sort.SliceStable(k.Denials, func(i, j int) bool { return k.Denials[i].At.After(k.Denials[j].At) })
	if len(k.Denials) > maxKeptDenials {
		k.Denials = k.Denials[:maxKeptDenials]
	}
}

// repeatable reports whether the repeat rule may decide a request at all: an apply with nothing
// risky in its permissions and nothing destroyed by its plan.
func repeatable(r *Request) bool {
	return r.Kind != KindPolicy && r.Phase == PhaseApply && len(r.Permissions) > 0 && r.Risky == 0 && len(r.Destructive) == 0
}

// repeat is the earlier approval a request may rest on.
type repeat struct {
	Request   string
	At        time.Time
	Approvers []string // the ones whose approval still counts today
}

// repeatOf finds an earlier request of the target that people approved within the window, for
// the same pipeline, for at least as long, and that held every permission this one asks for.
// It returns nil when there is none.
//
// The earlier approval is held to today's rules: the target must not have changed, as many of
// its approvers as the target asks for now must still be approvers, and on a target with
// distinct_approver the one who started this run does not count among them. What cannot be
// checked does not count.
//
// The time an approval stands is the shorter of the target's repeat_within today and what its
// own page said when it was given.
func (s *Service) repeatOf(ctx context.Context, p *Policy, t *Target, r *Request) *repeat {
	within := time.Duration(t.RepeatWithin)
	if within <= 0 || !repeatable(r) {
		return nil
	}
	var k kept
	if _, err := getJSON(ctx, s.Store, keptKey(t.Name), &k); err != nil {
		if !errors.Is(err, ErrNotFound) {
			s.Log.Warn("the approvals kept for the repeat rule could not be read", "event", "repeat.unread", "target", t.Name, "error", err.Error())
		}
		return nil
	}
	now, who := s.now(), pipelineOf(t, r)
	var candidates []keptApproval
	for _, set := range k.Sets {
		if !holdsAll(set.Permissions, r.Permissions) {
			continue
		}
		for _, a := range set.Approvals {
			// The time counts from when the first approver decided, as the page said: "from
			// this approval". The grant was made later, and a second approver decided later.
			window := min(within, time.Duration(a.Within)*time.Second)
			if window <= 0 || a.Decided.IsZero() || now.Sub(a.Decided) > window || a.Decided.After(now) || a.Target != r.TargetDigest || a.Request == r.ID {
				continue
			}
			if a.Who != who.All || r.TTL > a.TTL || deniedSince(&k, a.Proven, a.Decided) {
				continue
			}
			candidates = append(candidates, a)
		}
	}
	// The newest first, and the first that holds is the one. Each approver is looked up once,
	// however many approvals name them: the look is taken again at every decision.
	sort.SliceStable(candidates, func(i, j int) bool { return candidates[i].At.After(candidates[j].At) })
	type looked struct {
		who *person
		err error
	}
	seen := map[string]looked{}
	lookUp := func(name string) (*person, error) {
		if l, ok := seen[name]; ok {
			return l.who, l.err
		}
		who, err := s.person(ctx, p, name)
		seen[name] = looked{who, err}
		return who, err
	}
	for _, a := range candidates {
		if counted := s.stillApproved(p, t, r, &a, lookUp); len(counted) > 0 {
			return &repeat{Request: a.Request, At: a.Decided, Approvers: counted}
		}
	}
	return nil
}

// holdsAll reports whether every permission that is asked for is among the ones that were
// approved. The approved ones are sorted.
func holdsAll(approvedPerms, asked []string) bool {
	for _, perm := range asked {
		if _, ok := slices.BinarySearch(approvedPerms, perm); !ok {
			return false
		}
	}
	return true
}

// stillApproved returns the people of an earlier approval whose approval would count today:
// those who may still decide on the target. Where the target asks for an approver other than
// the starter, that leaves out whoever started this run, and whoever started the run they
// approved then: under today's rule that approval would not have counted. It returns none when
// they are fewer than the target asks for.
func (s *Service) stillApproved(p *Policy, t *Target, r *Request, a *keptApproval, lookUp func(string) (*person, error)) []string {
	earlier := &Request{Run: a.Starter}
	var counted []string
	for _, name := range a.Approvers {
		who, err := lookUp(name)
		if err != nil || !p.MayDecide(t, who) {
			continue
		}
		if who == nil || who.Enrolment != a.Enrolled[name] {
			// The name is held by another enrolment today than the one that approved: it
			// was reset, or given to someone else. The one who approved is not this person.
			continue
		}
		if t.DistinctApprover {
			for _, run := range []*Request{r, earlier} {
				same, unknown := s.startedBy(who, run)
				if unknown {
					return nil // who started a run cannot be told, so nobody's approval stands for it
				}
				if same {
					who = nil
					break
				}
			}
			if who == nil {
				continue
			}
		}
		counted = append(counted, name)
	}
	if len(counted) == 0 || len(counted) < t.Approvals {
		return nil
	}
	return counted
}

// repeatNote says in words what a repeat rests on, for the request's history.
func repeatNote(a *repeat) string {
	return fmt.Sprintf("granted without a person as a repeat: everything it asks for was approved in request %s by %s on %s",
		a.Request, strings.Join(a.Approvers, ", "), a.At.UTC().Format("2006-01-02 15:04 UTC"))
}

// forgetApprovals clears what is kept for the repeat rule of approvals that are older than any
// target may let one stand, and of targets that are no longer in the policy.
func (s *Service) forgetApprovals(ctx context.Context) error {
	keys, err := s.Store.List(ctx, "approved/")
	if err != nil {
		return err
	}
	p, perr := s.Policy(ctx)
	var errs []error
	for _, key := range keys {
		target, ok := strings.CutSuffix(strings.TrimPrefix(key, "approved/"), ".json")
		if !ok || strings.Contains(target, "/") {
			continue
		}
		if perr == nil && p.Target(target) == nil {
			// The target is gone from the policy. What people approved for it stands for
			// nothing, and its record is not read again every hour for ever.
			if err := s.Store.Delete(ctx, key); err != nil && !errors.Is(err, ErrNotFound) {
				errs = append(errs, fmt.Errorf("removing what was kept for target %s: %w", target, err))
			}
			continue
		}
		if err := s.changeKept(ctx, target, func(*kept) {}); err != nil {
			errs = append(errs, fmt.Errorf("clearing old approvals of target %s: %w", target, err))
		}
	}
	return errors.Join(errs...)
}

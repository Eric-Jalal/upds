package broker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// What the repeat rule would save, before anyone turns it on.
//
// How well approval in levels scales depends on one number: how often a target asks for a set
// of permissions it was already approved for. The service keeps every request, so that number
// is in a team's own history. This report reads it out. It changes nothing, it decides
// nothing, and it works the same whether the rule is on or off.
//
// It plays the stored requests of a target again, in the order things happened, and asks of
// each apply whether the rule would have granted it without a person, had the target's
// repeat_within been a given time all along. It counts as the rule itself works:
//
//   - only an apply with nothing risky and nothing destroyed, resting on one earlier approval
//     of such a request that held every permission it asks for,
//   - for the same pipeline, the same state of the target and a grant no longer than approved,
//   - within the time, counted from when the first approver decided,
//   - an approval stands from the moment its grant was made, and no earlier,
//   - an apply that is counted as a repeat is no approval to rest on, so when the time is up a
//     person is asked again,
//   - a person's denial of any request of the target, a plan's too, ends everything that stood,
//   - of each set of permissions only the latest approvals are kept, within the same bounds as
//     the rule's own record,
//   - on a target that asks for an approver other than the starter, an approver who started
//     this run or the run they approved does not count, and neither does anyone where a starter
//     cannot be told.
//
// What it cannot play again is who was an approver, and under which enrolment, on the day of
// each request. Approvers are taken as they were. The pipeline of a request is told by the
// target as it is in the policy today, and for a request that was stored before the service
// kept a digest of the token's claims, by the claims as the request keeps them: the report
// says how many those are.

// RepeatReport is what the repeat rule would have done on one target.
type RepeatReport struct {
	Target string    `json:"target"`
	Since  time.Time `json:"since"`
	Until  time.Time `json:"until"`
	// Applies are the applies of the target, made in that time, whose grant was made.
	Applies int `json:"applies"`
	// Plain are those of them with nothing risky and nothing destroyed: the only ones the rule
	// ever decides.
	Plain   int            `json:"plain"`
	Windows []RepeatWindow `json:"windows"`
	// Unread are stored requests that are there and cannot be read as requests. They are left
	// out.
	Unread int `json:"unread,omitempty"`
	// NoClaimsDigest are applies of the target that were stored before the service kept a
	// digest of the token's claims. Their pipeline is told by the claims as the request keeps
	// them, which leave out a claim that is an object and cut a long one.
	NoClaimsDigest int `json:"no_claims_digest,omitempty"`
}

// RepeatWindow is the count for one value of repeat_within.
type RepeatWindow struct {
	Within string `json:"within"`
	// Repeats are the applies the rule would have granted without a person.
	Repeats int `json:"repeats"`
	// Asked are the applies people would still have been asked for: the risky and destroying
	// ones among them, which the rule never decides.
	Asked int `json:"asked"`
}

// How many stored requests are read at the same time.
const reportReaders = 16

// RepeatReport counts, from the stored requests, what the repeat rule would have done on a
// target for each of the given times, over the requests made since a moment.
//
// It reads every request the service keeps, once: which target and which day a request is of
// is only known when it has been read. A store that fails while it is read fails the report,
// since a count over a part of the history would look like a count over all of it.
func (s *Service) RepeatReport(ctx context.Context, p *Policy, target string, windows []time.Duration, since time.Time) (*RepeatReport, error) {
	t := p.Target(target)
	if t == nil {
		return nil, refuse(404, "no target %q in the policy", target)
	}
	keys, err := s.Store.List(ctx, "requests/")
	if err != nil {
		return nil, err
	}
	rep := &RepeatReport{Target: target, Since: since.UTC(), Until: s.now()}
	reqs, unread, err := s.requestsOf(ctx, keys, target)
	if err != nil {
		return nil, err
	}
	rep.Unread = unread
	for _, r := range reqs {
		if r.Phase != PhaseApply || r.Grant == nil {
			continue
		}
		if r.RunDigest == "" {
			rep.NoClaimsDigest++
		}
		if !r.Created.Before(since) {
			rep.Applies++
			if repeatable(r) {
				rep.Plain++
			}
		}
	}
	// Who an approver is, for the starter rule: looked up once per name.
	logins := map[string]*person{}
	who := func(name string) *person {
		if w, ok := logins[name]; ok {
			return w
		}
		w := s.approverAsKept(ctx, p, name)
		logins[name] = w
		return w
	}
	for _, within := range windows {
		repeats := s.replayRepeats(t, reqs, within, since, who)
		rep.Windows = append(rep.Windows, RepeatWindow{Within: shortDuration(within), Repeats: repeats, Asked: rep.Applies - repeats})
	}
	return rep, nil
}

// requestsOf reads the stored requests and returns those of a target that are no policy
// proposals. What is there and is no request is counted as unread. Any other failure of the
// store is an error.
func (s *Service) requestsOf(ctx context.Context, keys []string, target string) (reqs []*Request, unread int, err error) {
	var (
		mu    sync.Mutex
		wg    sync.WaitGroup
		first error
		work  = make(chan string)
	)
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	for i := 0; i < reportReaders; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for key := range work {
				raw, _, gerr := s.Store.Get(ctx, key)
				var r Request
				mu.Lock()
				switch {
				case errors.Is(gerr, ErrNotFound):
					// removed since it was listed: nothing to count
				case gerr != nil:
					if first == nil {
						first = fmt.Errorf("reading %s: %w", key, gerr)
						stop()
					}
				case json.Unmarshal(raw, &r) != nil:
					unread++
				case r.Target == target && r.Kind != KindPolicy:
					reqs = append(reqs, &r)
				}
				mu.Unlock()
			}
		}()
	}
feed:
	for _, key := range keys {
		if !strings.HasSuffix(key, ".json") {
			continue
		}
		select {
		case work <- key:
		case <-ctx.Done():
			break feed
		}
	}
	close(work)
	wg.Wait()
	if first != nil {
		return nil, 0, first
	}
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	// The same order whatever order they were read in.
	sort.Slice(reqs, func(i, j int) bool {
		if !reqs[i].Created.Equal(reqs[j].Created) {
			return reqs[i].Created.Before(reqs[j].Created)
		}
		return reqs[i].ID < reqs[j].ID
	})
	return reqs, unread, nil
}

// shortDuration writes a time as a target would set it: 168h, not 168h0m0s.
func shortDuration(d time.Duration) string {
	if d%time.Hour == 0 {
		return fmt.Sprintf("%dh", int(d/time.Hour))
	}
	return d.String()
}

// approverAsKept says who an approver's name stood for, from what the policy and the store
// hold, without asking anyone: the login and the id that the starter rule compares. It is nil
// for a name nothing is known of.
func (s *Service) approverAsKept(ctx context.Context, p *Policy, name string) *person {
	w := &person{Name: name}
	if a := p.Approver(name); a != nil {
		w.Login, w.ID = a.Login, a.GitHubID
	}
	if rec, err := loadApprover(ctx, s.Store, name); err == nil && rec != nil {
		if w.Login == "" {
			w.Login = rec.GitHubLogin
		}
		if w.ID == 0 {
			w.ID = rec.GitHubID
		}
	}
	if w.Login == "" && w.ID == 0 {
		return nil
	}
	return w
}

// stood is one approval that stands at a moment of the replay.
type stood struct {
	request   string
	set       string // the digest of its permissions
	pipeline  string
	target    string
	ttl       int64
	perms     []string // sorted
	decided   time.Time
	at        time.Time // when it came to stand: when its grant was made
	approvers []string
	starter   *Request // carries the run's claims, for the starter rule
}

// replayRepeats plays a target's requests again under one value of repeat_within and returns how
// many of the applies made since a moment the rule would have granted without a person.
func (s *Service) replayRepeats(t *Target, reqs []*Request, within time.Duration, since time.Time, who func(string) *person) int {
	// Three kinds of thing happen, each at its own time: a person denies a request, a request
	// is made, and people's approval of one comes to stand when its grant is made.
	const (
		denial = iota
		asked
		approved
	)
	type event struct {
		at   time.Time
		kind int
		r    *Request
	}
	var events []event
	byID := map[string]*Request{}
	for _, r := range reqs {
		byID[r.ID] = r
		// A person's denial of any request of the target counts, a plan's as an apply's.
		if r.Denial != nil && r.Denial.Approver != "policy" {
			events = append(events, event{r.Denial.At, denial, r})
		}
		if r.Phase != PhaseApply || r.Grant == nil {
			continue
		}
		events = append(events, event{r.Created, asked, r})
		events = append(events, event{effectAt(r), approved, r})
	}
	// At the same moment a denial comes first, then a request, then an approval coming to
	// stand: what cannot be told apart is counted against the rule.
	sort.SliceStable(events, func(i, j int) bool {
		if !events[i].at.Equal(events[j].at) {
			return events[i].at.Before(events[j].at)
		}
		return events[i].kind < events[j].kind
	})
	var standing []stood // the newest first, within the bounds of the rule's own record
	var denied time.Time
	repeat := map[string]bool{} // requests that were counted as repeats: no approval to rest on
	repeats := 0
	for _, e := range events {
		r := e.r
		switch e.kind {
		case denial:
			standing = nil
			if e.at.After(denied) {
				denied = e.at
			}
		case asked:
			if !repeatable(r) {
				continue
			}
			if s.restsOn(t, r, standing, within, who) {
				repeat[r.ID] = true
				if !r.Created.Before(since) {
					repeats++
				}
			}
		case approved:
			if repeat[r.ID] || !repeatable(r) {
				continue
			}
			// People approved it. Or the rule itself granted it in fact and would not have
			// under this time: then people would have been asked, and it is taken as approved
			// when it was made, by those who approved the request it rested on in fact.
			decided, approvers := decidedAt(r), people(r)
			if decided.IsZero() {
				decided = r.Created
				if earlier := byID[r.RepeatOf]; earlier != nil {
					approvers = people(earlier)
				}
			}
			if !denied.IsZero() && !decided.After(denied) {
				continue // a denial came after the decision: it never came to stand
			}
			perms := append([]string{}, r.Permissions...)
			sort.Strings(perms)
			standing = withinBounds(append(standing, stood{request: r.ID, set: setDigest(perms), pipeline: pipelineOf(t, r), target: r.TargetDigest,
				ttl: r.TTL, perms: perms, decided: decided, at: e.at, approvers: approvers, starter: r}))
		}
	}
	return repeats
}

// withinBounds holds the approvals that stand to the bounds of the rule's own record (see
// trim): the newest first, of each set of permissions the newest few per pipeline and state of
// the target, a fixed number per set, and a fixed number of sets.
func withinBounds(standing []stood) []stood {
	sort.SliceStable(standing, func(i, j int) bool { return standing[i].at.After(standing[j].at) })
	perPipeline, perSet, sets := map[string]int{}, map[string]int{}, map[string]bool{}
	out := standing[:0]
	for _, a := range standing {
		key := a.set + "\x00" + a.target + "\x00" + a.pipeline
		if perPipeline[key]++; perPipeline[key] > maxKeptPerPipeline {
			continue
		}
		if perSet[a.set]++; perSet[a.set] > maxKeptApprovals {
			continue
		}
		if !sets[a.set] {
			if len(sets) >= maxKeptSets {
				continue
			}
			sets[a.set] = true
		}
		out = append(out, a)
	}
	return out
}

// effectAt is when the approval of a granted request came to stand: when its grant was made.
// The rule writes an approval down only then, so a request that is made while a grant is still
// being made does not rest on it.
//
// The time is the one the service itself stamped when it recorded the grant. The grant's own
// record has a time too, but that is the granting platform's or the grantor's clock, and the
// replay goes by one clock. Where the request does not say when it was granted, the last
// approval's time is taken.
func effectAt(r *Request) time.Time {
	at := r.Created
	for _, d := range r.Approvals {
		if d.At.After(at) {
			at = d.At
		}
	}
	for _, e := range r.Events {
		if strings.HasPrefix(e.What, "granted ") && e.At.After(at) {
			at = e.At
		}
	}
	return at
}

// restsOn reports whether a request would have been a repeat of one of the approvals that stand.
func (s *Service) restsOn(t *Target, r *Request, standing []stood, within time.Duration, who func(string) *person) bool {
	pipeline := pipelineOf(t, r)
	for _, a := range standing { // the newest first
		if a.pipeline != pipeline || a.target != r.TargetDigest || r.TTL > a.ttl || !holdsAll(a.perms, r.Permissions) {
			continue
		}
		if a.decided.After(r.Created) || r.Created.Sub(a.decided) > within {
			continue
		}
		if s.countedThen(t, r, a, who) {
			return true
		}
	}
	return false
}

// countedThen applies the starter rule to an approval of the replay: on a target that asks for
// an approver other than the starter, as many approvers as the target asks for must be left who
// started neither this run nor the run they approved, and both starters must be known.
func (s *Service) countedThen(t *Target, r *Request, a stood, who func(string) *person) bool {
	if !t.DistinctApprover {
		return len(a.approvers) > 0 && len(a.approvers) >= t.Approvals
	}
	counted := 0
	for _, name := range a.approvers {
		w := who(name)
		if w == nil {
			continue
		}
		ok := true
		for _, run := range []*Request{r, a.starter} {
			same, unknown := s.startedBy(w, run)
			if unknown {
				return false
			}
			if same {
				ok = false
			}
		}
		if ok {
			counted++
		}
	}
	return counted > 0 && counted >= t.Approvals
}

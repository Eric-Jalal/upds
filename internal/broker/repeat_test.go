package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"testing"
	"time"
)

// change is one resource of a made-up plan.
type change struct{ kind, name, action string }

// planOf makes a plan document of the shape terraform show -json prints.
func planOf(t *testing.T, changes ...change) CreateInput {
	t.Helper()
	var list []map[string]any
	for _, c := range changes {
		var before, after any = map[string]any{}, map[string]any{}
		switch c.action {
		case "create":
			before = nil
		case "delete":
			after = nil
		}
		list = append(list, map[string]any{
			"address": c.kind + "." + c.name, "mode": "managed", "type": c.kind, "name": c.name,
			"provider_name": "registry.terraform.io/hashicorp/google",
			"change":        map[string]any{"actions": []string{c.action}, "before": before, "after": after},
		})
	}
	raw, err := json.Marshal(map[string]any{"format_version": "1.2", "terraform_version": "1.9.8", "resource_changes": list})
	if err != nil {
		t.Fatal(err)
	}
	return CreateInput{Target: "prod", Phase: PhaseApply, Plan: raw, PlanSHA256: strings.Repeat("ab", 32)}
}

var (
	topic   = change{"google_pubsub_topic", "events", "create"}
	bucket  = change{"google_storage_bucket", "uploads", "create"}
	network = change{"google_compute_network", "app", "create"}
)

// A week, and one approval for a plain change, as in the test configuration.
var repeatConfig = strings.Replace(testConfig, "    approvals: 1\n", "    approvals: 1\n    repeat_within: 168h\n", 1)

// ask makes a request for a run of its own, started by the named person.
func (f *fixture) ask(t *testing.T, run, actor string, in CreateInput) *Request {
	t.Helper()
	r, _, err := f.svc.Create(context.Background(), f.token(map[string]any{"run_id": run, "actor": actor}), in)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// approved makes a request and has people approve it until its grant is made.
func (f *fixture) approved(t *testing.T, run, actor string, in CreateInput, approvers ...string) *Request {
	t.Helper()
	r := f.ask(t, run, actor, in)
	for _, name := range approvers {
		var err error
		if r, err = f.svc.Decide(context.Background(), r.ID, Decision{Approver: name, Method: "passkey", At: f.now}, true, r.Hash); err != nil {
			t.Fatal(err)
		}
	}
	if r.Status != StatusGranted {
		t.Fatalf("after %v approved, the request is %s", approvers, r.Status)
	}
	return r
}

func TestRepeatRule(t *testing.T) {
	f := newFixture(t, repeatConfig)
	// Carol's run asks for a topic and a bucket. Bob looks at it and approves.
	first := f.approved(t, "1", "carol", planOf(t, topic, bucket), "bob")
	if first.Risky != 0 || len(first.Destructive) != 0 || first.RepeatOf != "" {
		t.Fatalf("the first request: risky %d, destroys %v, repeat of %q", first.Risky, first.Destructive, first.RepeatOf)
	}
	told := len(f.notes)

	// The next day the same permissions are asked for again. Nobody is asked.
	f.now = f.now.Add(24 * time.Hour)
	again := f.ask(t, "2", "carol", planOf(t, topic, bucket))
	if again.Status != StatusGranted || again.RepeatOf != first.ID || len(f.granter.grants) != 2 {
		t.Fatalf("the same permissions a day later: %s, repeat of %q, %d grant(s)", again.Status, again.RepeatOf, len(f.granter.grants))
	}
	if len(again.Approvals) != 1 || again.Approvals[0].Approver != "policy" || again.Approvals[0].Method != "repeat_within: request "+first.ID {
		t.Errorf("how it was approved: %+v", again.Approvals)
	}
	history := ""
	for _, e := range again.Events {
		history += e.What + "\n"
	}
	if !strings.Contains(history, "granted without a person as a repeat: everything it asks for was approved in request "+first.ID+" by bob on ") {
		t.Errorf("its history:\n%s", history)
	}
	if len(f.notes) != told {
		t.Errorf("approvers were told of a request nobody has to decide: %v", f.notes[told:])
	}
	// Fewer permissions than were approved: also a repeat.
	if part := f.ask(t, "3", "carol", planOf(t, topic)); part.Status != StatusGranted || part.RepeatOf != first.ID {
		t.Errorf("a part of what was approved: %s, repeat of %q", part.Status, part.RepeatOf)
	}

	// What waits for a person all the same.
	for name, in := range map[string]CreateInput{
		"a permission that was not approved":  planOf(t, topic, network),
		"a plan that destroys something":      planOf(t, change{"google_pubsub_topic", "events", "delete"}),
		"a permission that can widen access":  planOf(t, topic, change{"google_pubsub_topic_iam_member", "publisher", "create"}),
		"a part of it, with something beside": planOf(t, bucket, network),
	} {
		if r := f.ask(t, "4-"+name[:5], "carol", in); r.Status != StatusPending || r.RepeatOf != "" {
			t.Errorf("%s: %s, repeat of %q", name, r.Status, r.RepeatOf)
		}
	}

	// A repeat is not an approval. Six days after the approval the rule still holds, on the
	// approval itself. Eight days after, a person is asked, although repeats were granted in
	// between.
	f.now = f.now.Add(5 * 24 * time.Hour)
	if r := f.ask(t, "5", "carol", planOf(t, topic, bucket)); r.Status != StatusGranted || r.RepeatOf != first.ID {
		t.Errorf("six days after the approval: %s, repeat of %q", r.Status, r.RepeatOf)
	}
	f.now = f.now.Add(2 * 24 * time.Hour)
	late := f.ask(t, "6", "carol", planOf(t, topic, bucket))
	if late.Status != StatusPending {
		t.Errorf("eight days after the approval: %s, repeat of %q", late.Status, late.RepeatOf)
	}
}

// A risky set is never a repeat, also when the very same set was approved by two people.
func TestRepeatRuleNeverForRiskyPermissions(t *testing.T) {
	f := newFixture(t, repeatConfig)
	risky := planOf(t, topic, change{"google_pubsub_topic_iam_member", "publisher", "create"})
	first := f.approved(t, "1", "carol", risky, "bob", "alice")
	if first.Risky == 0 {
		t.Fatal("the plan was meant to hold a risky permission")
	}
	if r := f.ask(t, "2", "carol", risky); r.Status != StatusPending {
		t.Errorf("the same risky set again: %s, repeat of %q", r.Status, r.RepeatOf)
	}
	// The plain part of it is a repeat: two people approved a request that held it.
	if r := f.ask(t, "3", "carol", planOf(t, topic)); r.Status != StatusGranted || r.RepeatOf != first.ID {
		t.Errorf("the plain part of an approved risky request: %s, repeat of %q", r.Status, r.RepeatOf)
	}
}

// A plan that destroys something is never a repeat, also when people approved the very same
// destruction a moment ago: each one is looked at.
func TestRepeatRuleNeverForAPlanThatDestroys(t *testing.T) {
	f := newFixture(t, repeatConfig)
	gone := planOf(t, change{"google_pubsub_topic", "events", "delete"})
	first := f.approved(t, "1", "carol", gone, "bob")
	if len(first.Destructive) != 1 || first.Risky != 0 {
		t.Fatalf("the plan was meant to destroy one thing and hold nothing risky: %v, %d", first.Destructive, first.Risky)
	}
	if r := f.ask(t, "2", "carol", gone); r.Status != StatusPending || r.RepeatOf != "" {
		t.Errorf("the same destruction again: %s, repeat of %q", r.Status, r.RepeatOf)
	}
}

// "policy" is the name under which a rule decides. It is no key: where no rule holds, a decision
// under that name is refused like any other from someone who may not decide.
func TestThePolicyDecidesOnlyByItsRules(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, repeatConfig)
	waiting := f.ask(t, "1", "carol", planOf(t, topic, bucket))
	if waiting.Status != StatusPending {
		t.Fatalf("a first request is %s", waiting.Status)
	}
	if _, err := f.svc.Decide(ctx, waiting.ID, Decision{Approver: "policy", Method: "repeat_within: request made-up", At: f.now}, true, waiting.Hash); status(err) != 403 {
		t.Errorf("the policy approving where no rule holds: %v", err)
	}
	if got, _ := f.svc.Get(ctx, waiting.ID); got.Status != StatusPending || len(f.granter.grants) != 0 {
		t.Errorf("after that the request is %s, with %d grant(s)", got.Status, len(f.granter.grants))
	}
}

// The rule is off unless a target turns it on. Off, the service still writes down that a
// request would have been a repeat, so that what the rule would save can be counted first.
func TestRepeatRuleIsOffByDefault(t *testing.T) {
	f := newFixture(t, testConfig)
	var log bytes.Buffer
	f.svc.Log = slog.New(slog.NewTextHandler(&log, nil))
	first := f.approved(t, "1", "carol", planOf(t, topic, bucket), "bob")
	again := f.ask(t, "2", "carol", planOf(t, topic, bucket))
	if again.Status != StatusPending || again.RepeatOf != "" {
		t.Fatalf("with the rule off: %s, repeat of %q", again.Status, again.RepeatOf)
	}
	if !strings.Contains(log.String(), "event=request.repeat_candidate") || !strings.Contains(log.String(), "of="+first.ID) {
		t.Errorf("the log does not say it would have been a repeat:\n%s", log.String())
	}
	log.Reset()
	f.ask(t, "3", "carol", planOf(t, network))
	if strings.Contains(log.String(), "repeat_candidate") {
		t.Errorf("a request for something new is called a repeat:\n%s", log.String())
	}
}

// An earlier approval is held to today's rules.
func TestRepeatRuleHoldsAnApprovalToTodaysRules(t *testing.T) {
	ctx := context.Background()
	// Who started this run does not count among those who approved the earlier one, where the
	// target asks for an approver other than the starter. Bob approved Carol's request. A run
	// Bob starts himself does not rest on his own approval.
	f := newFixture(t, repeatConfig)
	first := f.approved(t, "1", "carol", planOf(t, topic, bucket), "bob")
	if r := f.ask(t, "2", "bob-gh", planOf(t, topic, bucket)); r.Status != StatusPending {
		t.Errorf("a run started by the one who approved: %s, repeat of %q", r.Status, r.RepeatOf)
	}
	if r := f.ask(t, "3", "alice-gh", planOf(t, topic, bucket)); r.Status != StatusGranted || r.RepeatOf != first.ID {
		t.Errorf("a run started by someone else: %s, repeat of %q", r.Status, r.RepeatOf)
	}
	// A run whose starter cannot be told rests on nobody's approval there.
	unknown, _, err := f.svc.Create(ctx, f.issuer.Token("https://broker.example", map[string]any{
		"sub": "repo:acme/infra:ref:refs/heads/main", "repository": "acme/infra", "ref": "refs/heads/main", "run_id": "4"}), planOf(t, topic, bucket))
	if err != nil || unknown.Status != StatusPending {
		t.Errorf("a run with no starter in its token: %v, %+v", err, unknown)
	}

	// As many approvers as the target asks for today.
	two := newFixture(t, strings.Replace(repeatConfig, "    approvals: 1\n", "    approvals: 2\n", 1))
	both := two.approved(t, "1", "carol", planOf(t, topic, bucket), "bob", "alice")
	if r := two.ask(t, "2", "carol", planOf(t, topic, bucket)); r.Status != StatusGranted || r.RepeatOf != both.ID {
		t.Errorf("approved by two, where two are asked for: %s", r.Status)
	}
	if r := two.ask(t, "3", "alice-gh", planOf(t, topic, bucket)); r.Status != StatusPending {
		t.Errorf("approved by two, one of them the starter of this run: %s", r.Status)
	}

	// What is kept of an approval, changed by hand to show each rule on its own.
	p, _ := f.svc.Policy(ctx)
	target := p.Target("prod")
	probe := f.ask(t, "9", "carol", planOf(t, topic, network)) // waits: the network was never approved
	keep := func(change func(*keptSet)) {
		perms := append([]string{}, probe.Permissions...)
		sort.Strings(perms)
		set := keptSet{Digest: setDigest(perms), Permissions: perms, Approvals: []keptApproval{{
			Request: "earlier", At: f.now.Add(-time.Hour), Target: probe.TargetDigest, Who: pipelineOf(target, probe), TTL: probe.TTL, Approvers: []string{"bob"}}}}
		change(&set)
		_ = f.svc.Store.Delete(ctx, keptKey("prod"))
		if _, err := putJSON(ctx, f.svc.Store, keptKey("prod"), kept{Sets: []keptSet{set}}, ""); err != nil {
			t.Fatal(err)
		}
	}
	rests := func() *repeat { return f.svc.repeatOf(ctx, p, target, probe, 168*time.Hour) }
	keep(func(*keptSet) {})
	if rests() == nil {
		t.Fatal("an approval of an hour ago, by an approver, for this pipeline and these very permissions, does not hold")
	}
	first1 := func(set *keptSet) *keptApproval { return &set.Approvals[0] }
	// asIf is which pipeline the service would say asked, had one claim of the run been another.
	asIf := func(claim, value string) map[string]string {
		other := *probe
		other.Run = map[string]string{}
		for k, v := range probe.Run {
			other.Run[k] = v
		}
		other.Run[claim] = value
		return pipelineOf(target, &other)
	}
	for name, change := range map[string]func(*keptSet){
		"the target changed since":               func(set *keptSet) { first1(set).Target = "another" },
		"approved by someone who is no approver": func(set *keptSet) { first1(set).Approvers = []string{"mallory"} },
		"approved by nobody":                     func(set *keptSet) { first1(set).Approvers = nil },
		"approved by the policy":                 func(set *keptSet) { first1(set).Approvers = []string{"policy"} },
		"approved longer ago than the window":    func(set *keptSet) { first1(set).At = f.now.Add(-169 * time.Hour) },
		"approved in the future":                 func(set *keptSet) { first1(set).At = f.now.Add(time.Hour) },
		"one permission short":                   func(set *keptSet) { set.Permissions = set.Permissions[1:] },
		// The same pipeline: what people approved for one repository, branch or subject is not
		// approved for another, also where the target lets both ask. Each record is what the
		// service itself would have kept of a request from that other pipeline.
		"approved for another repository":            func(set *keptSet) { first1(set).Who = asIf("repository", "acme/other") },
		"approved for another branch":                func(set *keptSet) { first1(set).Who = asIf("ref", "refs/heads/unreviewed") },
		"approved for another subject":               func(set *keptSet) { first1(set).Who = asIf("sub", "repo:acme/other:ref:refs/heads/main") },
		"approved for another issuer":                func(set *keptSet) { first1(set).Who = asIf("iss", "https://another.example") },
		"approved for a job bound to an environment": func(set *keptSet) { first1(set).Who = asIf("environment", "prod") },
		// No longer than people approved.
		"approved for a shorter time": func(set *keptSet) { first1(set).TTL = probe.TTL - 60 },
	} {
		keep(change)
		if rests() != nil {
			t.Errorf("%s: the approval still holds", name)
		}
	}
	// Approved for longer than is asked now: that holds.
	keep(func(set *keptSet) { first1(set).TTL = probe.TTL + 3600 })
	if rests() == nil {
		t.Error("an approval for a longer time does not hold for a shorter one")
	}
	// Of two who approved, one is no approver any more. Where one is enough, the repeat rests
	// on the other, and names only that one.
	keep(func(set *keptSet) { first1(set).Approvers = []string{"mallory", "bob"} })
	if got := rests(); got == nil || strings.Join(got.Approvers, ",") != "bob" {
		t.Errorf("approved by one who left and one who stayed: %+v", got)
	}
	// The rule switched off is no rule, whatever is kept.
	keep(func(*keptSet) {})
	if f.svc.repeatOf(ctx, p, target, probe, 0) != nil {
		t.Error("with no window an approval holds")
	}
}

// A repeat is for the pipeline people approved for, and for no longer than they approved.
func TestRepeatRuleIsForTheSamePipelineAndTime(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, repeatConfig)
	first := f.approved(t, "1", "carol", planOf(t, topic, bucket), "bob")
	// The test target lets every branch of the repository ask (ref: refs/heads/*). A run of
	// another branch asks for the same permissions: a person is asked.
	branch, _, err := f.svc.Create(ctx, f.token(map[string]any{"run_id": "2", "actor": "carol", "ref": "refs/heads/unreviewed",
		"sub": "repo:acme/infra:ref:refs/heads/unreviewed"}), planOf(t, topic, bucket))
	if err != nil || branch.Status != StatusPending {
		t.Errorf("the same permissions from another branch: %v, %+v", err, branch)
	}
	// The same repository and branch under another subject, as a job bound to an environment
	// has: another pipeline as its issuer states it. A person is asked.
	subject, _, err := f.svc.Create(ctx, f.token(map[string]any{"run_id": "2b", "actor": "carol", "sub": "repo:acme/infra:environment:staging"}), planOf(t, topic, bucket))
	if err != nil || subject.Status != StatusPending {
		t.Errorf("the same permissions under another subject: %v, %+v", err, subject)
	}
	// The same branch, for longer than people approved: a person is asked.
	longer := planOf(t, topic, bucket)
	longer.TTL = "50m"
	if r := f.ask(t, "3", "carol", longer); r.Status != StatusPending {
		t.Errorf("the same permissions for a longer time: %s", r.Status)
	}
	// The same branch, for a shorter time: a repeat.
	shorter := planOf(t, topic, bucket)
	shorter.TTL = "10m"
	if r := f.ask(t, "4", "carol", shorter); r.Status != StatusGranted || r.RepeatOf != first.ID {
		t.Errorf("the same permissions for a shorter time: %s, repeat of %q", r.Status, r.RepeatOf)
	}
	// What a runner reports about the branch narrows too: it proves nothing, and a repeat for
	// another branch than the one people approved is not a repeat.
	reported := planOf(t, topic, bucket)
	reported.Reported = map[string]string{"branch": "another"}
	if r := f.ask(t, "5", "carol", reported); r.Status != StatusPending {
		t.Errorf("the same permissions with another reported branch: %s", r.Status)
	}
}

// What is kept per target is bounded, however many applies there are.
func TestRepeatRuleKeepsABoundedRecord(t *testing.T) {
	f := newFixture(t, repeatConfig)
	k := kept{}
	for set := 0; set < maxKeptSets+20; set++ {
		ks := keptSet{Digest: fmt.Sprint(set), Permissions: []string{fmt.Sprintf("x.y.z%d", set)}}
		for n := 0; n < maxKeptApprovals+5; n++ {
			ks.Approvals = append(ks.Approvals, keptApproval{Request: fmt.Sprint(set, "-", n), At: f.now.Add(-time.Duration(set*60+n) * time.Minute)})
		}
		k.Sets = append(k.Sets, ks)
	}
	k.Sets = append(k.Sets, keptSet{Digest: "old", Approvals: []keptApproval{{Request: "old", At: f.now.Add(-MaxRepeat - time.Hour)}}})
	f.svc.trim(&k)
	if len(k.Sets) != maxKeptSets {
		t.Fatalf("%d sets kept, want %d", len(k.Sets), maxKeptSets)
	}
	for _, set := range k.Sets {
		if len(set.Approvals) != maxKeptApprovals || set.Digest == "old" {
			t.Fatalf("set %s keeps %d approvals", set.Digest, len(set.Approvals))
		}
	}
	// The sets approved last are the ones that stay, and of each the newest approvals.
	if k.Sets[0].Digest != "0" || k.Sets[0].Approvals[0].Request != "0-0" || k.Sets[maxKeptSets-1].Digest != fmt.Sprint(maxKeptSets-1) {
		t.Errorf("kept: first %s/%s, last %s", k.Sets[0].Digest, k.Sets[0].Approvals[0].Request, k.Sets[maxKeptSets-1].Digest)
	}
}

// failingStore fails the reads it is told to.
type failingStore struct {
	Store
	key  string
	skip int // reads of the key that still work
}

func (s *failingStore) Get(ctx context.Context, key string) ([]byte, string, error) {
	if key == s.key {
		if s.skip == 0 {
			return nil, "", errors.New("the store is away")
		}
		s.skip--
	}
	return s.Store.Get(ctx, key)
}

// The rule is looked at twice: when the request is made and when it is decided. If the second
// look cannot be taken, that is no fault of the pipeline's: the request waits for a person, and
// the approvers are told as for any other.
func TestRepeatThatCannotBeConfirmedWaitsForAPerson(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, repeatConfig)
	f.approved(t, "1", "carol", planOf(t, topic, bucket), "bob")
	told := len(f.notes)
	f.svc.Store = &failingStore{Store: f.svc.Store, key: keptKey("prod"), skip: 1}
	r, poll, err := f.svc.Create(ctx, f.token(map[string]any{"run_id": "2", "actor": "carol"}), planOf(t, topic, bucket))
	if err != nil || r == nil || r.Status != StatusPending || poll == "" {
		t.Fatalf("a repeat whose second look failed: %v, %+v", err, r)
	}
	if len(f.notes) != told+1 || !strings.Contains(f.notes[told], "/r/"+r.ID) {
		t.Errorf("the approvers were told: %v", f.notes[told:])
	}
	if len(f.granter.grants) != 1 {
		t.Errorf("%d grant(s) made", len(f.granter.grants))
	}
}

// Only an approval by people whose grant was made is kept.
func TestRepeatRuleKeepsOnlyWhatPeopleApproved(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, repeatConfig)
	kept := func() int {
		var k kept
		if _, err := getJSON(ctx, f.svc.Store, keptKey("prod"), &k); err != nil {
			return 0
		}
		n := 0
		for _, set := range k.Sets {
			n += len(set.Approvals)
		}
		return n
	}
	// Denied.
	r := f.ask(t, "1", "carol", planOf(t, topic, bucket))
	if _, err := f.svc.Decide(ctx, r.ID, Decision{Approver: "bob", Method: "passkey", At: f.now}, false, r.Hash); err != nil {
		t.Fatal(err)
	}
	// Approved, and the grant failed.
	f.granter.fail = context.DeadlineExceeded
	r = f.ask(t, "2", "carol", planOf(t, topic, bucket))
	if r, _ = f.svc.Decide(ctx, r.ID, Decision{Approver: "bob", Method: "passkey", At: f.now}, true, r.Hash); r == nil || r.Status != StatusFailed {
		t.Fatalf("a grant that fails: %+v", r)
	}
	f.granter.fail = nil
	if kept() != 0 {
		t.Fatalf("%d approval(s) kept of a denial and a failed grant", kept())
	}
	if again := f.ask(t, "3", "carol", planOf(t, topic, bucket)); again.Status != StatusPending {
		t.Errorf("after a denial and a failed grant, the same request is %s", again.Status)
	}
	// Approved and granted: kept. A repeat of it: not kept.
	f.approved(t, "4", "carol", planOf(t, topic, bucket), "bob")
	f.ask(t, "5", "carol", planOf(t, topic, bucket))
	if kept() != 1 {
		t.Errorf("%d approval(s) kept, want the one people gave", kept())
	}
	// After the longest time a target may set, the sweep clears it out.
	f.now = f.now.Add(MaxRepeat + time.Hour)
	if err := f.svc.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if kept() != 0 {
		t.Errorf("%d approval(s) kept after %s", kept(), MaxRepeat+time.Hour)
	}
}

func TestRepeatRuleInThePolicy(t *testing.T) {
	parse := func(line string) (*Config, error) {
		return ParseConfig([]byte(strings.ReplaceAll(strings.Replace(testConfig, "    approvals: 1\n", "    approvals: 1\n"+line, 1), "ISSUER", "https://issuer.example")))
	}
	for name, line := range map[string]string{
		"shorter than an hour":    "    repeat_within: 10m\n",
		"longer than thirty days": "    repeat_within: 721h\n",
		"no length of time":       "    repeat_within: always\n",
	} {
		if _, err := parse(line); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	off, err := parse("")
	if err != nil || off.Targets[0].RepeatWithin != 0 {
		t.Fatalf("no repeat_within: %v", err)
	}
	week, err := parse("    repeat_within: 168h\n")
	if err != nil || time.Duration(week.Targets[0].RepeatWithin) != 168*time.Hour {
		t.Fatalf("a week: %v", err)
	}
	// It is no part of what makes a target another target: turning it on does not let waiting
	// requests lapse. But a policy change that turns it on, or makes it longer, is told as one
	// that lets more through.
	if off.Targets[0].Digest() != week.Targets[0].Digest() {
		t.Error("turning the rule on changed the target's digest")
	}
	var n notes
	targetNotes(&n, off.Targets[0], week.Targets[0])
	if len(n) != 1 || !n[0].Weakens || !strings.Contains(n[0].Text, "repeat_within off → 168h0m0s") {
		t.Errorf("turning it on: %+v", n)
	}
	n = nil
	targetNotes(&n, week.Targets[0], off.Targets[0])
	if len(n) != 1 || n[0].Weakens {
		t.Errorf("turning it off: %+v", n)
	}
	// A target that is new and has the rule says so in the note the admins read.
	if text := repeatText(week.Targets[0]); !strings.Contains(text, "no person is asked for what people approved within the last 168h0m0s (repeat_within)") {
		t.Errorf("a new target with the rule: %q", text)
	}
	if text := repeatText(off.Targets[0]); text != "" {
		t.Errorf("a new target without it: %q", text)
	}
}

package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Eric-Jalal/upds/internal/grant"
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

// enrolled keeps which fixtures have had their approvers enrolled.
var enrolled = map[*fixture]bool{}

// testEnrolment is the enrolment a test approver gets from enrol.
func testEnrolment(name string) string {
	return enrolmentOf(&Approver{Handle: []byte("the handle of " + name)})
}

// enrol gives the fixture's approvers an enrolment, once. A person can only approve with a
// factor they enrolled, so wherever an approval is real there is an enrolment, and an approval
// with none noted never stands.
func (f *fixture) enrol(t *testing.T) {
	t.Helper()
	if enrolled[f] {
		return
	}
	enrolled[f] = true
	t.Cleanup(func() { delete(enrolled, f) })
	for _, name := range []string{"alice", "bob", "carol"} {
		if _, err := putJSON(context.Background(), f.svc.Store, approverKey(name), &Approver{Name: name, Handle: []byte("the handle of " + name)}, ""); err != nil && !errors.Is(err, ErrConflict) {
			t.Fatal(err)
		}
	}
}

// ask makes a request for a run of its own, started by the named person.
func (f *fixture) ask(t *testing.T, run, actor string, in CreateInput) *Request {
	t.Helper()
	f.enrol(t)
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
	for n, c := range []struct {
		name string
		in   CreateInput
	}{
		{"a permission that was not approved", planOf(t, topic, network)},
		{"a plan that destroys something", planOf(t, change{"google_pubsub_topic", "events", "delete"})},
		{"a permission that can widen access", planOf(t, topic, change{"google_pubsub_topic_iam_member", "publisher", "create"})},
		{"a part of it, with something beside", planOf(t, bucket, network)},
	} {
		if r := f.ask(t, fmt.Sprint("4-", n), "carol", c.in); r.Status != StatusPending || r.RepeatOf != "" {
			t.Errorf("%s: %s, repeat of %q", c.name, r.Status, r.RepeatOf)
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
	// Its plain part is no repeat either. The page of a risky request does not tell its
	// approvers that their yes stands, so it does not stand, for any part of it.
	if r := f.ask(t, "3", "carol", planOf(t, topic)); r.Status != StatusPending || r.RepeatOf != "" {
		t.Errorf("the plain part of an approved risky request: %s, repeat of %q", r.Status, r.RepeatOf)
	}
}

// Who a grant goes to is part of what people approved. A target may build the grantee from the
// run's claims. Built from the run's number it is that one run, of the same pipeline every time.
// Built from who started the run it is another identity each time, and what was approved for
// one person's run does not go to another's.
func TestRepeatRuleIsForTheSameGrantee(t *testing.T) {
	member := func(claim string) string {
		c := strings.Replace(repeatConfig, "      member: serviceAccount:apply@my-project.iam.gserviceaccount.com",
			"      member: \"principalSet://iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/ci/attribute."+claim+"/{"+claim+"}\"", 1)
		return strings.Replace(c, "      ref: refs/heads/*\n", "      ref: refs/heads/*\n      "+claim+": \"*\"\n", 1)
	}
	// A grant that goes to the run itself: every run has a grantee of its own, and a later run
	// of the pipeline is a repeat.
	perRun := newFixture(t, member("run_id"))
	first := perRun.approved(t, "100", "carol", planOf(t, topic, bucket), "bob")
	again := perRun.ask(t, "101", "carol", planOf(t, topic, bucket))
	if again.Status != StatusGranted || again.RepeatOf != first.ID || again.Grantee == first.Grantee {
		t.Errorf("a later run, with a grantee of its own: %s, repeat of %q, grantee %s", again.Status, again.RepeatOf, again.Grantee)
	}
	// A grant that goes to whoever started the run: Carol's run was approved. Dave's run of the
	// same pipeline asks for the same and would be granted to Dave. A person is asked.
	perPerson := newFixture(t, member("actor"))
	carols := perPerson.approved(t, "1", "carol", planOf(t, topic, bucket), "bob")
	if r := perPerson.ask(t, "2", "dave", planOf(t, topic, bucket)); r.Status != StatusPending || r.Grantee == carols.Grantee {
		t.Errorf("another person's run, granted to that person: %s, grantee %s", r.Status, r.Grantee)
	}
	// Carol's own next run goes to the same grantee, and is a repeat.
	if r := perPerson.ask(t, "3", "carol", planOf(t, topic, bucket)); r.Status != StatusGranted || r.Grantee != carols.Grantee {
		t.Errorf("the same person's next run: %s, grantee %s", r.Status, r.Grantee)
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

// The rule is off unless a target turns it on, and off is off: nothing is granted without a
// person, nothing is kept of what people approved, and nothing is looked up for it.
func TestRepeatRuleIsOffByDefault(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, testConfig)
	first := f.approved(t, "1", "carol", planOf(t, topic, bucket), "bob")
	if first.StandsFor != 0 {
		t.Errorf("with the rule off a request says its approval stands for %d s", first.StandsFor)
	}
	again := f.ask(t, "2", "carol", planOf(t, topic, bucket))
	if again.Status != StatusPending || again.RepeatOf != "" {
		t.Fatalf("with the rule off: %s, repeat of %q", again.Status, again.RepeatOf)
	}
	if keys, err := f.svc.Store.List(ctx, "approved/"); err != nil || len(keys) != 0 {
		t.Errorf("with the rule off something is kept of what people approved: %v, %v", keys, err)
	}
	// Making a request reads nothing of the rule's either: a store that cannot give the record
	// is never asked for it.
	f.svc.Store = &failingStore{Store: f.svc.Store, key: keptKey("prod"), skip: 0}
	var log bytes.Buffer
	f.svc.Log = slog.New(slog.NewTextHandler(&log, nil))
	if r := f.ask(t, "3", "carol", planOf(t, topic, bucket)); r.Status != StatusPending || strings.Contains(log.String(), "repeat") {
		t.Errorf("with the rule off: %s\n%s", r.Status, log.String())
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
			Request: "earlier", At: f.now.Add(-time.Hour), Decided: f.now.Add(-time.Hour), Starter: starterOf(probe), Target: probe.TargetDigest,
			Who: pipelineOf(target, probe), TTL: probe.TTL, Approvers: []string{"bob"},
			Enrolled: map[string]string{"bob": testEnrolment("bob")}, Within: 168 * 3600}}}
		change(&set)
		_ = f.svc.Store.Delete(ctx, keptKey("prod"))
		if _, err := putJSON(ctx, f.svc.Store, keptKey("prod"), kept{Sets: []keptSet{set}}, ""); err != nil {
			t.Fatal(err)
		}
	}
	rests := func() *repeat { return f.svc.repeatOf(ctx, p, target, probe) }
	keep(func(*keptSet) {})
	if rests() == nil {
		t.Fatal("an approval of an hour ago, by an approver, for this pipeline and these very permissions, does not hold")
	}
	first1 := func(set *keptSet) *keptApproval { return &set.Approvals[0] }
	// asIf is which pipeline the service would say asked, had one claim of the run been another.
	asIf := func(claim, value string) string {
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
		"approved longer ago than the window":    func(set *keptSet) { first1(set).Decided = f.now.Add(-169 * time.Hour) },
		"approved in the future":                 func(set *keptSet) { first1(set).Decided = f.now.Add(time.Hour) },
		// The time counts from when the first approver decided, as the page said, and not from
		// when the grant was made after the second approval.
		"decided longer ago than the window, with the grant made within it": func(set *keptSet) {
			first1(set).Decided, first1(set).At = f.now.Add(-169*time.Hour), f.now.Add(-167*time.Hour)
		},
		"one permission short": func(set *keptSet) { set.Permissions = set.Permissions[1:] },
		// The same pipeline: what people approved for one repository, branch or subject is not
		// approved for another, also where the target lets both ask. Each record is what the
		// service itself would have kept of a request from that other pipeline.
		"approved for another repository":            func(set *keptSet) { first1(set).Who = asIf("repository", "acme/other") },
		"approved for another branch":                func(set *keptSet) { first1(set).Who = asIf("ref", "refs/heads/unreviewed") },
		"approved for another subject":               func(set *keptSet) { first1(set).Who = asIf("sub", "repo:acme/other:ref:refs/heads/main") },
		"approved for another issuer":                func(set *keptSet) { first1(set).Who = asIf("iss", "https://another.example") },
		"approved for a job bound to an environment": func(set *keptSet) { first1(set).Who = asIf("environment", "prod") },
		// A claim this code has never heard of, in which some issuer names the branch: it is
		// part of the pipeline like every other claim that is not a run's number or a person.
		"approved for another branch, named in a claim of the issuer's own": func(set *keptSet) {
			first1(set).Who = asIf("oidc.circleci.com/vcs-ref", "refs/heads/unreviewed")
		},
		// The name is held by another enrolment today than the one that approved.
		"approved by someone else who had the approver's name then": func(set *keptSet) {
			first1(set).Enrolled = map[string]string{"bob": "another enrolment"}
		},
		"approved with no time of decision": func(set *keptSet) { first1(set).Decided = time.Time{} },
		// Where no enrolment was noted with the approval, nobody can be told to be the one who
		// approved.
		"approved with no enrolment noted": func(set *keptSet) { first1(set).Enrolled = nil },
		// No longer than people approved.
		"approved for a shorter time": func(set *keptSet) { first1(set).TTL = probe.TTL - 60 },
		// People approve knowing how long their yes stands. An approval given while the rule
		// was off does not become a standing one when the rule is turned on, and one given
		// under a shorter time does not come to stand for a longer one.
		"approved while the rule was off": func(set *keptSet) { first1(set).Within = 0 },
		// The target asks for an approver other than the starter. Under that rule an approval
		// by the one who started the run they approved would not have counted, and a run whose
		// starter cannot be told is approved by nobody.
		"approved by the one who started that run":    func(set *keptSet) { first1(set).Starter = map[string]string{"actor": "bob-gh"} },
		"approved for a run whose starter is unknown": func(set *keptSet) { first1(set).Starter = nil },
		"approved under a shorter time, which has passed": func(set *keptSet) {
			first1(set).Within, first1(set).Decided = 24*3600, f.now.Add(-25*time.Hour)
		},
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
	// The target's time has become shorter since: an approval stands for the shorter of the two.
	keep(func(set *keptSet) { first1(set).Decided = f.now.Add(-25 * time.Hour) })
	target.RepeatWithin = Duration(24 * time.Hour)
	if rests() != nil {
		t.Error("an approval of 25 hours ago holds on a target that lets one stand for 24")
	}
	// The rule switched off is no rule, whatever is kept.
	keep(func(*keptSet) {})
	target.RepeatWithin = 0
	if rests() != nil {
		t.Error("with the rule off an approval holds")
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
	// The same branch and workflow, started another way: by hand, with inputs of its own, where
	// people approved a run that a push started. A person is asked.
	byHand, _, err := f.svc.Create(ctx, f.token(map[string]any{"run_id": "2c", "actor": "carol", "event_name": "workflow_dispatch"}), planOf(t, topic, bucket))
	if err != nil || byHand.Status != StatusPending {
		t.Errorf("the same permissions for a run started by hand: %v, %+v", err, byHand)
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

// What is kept per target is bounded, however many applies there are, and the bound is per
// pipeline: the approvals of many branches do not push out the one of another.
func TestRepeatRuleKeepsABoundedRecord(t *testing.T) {
	f := newFixture(t, repeatConfig)
	k := kept{}
	for set := 0; set < maxKeptSets+20; set++ {
		ks := keptSet{Digest: fmt.Sprint(set), Permissions: []string{fmt.Sprintf("x.y.z%d", set)}}
		for n := 0; n < maxKeptApprovals+30; n++ {
			// Each approval from a pipeline of its own.
			ks.Approvals = append(ks.Approvals, keptApproval{Request: fmt.Sprint(set, "-", n), At: f.now.Add(-time.Duration(set*60+n) * time.Minute),
				Who: fmt.Sprint("refs/heads/b", n)})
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

	// One set, approved on Monday for the main branch and since then twelve times for one
	// feature branch and once each for nine others. Main's approval is still there on Friday.
	main := "refs/heads/main"
	one := keptSet{Digest: "s", Permissions: []string{"x.y.z"}, Approvals: []keptApproval{{Request: "monday", At: f.now.Add(-96 * time.Hour), Who: main}}}
	for n := 0; n < 12; n++ {
		one.Approvals = append(one.Approvals, keptApproval{Request: fmt.Sprint("feature-", n), At: f.now.Add(-time.Duration(90-n) * time.Hour), Who: "refs/heads/feature"})
	}
	for n := 0; n < 9; n++ {
		one.Approvals = append(one.Approvals, keptApproval{Request: fmt.Sprint("other-", n), At: f.now.Add(-time.Duration(70-n) * time.Hour), Who: fmt.Sprint("refs/heads/o", n)})
	}
	k = kept{Sets: []keptSet{one}}
	f.svc.trim(&k)
	var mainKept, featureKept int
	for _, a := range k.Sets[0].Approvals {
		switch a.Who {
		case "refs/heads/main":
			mainKept++
		case "refs/heads/feature":
			featureKept++
		}
	}
	if mainKept != 1 || featureKept != maxKeptPerPipeline || len(k.Sets[0].Approvals) != 1+maxKeptPerPipeline+9 {
		t.Errorf("kept: %d of main, %d of the feature branch, %d in all", mainKept, featureKept, len(k.Sets[0].Approvals))
	}
}

// failingStore fails the reads and writes it is told to.
type failingStore struct {
	Store
	key  string
	skip int // reads of the key that still work
	// putPrefix and putSkip: the writes under a prefix that still work, then they fail.
	putPrefix string
	putSkip   int
}

func (s *failingStore) Put(ctx context.Context, key string, value []byte, ifVersion string) (string, error) {
	if s.putPrefix != "" && strings.HasPrefix(key, s.putPrefix) {
		if s.putSkip == 0 {
			return "", errors.New("the store is away")
		}
		s.putSkip--
	}
	return s.Store.Put(ctx, key, value, ifVersion)
}

func (s *failingStore) Get(ctx context.Context, key string) ([]byte, string, error) {
	if s.key != "" && key == s.key {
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

	// The same when the decision itself cannot be written: the request was stored when it was
	// made, so it waits, and the approvers are told. The pipeline does not get an error for it.
	g := newFixture(t, repeatConfig)
	g.approved(t, "1", "carol", planOf(t, topic, bucket), "bob")
	told = len(g.notes)
	g.svc.Store = &failingStore{Store: g.svc.Store, putPrefix: "requests/", putSkip: 1}
	r, poll, err = g.svc.Create(ctx, g.token(map[string]any{"run_id": "2", "actor": "carol"}), planOf(t, topic, bucket))
	if err != nil || r == nil || r.Status != StatusPending || poll == "" {
		t.Fatalf("a repeat whose decision could not be written: %v, %+v", err, r)
	}
	if len(g.notes) != told+1 {
		t.Errorf("the approvers were told: %v", g.notes[told:])
	}
}

// A person who denies a request of a pipeline has seen something they did not like. What that
// pipeline was approved for before is not granted without a person after that.
func TestADenialTakesStandingApprovalsBack(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, repeatConfig)
	f.approved(t, "1", "carol", planOf(t, topic, bucket), "bob")
	if r := f.ask(t, "2", "carol", planOf(t, topic, bucket)); r.Status != StatusGranted {
		t.Fatalf("before the denial the same permissions are %s", r.Status)
	}
	// The next day the pipeline asks for more. Bob does not like the look of it.
	more := f.ask(t, "3", "carol", planOf(t, topic, bucket, network))
	if _, err := f.svc.Decide(ctx, more.ID, Decision{Approver: "bob", Method: "passkey", At: f.now}, false, more.Hash); err != nil {
		t.Fatal(err)
	}
	// It asks again for just what was approved on Monday. A person is asked.
	if r := f.ask(t, "4", "carol", planOf(t, topic, bucket)); r.Status != StatusPending || r.RepeatOf != "" {
		t.Errorf("after a denial the same permissions are %s, repeat of %q", r.Status, r.RepeatOf)
	}
	// A denial ends what stands for the whole target. What it says about other runs the service
	// cannot tell, so every pipeline of the target is asked for once more: another branch,
	// a run that was started another way, a run that reports another branch.
	h := newFixture(t, repeatConfig)
	onMain := planOf(t, topic, bucket)
	onMain.Reported = map[string]string{"branch": "main"}
	h.approved(t, "1", "carol", onMain, "bob")
	h.approved(t, "2", "carol", planOf(t, topic, bucket), "bob")
	feature := func(run string, in CreateInput) *Request {
		t.Helper()
		r, _, err := h.svc.Create(ctx, h.token(map[string]any{"run_id": run, "actor": "carol", "ref": "refs/heads/feature", "sub": "repo:acme/infra:ref:refs/heads/feature",
			"event_name": "workflow_dispatch"}), in)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	denied := feature("3", planOf(t, topic, network))
	if _, err := h.svc.Decide(ctx, denied.ID, Decision{Approver: "bob", Method: "passkey", At: h.now}, false, denied.Hash); err != nil {
		t.Fatal(err)
	}
	if r := h.ask(t, "4", "carol", onMain); r.Status != StatusPending {
		t.Errorf("after a denial on another branch, the repeat of the run that reports main is %s", r.Status)
	}
	if r := h.ask(t, "5", "carol", planOf(t, topic, bucket)); r.Status != StatusPending {
		t.Errorf("after a denial on another branch, the main branch's repeat is %s", r.Status)
	}

	// A denial that is recorded has taken hold. If the approvals cannot be taken back, the
	// denial is not recorded, the approver is told, and trying again works.
	k := newFixture(t, repeatConfig)
	k.approved(t, "1", "carol", planOf(t, topic, bucket), "bob")
	bad := k.ask(t, "2", "carol", planOf(t, topic, bucket, network))
	inner := k.svc.Store
	k.svc.Store = &failingStore{Store: inner, putPrefix: "approved/", putSkip: 0}
	var klog bytes.Buffer
	k.svc.Log = slog.New(slog.NewTextHandler(&klog, nil))
	// The approver reads what to do, in words. The store's own error goes to the log.
	_, err := k.svc.Decide(ctx, bad.ID, Decision{Approver: "bob", Method: "passkey", At: k.now}, false, bad.Hash)
	var refusal *Error
	if !errors.As(err, &refusal) || refusal.Status != 503 || refusal.Msg != "the denial could not be recorded, try again" {
		t.Fatalf("a denial whose take-back failed: %v", err)
	}
	if !strings.Contains(klog.String(), "event=denial.unrecorded") || !strings.Contains(klog.String(), "the store is away") {
		t.Errorf("the log does not say why:\n%s", klog.String())
	}
	if got, _ := k.svc.Get(ctx, bad.ID); got.Status != StatusPending {
		t.Errorf("a denial that did not take hold left the request %s", got.Status)
	}
	k.svc.Store = inner
	if got, err := k.svc.Decide(ctx, bad.ID, Decision{Approver: "bob", Method: "passkey", At: k.now}, false, bad.Hash); err != nil || got.Status != StatusDenied {
		t.Fatalf("the denial, tried again: %v", err)
	}
	if r := k.ask(t, "3", "carol", planOf(t, topic, bucket)); r.Status != StatusPending {
		t.Errorf("after the denial took hold the repeat is %s", r.Status)
	}

	// On a target without the rule nothing stands, and a denial is not held up by the rule's own
	// record: it is recorded although its time could not be written down, and the log says so.
	off := newFixture(t, testConfig)
	var offLog bytes.Buffer
	off.svc.Log = slog.New(slog.NewTextHandler(&offLog, nil))
	waiting := off.ask(t, "1", "carol", planOf(t, topic, bucket))
	off.svc.Store = &failingStore{Store: off.svc.Store, putPrefix: "approved/", putSkip: 0}
	if got, err := off.svc.Decide(ctx, waiting.ID, Decision{Approver: "bob", Method: "passkey", At: off.now}, false, waiting.Hash); err != nil || got.Status != StatusDenied {
		t.Fatalf("a denial on a target without the rule, with the rule's record out of reach: %v", err)
	}
	if !strings.Contains(offLog.String(), "event=denial.unmarked") {
		t.Errorf("the log does not say that the denial's time could not be written:\n%s", offLog.String())
	}
}

// An approval stands for what its page said, and the page says what the request wrote down when
// it was made. A rule that is turned on or made longer while a request waits does not make the
// approvals of that request stand, or stand for longer: nobody was told.
func TestAnApprovalStandsForWhatItsPageSaid(t *testing.T) {
	ctx := context.Background()
	page := func(f *fixture, r *Request) string {
		resp, err := http.Get(newServerURL(t, f) + "/r/" + r.ID)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	keptWithin := func(f *fixture) []int64 {
		var k kept
		if _, err := getJSON(ctx, f.svc.Store, keptKey("prod"), &k); err != nil && !errors.Is(err, ErrNotFound) {
			t.Fatal(err)
		}
		var out []int64
		for _, set := range k.Sets {
			for _, a := range set.Approvals {
				out = append(out, a.Within)
			}
		}
		return out
	}
	setRule := func(f *fixture, d time.Duration) {
		p, _ := f.svc.Policy(ctx)
		p.Target("prod").RepeatWithin = Duration(d)
	}
	approve := func(f *fixture, r *Request, name string) *Request {
		got, err := f.svc.Decide(ctx, r.ID, Decision{Approver: name, Method: "passkey", At: f.now}, true, r.Hash)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}

	// Two approvals are needed and the rule is off. Bob approves on a page that says nothing of
	// standing. The rule is turned on. Alice approves, and the grant is made. Bob was never
	// told, and the request never said it: the approval does not stand.
	two := newFixture(t, strings.Replace(testConfig, "    approvals: 1\n", "    approvals: 2\n", 1))
	r := two.ask(t, "1", "carol", planOf(t, topic, bucket))
	if r.StandsFor != 0 || strings.Contains(page(two, r), "An approval here stands") {
		t.Fatalf("a request made with the rule off: stands for %d s", r.StandsFor)
	}
	approve(two, r, "bob")
	setRule(two, 168*time.Hour)
	if strings.Contains(page(two, r), "An approval here stands") {
		t.Error("the page of a request made with the rule off says an approval stands, after the rule was turned on")
	}
	if got := approve(two, r, "alice"); got.Status != StatusGranted {
		t.Fatalf("approved by two: %s", got.Status)
	}
	if within := keptWithin(two); len(within) != 0 {
		t.Errorf("an approval given on a page that did not say so stands for %v s", within)
	}
	if next := two.ask(t, "2", "carol", planOf(t, topic, bucket)); next.Status != StatusPending {
		t.Errorf("the next request, with the rule on: %s", next.Status)
	}

	// A week when the request was made. The target shortens it to a day while the request
	// waits: the page says a day, and the approval stands for a day.
	f := newFixture(t, repeatConfig)
	r = f.ask(t, "1", "carol", planOf(t, topic, bucket))
	if r.StandsFor != 7*24*3600 || !strings.Contains(page(f, r), "An approval here stands for 7 days") {
		t.Fatalf("a request made under a week: stands for %d s", r.StandsFor)
	}
	setRule(f, 24*time.Hour)
	// The page goes on saying what the request wrote down, as the most, and that it is less if
	// the target shortens it. Every approver reads the same, whenever they open the page.
	if text := page(f, r); !strings.Contains(text, "An approval here stands for 7 days") || !strings.Contains(text, "It stands for less, or not at all, if the target shortens the time or turns the rule off") {
		t.Error("the page does not say the request's own time and that it may be less")
	}
	approve(f, r, "bob")
	if within := keptWithin(f); len(within) != 1 || within[0] != 24*3600 {
		t.Errorf("kept as standing for %v s, want a day", within)
	}

	// A week when the request was made. The target makes it a month while the request waits:
	// the page goes on saying a week, and the approval stands for a week.
	g := newFixture(t, repeatConfig)
	r = g.ask(t, "1", "carol", planOf(t, topic, bucket))
	setRule(g, 30*24*time.Hour)
	if !strings.Contains(page(g, r), "An approval here stands for 7 days") {
		t.Error("the page says more than the request wrote down")
	}
	approve(g, r, "bob")
	if within := keptWithin(g); len(within) != 1 || within[0] != 7*24*3600 {
		t.Errorf("kept as standing for %v s, want a week", within)
	}

	// The rule is turned off while the request waits: the page says nothing, nothing is kept.
	h := newFixture(t, repeatConfig)
	r = h.ask(t, "1", "carol", planOf(t, topic, bucket))
	setRule(h, 0)
	if !strings.Contains(page(h, r), "An approval here stands for 7 days") {
		t.Error("the page says another thing after the target turned the rule off")
	}
	approve(h, r, "bob")
	if within := keptWithin(h); len(within) != 0 {
		t.Errorf("kept with the rule off: %v", within)
	}

	// Off and on again between two approvals. The first approver read the request's own time,
	// and so did the second: the approval stands, for that time.
	twice := newFixture(t, strings.Replace(repeatConfig, "    approvals: 1\n", "    approvals: 2\n", 1))
	r = twice.ask(t, "1", "carol", planOf(t, topic, bucket))
	setRule(twice, 0)
	if !strings.Contains(page(twice, r), "An approval here stands for 7 days") {
		t.Error("the first approver is not told")
	}
	approve(twice, r, "bob")
	setRule(twice, 168*time.Hour)
	approve(twice, r, "alice")
	if within := keptWithin(twice); len(within) != 1 || within[0] != 7*24*3600 {
		t.Errorf("kept as standing for %v s, want the week both approvers read", within)
	}

	// How long an approval stands is part of what an approval covers: it is a line of the text
	// the request's digest is taken over.
	plain := &Request{ID: "x", Target: "prod", Phase: PhaseApply, Platform: "gcp", Grantee: "g", PlanSHA256: "p", TTL: 600, Permissions: []string{"a.b.c", "a.b.d"}}
	want := "upds-request/v1\nid:x\ntarget:prod\nphase:apply\nplatform:gcp\ngrantee:g\nplan:p\nseconds:600\nstands:0\npermissions:2\na.b.c\na.b.d\n"
	if ApprovalText(plain) != want || hashOf(plain) != digest(want) {
		t.Errorf("the text a request's digest is taken over:\n%q\nwant\n%q", ApprovalText(plain), want)
	}
	standing := *plain
	standing.StandsFor = 3600
	longer := *plain
	longer.StandsFor = 7200
	if hashOf(&standing) == hashOf(plain) || hashOf(&standing) == hashOf(&longer) || !strings.Contains(ApprovalText(&standing), "\nstands:3600\n") {
		t.Error("how long an approval stands is not part of the request's digest")
	}
	// A member with a line break could pass for two members. Such a request has no digest, and
	// is refused when it is made.
	for member, r := range map[string]*Request{
		"grantee":     {ID: "x", Grantee: "g\nplan:other"},
		"target":      {ID: "x", Target: "prod\r"},
		"permissions": {ID: "x", Permissions: []string{"a.b.c\nseconds:9"}},
	} {
		if got := plainLines(r); got != member {
			t.Errorf("a request with a line break in its %s: %q", member, got)
		}
	}
	if got := plainLines(plain); got != "" {
		t.Errorf("a plain request: %q", got)
	}
}

// A target that works by pull request comments: the run of every comment has the same token,
// which names no pull request. What people approved for one pull request does not stand for
// another. A denial on one ends what stands for all of them.
func TestRepeatRuleIsForTheSamePullRequest(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, strings.Replace(repeatConfig, "approvals_risky: 2", "approvals_risky: 2\n    require_lock: true", 1))
	f.enrol(t)
	head := strings.Repeat("a", 40)
	apply := func(run string, pr int) *Request {
		t.Helper()
		tok := f.token(map[string]any{"run_id": run, "actor": "carol"})
		in := planOf(t, topic, bucket)
		in.PR = pr
		_ = f.svc.ReleaseLock(ctx, tok, "prod", LockInput{PR: pr, Force: true})
		if _, err := f.svc.TakeLock(ctx, tok, "prod", LockInput{PR: pr, HeadSHA: head}); err != nil {
			t.Fatal(err)
		}
		if _, err := f.svc.RecordPlan(ctx, tok, "prod", LockInput{PR: pr, HeadSHA: head, PlanSHA256: in.PlanSHA256}); err != nil {
			t.Fatal(err)
		}
		r, _, err := f.svc.Create(ctx, tok, in)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	first := apply("1", 12)
	if first.PR != 12 || first.Status != StatusPending {
		t.Fatalf("the first apply of pull request 12: %+v", first)
	}
	if got, err := f.svc.Decide(ctx, first.ID, Decision{Approver: "bob", Method: "passkey", At: f.now}, true, first.Hash); err != nil || got.Status != StatusGranted {
		t.Fatalf("approved: %v", err)
	}
	// The same pull request asks again: a repeat.
	if again := apply("2", 12); again.Status != StatusGranted || again.RepeatOf != first.ID {
		t.Errorf("pull request 12 again: %s, repeat of %q", again.Status, again.RepeatOf)
	}
	// Another pull request asks for the same, with the same token: a person is asked.
	other := apply("3", 13)
	if other.Status != StatusPending || other.RepeatOf != "" {
		t.Fatalf("pull request 13: %s, repeat of %q", other.Status, other.RepeatOf)
	}
	// Bob denies it. What stood for pull request 12 ends too: the token is the same.
	if got, err := f.svc.Decide(ctx, other.ID, Decision{Approver: "bob", Method: "passkey", At: f.now}, false, other.Hash); err != nil || got.Status != StatusDenied {
		t.Fatalf("denied: %v", err)
	}
	if after := apply("4", 12); after.Status != StatusPending {
		t.Errorf("pull request 12 after a denial on pull request 13: %s", after.Status)
	}

	// The pull request is part of which pipeline asked, and no part of what its token proves.
	p, _ := f.svc.Policy(ctx)
	who12, who13 := pipelineOf(p.Target("prod"), first), pipelineOf(p.Target("prod"), other)
	if pipelineItems(p.Target("prod"), first)["lock:pr"] != "12" || who12 == who13 {
		t.Errorf("which pipeline asked: %v and %v", who12, who13)
	}
	// Every claim of the token is part of the pipeline, also one this code has never heard of,
	// except the ones that number a run and the ones that say who started it.
	run := &Request{ID: "x", Run: map[string]string{"iss": "https://issuer.example", "sub": "s", "head_ref": "feature", "base_ref": "main",
		"oidc.circleci.com/vcs-ref": "refs/heads/main", "some_new_claim": "v",
		"run_id": "1", "sha": "abc", "check_run_id": "9", "runner_id": "4", "ci_config_sha": "def", "actor": "carol", "user_access_level": "owner", "groups_direct": "a,b"}}
	want := map[string]string{"iss": "https://issuer.example", "sub": "s", "head_ref": "feature", "base_ref": "main", "oidc.circleci.com/vcs-ref": "refs/heads/main",
		"some_new_claim": "v", "repository": "", "ref": ""} // the last two are the claims the target restricts, absent from this token
	if got := pipelineItems(p.Target("prod"), run); !maps.Equal(got, want) {
		t.Errorf("what says which pipeline asked:\n%v\nwant\n%v", got, want)
	}
	// What a runner reported and the service did not take, for its shape, makes the run like no
	// other: what it said is not known.
	odd := &Request{ID: "r1", Run: run.Run, ReportedDropped: []string{"branch", "commit"}}
	odder := &Request{ID: "r2", Run: run.Run, ReportedDropped: []string{"branch"}}
	if pipelineOf(p.Target("prod"), odd) == pipelineOf(p.Target("prod"), odder) || pipelineOf(p.Target("prod"), odd) == pipelineOf(p.Target("prod"), run) {
		t.Error("two runs whose reported branch was not taken count as one pipeline")
	}
	if items := pipelineItems(p.Target("prod"), odd); items["reported:branch"] == "" || items["reported:commit"] != "" {
		t.Errorf("what was not taken: %v", items)
	}
	// A claim is kept as a text of bounded length, and a claim that is an object is not kept at
	// all. The digest of the claims as they came still tells two such tokens apart.
	nested := func(branch string) map[string]any {
		return map[string]any{"iss": "https://issuer.example", "sub": "s", "run_id": "1", "actor": "carol", "source": map[string]any{"branch": branch, "n": 1.0}}
	}
	if flatten(nested("main"))["source"] != "" {
		t.Fatal("a claim that is an object is kept after all: this test no longer shows what the digest is for")
	}
	a := &Request{ID: "a", Run: flatten(nested("main")), RunDigest: claimsDigest(nested("main"))}
	b := &Request{ID: "b", Run: flatten(nested("unreviewed")), RunDigest: claimsDigest(nested("unreviewed"))}
	if pipelineOf(p.Target("prod"), a) == pipelineOf(p.Target("prod"), b) {
		t.Error("two tokens that differ in a claim that is an object are one pipeline")
	}
	// The digest leaves out what numbers a run and who started it, and nothing else.
	again := nested("main")
	again["run_id"], again["actor"], again["sha"] = "2", "dave", "abc"
	if claimsDigest(again) != claimsDigest(nested("main")) {
		t.Error("the run's number or its starter is part of the digest of the claims")
	}
	unheard := nested("main")
	unheard["some_new_claim"] = "v"
	if claimsDigest(unheard) == claimsDigest(nested("main")) {
		t.Error("a claim nobody has heard of is no part of the digest of the claims")
	}
}

// hookGranter runs something of the test's own while a grant is being made, once.
type hookGranter struct {
	Granter
	during func()
}

func (h *hookGranter) Grant(ctx context.Context, t *Target, r *Request) (*grant.Record, error) {
	if during := h.during; during != nil {
		h.during = nil
		during()
	}
	return h.Granter.Grant(ctx, t, r)
}

// A grant takes time to make, on a target with a grantor up to most of a minute. A person who
// denies a request of the pipeline in that time has denied after the approval was decided. The
// approval does not come to stand when its grant is made.
func TestADenialEndsAnApprovalWhoseGrantIsStillBeingMade(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, repeatConfig)
	first := f.ask(t, "1", "carol", planOf(t, topic, bucket))
	other := f.ask(t, "2", "carol", planOf(t, topic, bucket, network))
	f.svc.Granter = &hookGranter{Granter: f.svc.Granter, during: func() {
		f.now = f.now.Add(10 * time.Second)
		if got, err := f.svc.Decide(ctx, other.ID, Decision{Approver: "alice", Method: "passkey", At: f.now}, false, other.Hash); err != nil || got.Status != StatusDenied {
			t.Errorf("the denial while the grant is being made: %v", err)
		}
		f.now = f.now.Add(10 * time.Second)
	}}
	if got, err := f.svc.Decide(ctx, first.ID, Decision{Approver: "bob", Method: "passkey", At: f.now}, true, first.Hash); err != nil || got.Status != StatusGranted {
		t.Fatalf("the approval: %v", err)
	}
	var k kept
	if _, err := getJSON(ctx, f.svc.Store, keptKey("prod"), &k); err != nil || len(k.Sets) != 0 || k.Denied.IsZero() {
		t.Errorf("after a grant that was made after a denial: %+v, %v", k, err)
	}
	if r := f.ask(t, "3", "carol", planOf(t, topic, bucket)); r.Status != StatusPending {
		t.Errorf("an approval decided before a denial stands: the next request is %s", r.Status)
	}
	// What people approve after the denial stands again.
	f.now = f.now.Add(time.Minute)
	later := f.approved(t, "4", "carol", planOf(t, topic, bucket), "bob")
	if r := f.ask(t, "5", "carol", planOf(t, topic, bucket)); r.Status != StatusGranted || r.RepeatOf != later.ID {
		t.Errorf("an approval decided after the denial: the next request is %s", r.Status)
	}

	// The same holds for what is already kept, should a record ever hold both: the look goes
	// by the time the approval was decided.
	var held kept
	ver, err := getJSON(ctx, f.svc.Store, keptKey("prod"), &held)
	if err != nil || len(held.Sets) != 1 {
		t.Fatalf("what is kept: %+v, %v", held, err)
	}
	held.Denied = f.now.Add(time.Second) // a denial after the approval was decided
	if _, err := putJSON(ctx, f.svc.Store, keptKey("prod"), &held, ver); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(time.Minute)
	if r := f.ask(t, "6", "carol", planOf(t, topic, bucket)); r.Status != StatusPending {
		t.Errorf("a kept approval that a later denial ended: the next request is %s", r.Status)
	}
	// An approval is ended by a denial after it, and by one at the very same moment, since
	// which of the two came first cannot be told then. One decided after the denial stands.
	both := &kept{Denied: f.now}
	if !deniedSince(both, f.now.Add(-time.Second)) || !deniedSince(both, f.now) || deniedSince(both, f.now.Add(time.Second)) {
		t.Error("an approval is ended by a denial after it or at the same moment, and by no other")
	}
	// The time of denial only moves forward: a denial that is written late, with an earlier
	// time of its own, does not put it back.
	p, _ := f.svc.Policy(ctx)
	late := f.now
	f.now = f.now.Add(-time.Hour)
	if err := f.svc.forgetTarget(ctx, p.Target("prod")); err != nil {
		t.Fatal(err)
	}
	f.now = late
	var after kept
	if _, err := getJSON(ctx, f.svc.Store, keptKey("prod"), &after); err != nil || after.Denied.Before(held.Denied) {
		t.Errorf("the time of denial was put back: %v, was %v (%v)", after.Denied, held.Denied, err)
	}
	if !deniedSince(both, time.Time{}) {
		t.Error("an approval with no time of decision is taken for one decided after a denial")
	}
	if deniedSince(&kept{}, f.now) || deniedSince(&kept{}, time.Time{}) {
		t.Error("an approval is ended where nobody denied")
	}
	// Of two approvers, the first counts: one of them decided before the denial.
	two := &Request{Approvals: []Decision{{Approver: "bob", At: f.now.Add(-time.Minute)}, {Approver: "policy", At: f.now.Add(-time.Hour)}, {Approver: "alice", At: f.now}}}
	if got := decidedAt(two); !got.Equal(f.now.Add(-time.Minute)) {
		t.Errorf("when the first person decided: %v", got)
	}
}

// racingStore lets something of the test's own happen just before one key is written, once.
type racingStore struct {
	Store
	key    string
	before func()
}

func (s *racingStore) Put(ctx context.Context, key string, value []byte, ifVersion string) (string, error) {
	if before := s.before; key == s.key && before != nil {
		s.before = nil
		before()
	}
	return s.Store.Put(ctx, key, value, ifVersion)
}

// One person approves a request and another denies it at the same moment. The take-back comes
// before the denial is written, so it has happened when the denial turns out to have lost. A
// person did try to deny: what stood for the pipeline has ended. No request shows a denial, so
// the log says it.
func TestADenialThatLosesToAnotherDecisionIsSaid(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, repeatConfig)
	f.approved(t, "1", "carol", planOf(t, topic, bucket), "bob")
	contested := f.ask(t, "2", "carol", planOf(t, topic, bucket, network))
	var log bytes.Buffer
	f.svc.Log = slog.New(slog.NewTextHandler(&log, nil))
	inner, key := f.svc.Store, "requests/"+contested.ID+".json"
	f.svc.Store = &racingStore{Store: inner, key: key, before: func() {
		// The other decision lands first.
		var r Request
		ver, err := getJSON(ctx, inner, key, &r)
		if err != nil {
			t.Fatal(err)
		}
		r.Status = StatusGranted
		if _, err := putJSON(ctx, inner, key, &r, ver); err != nil {
			t.Fatal(err)
		}
	}}
	f.now = f.now.Add(time.Minute)
	if _, err := f.svc.Decide(ctx, contested.ID, Decision{Approver: "alice", Method: "passkey", At: f.now}, false, contested.Hash); status(err) != 409 {
		t.Fatalf("a denial of a request that was decided otherwise at the same moment: %v", err)
	}
	if got, _ := f.svc.Get(ctx, contested.ID); got.Status == StatusDenied || got.Denial != nil {
		t.Errorf("the request shows a denial: %s", got.Status)
	}
	if !strings.Contains(log.String(), "event=denial.lost") || !strings.Contains(log.String(), "approver=alice") || !strings.Contains(log.String(), "request="+contested.ID) {
		t.Errorf("the log does not say that a denial was lost:\n%s", log.String())
	}
	if r := f.ask(t, "3", "carol", planOf(t, topic, bucket)); r.Status != StatusPending {
		t.Errorf("after a person tried to deny, the pipeline's repeat is %s", r.Status)
	}
	// A denial that is recorded says nothing of the kind.
	log.Reset()
	f.now = f.now.Add(time.Minute)
	plain := f.ask(t, "4", "carol", planOf(t, topic, bucket, network))
	if got, err := f.svc.Decide(ctx, plain.ID, Decision{Approver: "alice", Method: "passkey", At: f.now}, false, plain.Hash); err != nil || got.Status != StatusDenied {
		t.Fatalf("a denial: %v", err)
	}
	if strings.Contains(log.String(), "denial.lost") {
		t.Errorf("a recorded denial is called lost:\n%s", log.String())
	}
	// A decision with no time of its own gets the service's.
	f.now = f.now.Add(time.Minute)
	timed := f.ask(t, "5", "carol", planOf(t, topic, bucket))
	got, err := f.svc.Decide(ctx, timed.ID, Decision{Approver: "bob", Method: "passkey"}, true, timed.Hash)
	if err != nil || len(got.Approvals) != 1 || !got.Approvals[0].At.Equal(f.now) {
		t.Errorf("a decision with no time: %v, %+v", err, got.Approvals)
	}
}

// The name of an approver is given to someone else: the enrolment under the name is reset and
// made anew. What the earlier holder of the name approved does not stand as an approval of the
// new one. Which enrolment approved is noted when the person decides, not when the grant is made.
func TestRepeatRuleRestsOnTheEnrolmentThatApproved(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, repeatConfig)
	enrol := func(handle string) {
		_ = f.svc.Store.Delete(ctx, approverKey("bob"))
		if _, err := putJSON(ctx, f.svc.Store, approverKey("bob"), &Approver{Name: "bob", Handle: []byte(handle)}, ""); err != nil {
			t.Fatal(err)
		}
	}
	keptEnrolment := func() string {
		var k kept
		if _, err := getJSON(ctx, f.svc.Store, keptKey("prod"), &k); err != nil || len(k.Sets) != 1 {
			t.Fatalf("what is kept: %+v, %v", k, err)
		}
		return k.Sets[0].Approvals[0].Enrolled["bob"]
	}
	first := f.ask(t, "1", "carol", planOf(t, topic, bucket))
	enrol("the first bob's handle")
	// While the grant is being made, the name is reset and another person enrols under it.
	f.svc.Granter = &hookGranter{Granter: f.svc.Granter, during: func() { enrol("another person's handle") }}
	got, err := f.svc.Decide(ctx, first.ID, Decision{Approver: "bob", Method: "passkey", At: f.now, Enrolment: "what a caller claims"}, true, first.Hash)
	if err != nil || got.Status != StatusGranted {
		t.Fatalf("the approval: %v", err)
	}
	want := enrolmentOf(&Approver{Handle: []byte("the first bob's handle")})
	if got.Approvals[0].Enrolment != want || keptEnrolment() != want {
		t.Fatalf("which enrolment approved: the decision says %q, kept %q, want the one that decided", got.Approvals[0].Enrolment, keptEnrolment())
	}
	if strings.Contains(keptEnrolment(), "handle") {
		t.Error("the handle itself is kept, not a digest of it")
	}
	// The name is the other person's now: what the first one approved does not stand.
	if r := f.ask(t, "2", "carol", planOf(t, topic, bucket)); r.Status != StatusPending {
		t.Errorf("after the name was given to someone else: %s", r.Status)
	}
	// With the first enrolment back under the name, it stands.
	enrol("the first bob's handle")
	if r := f.ask(t, "3", "carol", planOf(t, topic, bucket)); r.Status != StatusGranted || r.RepeatOf != first.ID {
		t.Errorf("with the enrolment that approved: %s", r.Status)
	}
	// The enrolment is reset and nobody has enrolled under the name yet.
	_ = f.svc.Store.Delete(ctx, approverKey("bob"))
	if r := f.ask(t, "4", "carol", planOf(t, topic, bucket)); r.Status != StatusPending {
		t.Errorf("after the enrolment was reset: %s", r.Status)
	}
	// An approval by a name with no enrolment at all is kept with none noted, and never
	// stands: also not while the name still has none.
	g := newFixture(t, repeatConfig)
	enrolled[g] = true // this fixture's approvers stay without an enrolment
	t.Cleanup(func() { delete(enrolled, g) })
	g.approved(t, "1", "carol", planOf(t, topic, bucket), "bob")
	if r := g.ask(t, "2", "carol", planOf(t, topic, bucket)); r.Status != StatusPending {
		t.Errorf("an approval with no enrolment noted stands: %s", r.Status)
	}
}

// A runner with one token for every pull request, such as an Atlantis server, reports which
// pull request a run is for. What people approved for one does not stand for another.
func TestRepeatRuleIsForTheReportedPullRequest(t *testing.T) {
	f := newFixture(t, repeatConfig)
	for12 := planOf(t, topic, bucket)
	for12.Reported = map[string]string{"pull_request": "12"}
	for13 := planOf(t, topic, bucket)
	for13.Reported = map[string]string{"pull_request": "13"}
	first := f.approved(t, "1", "carol", for12, "bob")
	if r := f.ask(t, "2", "carol", for13); r.Status != StatusPending {
		t.Errorf("another pull request, by the runner's word: %s", r.Status)
	}
	if r := f.ask(t, "3", "carol", for12); r.Status != StatusGranted || r.RepeatOf != first.ID {
		t.Errorf("the same pull request again: %s", r.Status)
	}
	// A run that reports no pull request is no run of pull request 12.
	if r := f.ask(t, "4", "carol", planOf(t, topic, bucket)); r.Status != StatusPending {
		t.Errorf("a run that names no pull request: %s", r.Status)
	}
}

// What is kept for a target cannot be read as a record. Nothing can be told from it, so nothing
// of it stands, and it is replaced. A denial is not stopped by it.
func TestARecordThatCannotBeReadIsReplaced(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, repeatConfig)
	var log bytes.Buffer
	f.svc.Log = slog.New(slog.NewTextHandler(&log, nil))
	spoil := func() {
		_ = f.svc.Store.Delete(ctx, keptKey("prod"))
		if _, err := f.svc.Store.Put(ctx, keptKey("prod"), []byte(`{"sets":[{"digest":`), ""); err != nil {
			t.Fatal(err)
		}
	}
	readable := func() kept {
		var k kept
		if _, err := getJSON(ctx, f.svc.Store, keptKey("prod"), &k); err != nil {
			t.Fatalf("the record is still unreadable: %v", err)
		}
		return k
	}
	spoil()
	// No repeat rests on it.
	r := f.ask(t, "1", "carol", planOf(t, topic, bucket))
	if r.Status != StatusPending {
		t.Fatalf("with an unreadable record: %s", r.Status)
	}
	// A denial takes hold, and leaves a record that can be read, with the denial in it.
	if got, err := f.svc.Decide(ctx, r.ID, Decision{Approver: "bob", Method: "passkey", At: f.now}, false, r.Hash); err != nil || got.Status != StatusDenied {
		t.Fatalf("a denial over an unreadable record: %v", err)
	}
	if k := readable(); len(k.Sets) != 0 || k.Denied.IsZero() {
		t.Errorf("after the denial: %+v", k)
	}
	if !strings.Contains(log.String(), "event=repeat.unreadable") {
		t.Errorf("the log does not say that the record was replaced:\n%s", log.String())
	}
	// An approval replaces it too, and so does the hourly cleanup, which changes nothing else.
	spoil()
	f.now = f.now.Add(time.Minute)
	f.approved(t, "2", "carol", planOf(t, topic, bucket), "bob")
	if k := readable(); len(k.Sets) != 1 {
		t.Errorf("after an approval: %+v", k)
	}
	spoil()
	if err := f.svc.forgetApprovals(ctx); err != nil {
		t.Fatal(err)
	}
	if k := readable(); len(k.Sets) != 0 {
		t.Errorf("after the cleanup: %+v", k)
	}
	// While the store is away nothing is changed, and the denial is not recorded.
	inner := f.svc.Store
	f.svc.Store = &failingStore{Store: inner, key: keptKey("prod"), skip: 0}
	waiting := f.ask(t, "3", "carol", planOf(t, topic, bucket, network))
	if _, err := f.svc.Decide(ctx, waiting.ID, Decision{Approver: "bob", Method: "passkey", At: f.now}, false, waiting.Hash); status(err) != 503 {
		t.Errorf("a denial while the record cannot be fetched: %v", err)
	}
}

// A target turns distinct_approver on. An approval that was given before by the one who started
// the run does not count under the rule of today, and no repeat rests on it.
func TestRepeatRuleDoesNotRestOnTheStartersOwnApproval(t *testing.T) {
	ctx := context.Background()
	open := strings.Replace(repeatConfig, "    distinct_approver: true\n", "    distinct_approver: false\n", 1)
	// Bob starts a run and approves it himself, which the target lets him do.
	f := newFixture(t, open)
	own := f.approved(t, "1", "bob-gh", planOf(t, topic, bucket), "bob")
	if r := f.ask(t, "2", "alice-gh", planOf(t, topic, bucket)); r.Status != StatusGranted || r.RepeatOf != own.ID {
		t.Fatalf("where the starter may approve: %s", r.Status)
	}
	// The target now asks for an approver other than the starter.
	p, _ := f.svc.Policy(ctx)
	p.Target("prod").DistinctApprover = true
	if r := f.ask(t, "3", "alice-gh", planOf(t, topic, bucket)); r.Status != StatusPending {
		t.Errorf("a repeat of a run approved only by its own starter, after distinct_approver was turned on: %s", r.Status)
	}
	// An approval by someone else of that time still counts.
	g := newFixture(t, open)
	others := g.approved(t, "1", "carol", planOf(t, topic, bucket), "bob")
	p, _ = g.svc.Policy(ctx)
	p.Target("prod").DistinctApprover = true
	if r := g.ask(t, "2", "alice-gh", planOf(t, topic, bucket)); r.Status != StatusGranted || r.RepeatOf != others.ID {
		t.Errorf("a repeat of a run someone else approved: %s", r.Status)
	}
	// Who started a run, as it is kept: the claims that say so, with their issuer.
	// Only what such a check compares, and nothing else about the person: no address, no groups.
	starter := starterOf(&Request{Run: map[string]string{"iss": "https://issuer.example", "actor": "bob-gh", "actor_id": "7", "run_id": "1", "sha": "abc",
		"user_login": "bob", "user_email": "bob@example.com", "groups_direct": "admins,devs", "user_access_level": "owner", "user_identities": "x"}})
	if !maps.Equal(starter, map[string]string{"iss": "https://issuer.example", "actor": "bob-gh", "actor_id": "7", "user_login": "bob"}) {
		t.Errorf("who started a run: %v", starter)
	}
	if got := starterOf(&Request{Run: map[string]string{"iss": "https://issuer.example", "run_id": "1"}}); len(got) != 0 {
		t.Errorf("a run with no starter in its token: %v", got)
	}
}

// keyReads counts the reads of one key.
type keyReads struct {
	Store
	key   string
	reads int
}

func (s *keyReads) Get(ctx context.Context, key string) ([]byte, string, error) {
	if key == s.key {
		s.reads++
	}
	return s.Store.Get(ctx, key)
}

// Looking for a repeat reads the record once and each approver once, however many approvals of
// however many sets name them.
func TestLookingForARepeatLooksEachApproverUpOnce(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, repeatConfig)
	probe := f.ask(t, "9", "bob-gh", planOf(t, topic)) // started by Bob, whose own approvals do not count
	p, _ := f.svc.Policy(ctx)
	target := p.Target("prod")
	var k kept
	for i := 0; i < 40; i++ {
		perms := append(append([]string{}, probe.Permissions...), fmt.Sprintf("zz.extra.p%02d", i))
		sort.Strings(perms)
		set := keptSet{Digest: setDigest(perms), Permissions: perms}
		for j := 0; j < 2; j++ {
			set.Approvals = append(set.Approvals, keptApproval{Request: fmt.Sprintf("r%02d-%d", i, j), At: f.now.Add(-time.Duration(i*2+j+1) * time.Minute),
				Decided: f.now.Add(-time.Hour), Starter: map[string]string{"actor": "carol"}, Target: probe.TargetDigest, Who: pipelineOf(target, probe),
				TTL: probe.TTL, Approvers: []string{"bob"}, Enrolled: map[string]string{"bob": testEnrolment("bob")}, Within: 168 * 3600})
		}
		k.Sets = append(k.Sets, set)
	}
	if _, err := putJSON(ctx, f.svc.Store, keptKey("prod"), &k, ""); err != nil {
		t.Fatal(err)
	}
	record := &keyReads{Store: f.svc.Store, key: keptKey("prod")}
	approver := &keyReads{Store: record, key: approverKey("bob")}
	f.svc.Store = approver
	if got := f.svc.repeatOf(ctx, p, target, probe); got != nil {
		t.Fatalf("a run rests on its own starter's approval: %+v", got)
	}
	if record.reads != 1 || approver.reads != 1 {
		t.Errorf("eighty approvals by one approver: the record was read %d times, the approver %d times", record.reads, approver.reads)
	}
	// With someone else as the starter the newest approval holds, and it is the one named.
	other := *probe
	other.Run = maps.Clone(probe.Run)
	other.Run["actor"] = "carol"
	for i := range k.Sets {
		for j := range k.Sets[i].Approvals {
			k.Sets[i].Approvals[j].Who = pipelineOf(target, &other)
		}
	}
	_ = f.svc.Store.Delete(ctx, keptKey("prod"))
	if _, err := putJSON(ctx, f.svc.Store, keptKey("prod"), &k, ""); err != nil {
		t.Fatal(err)
	}
	if got := f.svc.repeatOf(ctx, p, target, &other); got == nil || got.Request != "r00-0" {
		t.Errorf("the newest approval that holds: %+v", got)
	}
}

// An approver is told before deciding that a yes stands for later requests.
func TestThePageSaysThatAnApprovalStands(t *testing.T) {
	f := newFixture(t, repeatConfig)
	page := func(r *Request) string {
		resp, err := http.Get(newServerURL(t, f) + "/r/" + r.ID)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	plain := f.ask(t, "1", "carol", planOf(t, topic, bucket))
	if text := page(plain); !strings.Contains(text, "An approval here stands for 7 days") || !strings.Contains(text, "A denial of any request of this target ends it") {
		t.Error("the page of a request whose approval would stand does not say so")
	}
	// A risky request or one that destroys is never repeated, so its page does not say it.
	risky := f.ask(t, "2", "carol", planOf(t, topic, change{"google_pubsub_topic_iam_member", "publisher", "create"}))
	if strings.Contains(page(risky), "An approval here stands") || risky.StandsFor != 0 {
		t.Errorf("a risky request says its approval stands: for %d s", risky.StandsFor)
	}
	// A target without the rule: nothing stands.
	off := newFixture(t, testConfig)
	r := off.ask(t, "1", "carol", planOf(t, topic, bucket))
	resp, err := http.Get(newServerURL(t, off) + "/r/" + r.ID)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if strings.Contains(string(b), "An approval here stands") {
		t.Error("the page of a target without the rule says an approval stands")
	}
}

// The cleanup writes nothing where nothing changed, and removes what has become empty.
func TestRepeatCleanupLeavesWhatDidNotChange(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, repeatConfig)
	f.approved(t, "1", "carol", planOf(t, topic, bucket), "bob")
	_, before, err := f.svc.Store.Get(ctx, keptKey("prod"))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.svc.forgetApprovals(ctx); err != nil {
		t.Fatal(err)
	}
	if _, after, _ := f.svc.Store.Get(ctx, keptKey("prod")); after != before {
		t.Errorf("a cleanup that changed nothing wrote the record: version %s, was %s", after, before)
	}
	f.now = f.now.Add(MaxRepeat + time.Hour)
	if err := f.svc.forgetApprovals(ctx); err != nil {
		t.Fatal(err)
	}
	// What is left is a record with nothing in it, written under the version that was read. It
	// is not removed: a removal could take away what another writer put there in that moment.
	var left kept
	if _, err := getJSON(ctx, f.svc.Store, keptKey("prod"), &left); err != nil || len(left.Sets) != 0 {
		t.Errorf("after everything was too old: %+v, %v", left, err)
	}
	_, emptied, _ := f.svc.Store.Get(ctx, keptKey("prod"))
	if err := f.svc.forgetApprovals(ctx); err != nil {
		t.Fatal(err)
	}
	if _, again, _ := f.svc.Store.Get(ctx, keptKey("prod")); again != emptied {
		t.Error("a record with nothing in it was written again")
	}

	// What people approved for a target that is no longer in the policy is taken out. The record
	// stays, with the time of the last denial: it is changed under its version like every other
	// change, and never removed behind another writer's back.
	gone := kept{Denied: f.now, Sets: []keptSet{{Digest: "s", Permissions: []string{"x.y.z"}, Approvals: []keptApproval{{Request: "r", At: f.now, Decided: f.now}}}}}
	if _, err := putJSON(ctx, f.svc.Store, keptKey("gone"), gone, ""); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.forgetApprovals(ctx); err != nil {
		t.Fatal(err)
	}
	var left2 kept
	if _, err := getJSON(ctx, f.svc.Store, keptKey("gone"), &left2); err != nil || len(left2.Sets) != 0 || !left2.Denied.Equal(f.now) {
		t.Errorf("the record of a target that is gone: %+v, %v", left2, err)
	}
	if _, _, err := f.svc.Store.Get(ctx, keptKey("prod")); err != nil {
		t.Errorf("the record of a target that is there: %v", err)
	}

	// The time of the last denial is kept for as long as an approval could stand, and no longer.
	recent, old := kept{Denied: f.now.Add(-MaxRepeat + time.Hour)}, kept{Denied: f.now.Add(-MaxRepeat - time.Hour)}
	f.svc.trim(&recent)
	f.svc.trim(&old)
	if recent.Denied.IsZero() || !old.Denied.IsZero() {
		t.Errorf("the time of a denial: recent %v, old %v", recent.Denied, old.Denied)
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
	// Approved and granted, after the denial: kept. A repeat of it: not kept.
	f.now = f.now.Add(time.Second)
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

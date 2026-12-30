package broker

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

// The report counts, from the requests the service keeps, what the repeat rule would have done.
// Here the rule is off: every apply was approved by a person. The same apply is made once a day
// for ten days.
func TestRepeatReportCountsWhatTheRuleWouldHaveDone(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, testConfig)
	start := f.now
	for day := 0; day < 10; day++ {
		f.now = start.Add(time.Duration(day) * 24 * time.Hour)
		f.approved(t, fmt.Sprint("day-", day), "carol", planOf(t, topic, bucket), "bob")
	}
	f.now = start.Add(10 * 24 * time.Hour)
	p, _ := f.svc.Policy(ctx)
	before, _ := f.svc.Store.List(ctx, "")
	rep, err := f.svc.RepeatReport(ctx, p, "prod", []time.Duration{24 * time.Hour, 168 * time.Hour, 720 * time.Hour}, start.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if rep.Applies != 10 || rep.Plain != 10 || len(rep.Windows) != 3 || rep.Unread != 0 {
		t.Fatalf("the report: %+v", rep)
	}
	// With a day: the approval of day 0 stands for day 1, and no longer. Day 2 asks a person,
	// whose approval stands for day 3. Five of ten.
	// With a week: days 1 to 7 rest on day 0. A repeat is no approval, so day 8 asks a person,
	// and day 9 rests on that. Eight of ten.
	// With a month: all nine after the first.
	for i, want := range []RepeatWindow{{"24h0m0s", 5, 5}, {"168h0m0s", 8, 2}, {"720h0m0s", 9, 1}} {
		if rep.Windows[i] != want {
			t.Errorf("repeat_within %s: %+v, want %+v", want.Within, rep.Windows[i], want)
		}
	}
	// The report changes nothing.
	if after, _ := f.svc.Store.List(ctx, ""); len(after) != len(before) {
		t.Errorf("the report wrote to the store: %d keys before, %d after", len(before), len(after))
	}
	// Only the requests made since the given moment are counted, and earlier approvals still
	// count as what a later request rests on.
	late, err := f.svc.RepeatReport(ctx, p, "prod", []time.Duration{168 * time.Hour}, start.Add(4*24*time.Hour+time.Hour))
	if err != nil || late.Applies != 5 || late.Windows[0].Repeats != 4 {
		t.Errorf("counted from day 5 on: %+v, %v", late, err)
	}
	// A target that is not in the policy has no report.
	if _, err := f.svc.RepeatReport(ctx, p, "nowhere", []time.Duration{time.Hour}, start); status(err) != 404 {
		t.Errorf("a report for a target that is not there: %v", err)
	}
	// A stored request that cannot be read is left out and counted as such.
	if _, err := f.svc.Store.Put(ctx, "requests/broken.json", []byte(`{"id":`), ""); err != nil {
		t.Fatal(err)
	}
	if broken, err := f.svc.RepeatReport(ctx, p, "prod", []time.Duration{168 * time.Hour}, start.Add(-time.Hour)); err != nil || broken.Unread != 1 || broken.Applies != 10 {
		t.Errorf("with a request that cannot be read: %+v, %v", broken, err)
	}
}

// The report counts as the rule itself works.
func TestRepeatReportFollowsTheRule(t *testing.T) {
	ctx := context.Background()
	week := []time.Duration{168 * time.Hour}
	count := func(f *fixture, since time.Time) (applies, repeats int) {
		t.Helper()
		p, _ := f.svc.Policy(ctx)
		rep, err := f.svc.RepeatReport(ctx, p, "prod", week, since)
		if err != nil {
			t.Fatal(err)
		}
		return rep.Applies, rep.Windows[0].Repeats
	}
	step := func(f *fixture) { f.now = f.now.Add(time.Hour) }

	// Something that was never approved, a part with something beside it, a risky set and a
	// plan that destroys are no repeats. A part of what was approved is one.
	f := newFixture(t, testConfig)
	start := f.now
	f.approved(t, "1", "carol", planOf(t, topic, bucket), "bob")
	step(f)
	f.approved(t, "2", "carol", planOf(t, topic), "bob") // a part: a repeat
	step(f)
	f.approved(t, "3", "carol", planOf(t, topic, network), "bob") // the network is new
	step(f)
	f.approved(t, "4", "carol", planOf(t, topic, change{"google_pubsub_topic_iam_member", "publisher", "create"}), "bob", "alice") // risky
	step(f)
	f.approved(t, "5", "carol", planOf(t, change{"google_pubsub_topic", "events", "delete"}), "bob") // destroys
	step(f)
	if applies, repeats := count(f, start.Add(-time.Hour)); applies != 5 || repeats != 1 {
		t.Errorf("five applies, one of them inside what was approved: %d applies, %d repeats", applies, repeats)
	}

	// The target asks for an approver other than the starter. Bob approved Carol's run. Bob's
	// own run does not rest on his approval, and Alice's does.
	g := newFixture(t, testConfig)
	start = g.now
	g.approved(t, "1", "carol", planOf(t, topic, bucket), "bob")
	step(g)
	g.approved(t, "2", "bob-gh", planOf(t, topic, bucket), "alice")
	if _, repeats := count(g, start.Add(-time.Hour)); repeats != 0 {
		t.Errorf("a run started by the one who approved the earlier one: %d repeats", repeats)
	}
	step(g)
	g.approved(t, "3", "alice-gh", planOf(t, topic, bucket), "bob")
	if _, repeats := count(g, start.Add(-time.Hour)); repeats != 1 {
		// Alice's run rests on Bob's approval of Carol's run (run 1). It does not rest on her
		// own approval of run 2.
		t.Errorf("a run started by someone else: %d repeats", repeats)
	}

	// Another branch is another pipeline.
	h := newFixture(t, testConfig)
	start = h.now
	h.approved(t, "1", "carol", planOf(t, topic, bucket), "bob")
	step(h)
	other, _, err := h.svc.Create(ctx, h.token(map[string]any{"run_id": "2", "actor": "carol", "ref": "refs/heads/feature", "sub": "repo:acme/infra:ref:refs/heads/feature"}), planOf(t, topic, bucket))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.Decide(ctx, other.ID, Decision{Approver: "bob", Method: "passkey", At: h.now}, true, other.Hash); err != nil {
		t.Fatal(err)
	}
	if _, repeats := count(h, start.Add(-time.Hour)); repeats != 0 {
		t.Errorf("the same permissions on another branch: %d repeats", repeats)
	}

	// A grant that is to last longer than the one people approved is no repeat, and neither is
	// a request made after the target changed.
	l := newFixture(t, testConfig)
	start = l.now
	l.approved(t, "1", "carol", planOf(t, topic, bucket), "bob")
	step(l)
	longer := planOf(t, topic, bucket)
	longer.TTL = "45m"
	l.approved(t, "2", "carol", longer, "bob")
	if _, repeats := count(l, start.Add(-time.Hour)); repeats != 0 {
		t.Errorf("a grant longer than the one approved: %d repeats", repeats)
	}
	step(l)
	l.approved(t, "3", "carol", planOf(t, topic, bucket), "bob") // as long as the first: a repeat
	if _, repeats := count(l, start.Add(-time.Hour)); repeats != 1 {
		t.Errorf("a grant as long as the one approved: %d repeats", repeats)
	}
	lp, _ := l.svc.Policy(ctx)
	lp.Target("prod").MaxTTL = Duration(2 * time.Hour) // the target is another one now
	step(l)
	l.approved(t, "4", "carol", planOf(t, topic, bucket), "bob")
	if _, repeats := count(l, start.Add(-time.Hour)); repeats != 1 {
		t.Errorf("after the target changed: %d repeats, want the one from before", repeats)
	}

	// The target did not ask for an approver other than the starter when a run with no starter
	// in its token was approved. It does today, and the report goes by today: where a starter
	// cannot be told, nothing rests on that approval.
	u := newFixture(t, strings.Replace(testConfig, "    distinct_approver: true\n", "    distinct_approver: false\n", 1))
	u.enrol(t)
	start = u.now
	nobody, _, err := u.svc.Create(ctx, u.issuer.Token("https://broker.example", map[string]any{
		"sub": "repo:acme/infra:ref:refs/heads/main", "repository": "acme/infra", "ref": "refs/heads/main", "run_id": "1"}), planOf(t, topic, bucket))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := u.svc.Decide(ctx, nobody.ID, Decision{Approver: "bob", Method: "passkey", At: u.now}, true, nobody.Hash); err != nil || got.Status != StatusGranted {
		t.Fatalf("a run with no starter, where the starter may approve: %v", err)
	}
	step(u)
	u.approved(t, "2", "carol", planOf(t, topic, bucket), "bob")
	if _, repeats := count(u, start.Add(-time.Hour)); repeats != 1 {
		t.Errorf("where the target does not ask who started a run: %d repeats", repeats)
	}
	up, _ := u.svc.Policy(ctx)
	up.Target("prod").DistinctApprover = true
	if _, repeats := count(u, start.Add(-time.Hour)); repeats != 0 {
		t.Errorf("an approval of a run whose starter cannot be told, under a target that asks: %d repeats", repeats)
	}

	// A person's denial ends what stood for the target: the apply after it asks a person, and
	// the one after that rests on the new approval.
	d := newFixture(t, testConfig)
	start = d.now
	d.approved(t, "1", "carol", planOf(t, topic, bucket), "bob")
	step(d)
	d.approved(t, "2", "carol", planOf(t, topic, bucket), "bob") // a repeat
	step(d)
	bad := d.ask(t, "3", "carol", planOf(t, topic, bucket, network))
	if _, err := d.svc.Decide(ctx, bad.ID, Decision{Approver: "bob", Method: "passkey", At: d.now}, false, bad.Hash); err != nil {
		t.Fatal(err)
	}
	step(d)
	d.approved(t, "4", "carol", planOf(t, topic, bucket), "bob") // asked again
	step(d)
	d.approved(t, "5", "carol", planOf(t, topic, bucket), "bob") // a repeat of 4
	if applies, repeats := count(d, start.Add(-time.Hour)); applies != 4 || repeats != 2 {
		t.Errorf("around a denial: %d applies, %d repeats, want 4 and 2", applies, repeats)
	}
}

// Where the rule is on, some applies were granted by it in fact. Under a shorter time the report
// counts fewer: an apply that would then have needed a person is taken as approved by those who
// approved the request it rested on, and the next one may rest on it.
func TestRepeatReportWhereTheRuleIsOn(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, repeatConfig)
	start := f.now
	first := f.approved(t, "day-0", "carol", planOf(t, topic, bucket), "bob")
	for day := 1; day <= 3; day++ {
		f.now = start.Add(time.Duration(day) * 24 * time.Hour)
		if r := f.ask(t, fmt.Sprint("day-", day), "carol", planOf(t, topic, bucket)); r.Status != StatusGranted || r.RepeatOf != first.ID {
			t.Fatalf("day %d was no repeat in fact: %s", day, r.Status)
		}
	}
	f.now = start.Add(4 * 24 * time.Hour)
	p, _ := f.svc.Policy(ctx)
	rep, err := f.svc.RepeatReport(ctx, p, "prod", []time.Duration{168 * time.Hour, 24 * time.Hour}, start.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	// Under a week: the three that were repeats in fact. Under a day: day 1 rests on day 0,
	// day 2 would have needed a person, day 3 rests on day 2.
	if rep.Applies != 4 || rep.Windows[0].Repeats != 3 || rep.Windows[1].Repeats != 2 {
		t.Errorf("where the rule is on: %+v", rep)
	}
	if !strings.Contains(rep.Windows[0].Within, "168h") {
		t.Errorf("the window's name: %q", rep.Windows[0].Within)
	}
}

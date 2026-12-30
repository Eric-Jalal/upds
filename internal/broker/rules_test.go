package broker

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
)

// A plan-phase request on a target with plan_reads: auto is granted at once, by a rule of the
// policy. If that decision cannot be taken, the request is stored all the same. It must not
// stay there with nobody told and its run holding no token for it: it waits for a person, like
// a request that no rule decides.
func TestAPlanRequestThatCannotBeGrantedAtOnceWaitsForAPerson(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, strings.Replace(testConfig, "distinct_approver: true", "distinct_approver: true\n    plan_reads: auto", 1))
	var log bytes.Buffer
	f.svc.Log = slog.New(slog.NewTextHandler(&log, nil))
	inner := f.svc.Store
	// The request itself is written. The decision's write of it is not.
	f.svc.Store = &failingStore{Store: inner, putPrefix: "requests/", putSkip: 1}
	plan, poll, err := f.svc.Create(ctx, f.token(map[string]any{"actor": "carol"}), CreateInput{Target: "prod", Phase: PhasePlan, Types: []string{"google_pubsub_topic"}})
	if err != nil || plan == nil || plan.Status != StatusPending || poll == "" {
		t.Fatalf("a plan request whose decision could not be written: %v, %+v", err, plan)
	}
	if len(f.notes) != 1 || !strings.Contains(f.notes[0], "asks for") {
		t.Errorf("the approvers were not told of a request that waits: %v", f.notes)
	}
	if !strings.Contains(log.String(), "event=request.plan_reads_lapsed") || !strings.Contains(log.String(), "the store is away") {
		t.Errorf("the log does not say why the request waits:\n%s", log.String())
	}
	if len(f.granter.grants) != 0 {
		t.Error("a grant was made for a decision that was not recorded")
	}
	// A person decides it, and the run's token is the one it was given.
	f.svc.Store = inner
	got, err := f.svc.Decide(ctx, plan.ID, Decision{Approver: "bob", Method: "passkey", At: f.now}, true, plan.Hash)
	if err != nil || got.Status != StatusGranted {
		t.Fatalf("a person approves the request that waited: %v", err)
	}
	if done, err := f.svc.Done(ctx, plan.ID, poll); err != nil || done.Status != StatusRevoked {
		t.Errorf("the run ends its grant with the token it was given: %v, %+v", err, done)
	}

	// Where the decision can be taken, nothing of this happens: granted at once, nobody asked.
	g := newFixture(t, strings.Replace(testConfig, "distinct_approver: true", "distinct_approver: true\n    plan_reads: auto", 1))
	at, _, err := g.svc.Create(ctx, g.token(map[string]any{"actor": "carol"}), CreateInput{Target: "prod", Phase: PhasePlan, Types: []string{"google_pubsub_topic"}})
	if err != nil || at.Status != StatusGranted || len(g.notes) != 0 {
		t.Errorf("a plan request granted at once: %v, notes %v", err, g.notes)
	}

	// Where the request is no longer waiting after the failed decision, the error is the answer
	// and nobody is asked: here another decision on it landed in between.
	h := newFixture(t, strings.Replace(testConfig, "distinct_approver: true", "distinct_approver: true\n    plan_reads: auto", 1))
	h.svc.Store = &meddlingStore{Store: h.svc.Store, t: t}
	if r, _, err := h.svc.Create(ctx, h.token(map[string]any{"actor": "carol"}), CreateInput{Target: "prod", Phase: PhasePlan, Types: []string{"google_pubsub_topic"}}); status(err) != 409 || r != nil {
		t.Errorf("a plan request that was decided otherwise in between: %v, %+v", err, r)
	}
	if len(h.notes) != 0 {
		t.Errorf("approvers were told of a request that no longer waits: %v", h.notes)
	}
}

// meddlingStore ends a request behind the service's back, just before the service writes it the
// second time: the first write makes the request, the second is its decision.
type meddlingStore struct {
	Store
	t    *testing.T
	puts int
}

func (s *meddlingStore) Put(ctx context.Context, key string, value []byte, ifVersion string) (string, error) {
	if strings.HasPrefix(key, "requests/") {
		if s.puts++; s.puts == 2 {
			var r Request
			ver, err := getJSON(ctx, s.Store, key, &r)
			if err != nil {
				s.t.Fatal(err)
			}
			r.Status = StatusDenied
			if _, err := putJSON(ctx, s.Store, key, &r, ver); err != nil {
				s.t.Fatal(err)
			}
		}
	}
	return s.Store.Put(ctx, key, value, ifVersion)
}

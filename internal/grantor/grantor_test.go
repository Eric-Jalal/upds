package grantor_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"

	"github.com/Eric-Jalal/upds/internal/ceiling"
	"github.com/Eric-Jalal/upds/internal/grant"
	"github.com/Eric-Jalal/upds/internal/grantor"
	"github.com/Eric-Jalal/upds/internal/order"
)

var now = time.Date(2027, 1, 12, 10, 5, 0, 0, time.UTC)

// fakeIAM is the role's inline policies, and a count of what was written and removed.
type fakeIAM struct {
	mu       sync.Mutex
	policies map[string]string // "role/policy" to document
	puts     int
	deletes  int
	fail     error
	// lost makes the next write take effect and still return this error: the answer was lost.
	lost error
}

func (f *fakeIAM) GetRolePolicy(_ context.Context, in *iam.GetRolePolicyInput, _ ...func(*iam.Options)) (*iam.GetRolePolicyOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	doc, ok := f.policies[aws.ToString(in.RoleName)+"/"+aws.ToString(in.PolicyName)]
	if !ok {
		return nil, &iamtypes.NoSuchEntityException{}
	}
	return &iam.GetRolePolicyOutput{PolicyDocument: aws.String(url.PathEscape(doc))}, nil
}

func (f *fakeIAM) PutRolePolicy(_ context.Context, in *iam.PutRolePolicyInput, _ ...func(*iam.Options)) (*iam.PutRolePolicyOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return nil, f.fail
	}
	f.puts++
	f.policies[aws.ToString(in.RoleName)+"/"+aws.ToString(in.PolicyName)] = aws.ToString(in.PolicyDocument)
	if err := f.lost; err != nil {
		f.lost = nil
		return nil, err
	}
	return &iam.PutRolePolicyOutput{}, nil
}

func (f *fakeIAM) DeleteRolePolicy(_ context.Context, in *iam.DeleteRolePolicyInput, _ ...func(*iam.Options)) (*iam.DeleteRolePolicyOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deletes++
	delete(f.policies, aws.ToString(in.RoleName)+"/"+aws.ToString(in.PolicyName))
	return &iam.DeleteRolePolicyOutput{}, nil
}

func (f *fakeIAM) policy(name string) map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	var doc map[string]any
	_ = json.Unmarshal([]byte(f.policies[name]), &doc)
	return doc
}

// fakeBroker hands out the orders it was given and keeps the receipts it gets, each checked
// the way an approval service must.
type fakeBroker struct {
	t          *testing.T
	mu         sync.Mutex
	srv        *httptest.Server
	key        ed25519.PrivateKey // signs orders
	grantorPub ed25519.PublicKey
	waiting    []*order.Envelope
	receipts   []*order.Receipt
	polls      int
	refuse     int // answer polls with this status when not 0
	clock      func() time.Time
}

func newFakeBroker(t *testing.T) *fakeBroker {
	t.Helper()
	_, key, _ := order.NewKey()
	b := &fakeBroker{t: t, key: key, clock: func() time.Time { return now }}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/grantor/orders", func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.polls++
		if b.refuse != 0 {
			w.WriteHeader(b.refuse)
			return
		}
		body, _ := io.ReadAll(r.Body)
		e, err := order.ParseEnvelope(body)
		if err != nil {
			t.Errorf("the grantor sent something that is no poll: %v", err)
			w.WriteHeader(400)
			return
		}
		if _, err := order.OpenPoll(e, b.srv.URL, b.clock(), func(string) []ed25519.PublicKey { return []ed25519.PublicKey{b.grantorPub} }); err != nil {
			t.Errorf("the grantor's poll does not verify: %v", err)
			w.WriteHeader(403)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"orders": b.waiting})
	})
	mux.HandleFunc("POST /api/v1/grantor/receipts", func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		defer b.mu.Unlock()
		body, _ := io.ReadAll(r.Body)
		e, err := order.ParseEnvelope(body)
		if err != nil {
			w.WriteHeader(400)
			return
		}
		claim, err := order.PeekReceipt(e)
		if err != nil {
			w.WriteHeader(400)
			return
		}
		for _, sent := range b.waiting {
			of, _ := order.PeekOrder(sent)
			if of == nil || of.ID != claim.Order || order.Digest(sent) != claim.OrderSHA256 {
				continue
			}
			got, err := order.OpenReceipt(e, sent, of, b.clock(), b.grantorPub)
			if err != nil {
				t.Errorf("the grantor's receipt does not verify: %v", err)
				w.WriteHeader(403)
				return
			}
			b.receipts = append(b.receipts, got)
			w.WriteHeader(204)
			return
		}
		w.WriteHeader(404)
	})
	b.srv = httptest.NewServer(mux)
	t.Cleanup(b.srv.Close)
	return b
}

// order makes an order to grant for this broker's target, changed as the test wants.
func (b *fakeBroker) order(change func(*order.Order)) *order.Order {
	o := &order.Order{
		Version: order.Version, ID: "req-0001", Action: order.ActionGrant, Issuer: b.srv.URL,
		Target: "prod", Platform: "aws", Grantee: "terraform-apply",
		Permissions: []string{"ec2:RunInstances", "s3:CreateBucket", "s3:PutBucketTagging"},
		Issued:      now, NotAfter: now.Add(10 * time.Minute), Expires: now.Add(30 * time.Minute),
		RequestHash: strings.Repeat("cd", 32), Run: map[string]string{"repository": "acme/infra"},
		Approvals: []order.Approval{{Approver: "alex", Method: "passkey", At: now.Add(-time.Minute)}},
	}
	if change != nil {
		change(o)
	}
	return o
}

func (b *fakeBroker) queue(o *order.Order, key ed25519.PrivateKey) {
	b.t.Helper()
	if key == nil {
		key = b.key
	}
	raw, _ := json.Marshal(o)
	e, err := order.Sign(order.OrderType, raw, key)
	if err != nil {
		b.t.Fatal(err)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.waiting = append(b.waiting, e)
}

func (b *fakeBroker) last() *order.Receipt {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.receipts) == 0 {
		return nil
	}
	return b.receipts[len(b.receipts)-1]
}

type bench struct {
	b      *fakeBroker
	iam    *fakeIAM
	g      *grantor.Grantor
	clock  *time.Time
	ledger grantor.Ledger
}

// newBench is a grantor for target prod on AWS, a broker to ask, and a role to write onto.
func newBench(t *testing.T, ledger grantor.Ledger) *bench {
	t.Helper()
	b := newFakeBroker(t)
	pub, key, _ := order.NewKey()
	b.grantorPub = pub
	cfg, err := grantor.ParseConfig([]byte(`
broker: ` + b.srv.URL + `
broker_keys: ["` + order.FormatPublic(b.key.Public().(ed25519.PublicKey)) + `"]
target: prod
platform: aws
aws: {role: terraform-apply}
slots: 2
`))
	if err != nil {
		t.Fatal(err)
	}
	if ledger == nil {
		ledger = grantor.NewMemory()
	}
	clock := now
	b.clock = func() time.Time { return clock }
	fake := &fakeIAM{policies: map[string]string{}}
	trusted, _ := cfg.Trusted()
	g := &grantor.Grantor{
		Config: cfg, Key: key, Trusted: trusted, Ledger: ledger, HTTP: b.srv.Client(),
		Platform: grantor.OnAWS{API: &grant.AWS{IAM: fake, Now: func() time.Time { return clock }}},
		Now:      func() time.Time { return clock },
		Log:      slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	return &bench{b: b, iam: fake, g: g, clock: &clock, ledger: ledger}
}

func (x *bench) once(t *testing.T) {
	t.Helper()
	if err := x.g.Once(context.Background()); err != nil {
		t.Fatalf("a round: %v", err)
	}
}

func TestGrantAndEnd(t *testing.T) {
	x := newBench(t, nil)
	o := x.b.order(nil)
	x.b.queue(o, nil)
	x.once(t)

	r := x.b.last()
	if r == nil || r.Status != order.StatusGranted || !strings.Contains(r.Detail, "inline policy upds-prod on role terraform-apply, until 2027-01-12T10:35:00Z") {
		t.Fatalf("receipt: %+v", r)
	}
	// The policy holds exactly the order's permissions, and every statement ends at the order's end.
	doc := x.iam.policy("terraform-apply/upds-prod")
	var actions []string
	for _, s := range doc["Statement"].([]any) {
		st := s.(map[string]any)
		if end := st["Condition"].(map[string]any)["DateLessThan"].(map[string]any)["aws:CurrentTime"]; end != "2027-01-12T10:35:00Z" {
			t.Errorf("a statement ends at %v, the order says 10:35", end)
		}
		for _, a := range st["Action"].([]any) {
			actions = append(actions, a.(string))
		}
	}
	if strings.Join(actions, ",") != "ec2:RunInstances,s3:CreateBucket,s3:PutBucketTagging" {
		t.Errorf("the policy grants %v", actions)
	}

	// The same order, still waiting at the broker: nothing is written again. The receipt goes out again.
	x.once(t)
	if x.iam.puts != 1 || len(x.b.receipts) != 2 || x.b.receipts[1].At != x.b.receipts[0].At {
		t.Errorf("a second round wrote %d time(s) and sent %d receipt(s)", x.iam.puts, len(x.b.receipts))
	}

	// An order to end removes the grant.
	x.b.queue(x.b.order(func(o *order.Order) {
		o.Action, o.Permissions, o.Expires, o.Approvals, o.RequestHash = order.ActionEnd, nil, time.Time{}, nil, ""
	}), nil)
	x.once(t)
	ended := false
	for _, r := range x.b.receipts {
		ended = ended || (r.Status == order.StatusEnded && r.Order == o.ID)
	}
	if !ended || x.iam.deletes != 1 || len(x.iam.policies) != 0 {
		t.Fatalf("after an order to end: receipts %+v, %d delete(s), policies %v", x.b.receipts, x.iam.deletes, x.iam.policies)
	}

	// The order to grant is still at the broker and still inside its not_after. The grant is
	// gone, so nothing on the role stands in its way. It is the ledger that keeps it from being
	// written again.
	x.once(t)
	if x.iam.puts != 1 || len(x.iam.policies) != 0 {
		t.Errorf("an ended grant was written again from a second copy of its order: %d put(s), %v", x.iam.puts, x.iam.policies)
	}
}

func TestOrdersTheGrantorDoesNotCarryOut(t *testing.T) {
	_, strangerKey, _ := order.NewKey()
	for name, c := range map[string]struct {
		change  func(*order.Order)
		key     ed25519.PrivateKey
		receipt string // "" when the order is not even answered
	}{
		"signed by a key it was not given": {nil, strangerKey, ""},
		"for another target":               {func(o *order.Order) { o.Target = "staging" }, nil, ""},
		"for another platform":             {func(o *order.Order) { o.Platform = "gcp" }, nil, ""},
		"past its not_after":               {func(o *order.Order) { o.Issued, o.NotAfter = now.Add(-time.Hour), now.Add(-50*time.Minute) }, nil, ""},
		"with a field it does not know":    {nil, nil, ""}, // set below
		// Signed by a key it trusts, by another approval service than the one it asks.
		"issued by another approval service": {func(o *order.Order) { o.Issuer = "https://staging.example.com" }, nil, ""},
		// Signed and fresh, and still not carried out: where a grant goes is the grantor's own configuration.
		"to another role":              {func(o *order.Order) { o.Grantee = "admin" }, nil, "this grantor grants to terraform-apply only, and the order names admin"},
		"into a slot it does not have": {func(o *order.Order) { o.Slot = 2 }, nil, "this grantor has 2 slot(s), and the order names slot 2"},
	} {
		x := newBench(t, nil)
		if name == "with a field it does not know" {
			raw, _ := json.Marshal(x.b.order(nil))
			text := strings.Replace(string(raw), `"action":"grant"`, `"action":"grant","also":"iam:*"`, 1)
			e, _ := order.Sign(order.OrderType, []byte(text), x.b.key)
			x.b.waiting = append(x.b.waiting, e)
		} else {
			x.b.queue(x.b.order(c.change), c.key)
		}
		x.once(t)
		if x.iam.puts != 0 || len(x.iam.policies) != 0 {
			t.Errorf("%s: a grant was written: %v", name, x.iam.policies)
		}
		r := x.b.last()
		switch {
		case c.receipt == "" && r != nil:
			t.Errorf("%s: an order that cannot be believed was answered: %+v", name, r)
		case c.receipt != "" && (r == nil || r.Status != order.StatusFailed || !strings.Contains(r.Detail, c.receipt)):
			t.Errorf("%s: receipt %+v, want failed with %q", name, r, c.receipt)
		}
	}
}

// An order to end that comes before the grant was written stops the grant: its order may still
// be on its way, and must not be carried out after its end.
func TestEndBeforeTheGrant(t *testing.T) {
	x := newBench(t, nil)
	end := x.b.order(func(o *order.Order) {
		o.Action, o.Permissions, o.Expires, o.Approvals, o.RequestHash = order.ActionEnd, nil, time.Time{}, nil, ""
	})
	x.b.queue(end, nil)
	x.once(t)
	if r := x.b.last(); r == nil || r.Status != order.StatusEnded || !strings.Contains(r.Detail, "none will be") || x.iam.deletes != 0 {
		t.Fatalf("an order to end a grant this grantor never wrote: %+v", r)
	}
	// The order to grant arrives late, still inside its not_after.
	x.b.queue(x.b.order(nil), nil)
	x.once(t)
	if x.iam.puts != 0 || len(x.iam.policies) != 0 {
		t.Errorf("a grant was written after its end: %v", x.iam.policies)
	}
	if r := x.b.last(); r.Status != order.StatusFailed || !strings.Contains(r.Detail, "came before it was written") {
		t.Errorf("the late order to grant was answered %+v", r)
	}
}

// In one round, orders to end are carried out first, whatever order they come in: the slot is
// free before the next grant is written into it.
func TestEndsComeFirst(t *testing.T) {
	x := newBench(t, nil)
	x.b.queue(x.b.order(nil), nil)
	x.once(t)
	x.b.mu.Lock()
	x.b.waiting = nil
	x.b.mu.Unlock()
	// The next request takes the same slot, and its order stands before the end of the first.
	x.b.queue(x.b.order(func(o *order.Order) { o.ID = "req-0002" }), nil)
	x.b.queue(x.b.order(func(o *order.Order) {
		o.Action, o.Permissions, o.Expires, o.Approvals, o.RequestHash = order.ActionEnd, nil, time.Time{}, nil, ""
	}), nil)
	x.once(t)
	var got []string
	for _, r := range x.b.receipts[1:] {
		got = append(got, r.Order+" "+r.Status)
	}
	if strings.Join(got, ", ") != "req-0001 ended, req-0002 granted" {
		t.Errorf("receipts of the round: %v", got)
	}
	if x.iam.puts != 2 || x.iam.deletes != 1 || len(x.iam.policies) != 1 {
		t.Errorf("%d put(s), %d delete(s), policies %v", x.iam.puts, x.iam.deletes, x.iam.policies)
	}
}

func TestThePlatformRefuses(t *testing.T) {
	x := newBench(t, nil)
	x.iam.fail = errors.New("AccessDenied: not authorized to perform iam:PutRolePolicy")
	x.b.queue(x.b.order(nil), nil)
	x.once(t)
	if r := x.b.last(); r == nil || r.Status != order.StatusFailed || !strings.Contains(r.Detail, "AccessDenied") {
		t.Errorf("receipt: %+v", r)
	}
	// The failure is the answer to that order. It is not tried again behind the broker's back.
	x.iam.fail = nil
	x.once(t)
	if x.iam.puts != 0 {
		t.Error("an order that was answered failed was carried out later")
	}
}

func TestAnotherContentUnderTheSameID(t *testing.T) {
	x := newBench(t, nil)
	x.b.queue(x.b.order(nil), nil)
	x.once(t)
	x.b.mu.Lock()
	x.b.waiting = nil
	x.b.mu.Unlock()
	x.b.queue(x.b.order(func(o *order.Order) { o.Permissions = []string{"iam:PassRole"} }), nil)
	x.once(t)
	if x.iam.puts != 1 || len(x.b.receipts) != 1 || strings.Contains(x.iam.policies["terraform-apply/upds-prod"], "iam:PassRole") {
		t.Errorf("an order with the id of one already carried out, and another content, was acted on: %d put(s), %d receipt(s)", x.iam.puts, len(x.b.receipts))
	}
}

func TestLedgerOutlivesARestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	ledger, err := grantor.OpenDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	x := newBench(t, ledger)
	x.b.queue(x.b.order(nil), nil)
	x.once(t)
	if x.iam.puts != 1 {
		t.Fatal("the grant was not written")
	}
	// Only the owner may read what the grantor remembers.
	if st, _ := os.Stat(dir); st.Mode().Perm() != 0o700 {
		t.Errorf("the state directory has mode %v", st.Mode().Perm())
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	if len(files) != 1 {
		t.Fatalf("ledger files: %v", files)
	}
	if st, _ := os.Stat(files[0]); st.Mode().Perm() != 0o600 {
		t.Errorf("a ledger file has mode %v", st.Mode().Perm())
	}

	// A new process on the same directory knows what the old one did.
	again, _ := grantor.OpenDir(dir)
	x.g.Ledger = again
	x.iam.mu.Lock()
	x.iam.policies = map[string]string{} // even with the grant gone from the role
	x.iam.mu.Unlock()
	x.once(t)
	if x.iam.puts != 1 {
		t.Errorf("after a restart the same order was carried out again: %d put(s)", x.iam.puts)
	}
	if _, err := grantor.OpenDir(""); err == nil {
		t.Error("a grantor with no state directory was accepted")
	}
	// A directory that was there before, open to others, is closed.
	loose := filepath.Join(t.TempDir(), "loose")
	if err := os.Mkdir(loose, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := grantor.OpenDir(loose); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(loose); runtime.GOOS != "windows" && st.Mode().Perm() != 0o700 {
		t.Errorf("an existing state directory keeps mode %v", st.Mode().Perm())
	}
}

// A grantor that was stopped after it wrote the grant and before it wrote that down finds the
// grant it wrote and does not write a second one.
// The grantor was stopped in the middle of an order, and its ledger says started. What comes
// next under the same id has another content: it is not the order the grantor set out to carry
// out, and it must not be finished in its place.
func TestAnotherContentAfterAStopMidway(t *testing.T) {
	x := newBench(t, nil)
	o := x.b.order(nil)
	x.b.queue(o, nil)
	x.once(t)
	first := x.iam.policies["terraform-apply/upds-prod"]
	entry, _ := x.ledger.Get(o.Key())
	entry.State, entry.Receipt = "started", nil
	_ = x.ledger.Put(entry)
	x.b.mu.Lock()
	x.b.waiting, x.b.receipts = nil, nil
	x.b.mu.Unlock()
	x.b.queue(x.b.order(func(o *order.Order) { o.Permissions = []string{"iam:PassRole"} }), nil)
	x.once(t)
	if x.iam.puts != 1 || x.iam.policies["terraform-apply/upds-prod"] != first || len(x.b.receipts) != 0 {
		t.Errorf("an order with another content was carried out in the place of the one that was started: %d put(s), %d receipt(s), policy %s",
			x.iam.puts, len(x.b.receipts), x.iam.policies["terraform-apply/upds-prod"])
	}
}

func TestStoppedMidway(t *testing.T) {
	x := newBench(t, nil)
	o := x.b.order(nil)
	x.b.queue(o, nil)
	x.once(t)
	first := x.iam.policies["terraform-apply/upds-prod"]
	// Forget that it was done, as if the process had stopped before the ledger said so.
	entry, _ := x.ledger.Get(o.Key())
	entry.State, entry.Receipt, entry.Record = "started", nil, nil
	_ = x.ledger.Put(entry)
	x.once(t)
	if x.iam.puts != 1 || x.iam.policies["terraform-apply/upds-prod"] != first {
		t.Errorf("a second try wrote the grant again: %d put(s)", x.iam.puts)
	}
	if r := x.b.last(); r == nil || r.Status != order.StatusGranted {
		t.Errorf("the second try did not answer granted: %+v", r)
	}
	// And the record is back, so an order to end still finds what to remove.
	if entry, _ := x.ledger.Get(o.Key()); entry == nil || entry.Record == nil || entry.Record.PolicyName != "upds-prod" {
		t.Errorf("the ledger after the second try: %+v", entry)
	}
}

// A grantor that was stopped after it wrote the grant, and before it could say so, gets an order
// to end: the broker gave up. The grant it wrote is found and removed, and its order is not
// carried out afterwards.
func TestEndFindsAGrantTheGrantorWasStoppedIn(t *testing.T) {
	x := newBench(t, nil)
	o := x.b.order(nil)
	x.b.queue(o, nil)
	x.once(t)
	// As the ledger was when the process stopped: it had set out to write, and had not finished.
	entry, _ := x.ledger.Get(o.Key())
	entry.State, entry.Receipt = "started", nil
	_ = x.ledger.Put(entry)
	x.b.mu.Lock()
	x.b.waiting, x.b.receipts = nil, nil
	x.b.mu.Unlock()

	x.b.queue(x.b.order(func(o *order.Order) {
		o.Action, o.Permissions, o.Expires, o.Approvals, o.RequestHash = order.ActionEnd, nil, time.Time{}, nil, ""
	}), nil)
	x.once(t)
	if r := x.b.last(); r == nil || r.Status != order.StatusEnded || r.Detail != "the grant was removed" || len(x.iam.policies) != 0 {
		t.Fatalf("the end of a grant the grantor was stopped in: %+v, policies %v", r, x.iam.policies)
	}
	// The order to grant comes again. It was ended, so it is not written.
	x.b.queue(o, nil)
	x.once(t)
	if len(x.iam.policies) != 0 || x.iam.puts != 1 {
		t.Errorf("an ended grant was written again: %v", x.iam.policies)
	}
}

// The grantor is stopped while the platform call is on its way, or the call runs out of time.
// Whether it took effect is not known, so the order is not answered. The next round does it
// again under the same grant id and finds the work done.
func TestStoppedDuringThePlatformCall(t *testing.T) {
	for name, lost := range map[string]error{
		"the grantor is stopped": context.Canceled,
		"the call times out":     context.DeadlineExceeded,
	} {
		x := newBench(t, nil)
		o := x.b.order(nil)
		x.b.queue(o, nil)
		x.iam.lost = lost
		if err := x.g.Once(context.Background()); err == nil || !strings.Contains(err.Error(), "tried again in the next round") {
			t.Errorf("%s: the round ended with %v", name, err)
		}
		if r := x.b.last(); r != nil {
			t.Fatalf("%s: an order whose outcome is not known was answered: %+v", name, r)
		}
		entry, _ := x.ledger.Get(o.Key())
		if entry == nil || entry.State != "started" || entry.Record == nil || entry.Record.PolicyName != "upds-prod" {
			t.Fatalf("%s: the ledger does not say what was being written: %+v", name, entry)
		}
		x.once(t)
		if r := x.b.last(); r == nil || r.Status != order.StatusGranted || x.iam.puts != 1 {
			t.Errorf("%s: the next round: %+v, %d write(s)", name, r, x.iam.puts)
		}
	}
}

// A grant of the longest length, read by a grantor whose clock is behind the broker's: the grant
// is written, and it ends at the order's end to the second, not later.
func TestAGrantOfTheLongestLength(t *testing.T) {
	x := newBench(t, nil)
	issued := now.Add(90*time.Second + 300*time.Millisecond) // the broker's clock is ahead
	x.b.queue(x.b.order(func(o *order.Order) {
		o.Issued, o.NotAfter, o.Expires = issued, issued.Add(45*time.Second), issued.Add(12*time.Hour)
		o.Approvals[0].At = issued.Add(-time.Minute)
	}), nil)
	x.once(t)
	r := x.b.last()
	if r == nil || r.Status != order.StatusGranted {
		t.Fatalf("a grant of 12 hours: %+v", r)
	}
	want := issued.Add(12 * time.Hour).UTC().Truncate(time.Second).Format(time.RFC3339)
	for _, st := range x.iam.policy("terraform-apply/upds-prod")["Statement"].([]any) {
		if end := st.(map[string]any)["Condition"].(map[string]any)["DateLessThan"].(map[string]any)["aws:CurrentTime"]; end != want {
			t.Errorf("a statement ends at %v, the order at %s", end, want)
		}
	}
}

func TestSweepCleansUpAndForgets(t *testing.T) {
	x := newBench(t, nil)
	o := x.b.order(nil)
	x.b.queue(o, nil)
	x.once(t)
	x.b.mu.Lock()
	x.b.waiting = nil
	x.b.mu.Unlock()
	// Past the grant's end the policy is removed. It gave nothing any more, and the role is
	// tidy for the next grant.
	*x.clock = now.Add(31 * time.Minute)
	x.once(t)
	if x.iam.deletes != 1 || len(x.iam.policies) != 0 {
		t.Errorf("an ended grant was not cleaned up: %d delete(s), %v", x.iam.deletes, x.iam.policies)
	}
	if e, _ := x.ledger.Get(o.Key()); e == nil || !e.Removed {
		t.Errorf("the entry is kept until it can be forgotten: %+v", e)
	}
	*x.clock = now.Add(2 * time.Hour)
	x.once(t)
	if all, _ := x.ledger.All(); len(all) != 0 {
		t.Errorf("entries that are no longer needed are kept: %+v", all)
	}
}

func TestBrokerAway(t *testing.T) {
	x := newBench(t, nil)
	answer := func(status int) {
		x.b.mu.Lock()
		defer x.b.mu.Unlock()
		x.b.refuse = status
	}
	answer(403)
	err := x.g.Once(context.Background())
	if err == nil || !strings.Contains(err.Error(), "is the public key of this grantor") {
		t.Errorf("a refused poll: %v", err)
	}
	answer(503)
	if err := x.g.Once(context.Background()); err == nil {
		t.Error("a broker that answers 503 gave no error")
	}
	// Run keeps asking after a failed round, and stops with its context.
	answer(0)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	x.g.Config.Poll = grantor.Duration(5 * time.Millisecond)
	if err := x.g.Run(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Run ended with %v", err)
	}
	x.b.mu.Lock()
	polls := x.b.polls
	x.b.mu.Unlock()
	if polls < 4 {
		t.Errorf("Run asked %d time(s) in 50 ms at 5 ms", polls)
	}
}

func TestConfig(t *testing.T) {
	pub, _, _ := order.NewKey()
	key := order.FormatPublic(pub)
	good := "broker: https://approve.example.com/\nbroker_keys: [\"" + key + "\"]\ntarget: prod\nplatform: gcp\n" +
		"gcp: {project: shop-prod, member: \"serviceAccount:apply@shop-prod.iam.gserviceaccount.com\", role_id: upds_prod}\n"
	c, err := grantor.ParseConfig([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if c.Broker != "https://approve.example.com" || c.Slots != 3 || time.Duration(c.Poll) != 5*time.Second {
		t.Errorf("defaults: %+v", c)
	}
	for name, text := range map[string]string{
		"a broker over plain http":  strings.Replace(good, "https://approve.example.com/", "http://approve.example.com", 1),
		"no broker key":             strings.Replace(good, "[\""+key+"\"]", "[]", 1),
		"a broker key that is none": strings.Replace(good, key, "ed25519:abc", 1),
		"a target with capitals":    strings.Replace(good, "target: prod", "target: Prod", 1),
		"a platform it cannot do":   strings.Replace(good, "platform: gcp", "platform: azure", 1),
		"gcp with no role":          strings.Replace(good, ", role_id: upds_prod", "", 1),
		"both platforms":            good + "aws: {role: x}\n",
		"a key it does not know":    good + "grantee: admin\n",
		"too many slots":            good + "slots: 21\n",
		"a member that is a person": strings.Replace(good, "serviceAccount:apply@shop-prod.iam.gserviceaccount.com", "user:alice@example.com", 1),
		"a project that is no id":   strings.Replace(good, "project: shop-prod", "project: Shop_Prod", 1),
		"a role given as an ARN":    "broker: https://approve.example.com\nbroker_keys: [\"" + key + "\"]\ntarget: prod\nplatform: aws\naws: {role: \"arn:aws:iam::111122223333:role/terraform-apply\"}\n",
		"a poll of a millisecond":   good + "poll: 1ms\n",
		"a poll that is no time":    good + "poll: often\n",
	} {
		if _, err := grantor.ParseConfig([]byte(text)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// As many slots as the broker's policy allows, and a member that names the run.
	if _, err := grantor.ParseConfig([]byte(good + "slots: 20\n")); err != nil {
		t.Errorf("20 slots: %v", err)
	}
	perRun := strings.Replace(good, "serviceAccount:apply@shop-prod.iam.gserviceaccount.com",
		"principalSet://iam.googleapis.com/projects/774/locations/global/workloadIdentityPools/ci/attribute.run_id/{run_id}", 1)
	if _, err := grantor.ParseConfig([]byte(perRun)); err != nil {
		t.Errorf("a member with a placeholder: %v", err)
	}
	// A broker on this machine may be plain http, for a test.
	if _, err := grantor.ParseConfig([]byte(strings.Replace(good, "https://approve.example.com/", "http://127.0.0.1:8080", 1))); err != nil {
		t.Errorf("a broker on the loopback address: %v", err)
	}
	// A ceiling of the grantor's own, in the words of its platform.
	with, err := grantor.ParseConfig([]byte(good + "ceiling:\n  allow: [\"compute.*\", \"storage.*\"]\n  deny: [\"*.setIamPolicy\"]\n"))
	if err != nil || with.Ceiling == nil || len(with.Ceiling.Allow) != 2 || len(with.Ceiling.Deny) != 1 {
		t.Errorf("a ceiling: %+v, %v", with, err)
	}
	if c.Ceiling != nil {
		t.Errorf("a configuration with no ceiling has %+v", c.Ceiling)
	}
	for name, text := range map[string]string{
		// A ceiling that was meant and says nothing must not pass for no ceiling.
		"an empty ceiling": good + "ceiling: {}\n",
		// The allow list's entries were commented out: that must not open the ceiling.
		"an allow key with nothing under it": good + "ceiling:\n  allow:\n    # - \"compute.*\"\n  deny: [\"*.setIamPolicy\"]\n",
		"an empty allow list":                good + "ceiling:\n  allow: []\n  deny: [\"*.setIamPolicy\"]\n",
		"a ceiling with no value":            good + "ceiling:\n",
		"a ceiling of comments only":         good + "ceiling:\n  # allow: [\"compute.*\"]\n",
		"a pattern of another platform":      good + "ceiling:\n  deny: [\"iam:*\"]\n",
		"a broken pattern":                   good + "ceiling:\n  allow: [\"compute.[\"]\n",
		"a key the ceiling has not":          good + "ceiling:\n  allow: [\"compute.*\"]\n  except: [\"compute.instances.delete\"]\n",
	} {
		if _, err := grantor.ParseConfig([]byte(text)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The grantor's own ceiling: the people who run the grantor say what it may ever write. An order
// that reaches beyond it is not carried out, whoever signed and approved it.
func TestTheGrantorsOwnCeiling(t *testing.T) {
	x := newBench(t, nil)
	x.g.Config.Ceiling = &ceiling.Ceiling{Allow: []string{"s3:*", "ec2:Describe*"}, Deny: []string{"s3:DeleteBucket"}}
	var log bytes.Buffer
	x.g.Log = slog.New(slog.NewTextHandler(&log, nil))
	// The order of the bench asks for ec2:RunInstances, which the ceiling does not allow.
	x.b.queue(x.b.order(nil), nil)
	x.once(t)
	r := x.b.last()
	if r == nil || r.Status != order.StatusFailed ||
		!strings.Contains(r.Detail, "1 permission(s) are outside this grantor's own ceiling and are never written here: ec2:RunInstances") {
		t.Fatalf("receipt: %+v", r)
	}
	if len(x.iam.policies) != 0 {
		t.Errorf("something was written: %v", x.iam.policies)
	}
	// The people who run the grantor hear of it in the grantor's own log, as a warning, with
	// who approved the order and every permission that was outside.
	if out := log.String(); !strings.Contains(out, "level=WARN") || !strings.Contains(out, "event=order.outside_ceiling") ||
		!strings.Contains(out, "approved_by=alex") || !strings.Contains(out, "outside=ec2:RunInstances") {
		t.Errorf("the grantor's log:\n%s", out)
	}
	// An order of many: the receipt names the first five and says how many more, the log has
	// them all.
	many := []string{"ec2:AuthorizeSecurityGroupIngress", "ec2:CreateSecurityGroup", "ec2:CreateSubnet", "ec2:CreateVpc", "ec2:RunInstances", "ec2:TerminateInstances", "kms:Decrypt"}
	log.Reset()
	x.b.queue(x.b.order(func(o *order.Order) { o.ID, o.Permissions = "req-0009", many }), nil)
	x.once(t)
	if r := x.b.last(); r == nil || r.Order != "req-0009" || !strings.Contains(r.Detail, "7 permission(s) are outside") || !strings.Contains(r.Detail, "and 2 more") {
		t.Fatalf("an order of many: %+v", r)
	}
	if !strings.Contains(log.String(), `outside="`+strings.Join(many, " ")+`"`) {
		t.Errorf("the log does not name all seven:\n%s", log.String())
	}
	// One that the ceiling denies, in another case than the ceiling wrote it: AWS does not
	// tell the two apart, and neither does the ceiling.
	x.b.queue(x.b.order(func(o *order.Order) { o.ID, o.Permissions = "req-0002", []string{"s3:CreateBucket", "s3:deletebucket"} }), nil)
	x.once(t)
	if r := x.b.last(); r == nil || r.Order != "req-0002" || r.Status != order.StatusFailed || !strings.Contains(r.Detail, "never written here: s3:deletebucket") {
		t.Fatalf("a denied permission: %+v", r)
	}
	// An order under the ceiling is carried out.
	x.b.queue(x.b.order(func(o *order.Order) {
		o.ID, o.Permissions = "req-0003", []string{"ec2:DescribeVpcs", "s3:CreateBucket"}
	}), nil)
	x.once(t)
	if r := x.b.last(); r == nil || r.Order != "req-0003" || r.Status != order.StatusGranted {
		t.Fatalf("an order under the ceiling: %+v", r)
	}
	if len(x.iam.policies) != 1 {
		t.Errorf("policies: %v", x.iam.policies)
	}
}

// The grant code allows a fixed end to lie as far ahead as the longest grant plus the difference
// two clocks may have. That difference is the order format's.
func TestClockTolerancesAgree(t *testing.T) {
	if grant.EndSkew != order.Skew {
		t.Errorf("the grant code allows %s between two clocks, an order %s", grant.EndSkew, order.Skew)
	}
}

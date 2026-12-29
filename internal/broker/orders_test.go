package broker

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Eric-Jalal/upds/internal/order"
)

// ordersFixture is a broker whose target prod has a grantor of its own. The broker's cloud
// granter is still there, so a test can see that it was never asked.
type ordersFixture struct {
	*fixture
	brokerPub  ed25519.PublicKey
	grantorKey ed25519.PrivateKey
	orders     *OrderGranter
	platform   string
	plan       string
}

func newOrdersFixture(t *testing.T, wait time.Duration) *ordersFixture {
	t.Helper()
	grantorPub, grantorKey, err := order.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	brokerPub, brokerKey, _ := order.NewKey()
	config := strings.Replace(testConfig, "    extra: [storage.objects.get]\n",
		"    extra: [storage.objects.get]\n    grantor:\n      keys: [\""+order.FormatPublic(grantorPub)+"\"]\n", 1)
	f := &ordersFixture{fixture: newFixture(t, config), brokerPub: brokerPub, grantorKey: grantorKey,
		platform: "gcp", plan: "../../examples/gcp-app/plan-create.json"}
	f.orders = &OrderGranter{Cloud: f.granter, Store: f.svc.Store, Key: brokerKey, Issuer: "https://broker.example",
		Now: func() time.Time { return f.now }, Wait: wait, Tick: 2 * time.Millisecond}
	f.svc.Granter = f.orders
	return f
}

// fetch asks for the orders of prod as its grantor does, and checks each one the way a grantor
// must before it acts.
func (f *ordersFixture) fetch(t *testing.T) []*order.Order {
	t.Helper()
	envs, err := f.poll("prod", f.grantorKey)
	if err != nil {
		t.Fatalf("poll: %v", err)
	}
	var out []*order.Order
	for _, e := range envs {
		o, err := order.Open(e, "prod", "gcp", f.now, f.brokerPub)
		if err != nil {
			t.Fatalf("the broker issued an order a grantor refuses: %v", err)
		}
		out = append(out, o)
	}
	return out
}

func (f *ordersFixture) poll(target string, key ed25519.PrivateKey) ([]*order.Envelope, error) {
	p, err := order.NewPoll("https://broker.example", target, f.now)
	if err != nil {
		return nil, err
	}
	e, err := p.Seal(key)
	if err != nil {
		return nil, err
	}
	return f.svc.GrantorOrders(context.Background(), e.Marshal())
}

// answer sends the grantor's receipt for an order.
func (f *ordersFixture) answer(o *order.Order, status, detail string, key ed25519.PrivateKey) error {
	envs, err := f.poll("prod", f.grantorKey)
	if err != nil {
		return err
	}
	for _, e := range envs {
		if got, _ := order.PeekOrder(e); got != nil && got.Key() == o.Key() {
			r := &order.Receipt{Version: order.Version, Order: o.ID, OrderSHA256: order.Digest(e), Target: o.Target,
				Platform: o.Platform, Status: status, Detail: detail, At: f.now}
			env, err := r.Seal(key)
			if err != nil {
				return err
			}
			return f.svc.GrantorReceipt(context.Background(), env.Marshal())
		}
	}
	return errors.New("the order is not waiting")
}

// grantor answers the next order to grant with the status, as a grantor running beside the
// project would, and reports the order it saw.
func (f *ordersFixture) grantor(t *testing.T, status, detail string) <-chan *order.Order {
	t.Helper()
	seen := make(chan *order.Order, 1)
	go func() {
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			envs, err := f.poll("prod", f.grantorKey)
			if err != nil {
				time.Sleep(time.Millisecond)
				continue
			}
			for _, e := range envs {
				o, err := order.Open(e, "prod", "gcp", f.now, f.brokerPub)
				if err != nil || o.Action != order.ActionGrant {
					continue
				}
				r := &order.Receipt{Version: order.Version, Order: o.ID, OrderSHA256: order.Digest(e), Target: "prod",
					Platform: "gcp", Status: status, Detail: detail, At: f.now}
				env, _ := r.Seal(f.grantorKey)
				if err := f.svc.GrantorReceipt(context.Background(), env.Marshal()); err == nil {
					seen <- o
					return
				}
			}
			time.Sleep(time.Millisecond)
		}
		close(seen)
	}()
	return seen
}

func (f *ordersFixture) approved(t *testing.T) (*Request, string, error) {
	t.Helper()
	ctx := context.Background()
	r, poll, err := f.svc.Create(ctx, f.token(map[string]any{"actor": "carol"}), planInput(t, f.plan))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Decide(ctx, r.ID, Decision{Approver: "bob", Method: "passkey", At: f.now}, true, r.Hash); err != nil {
		t.Fatal(err)
	}
	out, err := f.svc.Decide(ctx, r.ID, Decision{Approver: "alice", Method: "totp", At: f.now}, true, r.Hash)
	return out, poll, err
}

// held is an order a grantor fetched and has not answered yet.
type held struct {
	env *order.Envelope
	o   *order.Order
}

// hold fetches the order to grant that the broker is waiting on, as a grantor that is slow to
// act would, and does not answer it.
func (f *ordersFixture) hold(t *testing.T) held {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		envs, err := f.poll("prod", f.grantorKey)
		if err == nil {
			for _, e := range envs {
				if o, err := order.Open(e, "prod", f.platform, f.now, f.brokerPub); err == nil && o.Action == order.ActionGrant {
					return held{e, o}
				}
			}
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("no order to grant was handed out")
	return held{}
}

// receipt sends the grantor's answer to an order it holds.
func (f *ordersFixture) receipt(h held, status, detail string) error {
	r := &order.Receipt{Version: order.Version, Order: h.o.ID, OrderSHA256: order.Digest(h.env), Target: h.o.Target,
		Platform: h.o.Platform, Status: status, Detail: detail, At: f.now}
	env, err := r.Seal(f.grantorKey)
	if err != nil {
		return err
	}
	return f.svc.GrantorReceipt(context.Background(), env.Marshal())
}

// waitingOrders are the orders a poll hands out now, as keys (id/action).
func (f *ordersFixture) waitingOrders(t *testing.T) []string {
	t.Helper()
	envs, err := f.poll("prod", f.grantorKey)
	if err != nil {
		t.Fatalf("poll: %v", err)
	}
	var out []string
	for _, e := range envs {
		o, err := order.Open(e, "prod", f.platform, f.now, f.brokerPub)
		if err != nil {
			t.Fatalf("the broker issued an order a grantor refuses: %v", err)
		}
		out = append(out, o.Key())
	}
	return out
}

func TestGrantByOrder(t *testing.T) {
	f := newOrdersFixture(t, 5*time.Second)
	seen := f.grantor(t, order.StatusGranted, "custom role upds_prod bound")
	r, poll, err := f.approved(t)
	if err != nil || r.Status != StatusGranted || r.Grant == nil {
		t.Fatalf("an approved request with a grantor that answers: %v %+v", err, r)
	}
	o := <-seen
	if o == nil {
		t.Fatal("the grantor saw no order")
	}
	// The order says what was approved, to whom, by whom, and nothing else.
	if o.ID != r.ID || o.Grantee != r.Grantee || o.RequestHash != r.Hash || o.PlanSHA256 != r.PlanSHA256 ||
		strings.Join(o.Permissions, ",") != strings.Join(r.Permissions, ",") || o.Run["repository"] != "acme/infra" {
		t.Errorf("the order does not carry the approved request: %+v", o)
	}
	if len(o.Approvals) != 2 || o.Approvals[0].Approver != "bob" || o.Approvals[0].Method != "passkey" || o.Approvals[1].Approver != "alice" {
		t.Errorf("the order's approvals: %+v", o.Approvals)
	}
	if got := o.Expires.Sub(o.Issued); got != time.Duration(r.TTL)*time.Second {
		t.Errorf("the grant in the order lasts %s, the request asked for %ds", got, r.TTL)
	}
	// The broker wrote nothing on the platform itself.
	if len(f.granter.grants) != 0 {
		t.Errorf("the broker granted with its own credentials: %+v", f.granter.grants)
	}
	if r.Grant.Grantor != "prod" || r.Grant.Member != r.Grantee || !r.Grant.Expires.Equal(o.Expires) {
		t.Errorf("the grant's record: %+v", r.Grant)
	}
	// The answered order is no longer handed out, and the record of it is kept.
	if left := f.fetch(t); len(left) != 0 {
		t.Errorf("an answered order is still waiting: %+v", left)
	}
	raw, _, err := f.svc.Store.Get(context.Background(), receiptKey(r.ID, order.ActionGrant))
	var kept answered
	if err != nil || json.Unmarshal(raw, &kept) != nil || kept.Status != order.StatusGranted || kept.Order == nil || kept.Receipt == nil {
		t.Errorf("the order and its receipt were not kept: %v %+v", err, kept)
	}

	// When the run is done, the grantor gets an order to end the grant, and its answer is recorded.
	done, err := f.svc.Done(context.Background(), r.ID, poll)
	if err != nil || done.Status != StatusRevoked {
		t.Fatalf("done: %v %+v", err, done)
	}
	ends := f.fetch(t)
	if len(ends) != 1 || ends[0].Action != order.ActionEnd || ends[0].ID != r.ID || len(ends[0].Permissions) != 0 {
		t.Fatalf("orders after the run is done: %+v", ends)
	}
	if len(f.granter.revoked) != 0 {
		t.Errorf("the broker revoked with its own credentials: %v", f.granter.revoked)
	}
	if err := f.answer(ends[0], order.StatusEnded, "binding removed", f.grantorKey); err != nil {
		t.Fatalf("the receipt for the order to end: %v", err)
	}
	final, _ := f.svc.Get(context.Background(), r.ID)
	if last := final.Events[len(final.Events)-1].What; !strings.Contains(last, "answered the order to end the grant: ended") {
		t.Errorf("the grantor's answer is not in the request's history: %q", last)
	}
}

func TestGrantorSaysFailed(t *testing.T) {
	f := newOrdersFixture(t, 5*time.Second)
	f.grantor(t, order.StatusFailed, "the role holds 3,000 permissions already")
	r, _, err := f.approved(t)
	if err != nil || r.Status != StatusFailed || !strings.Contains(r.Error, "could not write the grant: the role holds 3,000 permissions already") {
		t.Fatalf("a grantor that answers failed: %v %+v", err, r)
	}
}

func TestGrantorSilent(t *testing.T) {
	f := newOrdersFixture(t, 30*time.Millisecond)
	r, _, err := f.approved(t)
	if err != nil || r.Status != StatusFailed || !strings.Contains(r.Error, "did not answer within") {
		t.Fatalf("no grantor answers: %v %+v", err, r)
	}
	// The run is told it holds nothing. The order to grant is given up and not handed out any
	// more, and an order to end the same id goes out: a grantor that has not started finds the
	// end first, and one that wrote the grant without saying so removes it.
	if got := f.waitingOrders(t); len(got) != 1 || got[0] != r.ID+"/end" {
		t.Fatalf("orders after the broker gave up: %v", got)
	}
}

// A grantor that fetched the order, wrote the grant, and answers after the broker gave up: its
// receipt is taken and written into the request's history, and the grant has its order to end.
func TestGrantorAnswersLate(t *testing.T) {
	f := newOrdersFixture(t, 150*time.Millisecond)
	fetched := make(chan held, 1)
	go func() { fetched <- f.hold(t) }()
	r, _, err := f.approved(t)
	if err != nil || r.Status != StatusFailed {
		t.Fatalf("no answer in time: %v %+v", err, r)
	}
	h := <-fetched
	if err := f.receipt(h, order.StatusGranted, "bound, late"); err != nil {
		t.Fatalf("a late receipt: %v", err)
	}
	if got := f.waitingOrders(t); len(got) != 1 || got[0] != r.ID+"/end" {
		t.Fatalf("a grant written after the broker gave up has no order to end: %v", got)
	}
	final, _ := f.svc.Get(context.Background(), r.ID)
	if final.Status != StatusFailed || !strings.Contains(final.Events[len(final.Events)-1].What, "after the broker had given up") {
		t.Errorf("the late grant is not in the request's history: %+v", final.Events)
	}
	// The record holds the real receipt now, in the place of the mark.
	ans, _, _ := readAnswer(context.Background(), f.svc.Store, r.ID, order.ActionGrant)
	if ans == nil || ans.Status != order.StatusGranted || ans.Receipt == nil {
		t.Errorf("the record of the order: %+v", ans)
	}
}

// A receipt that lands while the request still counts as being granted, with nobody left to
// read it (the broker's process was replaced): when the request is failed later, the grant it
// reports is ended.
func TestReceiptWithNobodyWaiting(t *testing.T) {
	f := newOrdersFixture(t, 5*time.Second)
	done := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	var r *Request
	go func() {
		defer close(done)
		created, _, err := f.svc.Create(ctx, f.token(map[string]any{"actor": "carol"}), planInput(t, f.plan))
		if err != nil {
			return
		}
		r = created
		f.svc.Decide(ctx, created.ID, Decision{Approver: "bob", Method: "passkey", At: f.now}, true, created.Hash)
		f.svc.Decide(ctx, created.ID, Decision{Approver: "alice", Method: "totp", At: f.now}, true, created.Hash)
	}()
	h := f.hold(t)
	// The waiting process goes away without a word: its store writes stop.
	f.orders.Tick = time.Hour
	time.Sleep(10 * time.Millisecond)
	if err := f.receipt(h, order.StatusGranted, "bound"); err != nil {
		t.Fatalf("receipt: %v", err)
	}
	cancel()
	<-done
	// Whatever the waiter made of it, the request ends as failed or granted. If it failed, the
	// grant that was reported must have its order to end.
	final, _ := f.svc.Get(context.Background(), r.ID)
	if final.Status == StatusFailed {
		if got := f.waitingOrders(t); len(got) != 1 || got[0] != r.ID+"/end" {
			t.Errorf("a reported grant of a failed request has no order to end: %v", got)
		}
	} else if final.Status != StatusGranted {
		t.Errorf("the request ended as %s", final.Status)
	}
}

// The same receipt twice finishes what the first try may have left undone, and does not write
// the history twice.
func TestSameReceiptTwice(t *testing.T) {
	f := newOrdersFixture(t, 30*time.Millisecond)
	r, _, _ := f.approved(t) // gives up, and the order to end waits
	envs, _ := f.poll("prod", f.grantorKey)
	if len(envs) != 1 {
		t.Fatalf("orders: %d", len(envs))
	}
	o, _ := order.PeekOrder(envs[0])
	h := held{envs[0], o}
	// Keep a copy of the order as the store has it, to put it back as if the first try had
	// stopped before it finished.
	key := orderKey("prod", r.ID, order.ActionEnd)
	raw, _, _ := f.svc.Store.Get(context.Background(), key)
	if err := f.receipt(h, order.StatusEnded, "nothing to remove"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Store.Put(context.Background(), key, raw, ""); err != nil {
		t.Fatal(err)
	}
	if err := f.receipt(h, order.StatusEnded, "nothing to remove"); err != nil {
		t.Errorf("the same receipt again: %v", err)
	}
	final, _ := f.svc.Get(context.Background(), r.ID)
	n := 0
	for _, ev := range final.Events {
		if strings.Contains(ev.What, "answered the order to end the grant") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("the answer is in the history %d time(s)", n)
	}
	// Another content under the same order is not the same receipt.
	if _, err := f.svc.Store.Put(context.Background(), key, raw, ""); err != nil {
		t.Fatal(err)
	}
	if err := f.receipt(h, order.StatusFailed, "changed my mind"); status(err) != 409 {
		t.Errorf("a second, different answer: %v", err)
	}
}

// An order to end has to reach whoever wrote the grant, also after the policy stopped trusting
// that grantor's key.
func TestOrdersOutliveAPolicyChange(t *testing.T) {
	f := newOrdersFixture(t, 5*time.Second)
	answered := f.grantor(t, order.StatusGranted, "bound")
	r, poll, err := f.approved(t)
	if err != nil || r.Status != StatusGranted {
		t.Fatalf("granted: %v %+v", err, r)
	}
	<-answered // the receipt call has returned, so the answered order is out of the queue
	// The policy drops the grantor.
	f.svc.Config.Targets[0].Grantor = nil
	f.now = f.now.Add(10 * time.Second) // past the moment the keys were last read
	if _, err := f.poll("prod", f.grantorKey); status(err) != 403 {
		t.Fatalf("with no grantor in the policy and nothing waiting, a poll is refused: %v", err)
	}
	if _, err := f.svc.Done(context.Background(), r.ID, poll); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(10 * time.Second)
	got := f.waitingOrders(t)
	if len(got) != 1 || got[0] != r.ID+"/end" {
		t.Fatalf("the order to end cannot be fetched by the grantor that wrote the grant: %v", got)
	}
	envs, _ := f.poll("prod", f.grantorKey)
	o, _ := order.PeekOrder(envs[0])
	if err := f.receipt(held{envs[0], o}, order.StatusEnded, "binding removed"); err != nil {
		t.Errorf("its receipt is refused: %v", err)
	}
}

// On AWS an order names the role by its name, in the order to grant and in the order to end.
func TestAWSOrdersNameTheRole(t *testing.T) {
	grantorPub, grantorKey, _ := order.NewKey()
	brokerPub, brokerKey, _ := order.NewKey()
	config := strings.Replace(testConfig, `    platform: gcp
    gcp:
      project: my-project
      member: serviceAccount:apply@my-project.iam.gserviceaccount.com
`, `    platform: aws
    aws:
      role: terraform-apply
    grantor:
      keys: ["`+order.FormatPublic(grantorPub)+`"]
`, 1)
	config = strings.Replace(config, "    extra: [storage.objects.get]\n", "", 1)
	f := &ordersFixture{fixture: newFixture(t, config), brokerPub: brokerPub, grantorKey: grantorKey,
		platform: "aws", plan: "../../examples/aws-localstack/plan-create.json"}
	f.orders = &OrderGranter{Cloud: f.granter, Store: f.svc.Store, Key: brokerKey, Issuer: "https://broker.example",
		Now: func() time.Time { return f.now }, Wait: 5 * time.Second, Tick: 2 * time.Millisecond}
	f.svc.Granter = f.orders

	fetched := make(chan held, 1)
	go func() {
		h := f.hold(t)
		fetched <- h
		f.receipt(h, order.StatusGranted, "inline policy written")
	}()
	r, poll, err := f.approved(t)
	if err != nil || r.Status != StatusGranted {
		t.Fatalf("granted: %v %+v", err, r)
	}
	h := <-fetched
	if h.o.Grantee != "terraform-apply" {
		t.Errorf("the order to grant names %q", h.o.Grantee)
	}
	if r.Grant.Role != "terraform-apply" || r.Grant.PolicyName != "upds-prod" || r.Grant.Grantor != "prod" {
		t.Errorf("the grant's record: %+v", r.Grant)
	}
	if _, err := f.svc.Done(context.Background(), r.ID, poll); err != nil {
		t.Fatal(err)
	}
	envs, _ := f.poll("prod", f.grantorKey)
	if len(envs) != 1 {
		t.Fatalf("orders after done: %d", len(envs))
	}
	end, err := order.Open(envs[0], "prod", "aws", f.now, f.brokerPub)
	if err != nil || end.Action != order.ActionEnd || end.Grantee != h.o.Grantee {
		t.Errorf("the order to end names %q, the order to grant named %q (%v)", end.Grantee, h.o.Grantee, err)
	}
}

// countingStore counts how often the store is asked.
type countingStore struct {
	Store
	reads int
}

func (c *countingStore) Get(ctx context.Context, key string) ([]byte, string, error) {
	c.reads++
	return c.Store.Get(ctx, key)
}

func (c *countingStore) List(ctx context.Context, prefix string) ([]string, error) {
	c.reads++
	return c.Store.List(ctx, prefix)
}

// Anyone can send a poll. Polls nobody signed must not cost a read of the store each.
func TestRefusedPollsCostNoReads(t *testing.T) {
	f := newOrdersFixture(t, 30*time.Millisecond)
	counting := &countingStore{Store: f.svc.Store}
	f.svc.Store = counting
	_, strangerKey, _ := order.NewKey()
	for i := 0; i < 200; i++ {
		if _, err := f.poll("prod", strangerKey); status(err) != 403 {
			t.Fatalf("a stranger's poll: %v", err)
		}
		if _, err := f.poll("no-such-target", strangerKey); status(err) != 403 {
			t.Fatalf("a poll for no target: %v", err)
		}
		if _, err := f.poll("NOT A NAME", strangerKey); status(err) != 403 {
			t.Fatalf("a poll for something that is no name: %v", err)
		}
	}
	if counting.reads > 4 {
		t.Errorf("600 refused polls read the store %d times", counting.reads)
	}
}

func TestOnlyTheGrantorGetsOrdersAndIsBelieved(t *testing.T) {
	f := newOrdersFixture(t, 30*time.Millisecond)
	r, _, _ := f.approved(t) // times out, and the order stays
	_, strangerKey, _ := order.NewKey()
	ctx := context.Background()

	// A poll by another key, for another target, for another broker, or sent twice.
	if _, err := f.poll("prod", strangerKey); status(err) != 403 {
		t.Errorf("a poll signed by a stranger: %v", err)
	}
	if _, err := f.poll("staging", f.grantorKey); status(err) != 403 {
		t.Errorf("a poll for a target that does not exist: %v", err)
	}
	other, _ := order.NewPoll("https://other.example", "prod", f.now)
	e, _ := other.Seal(f.grantorKey)
	if _, err := f.svc.GrantorOrders(ctx, e.Marshal()); status(err) != 403 {
		t.Errorf("a poll for another broker: %v", err)
	}
	mine, _ := order.NewPoll("https://broker.example", "prod", f.now)
	e, _ = mine.Seal(f.grantorKey)
	if _, err := f.svc.GrantorOrders(ctx, e.Marshal()); err != nil {
		t.Fatalf("a good poll: %v", err)
	}
	if _, err := f.svc.GrantorOrders(ctx, e.Marshal()); status(err) != 409 {
		t.Errorf("the same poll again: %v", err)
	}
	old, _ := order.NewPoll("https://broker.example", "prod", f.now.Add(-time.Hour))
	e, _ = old.Seal(f.grantorKey)
	if _, err := f.svc.GrantorOrders(ctx, e.Marshal()); status(err) != 403 {
		t.Errorf("an old poll: %v", err)
	}
	if _, err := f.svc.GrantorOrders(ctx, []byte("{}")); status(err) != 400 {
		t.Errorf("something that is no poll: %v", err)
	}

	// A receipt by another key is not believed, and the order keeps waiting.
	waiting := f.fetch(t)
	if err := f.answer(waiting[0], order.StatusGranted, "", strangerKey); status(err) != 403 {
		t.Errorf("a receipt signed by a stranger: %v", err)
	}
	if left := f.fetch(t); len(left) != 1 {
		t.Errorf("after a refused receipt the order should still wait: %+v", left)
	}
	// A receipt for an order that was never sent.
	ghost := &order.Receipt{Version: order.Version, Order: "r-nothing", OrderSHA256: strings.Repeat("0", 64), Target: "prod",
		Platform: "gcp", Status: order.StatusGranted, At: f.now}
	env, _ := ghost.Seal(f.grantorKey)
	if err := f.svc.GrantorReceipt(ctx, env.Marshal()); status(err) != 404 {
		t.Errorf("a receipt for no order: %v", err)
	}
	// The same order under a digest that is not its own.
	wrong := &order.Receipt{Version: order.Version, Order: r.ID, OrderSHA256: strings.Repeat("0", 64), Target: "prod",
		Platform: "gcp", Status: order.StatusGranted, At: f.now}
	env, _ = wrong.Seal(f.grantorKey)
	if err := f.svc.GrantorReceipt(ctx, env.Marshal()); status(err) != 404 {
		t.Errorf("a receipt under another digest: %v", err)
	}
	// Each order is answered once.
	if err := f.answer(waiting[0], order.StatusFailed, "no", f.grantorKey); err != nil {
		t.Fatalf("the first answer: %v", err)
	}
	if err := f.answer(waiting[0], order.StatusGranted, "yes after all", f.grantorKey); err == nil {
		t.Error("a second answer to the same order was taken")
	}
}

func TestOrdersAgeOut(t *testing.T) {
	f := newOrdersFixture(t, 30*time.Millisecond)
	r, _, _ := f.approved(t) // gives up: the order to grant is no longer handed out, its end is
	if got := f.waitingOrders(t); len(got) != 1 || got[0] != r.ID+"/end" {
		t.Fatalf("orders: %v", got)
	}
	// Past its life an order is not handed out any more: a grantor would refuse it anyway.
	f.now = f.now.Add(order.MaxWait + 5*time.Minute)
	if got := f.waitingOrders(t); len(got) != 0 {
		t.Errorf("an order past its not_after was handed out: %v", got)
	}
	// The sweep removes it later, with the nonces of old polls.
	f.now = f.now.Add(2 * time.Hour)
	if err := f.svc.Sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []string{"orders/", "polls/"} {
		if keys, _ := f.svc.Store.List(context.Background(), prefix); len(keys) != 0 {
			t.Errorf("the sweep left %v", keys)
		}
	}
	// What was signed and what was answered stays as the record.
	if keys, _ := f.svc.Store.List(context.Background(), "receipts/"); len(keys) != 1 {
		t.Errorf("the record of the given-up order: %v", keys)
	}
}

func TestTargetsWithoutAGrantorUseTheBrokersOwnCredentials(t *testing.T) {
	f := newFixture(t, testConfig)
	_, key, _ := order.NewKey()
	f.svc.Granter = &OrderGranter{Cloud: f.granter, Store: f.svc.Store, Key: key, Issuer: "https://broker.example"}
	ctx := context.Background()
	r, poll, err := f.svc.Create(ctx, f.token(map[string]any{"actor": "carol"}), planInput(t, "../../examples/gcp-app/plan-create.json"))
	if err != nil {
		t.Fatal(err)
	}
	f.svc.Decide(ctx, r.ID, Decision{Approver: "bob", Method: "passkey"}, true, r.Hash)
	r, err = f.svc.Decide(ctx, r.ID, Decision{Approver: "alice", Method: "totp"}, true, r.Hash)
	if err != nil || r.Status != StatusGranted || len(f.granter.grants) != 1 || r.Grant.Grantor != "" {
		t.Fatalf("a target with no grantor: %v %+v", err, r)
	}
	if _, err := f.svc.Done(ctx, r.ID, poll); err != nil || len(f.granter.revoked) != 1 {
		t.Fatalf("done: %v, revoked %v", err, f.granter.revoked)
	}
	if keys, _ := f.svc.Store.List(ctx, "orders/"); len(keys) != 0 {
		t.Errorf("an order was issued for a target with no grantor: %v", keys)
	}
	// A broker that holds no cloud credentials says so.
	none := &OrderGranter{Store: f.svc.Store, Key: key, Issuer: "https://broker.example"}
	if _, err := none.Grant(ctx, f.svc.Config.Targets[0], r); err == nil || !strings.Contains(err.Error(), "holds no cloud credentials") {
		t.Errorf("no credentials and no grantor: %v", err)
	}
}

func TestGrantorInThePolicy(t *testing.T) {
	pub, _, _ := order.NewKey()
	second, _, _ := order.NewKey()
	with := func(lines string) string {
		return strings.Replace(testConfig, "    extra: [storage.objects.get]\n", "    extra: [storage.objects.get]\n"+lines, 1)
	}
	good := with("    grantor:\n      keys: [\"" + order.FormatPublic(pub) + "\"]\n")
	cfg, err := ParseConfig([]byte(strings.ReplaceAll(good, "ISSUER", "https://issuer.example")))
	if err != nil {
		t.Fatal(err)
	}
	plain, _ := ParseConfig([]byte(strings.ReplaceAll(testConfig, "ISSUER", "https://issuer.example")))
	if cfg.Targets[0].Digest() == plain.Targets[0].Digest() {
		t.Error("a target's digest does not change when it gets a grantor: waiting requests would be granted another way than they were asked")
	}
	for name, lines := range map[string]string{
		// A key with nothing under it would mean "the broker grants itself", the opposite of what
		// someone who wrote the line meant.
		"no value":           "    grantor:\n",
		"no keys":            "    grantor:\n      keys: []\n",
		"not a key":          "    grantor:\n      keys: [\"ed25519:abc\"]\n",
		"a private key":      "    grantor:\n      keys: [\"not-a-key\"]\n",
		"the same key twice": "    grantor:\n      keys: [\"" + order.FormatPublic(pub) + "\", \"" + order.FormatPublic(pub) + "\"]\n",
	} {
		if _, err := ParseConfig([]byte(strings.ReplaceAll(with(lines), "ISSUER", "https://issuer.example"))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	// On the approval page of a policy change, a new grantor key is marked: its holder receives
	// the target's orders, and its receipts are believed.
	for name, c := range map[string]struct {
		old, next *GrantorRef
		weakens   int
		want      string
	}{
		"a grantor is set":     {nil, &GrantorRef{Keys: []string{order.FormatPublic(pub)}}, 1, "written by the target's own grantor"},
		"a grantor is removed": {&GrantorRef{Keys: []string{order.FormatPublic(pub)}}, nil, 1, "the broker writes the grants itself"},
		"a key is added":       {&GrantorRef{Keys: []string{order.FormatPublic(pub)}}, &GrantorRef{Keys: []string{order.FormatPublic(pub), order.FormatPublic(second)}}, 1, "a new key (" + order.KeyID(second) + ")"},
		"a key is retired":     {&GrantorRef{Keys: []string{order.FormatPublic(pub), order.FormatPublic(second)}}, &GrantorRef{Keys: []string{order.FormatPublic(pub)}}, 0, "no longer trusted (" + order.KeyID(second) + ")"},
		"nothing changes":      {&GrantorRef{Keys: []string{order.FormatPublic(pub)}}, &GrantorRef{Keys: []string{order.FormatPublic(pub)}}, 0, ""},
	} {
		var n notes
		grantorNotes(&n, "prod", c.old, c.next)
		weakens, text := 0, ""
		for _, note := range n {
			if note.Weakens {
				weakens++
			}
			text += note.Text + "\n"
		}
		if weakens != c.weakens || !strings.Contains(text, c.want) || (c.want == "" && text != "") {
			t.Errorf("%s: %d loosening note(s), want %d, text:\n%s", name, weakens, c.weakens, text)
		}
	}
}

func TestGrantorEndpoints(t *testing.T) {
	f := newOrdersFixture(t, 30*time.Millisecond)
	f.approved(t) // the order waits
	_, c := newServer(t, f.fixture)
	p, _ := order.NewPoll("https://broker.example", "prod", f.now)
	e, _ := p.Seal(f.grantorKey)
	code, out := c.do(http.MethodPost, "/api/v1/grantor/orders", "", "", e)
	orders, _ := out["orders"].([]any)
	if code != 200 || len(orders) != 1 {
		t.Fatalf("POST /api/v1/grantor/orders: %d %v", code, out)
	}
	// The order comes back as the envelope a grantor can verify.
	raw, _ := json.Marshal(orders[0])
	env, err := order.ParseEnvelope(raw)
	if err != nil {
		t.Fatal(err)
	}
	o, err := order.Open(env, "prod", "gcp", f.now, f.brokerPub)
	if err != nil {
		t.Fatalf("the order over HTTP does not verify: %v", err)
	}
	r := &order.Receipt{Version: order.Version, Order: o.ID, OrderSHA256: order.Digest(env), Target: "prod", Platform: "gcp",
		Status: order.StatusFailed, Detail: "test", At: f.now}
	receipt, _ := r.Seal(f.grantorKey)
	if code, out := c.do(http.MethodPost, "/api/v1/grantor/receipts", "", "", receipt); code != 204 {
		t.Fatalf("POST /api/v1/grantor/receipts: %d %v", code, out)
	}
	if code, _ := c.do(http.MethodPost, "/api/v1/grantor/orders", "", "", map[string]string{"not": "a poll"}); code != 400 {
		t.Errorf("something that is no poll: %d", code)
	}
	_, strangerKey, _ := order.NewKey()
	p2, _ := order.NewPoll("https://broker.example", "prod", f.now)
	e2, _ := p2.Seal(strangerKey)
	if code, out := c.do(http.MethodPost, "/api/v1/grantor/orders", "", "", e2); code != 403 || strings.Contains(out["error"].(string), "prod") {
		t.Errorf("a stranger's poll: %d %v", code, out)
	}
}

// A target on Kubernetes names who a grant goes to in the cluster, and needs the cluster's own
// grantor: the broker writes nothing into a cluster itself.
func TestKubernetesTargetInThePolicy(t *testing.T) {
	pub, _, _ := order.NewKey()
	target := func(body string) string {
		return strings.Replace(testConfig, `    platform: gcp
    gcp:
      project: my-project
      member: serviceAccount:apply@my-project.iam.gserviceaccount.com
    claims:
      repository: acme/infra
      ref: refs/heads/*
    extra: [storage.objects.get]
`, "    platform: kubernetes\n"+body, 1)
	}
	parse := func(body string) (*Config, error) {
		return ParseConfig([]byte(strings.ReplaceAll(target(body), "ISSUER", "https://issuer.example")))
	}
	grantorLines := "    grantor:\n      keys: [\"" + order.FormatPublic(pub) + "\"]\n"
	claims := "    claims:\n      repository: acme/infra\n      run_id: \"*\"\n"
	good := "    kubernetes:\n      subject: \"User:ci:{run_id}\"\n" + claims + grantorLines
	cfg, err := parse(good)
	if err != nil {
		t.Fatal(err)
	}
	// The run's id from its token goes into the subject, so the grant goes to that run.
	subject, err := cfg.Targets[0].Kubernetes.SubjectFor(map[string]string{"run_id": "9001"})
	if err != nil || subject != "User:ci:9001" {
		t.Errorf("subject %q, %v", subject, err)
	}
	if _, err := cfg.Targets[0].Kubernetes.SubjectFor(map[string]string{"run_id": "9001/../admin"}); err == nil {
		t.Error("a claim with a slash went into a subject")
	}
	for name, body := range map[string]string{
		"no grantor":                          "    kubernetes:\n      subject: \"User:ci:{run_id}\"\n" + claims,
		"no subject":                          claims + grantorLines,
		"a subject of no kind":                "    kubernetes:\n      subject: \"ci\"\n" + claims + grantorLines,
		"a service account with no namespace": "    kubernetes:\n      subject: \"ServiceAccount:deployer\"\n" + claims + grantorLines,
		"a claim that is not restricted":      "    kubernetes:\n      subject: \"User:ci:{actor}\"\n" + claims + grantorLines,
		// A ceiling's patterns have to have the shape of a Kubernetes permission.
		"a ceiling in another platform's words": good + "    ceiling:\n      allow: [\"compute.*\"]\n",
		"a ceiling pattern with no verb":        good + "    ceiling:\n      deny: [\"core/secrets\"]\n",
		// A block left over from another platform says where grants go a second time.
		"a block of another platform": "    gcp:\n      project: my-project\n      member: serviceAccount:apply@my-project.iam.gserviceaccount.com\n" + good,
	} {
		if _, err := parse(body); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A ceiling in Kubernetes' own words: everything in one namespace, and never a Secret read.
	// The deny patterns name no place, so they hold in every place.
	withCeiling, err := parse(good + "    ceiling:\n      allow: [\"*/*:*@shop\"]\n      deny: [\"core/secrets:get\", \"core/secrets:list\", \"core/secrets:watch\"]\n")
	if err != nil {
		t.Fatal(err)
	}
	inside := []string{"apps/deployments:patch@shop#web", "core/secrets:create@shop", "apps/deployments/scale:patch@shop#web"}
	outside := []string{
		"core/secrets:get@shop#token",    // denied, although the pattern names no place
		"core/secrets:list@shop",         // denied
		"apps/deployments:get@billing#x", // another namespace
		"core/secrets:create@shop-admin", // a namespace whose name only starts with shop
		"core/nodes:list",                // across the cluster
		"apps/deployments:patch",         // across the cluster, so wider than the namespace
		"not a permission",
	}
	got := withCeiling.Targets[0].Ceiling.Outside("kubernetes", append(append([]string{}, inside...), outside...))
	want := append([]string{}, outside...)
	sort.Strings(want)
	if strings.Join(got, " | ") != strings.Join(want, " | ") {
		t.Errorf("outside the ceiling:\n%v\nwant:\n%v", got, want)
	}
	// A deny pattern refuses a permission that gives any of what it names: one for every Secret
	// of the namespace gives the named one too.
	named := &Ceiling{Deny: []string{"core/secrets:get@shop#token"}}
	got = named.Outside("kubernetes", []string{"core/secrets:get@shop#token", "core/secrets:get@shop", "core/secrets:get", "core/secrets:get@shop#other", "core/secrets:get@billing"})
	if strings.Join(got, " | ") != "core/secrets:get | core/secrets:get@shop | core/secrets:get@shop#token" {
		t.Errorf("a deny pattern for one named Secret refuses: %v", got)
	}
	// A pattern is held against what upds knows by its resource and verb, so a well-spelled
	// pattern with a place is not reported as matching nothing, and a misspelled one is.
	c := &Ceiling{Allow: []string{"apps/deployments:*@shop", "apps/deploymets:*@shop"}, Deny: []string{"core/secrets:get"}}
	if got := c.Unmatched("kubernetes", []string{"apps/deployments:get", "apps/deployments:patch", "core/secrets:get"}); len(got) != 1 || got[0] != "apps/deploymets:*@shop" {
		t.Errorf("patterns that match nothing: %v", got)
	}
	// Where grants go is told by the target's platform, also in the note of a policy change.
	old := *cfg.Targets[0]
	changed := old
	changed.Kubernetes = &KubeTarget{Subject: "Group:system:masters"}
	changed.GCP, old.GCP = &GCPTarget{Project: "p", Member: "m", RoleID: "r"}, &GCPTarget{Project: "p", Member: "m", RoleID: "r"}
	if where(&old) == where(&changed) || !strings.Contains(where(&changed), "Group:system:masters") {
		t.Errorf("a changed subject is not told: %q, %q", where(&old), where(&changed))
	}
}

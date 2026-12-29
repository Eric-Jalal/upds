package broker

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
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
	f := &ordersFixture{fixture: newFixture(t, config), brokerPub: brokerPub, grantorKey: grantorKey}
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
	r, poll, err := f.svc.Create(ctx, f.token(map[string]any{"actor": "carol"}), planInput(t, "../../examples/gcp-app/plan-create.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Decide(ctx, r.ID, Decision{Approver: "bob", Method: "passkey", At: f.now}, true, r.Hash); err != nil {
		t.Fatal(err)
	}
	out, err := f.svc.Decide(ctx, r.ID, Decision{Approver: "alice", Method: "totp", At: f.now}, true, r.Hash)
	return out, poll, err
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
	// The run is told it holds nothing. If the grantor writes the grant after all, its receipt
	// is taken, and the grant is ended as one nobody waits for.
	waiting := f.fetch(t)
	if len(waiting) != 1 || waiting[0].Action != order.ActionGrant {
		t.Fatalf("the order should still be there for a late answer: %+v", waiting)
	}
	if err := f.answer(waiting[0], order.StatusGranted, "bound, late", f.grantorKey); err != nil {
		t.Fatalf("a late receipt: %v", err)
	}
	after := f.fetch(t)
	if len(after) != 1 || after[0].Action != order.ActionEnd || after[0].ID != r.ID {
		t.Fatalf("a grant written after the broker gave up is not ended: %+v", after)
	}
	final, _ := f.svc.Get(context.Background(), r.ID)
	if final.Status != StatusFailed || !strings.Contains(final.Events[len(final.Events)-1].What, "after the broker had given up") {
		t.Errorf("the late grant is not in the request's history: %+v", final.Events)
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
	f.approved(t)
	if len(f.fetch(t)) != 1 {
		t.Fatal("the order should wait")
	}
	// Past its life an order is not handed out any more: a grantor would refuse it anyway.
	f.now = f.now.Add(10 * time.Minute)
	if got := f.fetch(t); len(got) != 0 {
		t.Errorf("an order past its not_after was handed out: %+v", got)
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

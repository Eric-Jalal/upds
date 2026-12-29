package broker

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Eric-Jalal/upds/internal/grant"
	"github.com/Eric-Jalal/upds/internal/order"
)

// GrantorRef names the grantor that writes a target's grants: a process beside the account,
// project or cluster it guards, known by its public key. More than one key lets a key be
// replaced without a gap.
type GrantorRef struct {
	Keys []string `yaml:"keys" json:"keys"`
}

var errEmptyGrantor = errors.New("grantor has no value: give the grantor's public key under keys, or remove the line")

func (g *GrantorRef) check() error {
	if g == nil {
		return nil
	}
	if len(g.Keys) == 0 || len(g.Keys) > 4 {
		return errors.New("grantor.keys: give one to four public keys (upds-grantor key prints one)")
	}
	seen := map[string]bool{}
	for _, k := range g.Keys {
		pub, err := order.ParsePublic(k)
		if err != nil {
			return fmt.Errorf("grantor.keys: %w", err)
		}
		if id := order.KeyID(pub); seen[id] {
			return errors.New("grantor.keys: the same key twice")
		} else {
			seen[id] = true
		}
	}
	return nil
}

// public returns the grantor's keys. The reference was checked when the policy was read.
func (g *GrantorRef) public() []ed25519.PublicKey {
	if g == nil {
		return nil
	}
	var out []ed25519.PublicKey
	for _, k := range g.Keys {
		if pub, err := order.ParsePublic(k); err == nil {
			out = append(out, pub)
		}
	}
	return out
}

// ids returns the ids of the grantor's keys, sorted: how a person tells keys apart.
func (g *GrantorRef) ids() []string {
	var out []string
	for _, pub := range g.public() {
		out = append(out, order.KeyID(pub))
	}
	sort.Strings(out)
	return out
}

// sorted is what enters a target's digest: the order keys are written in has no meaning.
func (g *GrantorRef) sorted() []string {
	if g == nil {
		return nil
	}
	return g.ids()
}

// Where orders and receipts are kept.
func orderKey(target, id, action string) string {
	return "orders/" + target + "/" + id + "." + action + ".json"
}
func receiptKey(id, action string) string { return "receipts/" + id + "." + action + ".json" }

// answered is an order with the receipt its grantor gave: the record of what was written.
type answered struct {
	Order   *order.Envelope `json:"order"`
	Receipt *order.Envelope `json:"receipt"`
	Status  string          `json:"status"`
	Detail  string          `json:"detail,omitempty"`
	At      time.Time       `json:"at"`
}

// OrderGranter is the Granter of a broker whose targets may have grantors of their own. For such
// a target it writes nothing on the platform: it signs a grant order, leaves it for the grantor
// to fetch, and waits for the grantor's receipt. For every other target it hands on to Cloud.
type OrderGranter struct {
	// Cloud grants for targets without a grantor. It may be nil in a broker that holds no cloud
	// credentials at all.
	Cloud Granter
	Store Store
	// Key signs the orders, and Issuer is the broker's own URL, which every order names.
	Key    ed25519.PrivateKey
	Issuer string
	Now    func() time.Time
	// Wait is how long an order may wait for its grantor. Tick is how often the store is asked
	// for the receipt.
	Wait time.Duration
	Tick time.Duration
}

func (g *OrderGranter) now() time.Time {
	if g.Now != nil {
		return g.Now().UTC()
	}
	return time.Now().UTC()
}

func (g *OrderGranter) wait() time.Duration {
	if g.Wait > 0 && g.Wait <= order.MaxWait {
		return g.Wait
	}
	return 90 * time.Second
}

// Grant implements Granter.
func (g *OrderGranter) Grant(ctx context.Context, t *Target, r *Request) (*grant.Record, error) {
	if t.Grantor == nil {
		if g.Cloud == nil {
			return nil, fmt.Errorf("target %s has no grantor of its own, and this broker holds no cloud credentials", t.Name)
		}
		return g.Cloud.Grant(ctx, t, r)
	}
	issued := g.now()
	o := &order.Order{
		Version: order.Version, ID: r.ID, Action: order.ActionGrant, Issuer: g.Issuer,
		Target: t.Name, Platform: t.Platform, Grantee: r.Grantee, Permissions: r.Permissions, Slot: r.Slot,
		Issued: issued, NotAfter: issued.Add(g.wait()), Expires: issued.Add(time.Duration(r.TTL) * time.Second),
		PlanSHA256: r.PlanSHA256, RequestHash: r.Hash, Run: r.Run,
	}
	for _, a := range r.Approvals {
		o.Approvals = append(o.Approvals, order.Approval{Approver: a.Approver, Method: a.Method, At: a.At})
	}
	if len(o.Approvals) == 0 {
		// No person approved: a rule of the policy did (reads for a plan). The order says so.
		o.Approvals = []order.Approval{{Approver: "policy", Method: "rule", At: issued}}
	}
	sent, err := g.put(ctx, o)
	if err != nil {
		return nil, err
	}

	// Wait for the grantor's word. It fetches the order, writes the grant and answers.
	tick := g.Tick
	if tick <= 0 {
		tick = 500 * time.Millisecond
	}
	deadline := time.NewTimer(g.wait())
	defer deadline.Stop()
	ticker := time.NewTicker(tick)
	defer ticker.Stop()
	for {
		ans, err := g.answer(ctx, r.ID, order.ActionGrant)
		switch {
		case err != nil:
			return nil, err
		case ans != nil && ans.Status == order.StatusGranted:
			rec := &grant.Record{ID: r.ID, Platform: t.Platform, Permissions: r.Permissions, Created: issued, Expires: o.Expires,
				Reason: reason(r), Grantor: t.Name}
			switch t.Platform {
			case "gcp":
				rec.Project, rec.Member, rec.Role = t.GCP.Project, r.Grantee, t.GCP.SlotRole(r.Slot)
			case "aws":
				rec.Role, rec.PolicyName = t.AWS.Role, t.AWS.SlotPolicy(r.Slot)
			}
			return rec, nil
		case ans != nil:
			return nil, fmt.Errorf("the grantor of target %s could not write the grant: %s", t.Name, ans.Detail)
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("the grantor of target %s did not answer: %w", t.Name, ctx.Err())
		case <-deadline.C:
			// The order stays where it is: should the grantor still answer "granted", the
			// receipt finds it, and the grant is ended as one nobody waits for.
			_ = sent
			return nil, fmt.Errorf("the grantor of target %s did not answer within %s. Is it running, and can it reach %s?", t.Name, g.wait(), g.Issuer)
		case <-ticker.C:
		}
	}
}

// Revoke implements Granter. A grant written by a grantor is ended by an order to end. The
// broker does not wait for it: the grant ends by itself, and the grantor's receipt is recorded
// when it comes.
func (g *OrderGranter) Revoke(ctx context.Context, rec *grant.Record) error {
	if rec.Grantor == "" {
		if g.Cloud == nil {
			return errors.New("this broker holds no cloud credentials")
		}
		return g.Cloud.Revoke(ctx, rec)
	}
	issued := g.now()
	grantee := rec.Member
	if rec.Platform == "aws" {
		grantee = rec.Role
	}
	_, err := g.put(ctx, &order.Order{
		Version: order.Version, ID: rec.ID, Action: order.ActionEnd, Issuer: g.Issuer,
		Target: rec.Grantor, Platform: rec.Platform, Grantee: grantee,
		Issued: issued, NotAfter: issued.Add(order.MaxWait),
	})
	if errors.Is(err, ErrConflict) {
		return nil // an order to end this grant is already waiting
	}
	return err
}

// put signs an order and leaves it for the target's grantor.
func (g *OrderGranter) put(ctx context.Context, o *order.Order) (*order.Envelope, error) {
	if len(g.Key) != ed25519.PrivateKeySize {
		return nil, errors.New("the broker has no key to sign grant orders with")
	}
	e, err := o.Seal(g.Key)
	if err != nil {
		return nil, err
	}
	if _, err := g.Store.Put(ctx, orderKey(o.Target, o.ID, o.Action), e.Marshal(), ""); err != nil {
		return nil, fmt.Errorf("keeping the order for the grantor: %w", err)
	}
	return e, nil
}

// answer returns the grantor's answer to an order, or nil while there is none.
func (g *OrderGranter) answer(ctx context.Context, id, action string) (*answered, error) {
	raw, _, err := g.Store.Get(ctx, receiptKey(id, action))
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var ans answered
	if err := json.Unmarshal(raw, &ans); err != nil {
		return nil, fmt.Errorf("the stored receipt of %s cannot be read: %w", id, err)
	}
	return &ans, nil
}

// grantorKeys returns the keys of a target's grantor under the policy in force.
func (s *Service) grantorKeys(ctx context.Context, target string) []ed25519.PublicKey {
	p, err := s.Policy(ctx)
	if err != nil {
		return nil
	}
	for i := range p.Targets {
		if p.Targets[i].Name == target {
			return p.Targets[i].Grantor.public()
		}
	}
	return nil
}

// GrantorOrders answers a grantor's poll with the orders that wait for it. The poll is signed by
// the grantor of the target it names, is for this broker, is fresh, and is answered once.
func (s *Service) GrantorOrders(ctx context.Context, body []byte) ([]*order.Envelope, error) {
	e, err := order.ParseEnvelope(body)
	if err != nil {
		return nil, &Error{400, "not a poll"}
	}
	now := s.now()
	poll, err := order.OpenPoll(e, s.Config.PublicURL, now, func(target string) []ed25519.PublicKey {
		return s.grantorKeys(ctx, target)
	})
	if err != nil {
		s.Log.Warn("a poll was refused", "event", "grantor.refused", "error", err.Error())
		return nil, &Error{403, "the poll is not signed by the grantor of a target, not for this broker, or not from now"}
	}
	if _, err := putJSON(ctx, s.Store, "polls/"+poll.Nonce, now, ""); err != nil {
		if errors.Is(err, ErrConflict) {
			return nil, &Error{409, "this poll was answered already"}
		}
		return nil, err
	}
	keys, err := s.Store.List(ctx, "orders/"+poll.Target+"/")
	if err != nil {
		return nil, err
	}
	sort.Strings(keys)
	out := []*order.Envelope{}
	for _, key := range keys {
		raw, _, err := s.Store.Get(ctx, key)
		if err != nil {
			continue // answered and removed in the meantime
		}
		env, err := order.ParseEnvelope(raw)
		if err != nil {
			continue
		}
		o, err := order.PeekOrder(env)
		if err != nil || now.After(o.Forget()) {
			continue // too old to be carried out; the sweep removes it
		}
		out = append(out, env)
	}
	return out, nil
}

// GrantorReceipt takes a grantor's receipt. It is held against the order it answers, as that
// order was sent, and against the keys of that target's grantor.
func (s *Service) GrantorReceipt(ctx context.Context, body []byte) error {
	e, err := order.ParseEnvelope(body)
	if err != nil {
		return &Error{400, "not a receipt"}
	}
	// Which order it is about is read before anything is checked, and believed only after.
	claim, err := order.PeekReceipt(e)
	if err != nil || strings.ContainsAny(claim.Target+claim.Order, "/ ") {
		return &Error{400, "not a receipt"}
	}
	var sent *order.Envelope
	var of *order.Order
	var where string
	for _, action := range []string{order.ActionGrant, order.ActionEnd} {
		raw, _, err := s.Store.Get(ctx, orderKey(claim.Target, claim.Order, action))
		if err != nil {
			continue
		}
		env, err := order.ParseEnvelope(raw)
		if err != nil || order.Digest(env) != claim.OrderSHA256 {
			continue
		}
		if o, err := order.PeekOrder(env); err == nil {
			sent, of, where = env, o, orderKey(claim.Target, claim.Order, action)
		}
	}
	if of == nil {
		return &Error{404, "no order waits for this receipt"}
	}
	now := s.now()
	receipt, err := order.OpenReceipt(e, sent, of, now, s.grantorKeys(ctx, of.Target)...)
	if err != nil {
		s.Log.Warn("a receipt was refused", "event", "grantor.refused", "order", of.ID, "error", err.Error())
		return &Error{403, "the receipt is not signed by the grantor of this target, or does not answer the order"}
	}
	ans := answered{Order: sent, Receipt: e, Status: receipt.Status, Detail: receipt.Detail, At: receipt.At}
	if _, err := putJSON(ctx, s.Store, receiptKey(of.ID, of.Action), ans, ""); err != nil {
		if errors.Is(err, ErrConflict) {
			return &Error{409, "this order was answered already"}
		}
		return err
	}
	_ = s.Store.Delete(ctx, where)
	s.Log.Info("receipt", "event", "grantor.receipt", "order", of.ID, "action", of.Action, "target", of.Target, "status", receipt.Status)
	return s.afterReceipt(ctx, of, receipt)
}

// afterReceipt records a receipt in the request it belongs to, and ends a grant that nobody
// waits for any more: one whose receipt came after the broker had given up on it.
func (s *Service) afterReceipt(ctx context.Context, of *order.Order, receipt *order.Receipt) error {
	r, err := s.Get(ctx, of.ID)
	if err != nil {
		return nil // the request is gone; the receipt is kept
	}
	if of.Action == order.ActionEnd {
		_, err := update(ctx, s.Store, "requests/"+of.ID+".json", func(x *Request) error {
			x.event(s.now(), fmt.Sprintf("the grantor of %s answered the order to end the grant: %s", of.Target, receipt.Status))
			return nil
		})
		return err
	}
	if receipt.Status != order.StatusGranted || r.Status == StatusGranting || r.Status == StatusGranted {
		return nil // the waiting grant call reads the receipt itself
	}
	// Granted, and the request is no longer waiting for it: take the grant away again.
	s.Log.Error("a grantor wrote a grant after the broker had given up on it; ending it", "event", "grant.orphan", "request", of.ID, "target", of.Target)
	rec := &grant.Record{ID: of.ID, Platform: of.Platform, Grantor: of.Target, Member: of.Grantee, Role: of.Grantee}
	if err := s.Granter.Revoke(ctx, rec); err != nil {
		return err
	}
	_, err = update(ctx, s.Store, "requests/"+of.ID+".json", func(x *Request) error {
		x.event(s.now(), fmt.Sprintf("the grantor of %s wrote the grant after the broker had given up on it. An order to end it was issued", of.Target))
		return nil
	})
	return err
}

// sweepOrders removes orders that can no longer be carried out or answered, and the nonces of
// polls that are no longer fresh.
func (s *Service) sweepOrders(ctx context.Context) error {
	now := s.now()
	keys, err := s.Store.List(ctx, "orders/")
	if err != nil {
		return err
	}
	for _, key := range keys {
		raw, _, err := s.Store.Get(ctx, key)
		if err != nil {
			continue
		}
		env, err := order.ParseEnvelope(raw)
		if err != nil {
			_ = s.Store.Delete(ctx, key)
			continue
		}
		// An order is kept for an hour past its life, so that a late receipt still finds it.
		if o, err := order.PeekOrder(env); err != nil || now.After(o.Forget().Add(time.Hour)) {
			_ = s.Store.Delete(ctx, key)
		}
	}
	polls, err := s.Store.List(ctx, "polls/")
	if err != nil {
		return err
	}
	for _, key := range polls {
		raw, _, err := s.Store.Get(ctx, key)
		var at time.Time
		if err != nil || json.Unmarshal(raw, &at) != nil || now.Sub(at) > 3*order.Skew {
			_ = s.Store.Delete(ctx, key)
		}
	}
	return nil
}

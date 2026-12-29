package broker

import (
	"context"
	"crypto/ed25519"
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
		if text := order.FormatPublic(pub); seen[text] {
			return errors.New("grantor.keys: the same key twice")
		} else {
			seen[text] = true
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

// texts returns the grantor's keys in one written form, sorted. The whole key is what is
// compared, in a target's digest and between two policies: a key id is a label for people.
func (g *GrantorRef) texts() []string {
	var out []string
	for _, pub := range g.public() {
		out = append(out, order.FormatPublic(pub))
	}
	sort.Strings(out)
	return out
}

// sorted is what enters a target's digest: the order keys are written in has no meaning.
func (g *GrantorRef) sorted() []string {
	if g == nil {
		return nil
	}
	return g.texts()
}

// keyLabel names a key for a person: its id.
func keyLabel(text string) string {
	pub, err := order.ParsePublic(text)
	if err != nil {
		return "?"
	}
	return order.KeyID(pub)
}

func parseKeys(texts []string) []ed25519.PublicKey {
	var out []ed25519.PublicKey
	for _, k := range texts {
		if pub, err := order.ParsePublic(k); err == nil {
			out = append(out, pub)
		}
	}
	return out
}

// Where orders and their answers are kept.
func orderKey(target, id, action string) string {
	return "orders/" + target + "/" + id + "." + action + ".json"
}
func receiptKey(id, action string) string { return "receipts/" + id + "." + action + ".json" }

// queued is an order that waits for its grantor, with the grantor's keys as they were when the
// order was signed. The grantor that was trusted then may fetch and answer it, even if the
// policy has changed since: an order to end a grant must reach whoever wrote the grant.
type queued struct {
	Envelope *order.Envelope `json:"envelope"`
	Keys     []string        `json:"keys"`
}

// abandoned is the status of an order the broker stopped waiting for. It takes the place of a
// receipt, so that exactly one of two things happens: the waiting broker sees the receipt, or
// the receipt, when it comes, sees that nobody waits.
const abandoned = "abandoned"

// answered is an order with the receipt its grantor gave: the record of what was written.
type answered struct {
	Order   *order.Envelope `json:"order"`
	Receipt *order.Envelope `json:"receipt,omitempty"`
	Status  string          `json:"status"`
	Detail  string          `json:"detail,omitempty"`
	At      time.Time       `json:"at"`
	Keys    []string        `json:"keys,omitempty"`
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
	// Wait is how long an order may wait for its grantor. It stays under the minute a pipeline's
	// own call waits, so that a run always learns the id of its request. Tick is how often the
	// store is asked for the receipt.
	Wait time.Duration
	Tick time.Duration
}

// DefaultOrderWait is how long the broker waits for a grantor. A grantor asks every few seconds.
const DefaultOrderWait = 45 * time.Second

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
	return DefaultOrderWait
}

// orderGrantee is who a grant goes to, in the words an order uses: the bare role name on AWS,
// the member on Google Cloud. An order to end a grant names the same.
func orderGrantee(platform, role, member string) string {
	if platform == "aws" {
		return strings.TrimPrefix(role, "role/")
	}
	return member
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
	o, rec := OrderFor(g.Issuer, t, r, issued, g.wait())
	if err := g.put(ctx, o, t.Grantor.texts()); err != nil {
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
		ans, _, err := g.answer(ctx, r.ID, order.ActionGrant)
		switch {
		case err != nil:
			return nil, err
		case ans != nil && ans.Status == order.StatusGranted:
			return rec, nil
		case ans != nil:
			return nil, fmt.Errorf("the grantor of target %s could not write the grant: %s", t.Name, ans.Detail)
		}
		// Whoever takes the error from here gives the order up (Service.fail), which settles in
		// one step whether a receipt came in this very moment.
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("the grantor of target %s did not answer: %w", t.Name, ctx.Err())
		case <-deadline.C:
			return nil, fmt.Errorf("the grantor of target %s did not answer within %s. Is it running, and can it reach %s?", t.Name, g.wait(), g.Issuer)
		case <-ticker.C:
		}
	}
}

// OrderFor is the order to grant an approved request, and the record of the grant it asks for.
// It is what the broker signs. The documentation's example order is made by this same function.
func OrderFor(issuer string, t *Target, r *Request, issued time.Time, wait time.Duration) (*order.Order, *grant.Record) {
	o := &order.Order{
		Version: order.Version, ID: r.ID, Action: order.ActionGrant, Issuer: issuer,
		Target: t.Name, Platform: t.Platform, Permissions: r.Permissions, Slot: r.Slot,
		Issued: issued, NotAfter: issued.Add(wait), Expires: issued.Add(time.Duration(r.TTL) * time.Second),
		PlanSHA256: r.PlanSHA256, RequestHash: r.Hash, Run: r.Run,
	}
	rec := &grant.Record{ID: r.ID, Platform: t.Platform, Permissions: r.Permissions, Created: issued, Expires: o.Expires,
		Reason: reason(r), Grantor: t.Name}
	switch t.Platform {
	case "gcp":
		rec.Project, rec.Member, rec.Role = t.GCP.Project, r.Grantee, t.GCP.SlotRole(r.Slot)
	case "aws":
		rec.Role, rec.PolicyName = t.AWS.Role, t.AWS.SlotPolicy(r.Slot)
	case "kubernetes":
		rec.Member = r.Grantee
	}
	o.Grantee = orderGrantee(t.Platform, rec.Role, rec.Member)
	for _, a := range r.Approvals {
		o.Approvals = append(o.Approvals, order.Approval{Approver: a.Approver, Method: a.Method, At: a.At})
	}
	if len(o.Approvals) == 0 {
		// No person approved: a rule of the policy did (reads for a plan). The order says so.
		o.Approvals = []order.Approval{{Approver: "policy", Method: "rule", At: issued}}
	}
	return o, rec
}

// Revoke implements Granter. A grant written by a grantor is ended by an order to end. The
// broker does not wait for it, and the grantor's receipt is recorded when it comes. A grant
// whose order to end never arrives still ends: by itself on AWS and Google Cloud, and on
// Kubernetes because the grantor removes it when its time is up. The order names the grant by
// its id alone: the grantor removes what it wrote for that id, wherever that was.
func (g *OrderGranter) Revoke(ctx context.Context, rec *grant.Record) error {
	if rec.Grantor == "" {
		if g.Cloud == nil {
			return errors.New("this broker holds no cloud credentials")
		}
		return g.Cloud.Revoke(ctx, rec)
	}
	issued := g.now()
	err := g.put(ctx, &order.Order{
		Version: order.Version, ID: rec.ID, Action: order.ActionEnd, Issuer: g.Issuer,
		Target: rec.Grantor, Platform: rec.Platform, Grantee: orderGrantee(rec.Platform, rec.Role, rec.Member),
		Issued: issued, NotAfter: issued.Add(order.MaxWait),
	}, g.keysOf(ctx, rec.Grantor, rec.ID))
	if errors.Is(err, ErrConflict) {
		return nil // an order to end this grant is already waiting
	}
	return err
}

// keysOf returns the grantor keys the order to grant was issued under: the grantor that wrote a
// grant is the one that has to be told to end it.
func (g *OrderGranter) keysOf(ctx context.Context, target, id string) []string {
	var q queued
	if _, err := getJSON(ctx, g.Store, orderKey(target, id, order.ActionGrant), &q); err == nil {
		return q.Keys
	}
	if ans, _, err := g.answer(ctx, id, order.ActionGrant); err == nil && ans != nil {
		return ans.Keys
	}
	return nil
}

// put signs an order and leaves it for the target's grantor.
func (g *OrderGranter) put(ctx context.Context, o *order.Order, keys []string) error {
	if len(g.Key) != ed25519.PrivateKeySize {
		return errors.New("the broker has no key to sign grant orders with")
	}
	e, err := o.Seal(g.Key)
	if err != nil {
		return err
	}
	if _, err := putJSON(ctx, g.Store, orderKey(o.Target, o.ID, o.Action), queued{Envelope: e, Keys: keys}, ""); err != nil {
		if errors.Is(err, ErrConflict) {
			return ErrConflict
		}
		return fmt.Errorf("keeping the order for the grantor: %w", err)
	}
	return nil
}

// answer returns what is known about an order: the grantor's answer, or that it was given up,
// or nil while neither is.
func (g *OrderGranter) answer(ctx context.Context, id, action string) (*answered, string, error) {
	return readAnswer(ctx, g.Store, id, action)
}

func readAnswer(ctx context.Context, store Store, id, action string) (*answered, string, error) {
	var ans answered
	ver, err := getJSON(ctx, store, receiptKey(id, action), &ans)
	if errors.Is(err, ErrNotFound) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	return &ans, ver, nil
}

// giveUp is called when a request has failed. If its grant was ordered from a grantor, the order
// is marked as given up and an order to end goes out at once. The end stops an order to grant
// that was not carried out yet, and removes a grant that was written and never reported, or
// reported in this very moment.
func (s *Service) giveUp(ctx context.Context, r *Request) {
	var q queued
	if _, err := getJSON(ctx, s.Store, orderKey(r.Target, r.ID, order.ActionGrant), &q); err != nil {
		return // no order to grant was issued, or it was answered and is gone
	}
	of, err := order.PeekOrder(q.Envelope)
	if err != nil {
		return
	}
	_, err = putJSON(ctx, s.Store, receiptKey(r.ID, order.ActionGrant), answered{Order: q.Envelope, Status: abandoned, At: s.now(), Keys: q.Keys}, "")
	if errors.Is(err, ErrConflict) {
		// An answer is there already. Only a grant that was written has to be ended.
		if ans, _, err := readAnswer(ctx, s.Store, r.ID, order.ActionGrant); err != nil || ans == nil || ans.Status != order.StatusGranted {
			return
		}
	} else if err != nil {
		s.Log.Error("an order could not be marked as given up", "event", "order.giveup_failed", "request", r.ID, "error", err.Error())
	}
	rec := &grant.Record{ID: of.ID, Platform: of.Platform, Grantor: of.Target, Member: of.Grantee, Role: of.Grantee}
	if err := s.Granter.Revoke(context.WithoutCancel(ctx), rec); err != nil {
		s.Log.Error("the order to end a grant nobody waits for could not be issued", "event", "grant.orphan", "request", r.ID, "error", err.Error())
		return
	}
	s.Log.Warn("gave up on an order and issued an order to end", "event", "order.giveup", "request", r.ID, "target", of.Target)
}

// grantorKeys returns the keys that may fetch and answer the orders of a target: the grantor's
// keys under the policy in force, and the keys under which a waiting order was issued. The
// answer is kept for a few seconds, so that calls nobody signed cost no reads of the store.
func (s *Service) grantorKeys(ctx context.Context, target string) []ed25519.PublicKey {
	if !namePattern.MatchString(target) {
		return nil
	}
	now := s.now()
	s.orderMu.Lock()
	if c, ok := s.orderKeys[target]; ok && now.Sub(c.at) < 5*time.Second && !now.Before(c.at) {
		s.orderMu.Unlock()
		return c.keys
	}
	s.orderMu.Unlock()

	texts := map[string]bool{}
	if p, err := s.Policy(ctx); err == nil {
		for _, t := range p.Targets {
			if t.Name == target && t.Grantor != nil {
				for _, k := range t.Grantor.texts() {
					texts[k] = true
				}
			}
		}
	}
	if waiting, err := s.Store.List(ctx, "orders/"+target+"/"); err == nil {
		for _, key := range waiting {
			var q queued
			if _, err := getJSON(ctx, s.Store, key, &q); err == nil {
				for _, k := range q.Keys {
					texts[k] = true
				}
			}
		}
	}
	var list []string
	for k := range texts {
		list = append(list, k)
	}
	keys := parseKeys(list)

	s.orderMu.Lock()
	defer s.orderMu.Unlock()
	if s.orderKeys == nil || len(s.orderKeys) > 256 {
		s.orderKeys = map[string]cachedKeys{}
	}
	s.orderKeys[target] = cachedKeys{keys: keys, at: now}
	return keys
}

// cachedKeys are a target's grantor keys as they were read a moment ago.
type cachedKeys struct {
	keys []ed25519.PublicKey
	at   time.Time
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
		// Anyone can send a poll. One that is refused is worth a line only when someone looks.
		s.Log.Debug("a poll was refused", "event", "grantor.refused", "error", err.Error())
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
	type waiting struct {
		env *order.Envelope
		o   *order.Order
	}
	var found []waiting
	for _, key := range keys {
		var q queued
		if _, err := getJSON(ctx, s.Store, key, &q); err != nil || q.Envelope == nil {
			continue // answered and removed in the meantime
		}
		o, err := order.PeekOrder(q.Envelope)
		if err != nil || now.After(o.Forget()) {
			continue // too old to be carried out; the sweep removes it
		}
		if ans, _, err := readAnswer(ctx, s.Store, o.ID, o.Action); err != nil || ans != nil {
			continue // answered, or given up: it is kept only for a late receipt to find
		}
		found = append(found, waiting{q.Envelope, o})
	}
	// Orders to end come first: a slot has to be free before the next grant is written into it.
	sort.SliceStable(found, func(i, j int) bool {
		if (found[i].o.Action == order.ActionEnd) != (found[j].o.Action == order.ActionEnd) {
			return found[i].o.Action == order.ActionEnd
		}
		return found[i].o.Issued.Before(found[j].o.Issued)
	})
	out := []*order.Envelope{}
	for _, w := range found {
		out = append(out, w.env)
	}
	return out, nil
}

// GrantorReceipt takes a grantor's receipt. It is held against the order it answers, as that
// order was sent, and against the keys of that target's grantor. Sending the same receipt again
// is safe, and finishes what an earlier try may have left undone.
func (s *Service) GrantorReceipt(ctx context.Context, body []byte) error {
	e, err := order.ParseEnvelope(body)
	if err != nil {
		return &Error{400, "not a receipt"}
	}
	// Which order it is about is read before anything is checked, and believed only after.
	claim, err := order.PeekReceipt(e)
	if err != nil || !namePattern.MatchString(claim.Target) || strings.ContainsAny(claim.Order, "/ ") {
		return &Error{400, "not a receipt"}
	}
	var q *queued
	var of *order.Order
	var where string
	for _, action := range []string{order.ActionGrant, order.ActionEnd} {
		var found queued
		key := orderKey(claim.Target, claim.Order, action)
		if _, err := getJSON(ctx, s.Store, key, &found); err != nil || found.Envelope == nil || order.Digest(found.Envelope) != claim.OrderSHA256 {
			continue
		}
		if o, err := order.PeekOrder(found.Envelope); err == nil {
			q, of, where = &found, o, key
		}
	}
	if of == nil {
		return &Error{404, "no order waits for this receipt"}
	}
	now := s.now()
	keys := append(s.grantorKeys(ctx, of.Target), parseKeys(q.Keys)...)
	receipt, err := order.OpenReceipt(e, q.Envelope, of, now, keys...)
	if err != nil {
		s.Log.Debug("a receipt was refused", "event", "grantor.refused", "order", of.ID, "error", err.Error())
		return &Error{403, "the receipt is not signed by the grantor of this target, or does not answer the order"}
	}
	ans := answered{Order: q.Envelope, Receipt: e, Status: receipt.Status, Detail: receipt.Detail, At: receipt.At, Keys: q.Keys}
	late := false
	if _, err := putJSON(ctx, s.Store, receiptKey(of.ID, of.Action), ans, ""); errors.Is(err, ErrConflict) {
		old, ver, err := readAnswer(ctx, s.Store, of.ID, of.Action)
		switch {
		case err != nil:
			return err
		case old != nil && old.Status == abandoned:
			// The broker had given up on this order. The receipt is kept in the marker's place.
			if _, err := putJSON(ctx, s.Store, receiptKey(of.ID, of.Action), ans, ver); err != nil {
				return err
			}
			late = true
		case old != nil && old.Receipt != nil && order.Digest(old.Receipt) == order.Digest(e):
			// The same receipt again: finish what the first try may have left undone.
		default:
			return &Error{409, "this order was answered already"}
		}
	} else if err != nil {
		return err
	}
	s.Log.Info("receipt", "event", "grantor.receipt", "order", of.ID, "action", of.Action, "target", of.Target, "status", receipt.Status, "late", late)
	if err := s.afterReceipt(ctx, of, receipt, late); err != nil {
		return err // the order stays, so the grantor's next try finishes this
	}
	_ = s.Store.Delete(ctx, where)
	return nil
}

// afterReceipt writes a receipt into the history of the request it belongs to, and makes sure a
// grant nobody waits for is ended. It can run twice for one receipt.
func (s *Service) afterReceipt(ctx context.Context, of *order.Order, receipt *order.Receipt, late bool) error {
	r, err := s.Get(ctx, of.ID)
	var gone *Error
	if errors.As(err, &gone) && gone.Status == 404 {
		return nil // the request is gone; the receipt is kept
	}
	if err != nil {
		return err
	}
	note := ""
	switch {
	case of.Action == order.ActionEnd:
		note = fmt.Sprintf("the grantor of %s answered the order to end the grant: %s", of.Target, receipt.Status)
	case receipt.Status == order.StatusGranted && (late || Final(r.Status)):
		// Granted, and the request no longer waits for it: the grant has to go again.
		s.Log.Error("a grantor wrote a grant after the broker had given up on it; ending it", "event", "grant.orphan", "request", of.ID, "target", of.Target)
		rec := &grant.Record{ID: of.ID, Platform: of.Platform, Grantor: of.Target, Member: of.Grantee, Role: of.Grantee}
		if err := s.Granter.Revoke(ctx, rec); err != nil {
			return err
		}
		note = fmt.Sprintf("the grantor of %s wrote the grant after the broker had given up on it. An order to end it was issued", of.Target)
	case late:
		note = fmt.Sprintf("the grantor of %s answered after the broker had given up: %s", of.Target, receipt.Status)
	}
	if note == "" {
		return nil // the waiting grant call reads the receipt itself
	}
	_, err = update(ctx, s.Store, "requests/"+of.ID+".json", func(x *Request) error {
		for _, ev := range x.Events {
			if ev.What == note {
				return nil // written by an earlier try
			}
		}
		x.event(s.now(), note)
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
		var q queued
		if _, err := getJSON(ctx, s.Store, key, &q); err != nil || q.Envelope == nil {
			_ = s.Store.Delete(ctx, key)
			continue
		}
		// An order is kept for an hour past its life, so that a late receipt still finds it.
		if o, err := order.PeekOrder(q.Envelope); err != nil || now.After(o.Forget().Add(time.Hour)) {
			_ = s.Store.Delete(ctx, key)
		}
	}
	polls, err := s.Store.List(ctx, "polls/")
	if err != nil {
		return err
	}
	for _, key := range polls {
		var at time.Time
		if _, err := getJSON(ctx, s.Store, key, &at); err != nil || now.Sub(at) > 3*order.Skew {
			_ = s.Store.Delete(ctx, key)
		}
	}
	return nil
}

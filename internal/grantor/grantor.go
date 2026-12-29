package grantor

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Eric-Jalal/upds/internal/ceiling"
	"github.com/Eric-Jalal/upds/internal/grant"
	"github.com/Eric-Jalal/upds/internal/order"
)

// Grantor carries out the grant orders of one target.
type Grantor struct {
	Config   *Config
	Key      ed25519.PrivateKey  // signs polls and receipts
	Trusted  []ed25519.PublicKey // the approval service's keys
	Platform Platform
	Ledger   Ledger
	HTTP     *http.Client
	Now      func() time.Time
	Log      *slog.Logger

	// reconcile is when the platform is next asked for grants whose time is up.
	reconcile time.Time
}

func (g *Grantor) now() time.Time {
	if g.Now != nil {
		return g.Now().UTC()
	}
	return time.Now().UTC()
}

// Run asks for orders until the context ends. One failed round is logged and the next one tries
// again: the approval service being away must not stop the grantor.
func (g *Grantor) Run(ctx context.Context) error {
	every := time.Duration(g.Config.Poll)
	for {
		if err := g.Once(ctx); err != nil && ctx.Err() == nil {
			g.Log.Error("round failed", "event", "grantor.round", "error", err.Error())
		}
		// A little spread, so that many grantors do not ask in the same instant.
		wait := every + time.Duration(rand.Int64N(int64(every)/5+1))
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
}

// Once does one round: clean up grants that have ended, ask for orders, carry each one out.
func (g *Grantor) Once(ctx context.Context) error {
	sweepErr := g.sweep(ctx)
	envs, err := g.fetch(ctx)
	if err != nil {
		return errors.Join(sweepErr, err)
	}
	errs := []error{sweepErr}
	type verified struct {
		e *order.Envelope
		o *order.Order
	}
	var orders []verified
	for _, e := range envs {
		o, err := order.Open(e, g.Config.Target, g.Config.Platform, g.now(), g.Trusted...)
		if err == nil && o.Issuer != g.Config.Broker {
			// Signed by a key this grantor trusts, and issued by another approval service than
			// the one it asks: two services that share a key must not reach each other's grantors.
			err = fmt.Errorf("order: it was issued by %s, this grantor asks %s", o.Issuer, g.Config.Broker)
		}
		if err != nil {
			// Not an order this grantor may carry out. It is not answered either: an answer
			// would have to name an order that could not be believed.
			g.Log.Warn("an order was refused", "event", "order.refused", "error", err.Error())
			continue
		}
		orders = append(orders, verified{e, o})
	}
	// Orders to end come first, whatever order they arrived in: a slot has to be free before
	// the next grant is written into it, and an end has to reach a grant before a second copy
	// of its order does.
	sort.SliceStable(orders, func(i, j int) bool {
		return orders[i].o.Action == order.ActionEnd && orders[j].o.Action != order.ActionEnd
	})
	for _, v := range orders {
		if err := g.carry(ctx, v.e, v.o); err != nil {
			errs = append(errs, fmt.Errorf("order %s: %w", v.o.Key(), err))
		}
	}
	return errors.Join(errs...)
}

// carry carries one verified order out, once, and sends its receipt.
func (g *Grantor) carry(ctx context.Context, e *order.Envelope, o *order.Order) error {
	digest := order.Digest(e)
	entry, err := g.Ledger.Get(o.Key())
	if err != nil {
		return err
	}
	if entry != nil && entry.Cancelled {
		// An order to end this id came before the grant was written. It is not written now.
		return g.answer(ctx, o, digest, order.StatusFailed, "an order to end this grant came before it was written, so it was not written")
	}
	if entry != nil && entry.Digest != digest {
		// The same id and action with another content: not the order that was carried out.
		g.Log.Error("an order came again with another content, and was not carried out", "event", "order.changed", "order", o.Key())
		return nil
	}
	if entry != nil && entry.State == done && entry.Receipt != nil {
		// Carried out before. The receipt may have been lost on its way: send it again.
		return g.send(ctx, entry.Receipt)
	}
	if entry == nil {
		entry = &Entry{Key: o.Key(), Digest: digest, State: started, Forget: o.Forget()}
		if err := g.Ledger.Put(entry); err != nil {
			return fmt.Errorf("the ledger could not be written, so the order was not carried out: %w", err)
		}
	}

	status, detail, again := g.act(ctx, o, entry)
	if again {
		// The platform call did not come to an end: the grantor was stopped, or the call timed
		// out. Whether it took effect is not known. The entry stays as started and the order is
		// not answered. The next round does it again, which is safe under the same grant id.
		if err := g.Ledger.Put(entry); err != nil {
			return err
		}
		return fmt.Errorf("not finished, and tried again in the next round: %s", detail)
	}
	sealed, err := g.receipt(o, digest, status, detail)
	if err != nil {
		return err
	}
	entry.State, entry.Receipt = done, sealed
	if err := g.Ledger.Put(entry); err != nil {
		return err
	}
	g.Log.Info("order carried out", "event", "order.done", "order", o.Key(), "status", status, "detail", detail)
	return g.send(ctx, sealed)
}

// receipt signs the grantor's answer to an order.
func (g *Grantor) receipt(o *order.Order, digest, status, detail string) (*order.Envelope, error) {
	r := &order.Receipt{Version: order.Version, Order: o.ID, OrderSHA256: digest, Target: g.Config.Target,
		Platform: g.Config.Platform, Status: status, Detail: clip(detail, 1500), At: g.now()}
	return r.Seal(g.Key)
}

// answer sends an answer that is not kept in the ledger.
func (g *Grantor) answer(ctx context.Context, o *order.Order, digest, status, detail string) error {
	sealed, err := g.receipt(o, digest, status, detail)
	if err != nil {
		return err
	}
	return g.send(ctx, sealed)
}

// act does what the order asks and returns the receipt's status and detail, or that it has to
// be done again. It changes the entry in place: the grant that was or will be written.
func (g *Grantor) act(ctx context.Context, o *order.Order, entry *Entry) (status, detail string, again bool) {
	now := g.now()
	if o.Action == order.ActionEnd {
		written, err := g.Ledger.Get(o.ID + "/" + order.ActionGrant)
		switch {
		case err != nil:
			return order.StatusFailed, "the ledger could not be read: " + err.Error(), false
		case written == nil, written.Cancelled && written.Record == nil:
			if written == nil {
				// Nothing is on record under that id, and now nothing will be written under
				// it: an order to grant it that is still on its way is not carried out any more.
				cancel := &Entry{Key: o.ID + "/" + order.ActionGrant, State: done, Cancelled: true, Forget: now.Add(order.MaxWait + 2*order.Skew)}
				if err := g.Ledger.Put(cancel); err != nil {
					return order.StatusFailed, "the ledger could not be written: " + err.Error(), false
				}
			}
			// No record is not the same as no grant where the record can be lost and the grant
			// stays: on such a platform the grant is looked for by its id.
			if f, ok := g.Platform.(Finder); ok {
				switch found, err := f.RemoveByID(ctx, g.Config, grantID(o.ID)); {
				case err != nil && unfinished(ctx, err):
					return "", err.Error(), true
				case err != nil:
					return order.StatusFailed, "the grantor has no record of that grant, and could not look for it on the platform. If it is there, it is removed when its time is up: " + err.Error(), false
				case found:
					return order.StatusEnded, "the grant was removed. The grantor had no record of it and found it on the platform", false
				}
			}
			return order.StatusEnded, "no grant was written under that id here, and none will be", false
		case written.Record == nil:
			return order.StatusEnded, "the order to grant was refused here before anything was written, so there is no grant to remove", false
		}
		// A record is there from the moment the grantor set out to write the grant. So a grant
		// it was stopped in the middle of is removed too. Removing one that was never written
		// finds nothing and is no error.
		err = g.Platform.Remove(ctx, written.Record)
		if err != nil && unfinished(ctx, err) {
			return "", err.Error(), true
		}
		if written.State == started {
			// The order to grant was never answered. It must not be carried out after its end,
			// whether the removal worked or not.
			written.State, written.Cancelled = done, true
		}
		// A removal that did not work is tried again in every round from now on.
		written.Removed, written.RemoveNow = err == nil, err != nil
		if perr := g.Ledger.Put(written); perr != nil {
			g.Log.Error("the ledger could not be written", "event", "ledger.write", "error", perr.Error())
		}
		if err != nil {
			detail := "the grant could not be removed yet, and the grantor keeps trying"
			if g.Platform.EndsByItself() {
				detail += ". It ends by itself at " + written.Record.Expires.Format(time.RFC3339)
			} else {
				detail += ". Nothing else ends it here"
			}
			return order.StatusFailed, detail + ": " + err.Error(), false
		}
		return order.StatusEnded, "the grant was removed", false
	}

	// An order to grant. A try before this one may have been stopped midway: what it set out to
	// write is in the entry, and may be on the platform.
	earlier := entry.Record
	// Where the grant goes is this grantor's own configuration: an order that names another
	// identity is not carried out, whoever signed it.
	switch {
	case !g.Config.mine(o.Grantee):
		return g.refused(ctx, entry, earlier, fmt.Sprintf("this grantor grants to %s only, and the order names %s", g.Config.grantee(), o.Grantee))
	case g.Config.slotted() && o.Slot >= g.Config.Slots:
		return g.refused(ctx, entry, earlier, fmt.Sprintf("this grantor has %d slot(s), and the order names slot %d", g.Config.Slots, o.Slot))
	}
	// The grantor's own ceiling, if it has one. An order that reaches beyond it is not carried
	// out, whoever approved it: the people who run this grantor decided that before.
	if outside := g.Config.Ceiling.Outside(g.Config.Platform, o.Permissions); len(outside) > 0 {
		// An approved, signed order that this grantor's own ceiling does not let through. The
		// people who run the grantor are the ones to hear of it, here in its own log and in
		// full: the receipt goes to the approval service, which this ceiling is there to check.
		who := make([]string, 0, len(o.Approvals))
		for _, a := range o.Approvals {
			who = append(who, a.Approver)
		}
		g.Log.Warn("an approved order reaches beyond this grantor's own ceiling and was not carried out", "event", "order.outside_ceiling",
			"order", o.Key(), "approved_by", strings.Join(who, ","), "outside", strings.Join(outside, " "))
		return g.refused(ctx, entry, earlier, fmt.Sprintf("%d permission(s) are outside this grantor's own ceiling and are never written here: %s",
			len(outside), ceiling.Explain(outside, 5)))
	}
	// What is about to be written is written down first.
	id := grantID(o.ID)
	entry.Record = g.Platform.Intend(g.Config, o, id)
	if keep := o.Expires.Add(time.Hour); keep.After(entry.Forget) {
		// The record is kept until the grant has ended and was cleaned up, so that an order to
		// end it finds what to remove.
		entry.Forget = keep
	}
	if err := g.Ledger.Put(entry); err != nil {
		// Nothing is written without being written down first. What an earlier try may have
		// left is not forgotten over it.
		return g.refused(ctx, entry, earlier, "the ledger could not be written, so nothing was granted: "+err.Error())
	}
	rec, where, err := g.Platform.Write(ctx, g.Config, o, id, reason(o))
	if err != nil {
		if unfinished(ctx, err) {
			return "", err.Error(), true
		}
		var left *Left
		if errors.As(err, &left) {
			// The platform refused part of the grant, and what was written before is still
			// there. The record stays, and from now on every round tries to remove it.
			entry.RemoveNow = true
			return order.StatusFailed, err.Error(), false
		}
		// The platform said no, and this try left nothing behind.
		return g.refused(ctx, entry, earlier, err.Error())
	}
	entry.Record = rec
	return order.StatusGranted, Detail(where, rec), false
}

// refused is the answer to an order to grant that is not carried out. Nothing was written by
// this try. If a try before it set out to write the grant and was stopped midway, what that one
// may have written is taken away now. Where that cannot be done, the record stays and every
// round tries again.
func (g *Grantor) refused(ctx context.Context, entry *Entry, earlier *grant.Record, detail string) (status, text string, again bool) {
	entry.Record = nil
	if earlier == nil {
		return order.StatusFailed, detail, false
	}
	if err := g.Platform.Remove(ctx, earlier); err != nil {
		entry.Record = earlier
		if unfinished(ctx, err) {
			return "", err.Error(), true
		}
		entry.RemoveNow = true
		return order.StatusFailed, detail + ". A try before this one may have written part of the grant. That could not be removed yet and is removed as soon as it can be: " + err.Error(), false
	}
	return order.StatusFailed, detail, false
}

// Detail is what a receipt says about a grant that was written: where, and until when.
func Detail(where string, rec *grant.Record) string {
	return where + ", until " + rec.Expires.Format(time.RFC3339)
}

// unfinished reports whether a platform call ended without an answer: the grantor is being
// stopped, or the call ran out of time. Its effect is not known then.
func unfinished(ctx context.Context, err error) bool {
	if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var timeout interface{ Timeout() bool }
	return errors.As(err, &timeout) && timeout.Timeout()
}

// grantID names the grant an order writes. It follows from the order's id, so a second try
// after a stop midway finds the grant it wrote before and does not write a second one.
func grantID(orderID string) string {
	sum := sha256.Sum256([]byte(orderID))
	return "o-" + hex.EncodeToString(sum[:12])
}

// reason is the note the platform keeps with the grant: which order, from where, approved by whom.
func reason(o *order.Order) string {
	var who []string
	for _, a := range o.Approvals {
		who = append(who, a.Approver)
	}
	return clip(fmt.Sprintf("upds order %s, approved by %s", o.ID, strings.Join(who, ",")), 200)
}

// clip shortens text to at most n bytes without cutting a character in two.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// How often the grantor asks the platform itself for grants whose time is up.
const reconcileEvery = 5 * time.Minute

// sweep removes grants that have ended and forgets entries that are no longer needed. On AWS
// and Google Cloud an ended grant gives nothing already, and removing it keeps the role and the
// policy tidy for the next one. On Kubernetes this removal is what ends a grant.
func (g *Grantor) sweep(ctx context.Context) error {
	entries, err := g.Ledger.All()
	if err != nil {
		return err
	}
	now := g.now()
	var errs []error
	for _, e := range entries {
		if e.Record != nil && !e.Removed && (e.RemoveNow || now.After(e.Record.Expires)) {
			if err := g.Platform.Remove(ctx, e.Record); err != nil {
				errs = append(errs, fmt.Errorf("removing the grant of %s: %w", e.Key, err))
			} else {
				e.Removed = true
				if err := g.Ledger.Put(e); err != nil {
					errs = append(errs, err)
				}
			}
		}
		// An entry whose grant may still be on the platform is given up only where the grant
		// gives nothing any more by itself. Elsewhere the grantor is the only one who ends it,
		// so it is kept until the removal has worked.
		there := e.Record != nil && !e.Removed
		if now.After(e.Forget) && (!there || (g.Platform.EndsByItself() && now.After(e.Record.Expires.Add(24*time.Hour)))) {
			if err := g.Ledger.Delete(e.Key); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if r, ok := g.Platform.(Reconciler); ok && !now.Before(g.reconcile) {
		// The first round after a start, and every few minutes after it.
		g.reconcile = now.Add(reconcileEvery)
		if err := r.Reconcile(ctx, g.Config); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// fetch asks the approval service for the orders that wait for this target.
func (g *Grantor) fetch(ctx context.Context) ([]*order.Envelope, error) {
	poll, err := order.NewPoll(g.Config.Broker, g.Config.Target, g.now())
	if err != nil {
		return nil, err
	}
	sealed, err := poll.Seal(g.Key)
	if err != nil {
		return nil, err
	}
	var out struct {
		Orders []*order.Envelope `json:"orders"`
	}
	status, err := g.post(ctx, "/api/v1/grantor/orders", sealed, &out)
	switch {
	case err != nil:
		return nil, err
	case status == http.StatusForbidden:
		return nil, fmt.Errorf("the approval service refused the poll: is the public key of this grantor (%s) in the policy of target %s, and are the two clocks right?",
			order.KeyID(g.Key.Public().(ed25519.PublicKey)), g.Config.Target)
	case status != http.StatusOK:
		return nil, fmt.Errorf("asking for orders: HTTP %d", status)
	}
	return out.Orders, nil
}

// send delivers a receipt. An approval service that already has it, or no longer waits for it,
// is not an error.
func (g *Grantor) send(ctx context.Context, receipt *order.Envelope) error {
	status, err := g.post(ctx, "/api/v1/grantor/receipts", receipt, nil)
	switch {
	case err != nil:
		return fmt.Errorf("the receipt could not be delivered and will be sent again: %w", err)
	case status == http.StatusNoContent, status == http.StatusConflict, status == http.StatusNotFound:
		return nil
	}
	return fmt.Errorf("the receipt was refused: HTTP %d", status)
}

func (g *Grantor) post(ctx context.Context, path string, e *order.Envelope, into any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.Config.Broker+path, bytes.NewReader(e.Marshal()))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	client := g.HTTP
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return resp.StatusCode, err
	}
	if into != nil && resp.StatusCode == http.StatusOK {
		if err := json.Unmarshal(raw, into); err != nil {
			return resp.StatusCode, fmt.Errorf("the approval service's answer cannot be read: %w", err)
		}
	}
	return resp.StatusCode, nil
}

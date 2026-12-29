package order

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Version is the version of the order and receipt formats.
const Version = "1"

// What an order asks for.
const (
	ActionGrant = "grant" // write the grant
	ActionEnd   = "end"   // take the grant away before it ends by itself
)

// What a receipt reports.
const (
	StatusGranted = "granted"
	StatusFailed  = "failed"
	StatusEnded   = "ended"
)

// Limits a grantor holds an order to, whatever the approval service says.
const (
	// MaxGrant is the longest a grant may last.
	MaxGrant = 12 * time.Hour
	// MaxWait is the longest an order may stay valid before a grantor carries it out.
	MaxWait = time.Hour
	// Skew is how far two clocks may differ.
	Skew = 2 * time.Minute
	// MaxPermissions bounds an order. Google Cloud's custom roles hold 3,000 permissions.
	MaxPermissions = 3000
)

// Order is what an approval service tells a grantor to do.
type Order struct {
	Version string `json:"upds_order"`
	// ID names the approved request. A grantor carries out an order once: the grant it writes
	// bears this ID.
	ID     string `json:"id"`
	Action string `json:"action"`
	// Issuer is the approval service that signed the order.
	Issuer string `json:"issuer"`
	// Target is the grantor's own name for what it guards. An order for another target is not
	// this grantor's to carry out.
	Target   string `json:"target"`
	Platform string `json:"platform"`
	// Grantee receives the grant: a role, a member, a subject, in the platform's own words.
	Grantee string `json:"grantee"`
	// Permissions are exactly what is granted, sorted, each once.
	Permissions []string `json:"permissions,omitempty"`
	// Slot is the grant slot of the target the grant uses, for targets that hold several grants
	// at once.
	Slot   int       `json:"slot,omitempty"`
	Issued time.Time `json:"issued"`
	// NotAfter is the latest moment a grantor may start to carry the order out.
	NotAfter time.Time `json:"not_after"`
	// Expires is when the grant ends. An order to end a grant has none.
	Expires time.Time `json:"expires,omitzero"`
	// PlanSHA256 is the digest of the plan the permissions were worked out from.
	PlanSHA256 string `json:"plan_sha256,omitempty"`
	// RequestHash is the digest the approvers signed: it covers the permissions, the grantee,
	// the plan and the length of the grant.
	RequestHash string `json:"request_hash,omitempty"`
	// Run is who asked: the claims of the pipeline run's token.
	Run       map[string]string `json:"run,omitempty"`
	Approvals []Approval        `json:"approvals,omitempty"`
}

// Approval is one person's yes.
type Approval struct {
	Approver string    `json:"approver"`
	Method   string    `json:"method"`
	At       time.Time `json:"at"`
}

// Seal signs the order.
func (o *Order) Seal(key ed25519.PrivateKey) (*Envelope, error) {
	if err := o.wellFormed(); err != nil {
		return nil, err
	}
	b, err := json.Marshal(o)
	if err != nil {
		return nil, err
	}
	return Sign(OrderType, b, key)
}

// wellFormed checks what does not depend on who reads the order or when.
func (o *Order) wellFormed() error {
	switch {
	case o.Version != Version:
		return fmt.Errorf("order: version %q, this code reads version %s", o.Version, Version)
	case o.ID == "" || len(o.ID) > 128:
		return errors.New("order: no id")
	case o.Action != ActionGrant && o.Action != ActionEnd:
		return fmt.Errorf("order: action %q is neither grant nor end", o.Action)
	case o.Issuer == "" || o.Target == "" || o.Platform == "" || o.Grantee == "":
		return errors.New("order: an order names its issuer, its target, the platform and who receives the grant")
	case o.Issued.IsZero() || o.NotAfter.IsZero():
		return errors.New("order: an order says when it was issued and until when it may be carried out")
	case o.NotAfter.Before(o.Issued) || o.NotAfter.Sub(o.Issued) > MaxWait:
		return fmt.Errorf("order: it may be carried out for at most %s after it was issued", MaxWait)
	case o.Slot < 0:
		return errors.New("order: a slot is not negative")
	}
	if o.Action == ActionEnd {
		if len(o.Permissions) > 0 || !o.Expires.IsZero() {
			return errors.New("order: an order to end a grant carries no permissions and no end time")
		}
		return nil
	}
	switch {
	case len(o.Permissions) == 0:
		return errors.New("order: a grant of nothing")
	case len(o.Permissions) > MaxPermissions:
		return fmt.Errorf("order: %d permissions, at most %d", len(o.Permissions), MaxPermissions)
	case !sort.StringsAreSorted(o.Permissions):
		return errors.New("order: the permissions are not sorted")
	case len(o.Approvals) == 0:
		return errors.New("order: a grant nobody approved")
	case o.RequestHash == "":
		return errors.New("order: a grant names the digest its approvers signed")
	case !o.Expires.After(o.Issued) || o.Expires.Sub(o.Issued) > MaxGrant:
		return fmt.Errorf("order: a grant ends after it was issued, and at most %s later", MaxGrant)
	}
	for i, p := range o.Permissions {
		if p == "" || strings.ContainsAny(p, " \t\r\n") || (i > 0 && p == o.Permissions[i-1]) {
			return fmt.Errorf("order: permission %d is empty, holds a space or is listed twice", i+1)
		}
	}
	for _, a := range o.Approvals {
		if a.Approver == "" || a.At.IsZero() || a.At.After(o.Issued.Add(Skew)) {
			return errors.New("order: an approval names its approver and a time before the order was issued")
		}
	}
	return nil
}

// Open verifies an order's envelope and returns the order when this grantor may carry it out
// now: it is signed by a key the grantor trusts, it is for this grantor's target on its
// platform, it is not from the future, and it has not waited too long. A grant must also still
// have time left.
//
// What Open cannot know is whether the order was carried out before. The grantor must carry out
// each ID once.
func Open(e *Envelope, target, platform string, now time.Time, trusted ...ed25519.PublicKey) (*Order, error) {
	payload, err := e.Open(OrderType, trusted...)
	if err != nil {
		return nil, err
	}
	var o Order
	if err := strictJSON(payload, &o); err != nil {
		return nil, fmt.Errorf("order: %w", err)
	}
	if err := o.wellFormed(); err != nil {
		return nil, err
	}
	switch {
	case o.Target != target:
		return nil, fmt.Errorf("order: it is for target %q, this grantor guards %q", o.Target, target)
	case o.Platform != platform:
		return nil, fmt.Errorf("order: it is for %s, this grantor grants on %s", o.Platform, platform)
	case o.Issued.After(now.Add(Skew)):
		return nil, errors.New("order: it was issued in the future")
	case now.After(o.NotAfter):
		return nil, fmt.Errorf("order: it could be carried out until %s", o.NotAfter.UTC().Format(time.RFC3339))
	case o.Action == ActionGrant && !o.Expires.After(now):
		return nil, errors.New("order: the grant it asks for has already ended")
	}
	return &o, nil
}

// Digest is the SHA-256 of an envelope's payload: what a receipt names, so that a receipt
// belongs to one exact order.
func Digest(e *Envelope) string {
	payload, err := decode(e.Payload)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// Receipt is what a grantor reports back: what it did with an order.
type Receipt struct {
	Version string `json:"upds_receipt"`
	// Order and OrderSHA256 name the order: its ID and the digest of its payload.
	Order       string `json:"order"`
	OrderSHA256 string `json:"order_sha256"`
	Target      string `json:"target"`
	Platform    string `json:"platform"`
	Status      string `json:"status"`
	// Detail says where the grant was written, or why it could not be.
	Detail string    `json:"detail,omitempty"`
	At     time.Time `json:"at"`
}

// Seal signs the receipt with the grantor's key.
func (r *Receipt) Seal(key ed25519.PrivateKey) (*Envelope, error) {
	if err := r.wellFormed(); err != nil {
		return nil, err
	}
	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	return Sign(ReceiptType, b, key)
}

func (r *Receipt) wellFormed() error {
	switch {
	case r.Version != Version:
		return fmt.Errorf("receipt: version %q, this code reads version %s", r.Version, Version)
	case r.Order == "" || len(r.OrderSHA256) != 64 || r.Target == "" || r.Platform == "" || r.At.IsZero():
		return errors.New("receipt: a receipt names the order, its digest, the target, the platform and a time")
	case r.Status != StatusGranted && r.Status != StatusFailed && r.Status != StatusEnded:
		return fmt.Errorf("receipt: status %q", r.Status)
	case len(r.Detail) > 2000:
		return errors.New("receipt: the detail is too long")
	}
	return nil
}

// OpenReceipt verifies a receipt signed by the grantor of a target.
func OpenReceipt(e *Envelope, target string, now time.Time, grantor ...ed25519.PublicKey) (*Receipt, error) {
	payload, err := e.Open(ReceiptType, grantor...)
	if err != nil {
		return nil, err
	}
	var r Receipt
	if err := strictJSON(payload, &r); err != nil {
		return nil, fmt.Errorf("receipt: %w", err)
	}
	if err := r.wellFormed(); err != nil {
		return nil, err
	}
	switch {
	case r.Target != target:
		return nil, fmt.Errorf("receipt: it is from target %q, expected %q", r.Target, target)
	case r.At.After(now.Add(Skew)):
		return nil, errors.New("receipt: it is from the future")
	}
	return &r, nil
}

// Poll is how a grantor asks for its orders. It is signed, so that orders, which name people
// and permissions, go to the grantor only. It is fresh for a few minutes.
type Poll struct {
	Version string    `json:"upds_poll"`
	Target  string    `json:"target"`
	At      time.Time `json:"at"`
}

// Seal signs the poll with the grantor's key.
func (p *Poll) Seal(key ed25519.PrivateKey) (*Envelope, error) {
	b, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	return Sign(PollType, b, key)
}

// OpenPoll verifies a poll: signed by the grantor of the target it names, and fresh.
func OpenPoll(e *Envelope, now time.Time, grantorOf func(target string) []ed25519.PublicKey) (*Poll, error) {
	raw, err := decode(e.Payload)
	if err != nil || e.PayloadType != PollType {
		return nil, errors.New("poll: not a poll")
	}
	var p Poll
	if err := strictJSON(raw, &p); err != nil {
		return nil, fmt.Errorf("poll: %w", err)
	}
	// The target is read before the signature is checked, only to find whose key to check it
	// with. Nothing else is believed until the signature holds.
	if _, err := e.Open(PollType, grantorOf(p.Target)...); err != nil {
		return nil, err
	}
	switch {
	case p.Version != Version || p.Target == "":
		return nil, errors.New("poll: a poll names its version and its target")
	case p.At.After(now.Add(Skew)) || p.At.Before(now.Add(-Skew)):
		return nil, errors.New("poll: it is not from now")
	}
	return &p, nil
}

// strictJSON decodes one JSON value and refuses fields this version does not know: a grantor
// must not carry out an order it only half understands.
func strictJSON(b []byte, into any) error {
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("more than one value")
	}
	return nil
}

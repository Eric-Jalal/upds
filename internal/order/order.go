package order

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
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
	// the plan, the length of the grant, and how long the approval stands for later requests
	// where the target lets it. A grantor does not make it again. It is carried so that an
	// order can be traced to what people approved.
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
	case o.ID == "":
		return errors.New("order: no id")
	case len(o.ID) > 128 || strings.ContainsAny(o.ID, " \t\r\n/"):
		return errors.New("order: the id is longer than 128 bytes, or holds a space or a slash")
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
		if a.Approver == "" || a.Method == "" || a.At.IsZero() || a.At.After(o.Issued.Add(Skew)) {
			return errors.New("order: an approval names its approver, how they approved, and a time before the order was issued")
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
// each order once: see Key.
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
	case now.After(o.NotAfter.Add(Skew)):
		return nil, fmt.Errorf("order: it could be carried out until %s", o.NotAfter.UTC().Format(time.RFC3339))
	case o.Action == ActionGrant && !o.Expires.After(now):
		return nil, errors.New("order: the grant it asks for has already ended")
	}
	return &o, nil
}

// Key names one carrying-out: the order's id and its action. A grantor carries out each key
// once, and it has to remember the keys it carried out until the order's not_after has passed
// (with the clock tolerance), in a place that outlives a restart. The grant alone is not that
// memory: once an order to end has removed the grant, a second copy of the order to grant would
// find nothing in its way and write the grant again. From not_after on, Open refuses the order,
// and the key can be forgotten.
//
// An order to end a grant has the id of the grant and a key of its own.
func (o *Order) Key() string { return o.ID + "/" + o.Action }

// Forget is when a grantor may forget that it carried the order out.
func (o *Order) Forget() time.Time { return o.NotAfter.Add(Skew) }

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

// OpenReceipt verifies the receipt a grantor gave for one order: signed by the grantor of the
// order's target, and naming that order by its id and by the digest of its payload, on the same
// target and platform. A valid receipt for another order of the same target is refused, so an
// old "granted" cannot answer a new order.
func OpenReceipt(e *Envelope, sent *Envelope, of *Order, now time.Time, grantor ...ed25519.PublicKey) (*Receipt, error) {
	if of == nil || sent == nil {
		return nil, errors.New("receipt: no order to hold it against")
	}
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
	case r.Order != of.ID || r.OrderSHA256 != Digest(sent):
		return nil, fmt.Errorf("receipt: it answers order %s, not %s as it was sent", r.Order, of.ID)
	case r.Target != of.Target || r.Platform != of.Platform:
		return nil, fmt.Errorf("receipt: it is from %s on %s, the order is for %s on %s", r.Target, r.Platform, of.Target, of.Platform)
	case r.At.After(now.Add(Skew)):
		return nil, errors.New("receipt: it is from the future")
	case r.At.Before(of.Issued.Add(-Skew)):
		return nil, errors.New("receipt: it is older than the order it answers")
	case of.Action == ActionEnd && r.Status == StatusGranted, of.Action == ActionGrant && r.Status == StatusEnded:
		return nil, fmt.Errorf("receipt: %q does not answer an order to %s", r.Status, of.Action)
	}
	return &r, nil
}

// Poll is how a grantor asks for its orders. It is signed, so that orders, which name people
// and permissions, go to the grantor only. It names the approval service it is for, it is fresh
// for a few minutes, and it carries a nonce: a service remembers the nonces of that window and
// answers each poll once, so a copied poll is worth nothing.
type Poll struct {
	Version string    `json:"upds_poll"`
	Issuer  string    `json:"issuer"`
	Target  string    `json:"target"`
	At      time.Time `json:"at"`
	Nonce   string    `json:"nonce"`
}

// NewPoll makes a poll for now, with a fresh nonce.
func NewPoll(issuer, target string, now time.Time) (*Poll, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return &Poll{Version: Version, Issuer: issuer, Target: target, At: now, Nonce: hex.EncodeToString(nonce)}, nil
}

func (p *Poll) wellFormed() error {
	switch {
	case p.Version != Version:
		return fmt.Errorf("poll: version %q, this code reads version %s", p.Version, Version)
	case p.Issuer == "" || p.Target == "" || p.At.IsZero():
		return errors.New("poll: a poll names the approval service, its target and a time")
	case len(p.Nonce) < 16 || len(p.Nonce) > 128:
		return errors.New("poll: a poll carries a nonce of at least 16 characters")
	}
	return nil
}

// Seal signs the poll with the grantor's key.
func (p *Poll) Seal(key ed25519.PrivateKey) (*Envelope, error) {
	if err := p.wellFormed(); err != nil {
		return nil, err
	}
	b, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	return Sign(PollType, b, key)
}

// OpenPoll verifies a poll: for this approval service, signed by the grantor of the target it
// names, and fresh. The caller answers each nonce once within the freshness window.
func OpenPoll(e *Envelope, issuer string, now time.Time, grantorOf func(target string) []ed25519.PublicKey) (*Poll, error) {
	if e == nil || e.PayloadType != PollType {
		return nil, errors.New("poll: not a poll")
	}
	raw, err := decode(e.Payload)
	if err != nil || len(raw) > 4096 {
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
	if err := p.wellFormed(); err != nil {
		return nil, err
	}
	switch {
	case p.Issuer != issuer:
		return nil, fmt.Errorf("poll: it is for %s", p.Issuer)
	case p.At.After(now.Add(Skew)) || p.At.Before(now.Add(-Skew)):
		return nil, errors.New("poll: it is not from now")
	}
	return &p, nil
}

// strictJSON decodes one JSON value the way every reader must agree on. A grantor must not
// carry out an order it only half understands, and two readers of the same signed bytes must
// read the same order. So it refuses:
//
//   - a field this version does not know, or a known field under another spelling (Go's own
//     decoder matches names without regard to case),
//   - a name that appears twice in one object, in any spelling (decoders differ on which wins),
//   - anything after the value.
func strictJSON(b []byte, into any) error {
	if err := noDuplicates(b); err != nil {
		return err
	}
	if err := exactNames(b, reflect.TypeOf(into)); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return err
	}
	return nil
}

// noDuplicates walks the tokens of one JSON value and refuses an object that holds a name twice
// (in any spelling), and anything after the value.
func noDuplicates(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var walk func() error
	walk = func() error {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		delim, isDelim := tok.(json.Delim)
		if !isDelim {
			return nil
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for dec.More() {
				name, err := dec.Token()
				if err != nil {
					return err
				}
				key := strings.ToLower(fmt.Sprint(name))
				if seen[key] {
					return fmt.Errorf("the name %q appears twice in one object", name)
				}
				seen[key] = true
				if err := walk(); err != nil {
					return err
				}
			}
		case '[':
			for dec.More() {
				if err := walk(); err != nil {
					return err
				}
			}
		}
		_, err = dec.Token() // the closing bracket
		return err
	}
	if err := walk(); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("something follows the value")
	}
	return nil
}

// exactNames checks that every name in the value is spelled exactly as the type's JSON field,
// through nested structs and lists of structs. Maps are free: their names are data.
func exactNames(b []byte, t reflect.Type) error {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch t.Kind() {
	case reflect.Struct:
		if t == reflect.TypeOf(time.Time{}) {
			return nil
		}
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(b, &obj); err != nil {
			return err
		}
		fields := map[string]reflect.Type{}
		for i := 0; i < t.NumField(); i++ {
			name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
			if name != "" && name != "-" {
				fields[name] = t.Field(i).Type
			}
		}
		for name, raw := range obj {
			ft, known := fields[name]
			if !known {
				return fmt.Errorf("unknown field %q", name)
			}
			if err := exactNames(raw, ft); err != nil {
				return err
			}
		}
	case reflect.Slice:
		if t.Elem().Kind() != reflect.Struct {
			return nil
		}
		var items []json.RawMessage
		if err := json.Unmarshal(b, &items); err != nil {
			return err
		}
		for _, raw := range items {
			if err := exactNames(raw, t.Elem()); err != nil {
				return err
			}
		}
	}
	return nil
}

// PeekOrder reads the order in an envelope without checking its signature. Nothing in the
// result is to be believed. It is for a party that reads its own stored envelopes, and for
// finding out which order a message is about before checking the message.
func PeekOrder(e *Envelope) (*Order, error) {
	var o Order
	if err := peek(e, OrderType, &o); err != nil {
		return nil, err
	}
	return &o, nil
}

// PeekReceipt reads the receipt in an envelope without checking its signature. Nothing in the
// result is to be believed: it only says which order to hold the receipt against.
func PeekReceipt(e *Envelope) (*Receipt, error) {
	var r Receipt
	if err := peek(e, ReceiptType, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

func peek(e *Envelope, payloadType string, into any) error {
	if e == nil || e.PayloadType != payloadType {
		return fmt.Errorf("order: not %s", payloadType)
	}
	raw, err := decode(e.Payload)
	if err != nil || len(raw) > maxEnvelope {
		return errors.New("order: the payload cannot be read")
	}
	return strictJSON(raw, into)
}

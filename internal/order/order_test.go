package order

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Eric-Jalal/upds/internal/grant"
)

var now = time.Date(2027, 1, 12, 10, 5, 0, 0, time.UTC)

func keys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, key, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	return pub, key
}

func goodOrder() *Order {
	return &Order{
		Version: Version, ID: "r-7f3c2a9e", Action: ActionGrant, Issuer: "https://approve.example.com",
		Target: "prod", Platform: "aws", Grantee: "terraform-apply",
		Permissions: []string{"ec2:RunInstances", "s3:CreateBucket"},
		Issued:      now, NotAfter: now.Add(10 * time.Minute), Expires: now.Add(30 * time.Minute),
		PlanSHA256: strings.Repeat("ab", 32), RequestHash: strings.Repeat("cd", 32),
		Run:       map[string]string{"repository": "acme/infra", "run_id": "9001"},
		Approvals: []Approval{{Approver: "alex", Method: "passkey", At: now.Add(-time.Minute)}},
	}
}

func seal(t *testing.T, o *Order, key ed25519.PrivateKey) *Envelope {
	t.Helper()
	e, err := o.Seal(key)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// The signed bytes are DSSE's, so any DSSE verifier can check an order. This is the example of
// the DSSE specification.
func TestPAEIsDSSE(t *testing.T) {
	got := string(pae("http://example.com/HelloWorld", []byte("hello world")))
	if want := "DSSEv1 29 http://example.com/HelloWorld 11 hello world"; got != want {
		t.Errorf("pae = %q, want %q", got, want)
	}
}

func TestOrderRoundTrip(t *testing.T) {
	pub, key := keys(t)
	e := seal(t, goodOrder(), key)
	// The envelope survives its own JSON.
	back, err := ParseEnvelope(e.Marshal())
	if err != nil {
		t.Fatal(err)
	}
	o, err := Open(back, "prod", "aws", now.Add(time.Minute), pub)
	if err != nil {
		t.Fatal(err)
	}
	if o.ID != "r-7f3c2a9e" || len(o.Permissions) != 2 || o.Approvals[0].Approver != "alex" || !o.Expires.Equal(now.Add(30*time.Minute)) {
		t.Errorf("the order came back as %+v", o)
	}
	if len(Digest(back)) != 64 || Digest(back) != Digest(e) {
		t.Errorf("the digest of an order changed in transit")
	}
	// A second trusted key does not get in the way, and the order's key may be either.
	other, _ := keys(t)
	if _, err := Open(back, "prod", "aws", now, other, pub); err != nil {
		t.Errorf("with two trusted keys: %v", err)
	}
}

func TestAGrantorRefuses(t *testing.T) {
	pub, key := keys(t)
	stranger, strangerKey := keys(t)
	_ = stranger
	good := seal(t, goodOrder(), key)

	tampered := *good
	raw, _ := base64.StdEncoding.DecodeString(good.Payload)
	tampered.Payload = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(raw), "s3:CreateBucket", "s3:DeleteBucket", 1)))

	asReceipt := *good
	asReceipt.PayloadType = ReceiptType

	forged := *seal(t, goodOrder(), strangerKey)
	forged.Signatures[0].KeyID = KeyID(pub) // claims the trusted key, signed by another

	// rawOrder signs text as it is, and resign signs the order after a change to its fields.
	rawOrder := func(text string) *Envelope {
		e, _ := Sign(OrderType, []byte(text), key)
		return e
	}
	resign := func(change func(map[string]any)) *Envelope {
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		change(m)
		b, _ := json.Marshal(m)
		return rawOrder(string(b))
	}
	unknownField := resign(func(m map[string]any) { m["also_grant"] = []string{"iam:*"} })

	for name, c := range map[string]struct {
		e                *Envelope
		target, platform string
		at               time.Time
		want             string
	}{
		"a changed payload":            {&tampered, "prod", "aws", now, "does not verify"},
		"an order shown as a receipt":  {&asReceipt, "prod", "aws", now, "not \"application/vnd.upds.grant-order+json\""},
		"a key it does not trust":      {seal(t, goodOrder(), strangerKey), "prod", "aws", now, "no signature by a trusted key"},
		"a signature under a false id": {&forged, "prod", "aws", now, "does not verify"},
		"another grantor's order":      {good, "staging", "aws", now, "this grantor guards \"staging\""},
		"another platform's order":     {good, "prod", "gcp", now, "this grantor grants on gcp"},
		"an order from the future":     {good, "prod", "aws", now.Add(-5 * time.Minute), "issued in the future"},
		"an order that waited":         {good, "prod", "aws", now.Add(13 * time.Minute), "could be carried out until"},
		"a field it does not know":     {unknownField, "prod", "aws", now, "unknown field"},
		// Two readers of the same signed bytes must read the same order.
		"a field under another spelling": {resign(func(m map[string]any) {
			m["PERMISSIONS"] = m["permissions"]
			delete(m, "permissions")
		}), "prod", "aws", now, "unknown field \"PERMISSIONS\""},
		"a field twice, in two spellings":           {rawOrder(strings.Replace(string(raw), `"permissions":`, `"Permissions":["iam:PassRole"],"permissions":`, 1)), "prod", "aws", now, "appears twice"},
		"a field twice":                             {rawOrder(strings.Replace(string(raw), `"grantee":"terraform-apply"`, `"grantee":"terraform-apply","grantee":"admin"`, 1)), "prod", "aws", now, "appears twice"},
		"a claim twice":                             {rawOrder(strings.Replace(string(raw), `"run_id":"9001"`, `"run_id":"9001","RUN_ID":"1"`, 1)), "prod", "aws", now, "appears twice"},
		"an approval with a field it does not know": {rawOrder(strings.Replace(string(raw), `"method":"passkey"`, `"method":"passkey","role":"admin"`, 1)), "prod", "aws", now, "unknown field \"role\""},
		"a value and a stray bracket":               {rawOrder(string(raw) + "}"), "prod", "aws", now, "something follows the value"},
		"two values":                                {rawOrder(string(raw) + " {}"), "prod", "aws", now, "something follows the value"},
	} {
		_, err := Open(c.e, c.target, c.platform, c.at, pub)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error that says %q", name, err, c.want)
		}
	}
	if _, err := Open(nil, "prod", "aws", now, pub); err == nil {
		t.Error("no envelope was accepted")
	}
	if _, err := Open(good, "prod", "aws", now); err == nil {
		t.Error("an order was accepted with no trusted key")
	}
	// Two clocks may differ by two minutes, at both ends of an order's life.
	for _, at := range []time.Duration{-90 * time.Second, 11*time.Minute + 30*time.Second} {
		if _, err := Open(good, "prod", "aws", now.Add(at), pub); err != nil {
			t.Errorf("an order read %s from its issue, within the clock tolerance: %v", at, err)
		}
	}
}

// A key id is a hint. A signature with none, or with one written another way, still counts when
// a trusted key made it, and a named trusted key that fails is still an error.
func TestKeyIDIsAHint(t *testing.T) {
	pub, key := keys(t)
	other, _ := keys(t)
	e := seal(t, goodOrder(), key)
	for _, id := range []string{"", strings.ToUpper(e.Signatures[0].KeyID), "sha256:something-else"} {
		c := *e
		c.Signatures = []Signature{{KeyID: id, Sig: e.Signatures[0].Sig}}
		if _, err := Open(&c, "prod", "aws", now, other, pub); err != nil {
			t.Errorf("key id %q: %v", id, err)
		}
		if _, err := Open(&c, "prod", "aws", now, other); err == nil {
			t.Errorf("key id %q: accepted with no key that made the signature", id)
		}
	}
	// A broken signature beside a good one, under the trusted key's own id, is an error.
	c := *e
	c.Signatures = []Signature{{KeyID: e.Signatures[0].KeyID, Sig: base64.StdEncoding.EncodeToString(make([]byte, 64))}, e.Signatures[0]}
	if _, err := Open(&c, "prod", "aws", now, pub); err == nil {
		t.Error("a failing signature under a trusted key's id was skipped")
	}
}

// Each order is carried out once, and an order to end is a carrying-out of its own.
func TestKey(t *testing.T) {
	g := goodOrder()
	end := &Order{Version: Version, ID: g.ID, Action: ActionEnd}
	if g.Key() == end.Key() || g.Key() != "r-7f3c2a9e/grant" || end.Key() != "r-7f3c2a9e/end" {
		t.Errorf("keys %q and %q", g.Key(), end.Key())
	}
	// A grantor may forget a key once Open would refuse the order anyway, and not before.
	_, key := keys(t)
	e := seal(t, g, key)
	pub := key.Public().(ed25519.PublicKey)
	if _, err := Open(e, "prod", "aws", g.Forget(), pub); err != nil {
		t.Errorf("at the moment the key may be forgotten the order is still accepted, so it is one instant early: %v", err)
	}
	if _, err := Open(e, "prod", "aws", g.Forget().Add(time.Second), pub); err == nil {
		t.Error("an order is accepted after its key may be forgotten")
	}
}

func TestAnOrderThatCannotBeSealed(t *testing.T) {
	_, key := keys(t)
	for name, change := range map[string]func(*Order){
		"no id":                             func(o *Order) { o.ID = "" },
		"another version":                   func(o *Order) { o.Version = "2" },
		"an action it does not know":        func(o *Order) { o.Action = "widen" },
		"no target":                         func(o *Order) { o.Target = "" },
		"no grantee":                        func(o *Order) { o.Grantee = "" },
		"nothing to grant":                  func(o *Order) { o.Permissions = nil },
		"unsorted permissions":              func(o *Order) { o.Permissions = []string{"s3:CreateBucket", "ec2:RunInstances"} },
		"a permission twice":                func(o *Order) { o.Permissions = []string{"s3:CreateBucket", "s3:CreateBucket"} },
		"a permission with a space":         func(o *Order) { o.Permissions = []string{"s3:Create Bucket"} },
		"nobody approved":                   func(o *Order) { o.Approvals = nil },
		"an approval that does not say how": func(o *Order) { o.Approvals[0].Method = "" },
		"an id with a slash":                func(o *Order) { o.ID = "r/1" },
		"more permissions than a role holds": func(o *Order) {
			o.Permissions = nil
			for i := 0; i <= MaxPermissions; i++ {
				o.Permissions = append(o.Permissions, fmt.Sprintf("svc:Action%05d", i))
			}
		},
		"an approval after the order": func(o *Order) {
			o.Approvals[0].At = o.Issued.Add(time.Hour)
		},
		"no digest of what was approved": func(o *Order) { o.RequestHash = "" },
		"a grant of a day":               func(o *Order) { o.Expires = o.Issued.Add(24 * time.Hour) },
		"a grant that ends before it starts": func(o *Order) {
			o.Expires = o.Issued.Add(-time.Minute)
		},
		"an order valid for a day": func(o *Order) { o.NotAfter = o.Issued.Add(24 * time.Hour) },
		"an end with permissions":  func(o *Order) { o.Action = ActionEnd },
		"a negative slot":          func(o *Order) { o.Slot = -1 },
	} {
		o := goodOrder()
		change(o)
		if _, err := o.Seal(key); err == nil {
			t.Errorf("%s: sealed", name)
		}
	}
	// As many permissions as a custom role holds is still an order.
	full := goodOrder()
	full.Permissions = nil
	for i := 0; i < MaxPermissions; i++ {
		full.Permissions = append(full.Permissions, fmt.Sprintf("svc:Action%05d", i))
	}
	if _, err := full.Seal(key); err != nil {
		t.Errorf("an order of %d permissions: %v", MaxPermissions, err)
	}
	long := goodOrder()
	long.ID = strings.Repeat("r", 129)
	if _, err := long.Seal(key); err == nil || !strings.Contains(err.Error(), "longer than 128") {
		t.Errorf("an id of 129 bytes gave: %v", err)
	}
	// The same rules hold for an order that someone else sealed: a grantor checks it again.
	pub, _ := keys(t)
	_ = pub
	o := goodOrder()
	o.Expires = o.Issued.Add(24 * time.Hour)
	b, _ := json.Marshal(o)
	e, _ := Sign(OrderType, b, key)
	if _, err := Open(e, "prod", "aws", now, key.Public().(ed25519.PublicKey)); err == nil || !strings.Contains(err.Error(), "at most 12h0m0s later") {
		t.Errorf("a signed order for a day-long grant gave: %v", err)
	}
}

func TestEndOrder(t *testing.T) {
	pub, key := keys(t)
	o := &Order{Version: Version, ID: "r-7f3c2a9e", Action: ActionEnd, Issuer: "https://approve.example.com",
		Target: "prod", Platform: "aws", Grantee: "terraform-apply", Issued: now, NotAfter: now.Add(time.Hour)}
	back, err := Open(seal(t, o, key), "prod", "aws", now.Add(20*time.Minute), pub)
	if err != nil || back.Action != ActionEnd {
		t.Fatalf("an order to end a grant: %v", err)
	}
	// A grant whose end has passed is not written any more.
	late := goodOrder()
	late.NotAfter = late.Issued.Add(time.Hour)
	if _, err := Open(seal(t, late, key), "prod", "aws", now.Add(31*time.Minute), pub); err == nil || !strings.Contains(err.Error(), "already ended") {
		t.Errorf("a grant that ended before it was written gave: %v", err)
	}
}

func TestReceipt(t *testing.T) {
	_, brokerKey := keys(t)
	grantorPub, grantorKey := keys(t)
	order := goodOrder()
	sent := seal(t, order, brokerKey)
	r := &Receipt{Version: Version, Order: order.ID, OrderSHA256: Digest(sent), Target: "prod", Platform: "aws",
		Status: StatusGranted, Detail: "inline policy upds-prod on role terraform-apply", At: now.Add(time.Minute)}
	e, err := r.Seal(grantorKey)
	if err != nil {
		t.Fatal(err)
	}
	at := now.Add(2 * time.Minute)
	back, err := OpenReceipt(e, sent, order, at, grantorPub)
	if err != nil || back.Status != StatusGranted || back.OrderSHA256 != Digest(sent) {
		t.Fatalf("receipt: %v %+v", err, back)
	}
	// A receipt is the grantor's word. The approval service's own key does not make one.
	if forged, _ := r.Seal(brokerKey); forged != nil {
		if _, err := OpenReceipt(forged, sent, order, at, grantorPub); err == nil {
			t.Error("a receipt signed by another key was accepted")
		}
	}
	if _, err := OpenReceipt(e, sent, order, now.Add(-time.Hour), grantorPub); err == nil {
		t.Error("a receipt from the future was accepted")
	}
	// An order's signature is no receipt, even from the right key.
	asReceipt := *seal(t, order, grantorKey)
	asReceipt.PayloadType = ReceiptType
	if _, err := OpenReceipt(&asReceipt, sent, order, at, grantorPub); err == nil {
		t.Error("an order re-labelled as a receipt was accepted")
	}

	// A receipt answers one order. Yesterday's "granted" does not answer today's order, even
	// from the same grantor for the same target.
	today := goodOrder()
	today.ID = "r-00000002"
	todaySent := seal(t, today, brokerKey)
	if _, err := OpenReceipt(e, todaySent, today, at, grantorPub); err == nil || !strings.Contains(err.Error(), "not r-00000002") {
		t.Errorf("a receipt for another order gave: %v", err)
	}
	// The same id with other permissions is another order: the digest tells them apart.
	changed := goodOrder()
	changed.Permissions = []string{"iam:PassRole"}
	if _, err := OpenReceipt(e, seal(t, changed, brokerKey), changed, at, grantorPub); err == nil {
		t.Error("a receipt was accepted for an order with the same id and another content")
	}
	for name, c := range map[string]struct {
		change func(*Receipt)
		of     func(*Order)
	}{
		"another target":               {func(r *Receipt) { r.Target = "staging" }, nil},
		"another platform":             {func(r *Receipt) { r.Platform = "gcp" }, nil},
		"older than the order":         {func(r *Receipt) { r.At = now.Add(-time.Hour) }, nil},
		"ended, for an order to grant": {func(r *Receipt) { r.Status = StatusEnded }, nil},
	} {
		bad := *r
		c.change(&bad)
		env, err := bad.Seal(grantorKey)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := OpenReceipt(env, sent, order, at, grantorPub); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := OpenReceipt(e, nil, nil, at, grantorPub); err == nil {
		t.Error("a receipt was accepted with no order to hold it against")
	}
	for name, change := range map[string]func(*Receipt){
		"no order":         func(r *Receipt) { r.Order = "" },
		"no digest":        func(r *Receipt) { r.OrderSHA256 = "abc" },
		"a status unknown": func(r *Receipt) { r.Status = "maybe" },
		"no time":          func(r *Receipt) { r.At = time.Time{} },
	} {
		bad := *r
		change(&bad)
		if _, err := bad.Seal(grantorKey); err == nil {
			t.Errorf("%s: sealed", name)
		}
	}
}

func TestPoll(t *testing.T) {
	const service = "https://approve.example.com"
	prodPub, prodKey := keys(t)
	_, stagingKey := keys(t)
	grantorOf := func(target string) []ed25519.PublicKey {
		if target == "prod" {
			return []ed25519.PublicKey{prodPub}
		}
		return nil
	}
	poll := func(issuer, target string, key ed25519.PrivateKey) *Envelope {
		p, err := NewPoll(issuer, target, now)
		if err != nil {
			t.Fatal(err)
		}
		e, err := p.Seal(key)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	e := poll(service, "prod", prodKey)
	p, err := OpenPoll(e, service, now.Add(time.Minute), grantorOf)
	if err != nil || p.Target != "prod" || len(p.Nonce) != 32 {
		t.Fatalf("poll: %v %+v", err, p)
	}
	// Two polls differ, so a service can answer each one once.
	if again, _ := OpenPoll(poll(service, "prod", prodKey), service, now, grantorOf); again == nil || again.Nonce == p.Nonce {
		t.Error("two polls carry the same nonce")
	}
	if _, err := OpenPoll(e, service, now.Add(10*time.Minute), grantorOf); err == nil {
		t.Error("an old poll was accepted")
	}
	// A poll for one approval service is not a poll for another.
	if _, err := OpenPoll(e, "https://other.example.com", now, grantorOf); err == nil {
		t.Error("a poll for another service was accepted")
	}
	// Another grantor cannot ask for prod's orders, and a target with no grantor has none.
	if _, err := OpenPoll(poll(service, "prod", stagingKey), service, now, grantorOf); err == nil {
		t.Error("a poll signed by another grantor was accepted")
	}
	if _, err := OpenPoll(poll(service, "dev", prodKey), service, now, grantorOf); err == nil {
		t.Error("a poll for a target with no grantor was accepted")
	}
	// An order is not a poll, and nothing is not a poll either.
	_, brokerKey := keys(t)
	if _, err := OpenPoll(seal(t, goodOrder(), brokerKey), service, now, grantorOf); err == nil {
		t.Error("an order was accepted as a poll")
	}
	if _, err := OpenPoll(nil, service, now, grantorOf); err == nil {
		t.Error("no envelope was accepted as a poll")
	}
	if Digest(nil) != "" {
		t.Error("no envelope has a digest")
	}
	// A poll that names no target, no service or no nonce is not signed at all.
	for name, bad := range map[string]*Poll{
		"no target": {Version: Version, Issuer: service, At: now, Nonce: strings.Repeat("a", 32)},
		"no issuer": {Version: Version, Target: "prod", At: now, Nonce: strings.Repeat("a", 32)},
		"no nonce":  {Version: Version, Issuer: service, Target: "prod", At: now},
		"no time":   {Version: Version, Issuer: service, Target: "prod", Nonce: strings.Repeat("a", 32)},
	} {
		if _, err := bad.Seal(prodKey); err == nil {
			t.Errorf("%s: sealed", name)
		}
	}
}

func TestKeysAsText(t *testing.T) {
	pub, key := keys(t)
	back, err := ParsePublic(FormatPublic(pub))
	if err != nil || !back.Equal(pub) {
		t.Errorf("public key: %v", err)
	}
	priv, err := ParsePrivate(FormatPrivate(key))
	if err != nil || !priv.Equal(key) {
		t.Errorf("private key: %v", err)
	}
	if len(KeyID(pub)) != 16 {
		t.Errorf("key id %q", KeyID(pub))
	}
	// A private key is not a public key, and an error never repeats the text it was given.
	secret := FormatPrivate(key)
	for _, bad := range []string{"", "ed25519:", "rsa:" + secret[8:], secret + "AAAA", "ed25519:not base64 !"} {
		if _, err := ParsePrivate(bad); err == nil {
			t.Errorf("%q read as a private key", bad)
		} else if bad != "" && len(bad) > 12 && strings.Contains(err.Error(), bad[8:]) {
			t.Errorf("the error repeats the key text")
		}
	}
	if _, err := ParsePublic(FormatPublic(pub)[:20]); err == nil {
		t.Error("a short public key was accepted")
	}
}

func TestEnvelopeFromOutside(t *testing.T) {
	pub, key := keys(t)
	e := seal(t, goodOrder(), key)
	// DSSE lets a producer use the URL-safe alphabet and drop the padding.
	raw, _ := base64.StdEncoding.DecodeString(e.Payload)
	sig, _ := base64.StdEncoding.DecodeString(e.Signatures[0].Sig)
	urlSafe := &Envelope{PayloadType: OrderType, Payload: base64.RawURLEncoding.EncodeToString(raw),
		Signatures: []Signature{{KeyID: e.Signatures[0].KeyID, Sig: base64.RawURLEncoding.EncodeToString(sig)}}}
	if _, err := Open(urlSafe, "prod", "aws", now, pub); err != nil {
		t.Errorf("an envelope in the URL-safe alphabet: %v", err)
	}
	for _, bad := range []string{"", "{}", `{"payloadType":"x","payload":"eA=="}`, "[1,2]"} {
		if _, err := ParseEnvelope([]byte(bad)); err == nil {
			t.Errorf("%q read as an envelope", bad)
		}
	}
}

// The longest grant an order may ask for is the longest grant upds writes.
func TestLimitsAgree(t *testing.T) {
	if MaxGrant != grant.MaxTTL {
		t.Errorf("an order may ask for %s, the grant code writes at most %s", MaxGrant, grant.MaxTTL)
	}
}

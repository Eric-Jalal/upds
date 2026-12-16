package broker

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Eric-Jalal/upds/internal/totp"
)

// authenticator is a software passkey: what a phone does, without the phone.
type authenticator struct {
	key    *ecdsa.PrivateKey
	credID []byte
	user   []byte
	count  uint32
	origin string
	rpID   string
}

func newAuthenticator(t *testing.T) *authenticator {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 16)
	rand.Read(id)
	return &authenticator{key: k, credID: id, origin: "https://broker.example", rpID: "broker.example"}
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func unb64(t *testing.T, s string) []byte {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Minimal CBOR: unsigned and negative ints, byte and text strings, maps.
func cborHead(major byte, n int) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n < 256:
		return []byte{major<<5 | 24, byte(n)}
	default:
		return []byte{major<<5 | 25, byte(n >> 8), byte(n)}
	}
}
func cborInt(n int) []byte {
	if n >= 0 {
		return cborHead(0, n)
	}
	return cborHead(1, -1-n)
}
func cborBytes(b []byte) []byte { return append(cborHead(2, len(b)), b...) }
func cborText(s string) []byte  { return append(cborHead(3, len(s)), s...) }

func (a *authenticator) authData(attested bool) []byte {
	rp := sha256.Sum256([]byte(a.rpID))
	flags := byte(0x01 | 0x04) // user present, user verified
	if attested {
		flags |= 0x40
	}
	out := append(rp[:], flags)
	out = binary.BigEndian.AppendUint32(out, a.count)
	if attested {
		out = append(out, make([]byte, 16)...) // AAGUID
		out = binary.BigEndian.AppendUint16(out, uint16(len(a.credID)))
		out = append(out, a.credID...)
		x, y := a.key.X.FillBytes(make([]byte, 32)), a.key.Y.FillBytes(make([]byte, 32))
		cose := cborHead(5, 5)
		cose = append(cose, cborInt(1)...)
		cose = append(cose, cborInt(2)...)
		cose = append(cose, cborInt(3)...)
		cose = append(cose, cborInt(-7)...)
		cose = append(cose, cborInt(-1)...)
		cose = append(cose, cborInt(1)...)
		cose = append(cose, cborInt(-2)...)
		cose = append(cose, cborBytes(x)...)
		cose = append(cose, cborInt(-3)...)
		cose = append(cose, cborBytes(y)...)
		out = append(out, cose...)
	}
	return out
}

func (a *authenticator) clientData(typ, challenge string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": a.origin, "crossOrigin": false})
	return b
}

// create answers navigator.credentials.create.
func (a *authenticator) create(t *testing.T, options map[string]any) map[string]any {
	pk := options["publicKey"].(map[string]any)
	a.user = unb64(t, pk["user"].(map[string]any)["id"].(string))
	att := cborHead(5, 3)
	att = append(att, cborText("fmt")...)
	att = append(att, cborText("none")...)
	att = append(att, cborText("attStmt")...)
	att = append(att, cborHead(5, 0)...)
	att = append(att, cborText("authData")...)
	att = append(att, cborBytes(a.authData(true))...)
	return map[string]any{"id": b64(a.credID), "rawId": b64(a.credID), "type": "public-key",
		"response": map[string]any{"attestationObject": b64(att), "clientDataJSON": b64(a.clientData("webauthn.create", pk["challenge"].(string)))}}
}

// get answers navigator.credentials.get.
func (a *authenticator) get(t *testing.T, options map[string]any) map[string]any {
	pk := options["publicKey"].(map[string]any)
	a.count++
	ad := a.authData(false)
	cd := a.clientData("webauthn.get", pk["challenge"].(string))
	cdHash := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), cdHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{"id": b64(a.credID), "rawId": b64(a.credID), "type": "public-key",
		"response": map[string]any{"authenticatorData": b64(ad), "clientDataJSON": b64(cd), "signature": b64(sig), "userHandle": b64(a.user)}}
}

type client struct {
	t    *testing.T
	base string
}

func (c *client) do(method, path, origin, auth string, body any) (int, map[string]any) {
	c.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, c.base+path, rd)
	req.Header.Set("Content-Type", "application/json")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if auth != "" {
		req.Header.Set("Authorization", "Bearer "+auth)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	raw, _ := io.ReadAll(resp.Body)
	json.Unmarshal(raw, &out)
	if out == nil {
		out = map[string]any{"body": string(raw)}
	}
	return resp.StatusCode, out
}

func newServer(t *testing.T, f *fixture) (*Server, *client) {
	t.Helper()
	keys, err := NewKeys(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(f.svc, keys)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return srv, &client{t: t, base: ts.URL}
}

const origin = "https://broker.example"

func TestPasskeyEnrollAndApprove(t *testing.T) {
	f := newFixture(t, strings.Replace(testConfig, "approvals_risky: 2", "approvals_risky: 1", 1))
	srv, c := newServer(t, f)
	phone := newAuthenticator(t)

	token := srv.Keys.EnrollToken(Enrollment{Approver: "bob", Method: "passkey", Expires: time.Now().Add(15 * time.Minute), Nonce: newToken(16)})
	if code, out := c.do("GET", "/enroll?t="+url.QueryEscape(token), "", "", nil); code != 200 || !strings.Contains(out["body"].(string), "Add a passkey for bob") {
		t.Fatalf("enroll page: %d %v", code, out)
	}
	code, opts := c.do("POST", "/enroll/begin", origin, "", map[string]string{"token": token})
	if code != 200 {
		t.Fatalf("enroll begin: %d %v", code, opts)
	}
	if code, out := c.do("POST", "/enroll/finish?session="+opts["session"].(string), origin, "", phone.create(t, opts)); code != 200 {
		t.Fatalf("enroll finish: %d %v", code, out)
	}
	if code, _ := c.do("POST", "/enroll/begin", origin, "", map[string]string{"token": token}); code != 403 {
		t.Fatalf("enrollment link usable twice: %d", code)
	}

	// The pipeline asks.
	in := planInput(t, "../../examples/gcp-app/plan-create.json")
	code, created := c.do("POST", "/api/v1/requests", "", f.token(map[string]any{"actor": "carol"}), in)
	if code != 201 {
		t.Fatalf("create: %d %v", code, created)
	}
	id, poll := created["id"].(string), created["poll_token"].(string)
	if created["approve_url"] != "https://broker.example/r/"+id {
		t.Fatalf("approve url %v", created["approve_url"])
	}
	if code, out := c.do("GET", "/r/"+id, "", "", nil); code != 200 || !strings.Contains(out["body"].(string), "pubsub.<wbr>topics.<wbr>create") || !strings.Contains(out["body"].(string), "Approve with passkey") {
		t.Fatalf("page: %d", code)
	}
	r, _ := f.svc.Get(t.Context(), id)

	// Another site cannot start a ceremony.
	if code, _ := c.do("POST", "/r/"+id+"/begin", "https://evil.example", "", map[string]string{"decision": "approve", "hash": r.Hash}); code != 403 {
		t.Fatalf("cross-origin begin: %d", code)
	}
	code, opts = c.do("POST", "/r/"+id+"/begin", origin, "", map[string]string{"decision": "approve", "hash": r.Hash})
	if code != 200 {
		t.Fatalf("begin: %d %v", code, opts)
	}
	assertion := phone.get(t, opts)
	if code, out := c.do("POST", "/r/"+id+"/finish?session="+opts["session"].(string), origin, "", assertion); code != 200 || out["status"] != StatusGranted {
		t.Fatalf("finish: %d %v", code, out)
	}
	if code, _ := c.do("POST", "/r/"+id+"/finish?session="+opts["session"].(string), origin, "", assertion); code != 400 {
		t.Fatalf("replayed assertion: %d", code)
	}

	// The approval carries evidence that binds the signature to this request and decision.
	r, _ = f.svc.Get(t.Context(), id)
	d := r.Approvals[0]
	var cd struct{ Challenge string }
	json.Unmarshal(unb64(t, d.ClientData), &cd)
	if cd.Challenge != b64(Challenge(r.Hash, "approve", d.Nonce)) || d.Signature == "" || d.Approver != "bob" {
		t.Fatalf("evidence does not bind the decision: %+v", d)
	}

	code, st := c.do("GET", "/api/v1/requests/"+id, "", poll, nil)
	if code != 200 || st["status"] != StatusGranted || st["expires"] == nil {
		t.Fatalf("status: %d %v", code, st)
	}
	if code, _ := c.do("GET", "/api/v1/requests/"+id, "", "not-the-poll-token", nil); code != 404 {
		t.Fatalf("status with a wrong poll token: %d", code)
	}
	if code, st := c.do("POST", "/api/v1/requests/"+id+"/done", "", poll, nil); code != 200 || st["status"] != StatusRevoked {
		t.Fatalf("done: %d %v", code, st)
	}
}

func TestCodeEnrollApproveAndLock(t *testing.T) {
	f := newFixture(t, strings.Replace(testConfig, "approvals_risky: 2", "approvals_risky: 1", 1))
	srv, c := newServer(t, f)
	token := srv.Keys.EnrollToken(Enrollment{Approver: "bob", Method: "totp", Expires: time.Now().Add(15 * time.Minute), Nonce: newToken(16)})
	code, begin := c.do("POST", "/enroll/begin", origin, "", map[string]string{"token": token})
	if code != 200 || !strings.HasPrefix(begin["uri"].(string), "otpauth://totp/") {
		t.Fatalf("totp begin: %d %v", code, begin)
	}
	secret := begin["secret"].(string)
	now, _ := totp.Code(secret, totp.Counter(f.now))
	if code, out := c.do("POST", "/enroll/finish?session="+begin["session"].(string), origin, "", map[string]string{"code": now}); code != 200 {
		t.Fatalf("totp finish: %d %v", code, out)
	}
	a, _ := loadApprover(t.Context(), f.svc.Store, "bob")
	if a.TOTPSecret == "" || strings.Contains(a.TOTPSecret, secret) {
		t.Fatal("secret not stored sealed")
	}

	in := planInput(t, "../../examples/gcp-app/plan-create.json")
	_, created := c.do("POST", "/api/v1/requests", "", f.token(map[string]any{"actor": "carol"}), in)
	id := created["id"].(string)
	r, _ := f.svc.Get(t.Context(), id)
	form := func(code string) int {
		vals := url.Values{"approver": {"bob"}, "code": {code}, "decision": {"approve"}, "hash": {r.Hash}}
		req, _ := http.NewRequest("POST", c.base+"/r/"+id+"/code", strings.NewReader(vals.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", origin)
		cl := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := cl.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	// A stranger posting codes for a request that does not exist counts nothing.
	vals := url.Values{"approver": {"bob"}, "code": {"000000"}, "decision": {"approve"}, "hash": {"x"}}
	for i := 0; i < 20; i++ {
		req, _ := http.NewRequest("POST", c.base+"/r/aaaaaaaaaaaaaaaaaaaaaaaaaa/code", strings.NewReader(vals.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", origin)
		resp, _ := http.DefaultClient.Do(req)
		resp.Body.Close()
	}
	if a, _ := loadApprover(t.Context(), f.svc.Store, "bob"); a.Failures != 0 || !a.LockedUntil.IsZero() {
		t.Fatalf("codes for a missing request were counted: %+v", a)
	}
	// The code used for enrollment cannot approve.
	if got := form(now); got != 403 {
		t.Fatalf("enrollment code reused: %d", got)
	}
	for i := 0; i < 4; i++ {
		form("000000")
	}
	f.now = f.now.Add(30 * time.Second)
	next, _ := totp.Code(secret, totp.Counter(f.now))
	if got := form(next); got != 429 {
		t.Fatalf("five wrong codes on one request should stop codes on it: %d", got)
	}
	// Another request is not affected: the approver is not locked out.
	_, created2 := c.do("POST", "/api/v1/requests", "", f.token(map[string]any{"actor": "carol", "run_id": "2"}), in)
	id = created2["id"].(string)
	r, _ = f.svc.Get(t.Context(), id)
	if got := form(next); got != 303 {
		got2, _ := f.svc.Get(t.Context(), id)
		t.Fatalf("valid code on another request: %d (%s %s)", got, got2.Status, got2.Error)
	}
	if r, _ = f.svc.Get(t.Context(), id); r.Status != StatusGranted || r.Approvals[0].Method != "totp" {
		t.Fatalf("%+v", r)
	}
}

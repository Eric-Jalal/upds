package broker

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/Eric-Jalal/upds/internal/totp"
)

// Approver is an approver's enrolled factors.
type Approver struct {
	Name string `json:"name"`
	// Handle is the passkey user handle: random, so a passkey names no person.
	Handle      []byte                `json:"handle"`
	Credentials []webauthn.Credential `json:"credentials,omitempty"`
	// TOTPSecret is sealed with the broker key; TOTPLast is the last accepted step, so a code
	// works once.
	TOTPSecret string `json:"totp_secret,omitempty"`
	TOTPLast   uint64 `json:"totp_last,omitempty"`
	// Wrong codes in the current hour, across requests; too many lock the approver's codes.
	Failures    int       `json:"failures,omitempty"`
	FailWindow  time.Time `json:"fail_window,omitzero"`
	LockedUntil time.Time `json:"locked_until,omitzero"`
	Updated     time.Time `json:"updated"`
	// GitHubID and GitHubLogin are set when the approver enrolled by signing in with GitHub: a
	// member of an approver team is an approver while that user ID is in the team.
	GitHubID    int64  `json:"github_id,omitempty"`
	GitHubLogin string `json:"github_login,omitempty"`
}

// GitHubLoginOf returns the GitHub login an approver enrolled as by signing in, or "".
func GitHubLoginOf(ctx context.Context, s Store, name string) (string, error) {
	if !namePattern.MatchString(name) {
		return "", nil
	}
	a, err := loadApprover(ctx, s, name)
	if err != nil || a.GitHubID == 0 {
		return "", err
	}
	return a.GitHubLogin, nil
}

// enrolled reports whether the approver has any factor.
func (a *Approver) enrolled() bool { return len(a.Credentials) > 0 || a.TOTPSecret != "" }

// WebAuthnID implements webauthn.User.
func (a *Approver) WebAuthnID() []byte { return a.Handle }

// WebAuthnName implements webauthn.User.
func (a *Approver) WebAuthnName() string { return a.Name }

// WebAuthnDisplayName implements webauthn.User.
func (a *Approver) WebAuthnDisplayName() string { return a.Name }

// WebAuthnCredentials implements webauthn.User.
func (a *Approver) WebAuthnCredentials() []webauthn.Credential { return a.Credentials }

// Wrong one-time codes: maxPerRequest on one request stop codes for that approver on that
// request (the passkey still works); maxPerHour across requests lock the approver's codes for
// lockFor. Both need a pending request's link, so a stranger cannot trigger them at will.
const (
	maxPerRequest = 5
	maxPerHour    = 10
	lockFor       = time.Hour
)

func approverKey(name string) string { return "approvers/" + name + ".json" }

// loadApprover returns an approver's record, or a fresh one if nothing is enrolled yet.
func loadApprover(ctx context.Context, s Store, name string) (*Approver, error) {
	var a Approver
	_, err := getJSON(ctx, s, approverKey(name), &a)
	if errors.Is(err, ErrNotFound) {
		return &Approver{Name: name}, nil
	}
	return &a, err
}

// updateApprover changes an approver's record, creating it on first enrollment.
func updateApprover(ctx context.Context, s Store, name string, now time.Time, fn func(*Approver) error) error {
	for attempt := 0; attempt < 8; attempt++ {
		var a Approver
		ver, err := getJSON(ctx, s, approverKey(name), &a)
		if errors.Is(err, ErrNotFound) {
			a = Approver{Name: name, Handle: randomBytes(32)}
			ver = ""
		} else if err != nil {
			return err
		}
		if err := fn(&a); err != nil {
			return err
		}
		a.Updated = now
		if _, err := putJSON(ctx, s, approverKey(name), &a, ver); errors.Is(err, ErrConflict) {
			continue
		} else {
			return err
		}
	}
	return ErrConflict
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

// Keys are the broker's secrets, all derived from one master key.
type Keys struct {
	master []byte
}

// NewKeys checks and wraps the master key (at least 32 random bytes, base64 encoded).
func NewKeys(encoded string) (*Keys, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		raw, err = base64.RawURLEncoding.DecodeString(strings.TrimSpace(encoded))
	}
	if err != nil || len(raw) < 32 {
		return nil, errors.New("the broker key must be at least 32 random bytes, base64 encoded (openssl rand -base64 32)")
	}
	return &Keys{master: raw}, nil
}

// OrderKey is the key the broker signs grant orders with. It follows from the broker key, so it
// needs no secret of its own and changes when the broker key does.
func (k *Keys) OrderKey() ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(k.derive("grant-orders")[:ed25519.SeedSize])
}

func (k *Keys) derive(label string) []byte {
	m := hmac.New(sha256.New, k.master)
	m.Write([]byte("upds-broker/" + label))
	return m.Sum(nil)
}

// Seal encrypts a secret for storage, bound to a context string.
func (k *Keys) Seal(plain, context string) (string, error) {
	block, err := aes.NewCipher(k.derive("seal"))
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := randomBytes(gcm.NonceSize())
	out := gcm.Seal(nonce, nonce, []byte(plain), []byte(context))
	return base64.RawStdEncoding.EncodeToString(out), nil
}

// Open decrypts a sealed secret.
func (k *Keys) Open(sealed, context string) (string, error) {
	raw, err := base64.RawStdEncoding.DecodeString(sealed)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(k.derive("seal"))
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("sealed value too short")
	}
	plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], []byte(context))
	if err != nil {
		return "", errors.New("sealed value does not open with this broker key")
	}
	return string(plain), nil
}

// SealBytes encrypts data for storage (a saved plan), bound to a context string.
func (k *Keys) SealBytes(plain []byte, context string) ([]byte, error) {
	block, err := aes.NewCipher(k.derive("seal-bytes"))
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := randomBytes(gcm.NonceSize())
	return gcm.Seal(nonce, nonce, plain, []byte(context)), nil
}

// OpenBytes decrypts data SealBytes sealed with the same context.
func (k *Keys) OpenBytes(sealed []byte, context string) ([]byte, error) {
	block, err := aes.NewCipher(k.derive("seal-bytes"))
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(sealed) < gcm.NonceSize() {
		return nil, errors.New("sealed value too short")
	}
	plain, err := gcm.Open(nil, sealed[:gcm.NonceSize()], sealed[gcm.NonceSize():], []byte(context))
	if err != nil {
		return nil, errors.New("sealed value does not open with this broker key")
	}
	return plain, nil
}

// Enrollment is what an enrollment link allows: one approver, one factor, once, until it
// expires.
type Enrollment struct {
	Approver string    `json:"approver"`
	Method   string    `json:"method"` // passkey or totp
	Expires  time.Time `json:"expires"`
	Nonce    string    `json:"nonce"`
	// GitHubID and GitHubLogin: the enrollment follows a sign-in with GitHub. It is for a first
	// factor only, and records who signed in.
	GitHubID    int64  `json:"github_id,omitempty"`
	GitHubLogin string `json:"github_login,omitempty"`
}

// EnrollToken signs an enrollment.
func (k *Keys) EnrollToken(e Enrollment) string {
	body, _ := json.Marshal(e)
	payload := base64.RawURLEncoding.EncodeToString(body)
	m := hmac.New(sha256.New, k.derive("enroll"))
	m.Write([]byte(payload))
	return payload + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// ParseEnrollToken verifies an enrollment token's signature and expiry.
func (k *Keys) ParseEnrollToken(token string, now time.Time) (*Enrollment, error) {
	payload, sig, ok := strings.Cut(token, ".")
	if !ok || len(token) > 2048 {
		return nil, errors.New("not an enrollment link")
	}
	got, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil {
		return nil, errors.New("not an enrollment link")
	}
	m := hmac.New(sha256.New, k.derive("enroll"))
	m.Write([]byte(payload))
	if !hmac.Equal(got, m.Sum(nil)) {
		return nil, errors.New("this enrollment link is not signed by this broker")
	}
	body, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return nil, errors.New("not an enrollment link")
	}
	var e Enrollment
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil {
		return nil, errors.New("not an enrollment link")
	}
	if now.After(e.Expires) {
		return nil, errors.New("this enrollment link has expired; ask for a new one")
	}
	if e.Method != "passkey" && e.Method != "totp" {
		return nil, fmt.Errorf("enrollment method %q", e.Method)
	}
	return &e, nil
}

var errWrongCode = refuse(403, "wrong or already used code")

// checkCode verifies an approver's one-time code, counting failures and locking after too many.
func checkCode(ctx context.Context, s Store, keys *Keys, name, code string, now time.Time) error {
	var verr error
	err := updateApprover(ctx, s, name, now, func(a *Approver) error {
		verr = nil
		if a.TOTPSecret == "" {
			verr = refuse(403, "%s has no one-time code enrolled", name)
			return nil
		}
		if now.Before(a.LockedUntil) {
			verr = refuse(429, "too many wrong codes for %s; try again after %s", name, a.LockedUntil.Format("15:04 MST"))
			return nil
		}
		secret, err := keys.Open(a.TOTPSecret, "totp:"+name)
		if err != nil {
			return err
		}
		counter, ok := totp.Verify(secret, code, now, a.TOTPLast)
		if !ok {
			if now.Sub(a.FailWindow) > time.Hour {
				a.FailWindow, a.Failures = now, 0
			}
			a.Failures++
			if a.Failures >= maxPerHour {
				a.LockedUntil = now.Add(lockFor)
				a.Failures = 0
			}
			verr = errWrongCode
			return nil
		}
		a.TOTPLast = counter
		return nil
	})
	if err != nil {
		return err
	}
	return verr
}

// NewNonce returns a random single-use identifier for an enrollment link.
func NewNonce() string { return newToken(16) }

// ResetApprover removes every passkey and the one-time code of an approver.
func ResetApprover(ctx context.Context, s Store, name string) error {
	if !namePattern.MatchString(name) {
		return fmt.Errorf("approver %q: lower-case letters, digits and dashes", name)
	}
	return s.Delete(ctx, approverKey(name))
}

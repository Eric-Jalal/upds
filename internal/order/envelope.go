// Package order defines the grant order: the signed statement by which an approval service tells
// a grantor what to grant, to whom and until when, and the receipt by which the grantor says what
// it did.
//
// An approval service that only signs orders needs no cloud credentials. A grantor that only
// carries out orders signed by a key it was given needs no way in from outside: it asks for its
// orders. The two meet in this format and nowhere else.
//
// Orders and receipts travel in DSSE envelopes (the Dead Simple Signing Envelope that in-toto
// attestations use), signed with Ed25519.
package order

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// The payload types of the envelopes.
const (
	OrderType   = "application/vnd.upds.grant-order+json"
	ReceiptType = "application/vnd.upds.grant-receipt+json"
	PollType    = "application/vnd.upds.grant-poll+json"
)

// Envelope is a DSSE envelope: a payload, its type, and signatures over both.
type Envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     string      `json:"payload"` // base64
	Signatures  []Signature `json:"signatures"`
}

// Signature is one signature of an envelope.
type Signature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"` // base64
}

// pae is DSSE's pre-authentication encoding: what is signed. The type is part of it, so a
// signature over an order can never be shown as a signature over a receipt.
func pae(payloadType string, payload []byte) []byte {
	out := make([]byte, 0, len(payload)+len(payloadType)+32)
	out = append(out, "DSSEv1 "...)
	out = append(out, strconv.Itoa(len(payloadType))...)
	out = append(out, ' ')
	out = append(out, payloadType...)
	out = append(out, ' ')
	out = append(out, strconv.Itoa(len(payload))...)
	out = append(out, ' ')
	return append(out, payload...)
}

// KeyID names a public key: the first 16 hex digits of its SHA-256.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// Sign wraps a payload in an envelope signed with the key.
func Sign(payloadType string, payload []byte, key ed25519.PrivateKey) (*Envelope, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("order: no signing key")
	}
	sig := ed25519.Sign(key, pae(payloadType, payload))
	return &Envelope{
		PayloadType: payloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures:  []Signature{{KeyID: KeyID(key.Public().(ed25519.PublicKey)), Sig: base64.StdEncoding.EncodeToString(sig)}},
	}, nil
}

// maxEnvelope bounds what a verifier reads: an order for 3,000 permissions is well under it.
const maxEnvelope = 1 << 20

// Open checks that the envelope has the wanted type and a valid signature by one of the trusted
// keys, and returns the payload. A signature by an unknown key is ignored. A signature that
// names a trusted key and does not verify is an error, never skipped.
func (e *Envelope) Open(payloadType string, trusted ...ed25519.PublicKey) ([]byte, error) {
	if e == nil {
		return nil, errors.New("order: no envelope")
	}
	if e.PayloadType != payloadType {
		return nil, fmt.Errorf("order: the envelope holds %q, not %q", e.PayloadType, payloadType)
	}
	if len(e.Payload) > maxEnvelope {
		return nil, errors.New("order: the envelope is too large")
	}
	payload, err := decode(e.Payload)
	if err != nil {
		return nil, errors.New("order: the payload is not base64")
	}
	byID := map[string]ed25519.PublicKey{}
	for _, k := range trusted {
		if len(k) == ed25519.PublicKeySize {
			byID[KeyID(k)] = k
		}
	}
	signed := pae(payloadType, payload)
	valid := false
	for _, s := range e.Signatures {
		sig, err := decode(s.Sig)
		if key, named := byID[s.KeyID]; named {
			if err != nil || !ed25519.Verify(key, signed, sig) {
				return nil, fmt.Errorf("order: the signature of key %s does not verify", s.KeyID)
			}
			valid = true
			continue
		}
		// DSSE makes the key id a hint that may be absent or written another way. A signature
		// that names no trusted key is tried against each of them, and ignored when none fits.
		if err != nil {
			continue
		}
		for _, key := range byID {
			if ed25519.Verify(key, signed, sig) {
				valid = true
			}
		}
	}
	if !valid {
		return nil, errors.New("order: no signature by a trusted key")
	}
	return payload, nil
}

// decode reads base64 in the standard or the URL-safe alphabet, with or without padding, as
// DSSE asks of verifiers.
func decode(s string) ([]byte, error) {
	s = strings.TrimRight(s, "=")
	if strings.ContainsAny(s, "-_") {
		return base64.RawURLEncoding.DecodeString(s)
	}
	return base64.RawStdEncoding.DecodeString(s)
}

// Marshal returns the envelope as JSON.
func (e *Envelope) Marshal() []byte {
	b, _ := json.Marshal(e)
	return b
}

// ParseEnvelope reads an envelope from JSON.
func ParseEnvelope(b []byte) (*Envelope, error) {
	if len(b) > 2*maxEnvelope {
		return nil, errors.New("order: the envelope is too large")
	}
	var e Envelope
	if err := json.Unmarshal(b, &e); err != nil {
		return nil, fmt.Errorf("order: not an envelope: %w", err)
	}
	if e.PayloadType == "" || e.Payload == "" || len(e.Signatures) == 0 {
		return nil, errors.New("order: an envelope needs a payload, its type and a signature")
	}
	return &e, nil
}

// Digest is the SHA-256 of an envelope's payload: what a receipt names, so that a receipt
// belongs to one exact order. It is empty for an envelope with no readable payload.
func Digest(e *Envelope) string {
	if e == nil {
		return ""
	}
	payload, err := decode(e.Payload)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// Keys are written as text: "ed25519:" and the key in base64. A private key is its 32-byte seed.
const keyPrefix = "ed25519:"

// NewKey makes a key pair.
func NewKey() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

// FormatPublic writes a public key as text.
func FormatPublic(pub ed25519.PublicKey) string {
	return keyPrefix + base64.StdEncoding.EncodeToString(pub)
}

// FormatPrivate writes a private key as text: its seed.
func FormatPrivate(key ed25519.PrivateKey) string {
	return keyPrefix + base64.StdEncoding.EncodeToString(key.Seed())
}

// ParsePublic reads a public key from text.
func ParsePublic(s string) (ed25519.PublicKey, error) {
	raw, err := keyBytes(s)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("order: a public key is written ed25519:<32 bytes in base64>")
	}
	return ed25519.PublicKey(raw), nil
}

// ParsePrivate reads a private key from text.
func ParsePrivate(s string) (ed25519.PrivateKey, error) {
	raw, err := keyBytes(s)
	if err != nil || len(raw) != ed25519.SeedSize {
		// The error must not echo the text: it is a secret.
		return nil, errors.New("order: a private key is written ed25519:<32 bytes in base64>")
	}
	return ed25519.NewKeyFromSeed(raw), nil
}

func keyBytes(s string) ([]byte, error) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(s), keyPrefix)
	if !ok {
		return nil, errors.New("no prefix")
	}
	return decode(rest)
}

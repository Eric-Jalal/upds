// Package totp implements time-based one-time passwords (RFC 6238) with HMAC-SHA1, six digits
// and a 30 second step: the settings every authenticator app supports.
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Step is the length of one code's validity window.
const Step = 30 * time.Second

// Digits is the code length.
const Digits = 6

var encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewSecret returns a random 160-bit secret, base32 encoded as authenticator apps expect.
func NewSecret() (string, error) {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return encoding.EncodeToString(b), nil
}

// Code returns the code for a step counter.
func Code(secret string, counter uint64) (string, error) {
	key, err := encoding.DecodeString(strings.ToUpper(strings.TrimSpace(secret)))
	if err != nil || len(key) < 10 {
		return "", fmt.Errorf("totp: bad secret")
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	value := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	return fmt.Sprintf("%0*d", Digits, value%1_000_000), nil
}

// Counter returns the step counter for a time.
func Counter(t time.Time) uint64 {
	return uint64(t.Unix()) / uint64(Step/time.Second)
}

// Verify checks a code against the current step and one step either side (clock drift). It
// returns the matched counter, which the caller stores and passes as last on the next call, so a
// code is accepted once only: codes for counters at or below last are refused.
func Verify(secret, code string, now time.Time, last uint64) (uint64, bool) {
	code = strings.TrimSpace(code)
	if len(code) != Digits {
		return 0, false
	}
	current := Counter(now)
	for _, c := range []uint64{current - 1, current, current + 1} {
		if c <= last {
			continue
		}
		want, err := Code(secret, c)
		if err != nil {
			return 0, false
		}
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			return c, true
		}
	}
	return 0, false
}

// URI returns the otpauth:// link that adds the secret to an authenticator app.
func URI(issuer, account, secret string) string {
	label := url.PathEscape(issuer + ":" + account)
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprint(Digits))
	q.Set("period", fmt.Sprint(int(Step/time.Second)))
	return "otpauth://totp/" + label + "?" + q.Encode()
}

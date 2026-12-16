package totp

import (
	"encoding/base32"
	"strings"
	"testing"
	"time"
)

// RFC 6238 appendix B, SHA1 rows, truncated to six digits.
func TestRFC6238Vectors(t *testing.T) {
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("12345678901234567890"))
	cases := map[int64]string{
		59:          "287082",
		1111111109:  "081804",
		1111111111:  "050471",
		1234567890:  "005924",
		2000000000:  "279037",
		20000000000: "353130",
	}
	for unix, want := range cases {
		got, err := Code(secret, Counter(time.Unix(unix, 0)))
		if err != nil || got != want {
			t.Errorf("t=%d: got %q %v, want %q", unix, got, err, want)
		}
	}
}

func TestVerifyOnceAndDrift(t *testing.T) {
	secret, err := NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	code, _ := Code(secret, Counter(now))
	counter, ok := Verify(secret, code, now, 0)
	if !ok || counter != Counter(now) {
		t.Fatalf("current code refused")
	}
	if _, ok := Verify(secret, code, now, counter); ok {
		t.Fatalf("replayed code accepted")
	}
	prev, _ := Code(secret, Counter(now)-1)
	if _, ok := Verify(secret, prev, now, 0); !ok {
		t.Fatalf("previous step refused")
	}
	old, _ := Code(secret, Counter(now)-2)
	if _, ok := Verify(secret, old, now, 0); ok {
		t.Fatalf("code two steps old accepted")
	}
	if _, ok := Verify(secret, "12345", now, 0); ok {
		t.Fatalf("short code accepted")
	}
}

func TestURI(t *testing.T) {
	u := URI("upds", "eric", "ABCDEFGHIJKLMNOP")
	if !strings.HasPrefix(u, "otpauth://totp/upds:eric?") || !strings.Contains(u, "secret=ABCDEFGHIJKLMNOP") {
		t.Fatal(u)
	}
}

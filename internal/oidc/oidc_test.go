package oidc_test

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Eric-Jalal/upds/internal/oidc"
	"github.com/Eric-Jalal/upds/internal/oidc/oidctest"
)

func setup(t *testing.T) (*oidctest.Issuer, *oidc.Verifier) {
	t.Helper()
	is, err := oidctest.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(is.Server.Close)
	return is, &oidc.Verifier{Issuer: is.URL(), Audience: "https://broker.example", AllowHTTP: true}
}

func TestVerify(t *testing.T) {
	is, v := setup(t)
	ctx := context.Background()
	claims, err := v.Verify(ctx, is.Token("https://broker.example", map[string]any{"repository": "acme/infra", "run_id": "42"}))
	if err != nil {
		t.Fatal(err)
	}
	if claims.String("repository") != "acme/infra" || claims.String("run_id") != "42" {
		t.Fatalf("claims %v", claims)
	}

	now := time.Now().Unix()
	bad := map[string]string{
		"wrong audience": is.Token("https://other.example", nil),
		"expired":        is.Sign(map[string]any{"alg": "RS256", "kid": is.KeyID}, map[string]any{"iss": is.URL(), "aud": "https://broker.example", "exp": now - 3600}),
		"no exp":         is.Sign(map[string]any{"alg": "RS256", "kid": is.KeyID}, map[string]any{"iss": is.URL(), "aud": "https://broker.example"}),
		"wrong issuer":   is.Sign(map[string]any{"alg": "RS256", "kid": is.KeyID}, map[string]any{"iss": "https://evil.example", "aud": "https://broker.example", "exp": now + 600}),
		"future nbf":     is.Sign(map[string]any{"alg": "RS256", "kid": is.KeyID}, map[string]any{"iss": is.URL(), "aud": "https://broker.example", "exp": now + 7200, "nbf": now + 3600}),
		"alg none":       noneToken(is.URL()),
		"unknown kid":    is.Sign(map[string]any{"alg": "RS256", "kid": "other"}, map[string]any{"iss": is.URL(), "aud": "https://broker.example", "exp": now + 600}),
	}
	for name, tok := range bad {
		if _, err := v.Verify(ctx, tok); !errors.Is(err, oidc.ErrInvalid) {
			t.Errorf("%s: got %v, want ErrInvalid", name, err)
		}
	}

	good := is.Token("https://broker.example", nil)
	parts := strings.Split(good, ".")
	tampered := parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"`+is.URL()+`","aud":"https://broker.example","exp":9999999999,"repository":"evil/repo"}`)) + "." + parts[2]
	if _, err := v.Verify(ctx, tampered); !errors.Is(err, oidc.ErrInvalid) {
		t.Errorf("tampered claims accepted: %v", err)
	}
}

func noneToken(iss string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"none"}`)) + "." + enc([]byte(`{"iss":"`+iss+`","aud":"https://broker.example","exp":9999999999}`)) + "."
}

func TestSetPicksIssuer(t *testing.T) {
	is, v := setup(t)
	set := oidc.Set{is.URL(): v}
	if _, err := set.Verify(context.Background(), is.Token("https://broker.example", nil)); err != nil {
		t.Fatal(err)
	}
	other := &oidc.Verifier{Issuer: "https://elsewhere.example", Audience: "https://broker.example"}
	if _, err := (oidc.Set{"https://elsewhere.example": other}).Verify(context.Background(), is.Token("https://broker.example", nil)); !errors.Is(err, oidc.ErrInvalid) {
		t.Fatalf("untrusted issuer accepted: %v", err)
	}
}

func TestRefusesPlainHTTPIssuer(t *testing.T) {
	is, _ := setup(t)
	v := &oidc.Verifier{Issuer: is.URL(), Audience: "a"}
	if _, err := v.Verify(context.Background(), is.Token("a", nil)); err == nil || !strings.Contains(err.Error(), "not https") {
		t.Fatalf("plain http issuer used: %v", err)
	}
}

// Package oidctest runs a local OIDC issuer that mints tokens, for tests and local trials.
package oidctest

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"time"
)

// Issuer is a local OIDC issuer with one RSA key.
type Issuer struct {
	Server *httptest.Server
	Key    *rsa.PrivateKey
	KeyID  string
}

// New starts an issuer. Close it with Issuer.Server.Close.
func New() (*Issuer, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	is := &Issuer{Key: key, KeyID: "test-key-1"}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{"issuer": is.URL(), "jwks_uri": is.URL() + "/jwks"})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		pub := is.Key.PublicKey
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "kid": is.KeyID, "use": "sig", "alg": "RS256",
			"n": base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
		}}})
	})
	is.Server = httptest.NewServer(mux)
	return is, nil
}

// URL is the issuer identifier.
func (is *Issuer) URL() string { return is.Server.URL }

// Token mints a token for an audience with extra claims, valid for ten minutes.
func (is *Issuer) Token(audience string, claims map[string]any) string {
	now := time.Now()
	body := map[string]any{"iss": is.URL(), "aud": audience, "iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(10 * time.Minute).Unix()}
	for k, v := range claims {
		body[k] = v
	}
	return is.Sign(map[string]any{"alg": "RS256", "kid": is.KeyID, "typ": "JWT"}, body)
}

// Sign signs any header and body with the issuer key (RS256), for tests that need odd tokens.
func (is *Issuer) Sign(header, body map[string]any) string {
	h, _ := json.Marshal(header)
	b, _ := json.Marshal(body)
	input := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(b)
	digest := sha256.Sum256([]byte(input))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, is.Key, crypto.SHA256, digest[:])
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

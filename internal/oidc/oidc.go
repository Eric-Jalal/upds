// Package oidc verifies OpenID Connect ID tokens issued to CI jobs (GitHub Actions, GitLab,
// Buildkite, any issuer with discovery and a JWKS). Only RS256 and ES256 are accepted, keys come
// from the issuer's published JWKS, and issuer, audience and lifetime are always checked.
package oidc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Claims are a verified token's claims.
type Claims map[string]any

// String returns a string claim, or "".
func (c Claims) String(name string) string {
	switch v := c[name].(type) {
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case bool:
		return fmt.Sprint(v)
	}
	return ""
}

// Leeway tolerates clock skew between the issuer and us.
const Leeway = 60 * time.Second

const maxToken = 16 << 10

// Verifier verifies tokens of one issuer for one audience.
type Verifier struct {
	Issuer   string
	Audience string
	Client   *http.Client
	Now      func() time.Time
	// AllowHTTP permits a plain-http issuer; only for tests against a local issuer.
	AllowHTTP bool

	mu      sync.Mutex
	keys    map[string]crypto.PublicKey
	fetched time.Time
	jwksURI string
}

// ErrInvalid wraps every verification failure.
var ErrInvalid = errors.New("invalid token")

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

type header struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

// Verify checks a token's signature, issuer, audience and lifetime, and returns its claims.
func (v *Verifier) Verify(ctx context.Context, token string) (Claims, error) {
	if len(token) > maxToken {
		return nil, invalid("token too long")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, invalid("not a JWS compact token")
	}
	var h header
	if err := decodePart(parts[0], &h); err != nil {
		return nil, invalid("header: %v", err)
	}
	if h.Alg != "RS256" && h.Alg != "ES256" {
		return nil, invalid("algorithm %q not accepted", h.Alg)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, invalid("signature encoding")
	}
	key, err := v.key(ctx, h.Kid)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := verifySignature(h.Alg, key, digest[:], sig); err != nil {
		return nil, err
	}
	var claims Claims
	if err := decodePart(parts[1], &claims); err != nil {
		return nil, invalid("claims: %v", err)
	}
	if err := v.checkClaims(claims); err != nil {
		return nil, err
	}
	return claims, nil
}

func verifySignature(alg string, key crypto.PublicKey, digest, sig []byte) error {
	switch alg {
	case "RS256":
		k, ok := key.(*rsa.PublicKey)
		if !ok {
			return invalid("key type does not match RS256")
		}
		if rsa.VerifyPKCS1v15(k, crypto.SHA256, digest, sig) != nil {
			return invalid("bad signature")
		}
	case "ES256":
		k, ok := key.(*ecdsa.PublicKey)
		if !ok || k.Curve != elliptic.P256() || len(sig) != 64 {
			return invalid("key type does not match ES256")
		}
		r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
		if !ecdsa.Verify(k, digest, r, s) {
			return invalid("bad signature")
		}
	}
	return nil
}

func (v *Verifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

func (v *Verifier) checkClaims(c Claims) error {
	if iss, _ := c["iss"].(string); iss != v.Issuer {
		return invalid("issuer %q", iss)
	}
	if !audienceContains(c["aud"], v.Audience) {
		return invalid("audience does not include %q", v.Audience)
	}
	now := v.now()
	exp, ok := c["exp"].(float64)
	if !ok {
		return invalid("no exp")
	}
	if now.After(time.Unix(int64(exp), 0).Add(Leeway)) {
		return invalid("expired")
	}
	if nbf, ok := c["nbf"].(float64); ok && now.Add(Leeway).Before(time.Unix(int64(nbf), 0)) {
		return invalid("not valid yet")
	}
	if iat, ok := c["iat"].(float64); ok && now.Add(Leeway).Before(time.Unix(int64(iat), 0)) {
		return invalid("issued in the future")
	}
	return nil
}

func audienceContains(aud any, want string) bool {
	switch a := aud.(type) {
	case string:
		return a == want
	case []any:
		for _, x := range a {
			if s, _ := x.(string); s == want {
				return true
			}
		}
	}
	return false
}

func decodePart(part string, into any) error {
	raw, err := base64.RawURLEncoding.DecodeString(part)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, into)
}

// key returns the issuer key with this id, refreshing the JWKS at most once a minute when the id
// is unknown (keys rotate).
func (v *Verifier) key(ctx context.Context, kid string) (crypto.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if k, ok := v.keys[kid]; ok {
		return k, nil
	}
	if !v.fetched.IsZero() && v.now().Sub(v.fetched) < time.Minute {
		return nil, invalid("unknown key id %q", kid)
	}
	keys, err := v.fetchKeys(ctx)
	v.fetched = v.now()
	if err != nil {
		return nil, fmt.Errorf("fetching the issuer's keys: %w", err)
	}
	v.keys = keys
	if k, ok := v.keys[kid]; ok {
		return k, nil
	}
	return nil, invalid("unknown key id %q", kid)
}

func (v *Verifier) client() *http.Client {
	if v.Client != nil {
		return v.Client
	}
	return &http.Client{Timeout: 10 * time.Second}
}

func (v *Verifier) checkURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Scheme != "https" && !(v.AllowHTTP && u.Scheme == "http") {
		return fmt.Errorf("%s: not https", raw)
	}
	return nil
}

func (v *Verifier) getJSON(ctx context.Context, raw string, into any) error {
	if err := v.checkURL(raw); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return err
	}
	resp, err := v.client().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: HTTP %d", raw, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(into)
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func (v *Verifier) fetchKeys(ctx context.Context) (map[string]crypto.PublicKey, error) {
	if v.jwksURI == "" {
		var disc struct {
			Issuer  string `json:"issuer"`
			JWKSURI string `json:"jwks_uri"`
		}
		if err := v.getJSON(ctx, strings.TrimSuffix(v.Issuer, "/")+"/.well-known/openid-configuration", &disc); err != nil {
			return nil, err
		}
		if disc.Issuer != v.Issuer {
			return nil, fmt.Errorf("discovery document names issuer %q", disc.Issuer)
		}
		v.jwksURI = disc.JWKSURI
	}
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := v.getJSON(ctx, v.jwksURI, &set); err != nil {
		return nil, err
	}
	keys := map[string]crypto.PublicKey{}
	for _, k := range set.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		pub, err := k.public()
		if err != nil {
			continue // skip key types we do not accept
		}
		keys[k.Kid] = pub
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("no usable keys in %s", v.jwksURI)
	}
	return keys, nil
}

func (k jwk) public() (crypto.PublicKey, error) {
	switch k.Kty {
	case "RSA":
		n, err1 := base64.RawURLEncoding.DecodeString(k.N)
		e, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if err1 != nil || err2 != nil || len(e) > 4 {
			return nil, fmt.Errorf("bad RSA key")
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		if pub.N.BitLen() < 2048 || pub.E < 3 {
			return nil, fmt.Errorf("weak RSA key")
		}
		return pub, nil
	case "EC":
		if k.Crv != "P-256" {
			return nil, fmt.Errorf("curve %s", k.Crv)
		}
		x, err1 := base64.RawURLEncoding.DecodeString(k.X)
		y, err2 := base64.RawURLEncoding.DecodeString(k.Y)
		if err1 != nil || err2 != nil {
			return nil, fmt.Errorf("bad EC key")
		}
		pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
		if !pub.Curve.IsOnCurve(pub.X, pub.Y) {
			return nil, fmt.Errorf("EC point not on curve")
		}
		return pub, nil
	}
	return nil, fmt.Errorf("key type %s", k.Kty)
}

// Set verifies tokens from several issuers, each with its own verifier.
type Set map[string]*Verifier

// Verify picks the verifier by the token's (unverified) issuer and verifies the token with it.
func (s Set) Verify(ctx context.Context, token string) (Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, invalid("not a JWS compact token")
	}
	var peek struct {
		Iss string `json:"iss"`
	}
	if err := decodePart(parts[1], &peek); err != nil {
		return nil, invalid("claims: %v", err)
	}
	v, ok := s[peek.Iss]
	if !ok {
		return nil, invalid("issuer %q not trusted", peek.Iss)
	}
	return v.Verify(ctx, token)
}

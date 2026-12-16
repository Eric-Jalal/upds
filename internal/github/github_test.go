package github

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fake is a GitHub with one app installation, one team of 150 members and the sign-in.
type fake struct {
	t        *testing.T
	key      *rsa.PublicKey
	tokens   atomic.Int32
	reads    atomic.Int32
	revoked  atomic.Int32
	verifier string // PKCE verifier the sign-in expects, from the challenge it saw
	members  []string
}

func (f *fake) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /app/installations/42/access_tokens", func(w http.ResponseWriter, r *http.Request) {
		if err := f.checkJWT(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")); err != nil {
			http.Error(w, `{"message":"bad jwt"}`, 401)
			return
		}
		f.tokens.Add(1)
		json.NewEncoder(w).Encode(map[string]any{"token": "inst-token", "expires_at": time.Now().Add(time.Hour)})
	})
	mux.HandleFunc("GET /orgs/acme/teams/approvers/members", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer inst-token" {
			http.Error(w, `{"message":"no"}`, 401)
			return
		}
		f.reads.Add(1)
		var page int
		fmt.Sscan(r.URL.Query().Get("page"), &page)
		out := []map[string]any{}
		for i := (page - 1) * 100; i < len(f.members) && i < page*100; i++ {
			out = append(out, map[string]any{"login": f.members[i], "id": 1000 + i})
		}
		json.NewEncoder(w).Encode(out)
	})
	mux.HandleFunc("GET /repos/acme/infra/commits/{sha}/pulls", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer inst-token" {
			http.Error(w, `{"message":"no"}`, 401)
			return
		}
		if r.PathValue("sha") != strings.Repeat("a", 40) {
			w.Write([]byte("[]"))
			return
		}
		json.NewEncoder(w).Encode([]map[string]any{{"number": 12, "user": map[string]any{"login": "Erin", "id": 5}}})
	})
	mux.HandleFunc("GET /repos/acme/infra/pulls/12/commits", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode([]map[string]any{
			{"author": map[string]any{"login": "Erin", "id": 5}},
			{"author": map[string]any{"login": "frank", "id": 6}},
			{"author": nil}, // an email GitHub cannot link to an account
		})
	})
	mux.HandleFunc("POST /login/oauth/access_token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if r.PostForm.Get("code") != "the-code" || r.PostForm.Get("client_secret") != "s3cret" || b64.EncodeToString(sum[:]) != f.verifier {
			json.NewEncoder(w).Encode(map[string]string{"error": "bad_verification_code"})
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"access_token": "user-token"})
	})
	mux.HandleFunc("GET /user", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer user-token" {
			http.Error(w, `{"message":"no"}`, 401)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"login": "Alice-GH", "id": 7})
	})
	mux.HandleFunc("DELETE /applications/Iv1.client/token", func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); ok && u == "Iv1.client" && p == "s3cret" {
			f.revoked.Add(1)
		}
		w.WriteHeader(204)
	})
	return mux
}

func (f *fake) checkJWT(tok string) error {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return fmt.Errorf("parts")
	}
	sig, _ := b64.DecodeString(parts[2])
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(f.key, crypto.SHA256, sum[:], sig); err != nil {
		return err
	}
	raw, _ := b64.DecodeString(parts[1])
	var c struct {
		Iss      string `json:"iss"`
		Iat, Exp int64
	}
	json.Unmarshal(raw, &c)
	if c.Iss != "12345" || c.Exp-c.Iat > 600 {
		return fmt.Errorf("claims %+v", c)
	}
	return nil
}

func newApp(t *testing.T) (*App, *fake) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pemKey := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
	parsed, err := ParseKey(pemKey)
	if err != nil {
		t.Fatal(err)
	}
	f := &fake{t: t, key: &k.PublicKey}
	for i := 0; i < 150; i++ {
		f.members = append(f.members, fmt.Sprintf("user%d", i))
	}
	f.members = append(f.members, "Alice-GH")
	ts := httptest.NewServer(f.handler())
	t.Cleanup(ts.Close)
	return &App{ID: "12345", InstallationID: 42, Key: parsed, ClientID: "Iv1.client", ClientSecret: "s3cret",
		API: ts.URL, Web: ts.URL}, f
}

func TestTeamMembers(t *testing.T) {
	a, f := newApp(t)
	now := time.Now()
	a.Now = func() time.Time { return now }
	ok, err := a.IsMember(t.Context(), "acme/approvers", 1150) // Alice-GH
	if err != nil || !ok {
		t.Fatalf("%v %v", ok, err)
	}
	if m, _ := a.Members(t.Context(), "acme/approvers"); m[1150] != "alice-gh" || m[1149] != "user149" {
		t.Fatal("second page not read, or logins not lower case")
	}
	if ok, _ := a.IsMember(t.Context(), "acme/approvers", 99); ok {
		t.Fatal("stranger is a member")
	}
	if f.reads.Load() != 2 || f.tokens.Load() != 1 {
		t.Fatalf("reads %d tokens %d: the list and the token are cached", f.reads.Load(), f.tokens.Load())
	}
	// Someone leaves the team: within TeamTTL they are gone.
	f.members = f.members[:150]
	now = now.Add(TeamTTL + time.Second)
	if ok, _ := a.IsMember(t.Context(), "acme/approvers", 1150); ok {
		t.Fatal("removal not seen after the TTL")
	}
	if _, err := a.IsMember(t.Context(), "acme/other", 1150); err == nil {
		t.Fatal("an unknown team must be an error, not an empty team")
	}
	if _, err := a.IsMember(t.Context(), "acme", 1); err == nil {
		t.Fatal("bad team reference")
	}
}

func TestSignIn(t *testing.T) {
	a, f := newApp(t)
	verifier, challenge := PKCE()
	f.verifier = challenge
	u, err := url.Parse(a.AuthorizeURL("https://broker.example/auth/github", "st4te", challenge))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("state") != "st4te" || q.Get("client_id") != "Iv1.client" {
		t.Fatalf("%v", q)
	}
	user, err := a.Exchange(t.Context(), "the-code", verifier, "https://broker.example/auth/github")
	if err != nil || user.Login != "Alice-GH" || user.ID != 7 {
		t.Fatalf("%v %+v", err, user)
	}
	if f.revoked.Load() != 1 {
		t.Fatal("the user token was not revoked after use")
	}
	if _, err := a.Exchange(t.Context(), "the-code", "wrong-verifier", "x"); err == nil {
		t.Fatal("a wrong PKCE verifier was accepted")
	}
}

func TestChangeAuthors(t *testing.T) {
	a, _ := newApp(t)
	authors, prs, err := a.ChangeAuthors(t.Context(), "acme/infra", strings.Repeat("a", 40))
	if err != nil || len(authors) != 2 || authors[0].ID != 5 || authors[1].Login != "frank" || len(prs) != 1 || prs[0] != 12 {
		t.Fatalf("%v %+v %v", err, authors, prs)
	}
	if authors, prs, err := a.ChangeAuthors(t.Context(), "acme/infra", strings.Repeat("b", 40)); err != nil || len(authors)+len(prs) != 0 {
		t.Fatalf("a commit pushed without a pull request: %v %+v", err, authors)
	}
	for _, bad := range [][2]string{{"acme", strings.Repeat("a", 40)}, {"acme/infra", "main"}, {"acme/infra/x", strings.Repeat("a", 40)}} {
		if _, _, err := a.ChangeAuthors(t.Context(), bad[0], bad[1]); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}

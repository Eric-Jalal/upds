package github

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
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
	f.repoHandlers(mux)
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

func sha(c byte) string { return strings.Repeat(string(c), 40) }

// repoHandlers is a policy repository: base bbbb, then commits aaaa (PR 12 by Erin), cccc (does not
// touch the file), dddd (pushed directly by frank), eeee (PR 13, linked to its commit only on the
// second ask), head ffff (the merge).
func (f *fake) repoHandlers(mux *http.ServeMux) {
	auth := func(w http.ResponseWriter, r *http.Request) bool {
		if r.Header.Get("Authorization") != "Bearer inst-token" {
			http.Error(w, `{"message":"Resource not accessible by integration"}`, 403)
			return false
		}
		return true
	}
	mux.HandleFunc("GET /repos/acme/infra/compare/{range}", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) {
			return
		}
		switch r.PathValue("range") {
		case sha('b') + "..." + sha('f'):
			commits := []map[string]string{}
			for _, c := range "acdef" {
				commits = append(commits, map[string]string{"sha": sha(byte(c))})
			}
			json.NewEncoder(w).Encode(map[string]any{"status": "ahead", "total_commits": 5, "commits": commits})
		case sha('9') + "..." + sha('f'):
			json.NewEncoder(w).Encode(map[string]any{"status": "diverged", "total_commits": 2})
		default:
			http.Error(w, `{"message":"Not Found"}`, 404)
		}
	})
	touches := map[byte][]string{'a': {"upds/policy.yaml"}, 'c': {"README.md"}, 'd': {"upds/policy.yaml", "x"}, 'e': {"upds/policy.yaml"}, 'f': {"README.md"}}
	mux.HandleFunc("GET /repos/acme/infra/commits/{sha}", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) {
			return
		}
		c := r.PathValue("sha")
		user := func(login string, id int) map[string]any { return map[string]any{"login": login, "id": id} }
		files := []map[string]string{}
		for _, name := range touches[c[0]] {
			files = append(files, map[string]string{"filename": name})
		}
		out := map[string]any{"sha": c, "files": files, "author": user("Erin", 5), "committer": user("web-flow", 19864447)}
		if c[0] == 'd' {
			out["author"], out["committer"] = user("frank", 6), user("frank", 6)
		}
		json.NewEncoder(w).Encode(out)
	})
	mux.HandleFunc("GET /repos/acme/infra/contents/upds/policy.yaml", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) {
			return
		}
		if r.URL.Query().Get("ref") != sha('f') {
			http.Error(w, `{"message":"Not Found"}`, 404)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"type": "file", "encoding": "base64", "content": "YXBwcm92ZXJz\nOiBbXQo=\n"})
	})
	mux.HandleFunc("GET /repos/acme/infra/commits", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) || r.URL.Query().Get("path") != "upds/policy.yaml" {
			w.Write([]byte("[]"))
			return
		}
		user := func(login string, id int) map[string]any { return map[string]any{"login": login, "id": id} }
		json.NewEncoder(w).Encode([]map[string]any{
			{"sha": sha('e'), "author": user("Erin", 5), "committer": user("web-flow", 19864447)},
			{"sha": sha('d'), "author": user("frank", 6), "committer": user("frank", 6)},
			{"sha": sha('a'), "author": user("Erin", 5), "committer": nil},
			{"sha": sha('1'), "author": user("old", 9), "committer": user("old", 9)}, // before the range
		})
	})
	var mu sync.Mutex
	asks := map[string]int{}
	mux.HandleFunc("GET /repos/acme/infra/commits/{sha}/pulls", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) {
			return
		}
		c := r.PathValue("sha")
		mu.Lock()
		asks[c]++
		n := asks[c]
		mu.Unlock()
		switch {
		case c == sha('a'):
			json.NewEncoder(w).Encode([]map[string]any{{"number": 12, "user": map[string]any{"login": "Erin", "id": 5}}})
		case c == sha('e') && n > 1:
			json.NewEncoder(w).Encode([]map[string]any{{"number": 13, "user": map[string]any{"login": "gail", "id": 7}}})
		default:
			w.Write([]byte("[]"))
		}
	})
	mux.HandleFunc("GET /app/installations/42", func(w http.ResponseWriter, r *http.Request) {
		if err := f.checkJWT(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")); err != nil {
			http.Error(w, `{"message":"bad jwt"}`, 401)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"permissions": map[string]string{"members": "read", "contents": "read"}})
	})
}

func TestFileChanges(t *testing.T) {
	want := `{"commits":["eeeeeeeeeeee","dddddddddddd","aaaaaaaaaaaa"],"pull_requests":[13,12],` +
		`"openers":[{"login":"gail","id":7},{"login":"Erin","id":5}],"committers":[{"login":"frank","id":6}],"direct":["dddddddddddd"]}`
	// Commit by commit (a short range), then through the file's history (a long one): the same.
	for _, limit := range []int{100, 0} {
		a, _ := newApp(t)
		a.RetryWait = time.Millisecond
		detailLimit = limit
		ch, err := a.FileChanges(t.Context(), "acme/infra", "upds/policy.yaml", sha('b'), sha('f'))
		detailLimit = 100
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := json.Marshal(ch); string(got) != want {
			t.Fatalf("limit %d:\ngot  %s\nwant %s", limit, got, want)
		}
	}
	a, _ := newApp(t)
	a.RetryWait = time.Millisecond
	// The proposed text is checked against the file at the commit.
	if d, err := a.FileSHA256(t.Context(), "acme/infra", "upds/policy.yaml", sha('f')); err != nil || d != "a72ce13ad1b91864a471afdff1254ea7ef5445f101db288921285df8ae516656" { // sha256 of "approvers: []\n"
		t.Fatalf("%q %v", d, err)
	}
	var he *HTTPError
	if _, err := a.FileSHA256(t.Context(), "acme/infra", "upds/policy.yaml", sha('a')); !errors.As(err, &he) || he.Status != 404 {
		t.Fatalf("no such file at that commit: %v", err)
	}
	// No base: the file's latest change only.
	if ch, err := a.FileChanges(t.Context(), "acme/infra", "upds/policy.yaml", "", sha('f')); err != nil || strings.Join(ch.Commits, ",") != "eeeeeeeeeeee" {
		t.Fatalf("latest change: %v %+v", err, ch)
	}
	if _, err := a.FileChanges(t.Context(), "acme/infra", "upds/policy.yaml", sha('9'), sha('f')); !errors.Is(err, ErrNotAncestor) {
		t.Fatalf("rewritten history: %v", err)
	}
	if _, err := a.FileChanges(t.Context(), "acme/infra", "upds/policy.yaml", sha('7'), sha('f')); !errors.Is(err, ErrNotAncestor) {
		t.Fatalf("a base GitHub does not know: %v", err)
	}
	for _, bad := range [][3]string{{"acme", "x.yaml", sha('b')}, {"acme/infra", "../x", sha('b')}, {"acme/infra", "x.yaml", "main"}} {
		if _, err := a.FileChanges(t.Context(), bad[0], bad[1], bad[2], sha('f')); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	perms, err := a.Permissions(t.Context())
	if err != nil || perms["members"] != "read" || perms["pull_requests"] != "" {
		t.Fatalf("%v %v", perms, err)
	}
}

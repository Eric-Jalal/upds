// Package github talks to GitHub as a GitHub App, for the approval broker: installation tokens
// to read who is in a team, and the web sign-in (OAuth with PKCE) that proves who a person is.
package github

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// App is a GitHub App installed on the organisation whose teams name the approvers. It needs the
// organisation permission "Members: read" and nothing else.
type App struct {
	// ID is the app's ID or client ID: the issuer of its JWTs.
	ID             string
	InstallationID int64
	Key            *rsa.PrivateKey
	// ClientID and ClientSecret are for the web sign-in.
	ClientID     string
	ClientSecret string
	// API and Web default to https://api.github.com and https://github.com.
	API    string
	Web    string
	Client *http.Client
	Now    func() time.Time
	// RetryWait is the pause before asking again for a commit's pull request (default 2s).
	RetryWait time.Duration

	mu       sync.Mutex
	token    string
	tokenEnd time.Time
	teams    map[string]team
}

type team struct {
	members map[int64]string
	at      time.Time
}

// TeamTTL is how long a team's member list is used before it is read again: removing someone
// from the team takes their approval rights away within this time.
const TeamTTL = time.Minute

func (a *App) api() string {
	if a.API != "" {
		return strings.TrimSuffix(a.API, "/")
	}
	return "https://api.github.com"
}

func (a *App) web() string {
	if a.Web != "" {
		return strings.TrimSuffix(a.Web, "/")
	}
	return "https://github.com"
}

func (a *App) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func (a *App) client() *http.Client {
	if a.Client != nil {
		return a.Client
	}
	return &http.Client{Timeout: 30 * time.Second}
}

// ParseKey reads a GitHub App private key (PEM, PKCS#1 as GitHub issues it, or PKCS#8).
func ParseKey(pemBytes []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("github app key: no PEM block")
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("github app key: %w", err)
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("github app key: not an RSA key")
	}
	return rk, nil
}

var b64 = base64.RawURLEncoding

// jwt signs the app's own short token (RS256), which buys installation tokens.
func (a *App) jwt() (string, error) {
	if a.Key == nil || a.ID == "" {
		return "", errors.New("github app: id and key are required")
	}
	now := a.now().Unix()
	head, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT"})
	// GitHub allows a clock skew: issued a minute ago, valid for nine minutes.
	claims, _ := json.Marshal(map[string]any{"iat": now - 60, "exp": now + 9*60, "iss": a.ID})
	signing := b64.EncodeToString(head) + "." + b64.EncodeToString(claims)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, a.Key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return signing + "." + b64.EncodeToString(sig), nil
}

// installationToken returns a token of the app's installation, kept until shortly before it ends.
func (a *App) installationToken(ctx context.Context) (string, error) {
	a.mu.Lock()
	if a.token != "" && a.now().Before(a.tokenEnd.Add(-5*time.Minute)) {
		t := a.token
		a.mu.Unlock()
		return t, nil
	}
	a.mu.Unlock()
	j, err := a.jwt()
	if err != nil {
		return "", err
	}
	var out struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	u := fmt.Sprintf("%s/app/installations/%d/access_tokens", a.api(), a.InstallationID)
	if err := a.do(ctx, http.MethodPost, u, "Bearer "+j, nil, &out); err != nil {
		return "", fmt.Errorf("github installation token: %w", err)
	}
	if out.Token == "" {
		return "", errors.New("github installation token: empty answer")
	}
	a.mu.Lock()
	a.token, a.tokenEnd = out.Token, out.ExpiresAt
	a.mu.Unlock()
	return out.Token, nil
}

// SplitTeam splits "org/team-slug".
func SplitTeam(ref string) (org, slug string, ok bool) {
	org, slug, ok = strings.Cut(ref, "/")
	return org, slug, ok && org != "" && slug != "" && !strings.ContainsAny(slug, "/?#%") && !strings.ContainsAny(org, "?#%")
}

// IsMember reports whether a GitHub user (by ID, which a rename does not change) is in a team
// ("org/slug"), child teams included. The list is read at most once a TeamTTL; an error means
// "not known", and callers refuse.
func (a *App) IsMember(ctx context.Context, teamRef string, id int64) (bool, error) {
	members, err := a.Members(ctx, teamRef)
	if err != nil {
		return false, err
	}
	_, ok := members[id]
	return ok, nil
}

// Members returns a team's members, child teams included: GitHub user ID to login (lower case).
func (a *App) Members(ctx context.Context, teamRef string) (map[int64]string, error) {
	org, slug, ok := SplitTeam(teamRef)
	if !ok {
		return nil, fmt.Errorf("team %q: want org/team-slug", teamRef)
	}
	key := strings.ToLower(teamRef)
	a.mu.Lock()
	if t, ok := a.teams[key]; ok && a.now().Sub(t.at) < TeamTTL {
		a.mu.Unlock()
		return t.members, nil
	}
	a.mu.Unlock()
	tok, err := a.installationToken(ctx)
	if err != nil {
		return nil, err
	}
	members := map[int64]string{}
	for page := 1; page <= 50; page++ {
		var list []struct {
			Login string `json:"login"`
			ID    int64  `json:"id"`
		}
		u := fmt.Sprintf("%s/orgs/%s/teams/%s/members?per_page=100&page=%d", a.api(), url.PathEscape(org), url.PathEscape(slug), page)
		if err := a.do(ctx, http.MethodGet, u, "Bearer "+tok, nil, &list); err != nil {
			return nil, fmt.Errorf("github team %s: %w", teamRef, err)
		}
		for _, m := range list {
			if m.ID != 0 {
				members[m.ID] = strings.ToLower(m.Login)
			}
		}
		if len(list) < 100 {
			break
		}
	}
	a.mu.Lock()
	if a.teams == nil {
		a.teams = map[string]team{}
	}
	a.teams[key] = team{members: members, at: a.now()}
	a.mu.Unlock()
	return members, nil
}

// Author is a GitHub account.
type Author struct {
	Login string `json:"login"`
	ID    int64  `json:"id"`
}

// HTTPError is an answer from GitHub other than success.
type HTTPError struct {
	Status  int
	Message string
}

func (e *HTTPError) Error() string { return fmt.Sprintf("HTTP %d: %s", e.Status, e.Message) }

// FileChanges says who changed a file between two commits, as far as GitHub knows.
type FileChanges struct {
	// Commits changed the file in the range (short SHAs, newest first).
	Commits []string `json:"commits"`
	// PullRequests brought those commits in; Openers opened them. An opener is the GitHub
	// account that opened the pull request: reliable.
	PullRequests []int    `json:"pull_requests,omitempty"`
	Openers      []Author `json:"openers,omitempty"`
	// Committers are the commits' authors and committers that GitHub links to accounts. They
	// come from git metadata, which whoever makes a commit chooses: an addition, not a proof.
	Committers []Author `json:"committers,omitempty"`
	// Direct are the commits that came in through no pull request.
	Direct []string `json:"direct,omitempty"`
}

// Limits of FileChanges: commits between the two, and commits in the file's history read.
const (
	MaxRange       = 1000
	MaxFileHistory = 1000
)

// webFlow is the account GitHub commits merges made on its website as.
const webFlow = "web-flow"

// ErrNotAncestor: the range's base is not an ancestor of its head (a rewritten history, another
// branch, a commit GitHub no longer has), so the range cannot be read.
var ErrNotAncestor = errors.New("not an ancestor")

// detailLimit: ranges up to this many commits are checked commit by commit (exact, whatever the
// file's history); longer ones through the file's history.
var detailLimit = 100

// FileChanges returns the commits that changed path in repo ("owner/repo") after base and up to
// head, with the pull requests they came through and who opened them. base must be an ancestor
// of head (else ErrNotAncestor). With base "", only the file's latest change up to head is read
// (the range is not known). It needs the repository permissions Contents: read and Pull
// requests: read.
func (a *App) FileChanges(ctx context.Context, repo, path, base, head string) (*FileChanges, error) {
	api, err := a.repoAPI(repo)
	if err != nil || base != "" && !hexSHA(base) || !hexSHA(head) || !cleanPath(path) {
		return nil, fmt.Errorf("changes of %s in %s %s...%s: want owner/repo, a file path and commit SHAs", path, repo, base, head)
	}
	tok, err := a.installationToken(ctx)
	if err != nil {
		return nil, err
	}
	get := func(u string, into any) error { return a.do(ctx, http.MethodGet, u, "Bearer "+tok, nil, into) }

	type commit struct {
		SHA       string  `json:"sha"`
		Author    *Author `json:"author"`
		Committer *Author `json:"committer"`
		Files     []struct {
			Filename         string `json:"filename"`
			PreviousFilename string `json:"previous_filename"`
		} `json:"files"`
	}
	var touching []commit
	if base == "" {
		var list []commit
		u := fmt.Sprintf("%s/commits?sha=%s&path=%s&per_page=1", api, head, url.QueryEscape(path))
		if err := get(u, &list); err != nil {
			return nil, fmt.Errorf("history of %s: %w", path, err)
		}
		touching = list[:min(1, len(list))]
	} else {
		// The commits in the range.
		var inRange []string
		for page := 1; ; page++ {
			var cmp struct {
				Status       string `json:"status"`
				TotalCommits int    `json:"total_commits"`
				Commits      []struct {
					SHA string `json:"sha"`
				} `json:"commits"`
			}
			err := get(fmt.Sprintf("%s/compare/%s...%s?per_page=100&page=%d", api, base, head, page), &cmp)
			var he *HTTPError
			if errors.As(err, &he) && he.Status == 404 {
				return nil, fmt.Errorf("%w: GitHub does not know %s", ErrNotAncestor, base[:12])
			}
			if err != nil {
				return nil, fmt.Errorf("comparing %s...%s: %w", base[:12], head[:12], err)
			}
			if cmp.Status != "ahead" {
				return nil, fmt.Errorf("%w: %s is %s of %s", ErrNotAncestor, head[:12], cmp.Status, base[:12])
			}
			if cmp.TotalCommits > MaxRange {
				return nil, fmt.Errorf("%d commits since %s: more than %d to check", cmp.TotalCommits, base[:12], MaxRange)
			}
			for _, c := range cmp.Commits {
				inRange = append(inRange, c.SHA)
			}
			if len(cmp.Commits) < 100 || len(inRange) >= cmp.TotalCommits {
				break
			}
		}
		if len(inRange) <= detailLimit {
			// Each commit's own list of changed files: exact, however long the file's history.
			for i := len(inRange) - 1; i >= 0; i-- {
				var c commit
				if err := get(api+"/commits/"+inRange[i], &c); err != nil {
					return nil, fmt.Errorf("commit %s: %w", inRange[i][:12], err)
				}
				if len(c.Files) >= 300 {
					touching = append(touching, c) // too many files to list: taken as changing it
					continue
				}
				for _, f := range c.Files {
					if f.Filename == path || f.PreviousFilename == path {
						touching = append(touching, c)
						break
					}
				}
			}
		} else {
			// A long range: the file's history, kept where it is in the range.
			want := map[string]bool{}
			for _, s := range inRange {
				want[s] = true
			}
			for page := 1; ; page++ {
				var list []commit
				u := fmt.Sprintf("%s/commits?sha=%s&path=%s&per_page=100&page=%d", api, head, url.QueryEscape(path), page)
				if err := get(u, &list); err != nil {
					return nil, fmt.Errorf("history of %s: %w", path, err)
				}
				for _, c := range list {
					if want[c.SHA] {
						touching = append(touching, c)
					}
				}
				if len(list) < 100 {
					break
				}
				if page*100 >= MaxFileHistory {
					return nil, fmt.Errorf("%d commits since %s, and the history of %s is longer than %d commits", len(inRange), base[:12], path, MaxFileHistory)
				}
			}
		}
	}

	out := &FileChanges{}
	seen := map[int64]bool{}
	add := func(list *[]Author, u *Author) {
		if u != nil && u.ID != 0 && u.Login != webFlow && !seen[u.ID] {
			seen[u.ID] = true
			*list = append(*list, Author{Login: u.Login, ID: u.ID})
		}
	}
	prSeen := map[int]bool{}
	retries := 3 // asks again for a missing pull request, shared by the whole range
	for _, c := range touching {
		out.Commits = append(out.Commits, c.SHA[:12])
		pulls, err := a.pullsOf(ctx, get, api, c.SHA, &retries)
		if err != nil {
			return nil, err
		}
		if len(pulls) == 0 {
			out.Direct = append(out.Direct, c.SHA[:12])
		}
		for _, pr := range pulls {
			if !prSeen[pr.Number] {
				prSeen[pr.Number] = true
				out.PullRequests = append(out.PullRequests, pr.Number)
			}
			add(&out.Openers, pr.User)
		}
	}
	// Committers after openers, so a person appears once, as the more reliable kind.
	for _, c := range touching {
		add(&out.Committers, c.Author)
		add(&out.Committers, c.Committer)
	}
	return out, nil
}

// FileSHA256 returns the SHA-256 (hex) of a file's content at a commit. It needs Contents: read.
func (a *App) FileSHA256(ctx context.Context, repo, path, ref string) (string, error) {
	api, err := a.repoAPI(repo)
	if err != nil || !hexSHA(ref) || !cleanPath(path) {
		return "", fmt.Errorf("file %s in %s at %s: want owner/repo, a file path and a commit SHA", path, repo, ref)
	}
	tok, err := a.installationToken(ctx)
	if err != nil {
		return "", err
	}
	parts := strings.Split(path, "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	var f struct {
		Type     string `json:"type"`
		Encoding string `json:"encoding"`
		Content  string `json:"content"`
	}
	if err := a.do(ctx, http.MethodGet, api+"/contents/"+strings.Join(parts, "/")+"?ref="+ref, "Bearer "+tok, nil, &f); err != nil {
		return "", fmt.Errorf("file %s at %s: %w", path, ref[:12], err)
	}
	if f.Type != "file" || f.Encoding != "base64" {
		return "", fmt.Errorf("%s at %s is not a file of up to 1 MB", path, ref[:12])
	}
	raw, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(f.Content, "\n", ""))
	if err != nil {
		return "", fmt.Errorf("file %s: %w", path, err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func (a *App) repoAPI(repo string) (string, error) {
	owner, name, ok := strings.Cut(repo, "/")
	if !ok || owner == "" || name == "" || strings.ContainsAny(owner+name, "/?#%") {
		return "", fmt.Errorf("repository %q: want owner/repo", repo)
	}
	return fmt.Sprintf("%s/repos/%s/%s", a.api(), url.PathEscape(owner), url.PathEscape(name)), nil
}

type pull struct {
	Number int     `json:"number"`
	User   *Author `json:"user"`
}

// pullsOf returns the pull requests that brought a commit in. GitHub links a commit to its pull
// request a moment after the merge, so an empty answer is asked again, while retries (shared by
// the range) last, before it is believed.
func (a *App) pullsOf(ctx context.Context, get func(string, any) error, api, sha string, retries *int) ([]pull, error) {
	for {
		var pulls []pull
		if err := get(api+"/commits/"+sha+"/pulls?per_page=100", &pulls); err != nil {
			return nil, fmt.Errorf("pull requests of %s: %w", sha[:12], err)
		}
		if len(pulls) > 0 || *retries <= 0 {
			return pulls, nil
		}
		*retries--
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(a.retryWait()):
		}
	}
}

func (a *App) retryWait() time.Duration {
	if a.RetryWait > 0 {
		return a.RetryWait
	}
	return 2 * time.Second
}

// Permissions returns the permissions of the app's installation, to check its setup.
func (a *App) Permissions(ctx context.Context) (map[string]string, error) {
	j, err := a.jwt()
	if err != nil {
		return nil, err
	}
	var inst struct {
		Permissions map[string]string `json:"permissions"`
	}
	if err := a.do(ctx, http.MethodGet, fmt.Sprintf("%s/app/installations/%d", a.api(), a.InstallationID), "Bearer "+j, nil, &inst); err != nil {
		return nil, err
	}
	return inst.Permissions, nil
}

func cleanPath(p string) bool {
	if p == "" || len(p) > 512 || strings.HasPrefix(p, "/") || strings.ContainsAny(p, "\\\x00?#") {
		return false
	}
	for _, part := range strings.Split(p, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

func hexSHA(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// PKCE returns a random verifier and its S256 challenge.
func PKCE() (verifier, challenge string) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	verifier = b64.EncodeToString(b)
	sum := sha256.Sum256([]byte(verifier))
	return verifier, b64.EncodeToString(sum[:])
}

// AuthorizeURL is where a person signs in with GitHub. state binds the answer to the browser
// that asked; challenge is the PKCE S256 challenge.
func (a *App) AuthorizeURL(redirect, state, challenge string) string {
	q := url.Values{"client_id": {a.ClientID}, "redirect_uri": {redirect}, "state": {state},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"}, "allow_signup": {"false"}}
	return a.web() + "/login/oauth/authorize?" + q.Encode()
}

// User is a signed-in GitHub user.
type User struct {
	Login string `json:"login"`
	ID    int64  `json:"id"`
}

// Exchange turns the sign-in's code into the user's identity. The user token is used once, to
// read who they are, and then revoked.
func (a *App) Exchange(ctx context.Context, code, verifier, redirect string) (*User, error) {
	form := url.Values{"client_id": {a.ClientID}, "client_secret": {a.ClientSecret}, "code": {code},
		"redirect_uri": {redirect}, "code_verifier": {verifier}}
	var tok struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	if err := a.doForm(ctx, a.web()+"/login/oauth/access_token", form, &tok); err != nil {
		return nil, fmt.Errorf("github sign-in: %w", err)
	}
	if tok.AccessToken == "" {
		return nil, fmt.Errorf("github sign-in: %s %s", tok.Error, tok.Description)
	}
	var u User
	err := a.do(ctx, http.MethodGet, a.api()+"/user", "Bearer "+tok.AccessToken, nil, &u)
	a.revokeUserToken(tok.AccessToken)
	if err != nil {
		return nil, fmt.Errorf("github user: %w", err)
	}
	if u.Login == "" || u.ID == 0 {
		return nil, errors.New("github user: no login")
	}
	return &u, nil
}

// revokeUserToken deletes a user token the broker no longer needs (best effort).
func (a *App) revokeUserToken(token string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	body, _ := json.Marshal(map[string]string{"access_token": token})
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, a.api()+"/applications/"+url.PathEscape(a.ClientID)+"/token", bytes.NewReader(body))
	if err != nil {
		return
	}
	req.SetBasicAuth(a.ClientID, a.ClientSecret)
	header(req)
	if resp, err := a.client().Do(req); err == nil {
		resp.Body.Close()
	}
}

func header(req *http.Request) {
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "upds-broker")
}

func (a *App) do(ctx context.Context, method, u, auth string, body, into any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return err
	}
	header(req)
	req.Header.Set("Authorization", auth)
	return a.send(req, into)
}

func (a *App) doForm(ctx context.Context, u string, form url.Values, into any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "upds-broker")
	return a.send(req, into)
}

func (a *App) send(req *http.Request, into any) error {
	resp, err := a.client().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		var e struct {
			Message string `json:"message"`
		}
		json.Unmarshal(raw, &e)
		return &HTTPError{Status: resp.StatusCode, Message: e.Message}
	}
	return json.Unmarshal(raw, into)
}

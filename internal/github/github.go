// Package github talks to GitHub as a GitHub App, for the approval broker: installation tokens
// to read who is in a team, the web sign-in (OAuth with PKCE) that proves who a person is, and
// the answer to a deployment protection rule, by which GitHub holds a job with no runner.
package github

import (
	"bytes"
	"context"
	"crypto"
	"crypto/hmac"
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
	"strconv"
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
	// RateLimited: GitHub refused for its rate limits (403 or 429), not for permissions.
	RateLimited bool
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
	// Direct are the commits that came in through no pull request: who made them is not known
	// reliably.
	Direct []string `json:"direct,omitempty"`
	// Others are commits in pull requests that name someone other than the pull request's opener
	// as author or committer (or no account at all): someone besides the opener may have made
	// them, so who changed the file is not known in full.
	Others []string `json:"others,omitempty"`
	// Committers are the commits' authors and committers that GitHub links to accounts: git
	// metadata, chosen by whoever commits. Shown, not proof.
	Committers []Author `json:"committers,omitempty"`
	// Partial says why the range could not be read in full ("" when it was): then Commits are the
	// newest that could be read, or the file's latest change only.
	Partial string `json:"partial,omitempty"`
}

// Limits of FileChanges: commits read in each of the file's two histories, and commits in the
// range whose pull requests are looked up.
const MaxFileHistory = 3000

var MaxChanges = 200

// webFlow is the account GitHub commits merges made on its website as.
const webFlow = "web-flow"

type histCommit struct {
	SHA    string `json:"sha"`
	Author *Author
	Commit *Author
}

// FileChanges returns the commits that changed path in repo ("owner/repo") since base, up to
// head, with the pull requests they came through and who opened them: the commits in the file's
// history from head that are not in its history from base. When that cannot be read in full,
// Partial says why and the newest changes that could be read are returned (with base "", or a
// history rewritten since base, the file's latest change). It needs the repository permissions
// Contents: read and Pull requests: read.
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
	latest := func(why string) (*FileChanges, error) {
		list, _, err := a.history(get, api, path, head, 1)
		if err != nil {
			return nil, err
		}
		out, err := a.whoChanged(ctx, get, api, list)
		if out != nil {
			out.Partial = why
		}
		return out, err
	}
	if base == "" {
		return latest("there is no commit to read the change from")
	}
	fromHead, full, err := a.history(get, api, path, head, MaxFileHistory)
	if err != nil {
		return nil, err
	}
	fromBase, fullBase, err := a.history(get, api, path, base, MaxFileHistory)
	var he *HTTPError
	if errors.As(err, &he) && (he.Status == 404 || he.Status == 422) {
		return latest(fmt.Sprintf("GitHub does not know commit %.12s", base))
	}
	if err != nil {
		return nil, err
	}
	old := map[string]bool{}
	for _, c := range fromBase {
		old[c.SHA] = true
	}
	inHead := map[string]bool{}
	for _, c := range fromHead {
		inHead[c.SHA] = true
	}
	// The file's history at base must still be in its history at head; if its latest change is
	// not, the history was rewritten (or base is on another branch).
	if len(fromBase) > 0 && !inHead[fromBase[0].SHA] {
		return latest(fmt.Sprintf("the change %.12s is not in the history at %.12s (rewritten, or another branch)", fromBase[0].SHA, head))
	}
	var touching []histCommit
	for _, c := range fromHead {
		if !old[c.SHA] {
			touching = append(touching, c)
		}
	}
	partial := ""
	if !full || !fullBase {
		// Commits past the window of either history may show as changes: more people kept from
		// approving, never fewer.
		partial = fmt.Sprintf("the history of %s is longer than %d commits", path, MaxFileHistory)
	}
	if len(touching) > MaxChanges {
		partial = fmt.Sprintf("%d commits changed %s since %.12s; the newest %d were checked", len(touching), path, base, MaxChanges)
		touching = touching[:MaxChanges]
	}
	out, err := a.whoChanged(ctx, get, api, touching)
	if out != nil {
		out.Partial = partial
	}
	return out, err
}

// history lists the commits that changed path, newest first, from ref, up to max. full is false
// when there were more.
func (a *App) history(get func(string, any) error, api, path, ref string, max int) ([]histCommit, bool, error) {
	var out []histCommit
	per := min(100, max)
	for page := 1; ; page++ {
		var list []struct {
			SHA       string  `json:"sha"`
			Author    *Author `json:"author"`
			Committer *Author `json:"committer"`
		}
		u := fmt.Sprintf("%s/commits?sha=%s&path=%s&per_page=%d&page=%d", api, ref, url.QueryEscape(path), per, page)
		if err := get(u, &list); err != nil {
			return nil, false, fmt.Errorf("history of %s at %.12s: %w", path, ref, err)
		}
		for _, c := range list {
			out = append(out, histCommit{SHA: c.SHA, Author: c.Author, Commit: c.Committer})
		}
		if len(list) < per {
			return out, true, nil
		}
		if len(out) >= max {
			return out[:max], false, nil
		}
	}
}

// pullRetries is how many times every commit that showed no pull request is asked again (all
// together, after a pause): GitHub links a commit to its pull request a moment after the merge.
const pullRetries = 2

// whoChanged looks up the pull requests of the commits (eight at a time) and sorts out who
// opened, authored and committed them.
func (a *App) whoChanged(ctx context.Context, get func(string, any) error, api string, touching []histCommit) (*FileChanges, error) {
	pulls := make([][]pull, len(touching))
	ask := func(idx []int) error {
		errs := make([]error, len(touching))
		var wg sync.WaitGroup
		sem := make(chan struct{}, 8)
		for _, i := range idx {
			wg.Add(1)
			sem <- struct{}{}
			go func() {
				defer func() { <-sem; wg.Done() }()
				var list []pull
				if err := get(api+"/commits/"+touching[i].SHA+"/pulls?per_page=100", &list); err != nil {
					errs[i] = fmt.Errorf("pull requests of %.12s: %w", touching[i].SHA, err)
					return
				}
				pulls[i] = list
			}()
		}
		wg.Wait()
		return errors.Join(errs...)
	}
	all := make([]int, len(touching))
	for i := range all {
		all[i] = i
	}
	if err := ask(all); err != nil {
		return nil, err
	}
	for round := 0; round < pullRetries; round++ {
		var none []int
		for i := range touching {
			if len(pulls[i]) == 0 {
				none = append(none, i)
			}
		}
		if len(none) == 0 {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(a.retryWait()):
		}
		if err := ask(none); err != nil {
			return nil, err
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
	for i, c := range touching {
		out.Commits = append(out.Commits, c.SHA[:12])
		if len(pulls[i]) == 0 {
			out.Direct = append(out.Direct, c.SHA[:12])
		} else if !madeByOpener(c, pulls[i]) {
			out.Others = append(out.Others, c.SHA[:12])
		}
		for _, pr := range pulls[i] {
			if !prSeen[pr.Number] {
				prSeen[pr.Number] = true
				out.PullRequests = append(out.PullRequests, pr.Number)
			}
			add(&out.Openers, pr.User)
		}
	}
	for _, c := range touching {
		add(&out.Committers, c.Author)
		add(&out.Committers, c.Commit)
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

// madeByOpener reports whether a commit names only an opener of its pull requests as author and
// committer (GitHub's own web-flow committer aside). A commit naming nobody GitHub knows does not
// count as the opener's.
func madeByOpener(c histCommit, pulls []pull) bool {
	opener := map[int64]bool{}
	for _, pr := range pulls {
		if pr.User != nil {
			opener[pr.User.ID] = true
		}
	}
	if c.Author == nil || !opener[c.Author.ID] {
		return false
	}
	return c.Commit == nil || c.Commit.Login == webFlow || opener[c.Commit.ID]
}

func (a *App) retryWait() time.Duration {
	if a.RetryWait > 0 {
		return a.RetryWait
	}
	return 2 * time.Second
}

// Permissions returns the permissions of the app's installation, to check its setup.
func (a *App) Permissions(ctx context.Context) (map[string]string, error) {
	perms, _, err := a.Setup(ctx)
	return perms, err
}

// Setup returns the permissions of the app's installation and the events it is subscribed to.
func (a *App) Setup(ctx context.Context) (permissions map[string]string, events []string, err error) {
	j, err := a.jwt()
	if err != nil {
		return nil, nil, err
	}
	var inst struct {
		Permissions map[string]string `json:"permissions"`
		Events      []string          `json:"events"`
	}
	if err := a.do(ctx, http.MethodGet, fmt.Sprintf("%s/app/installations/%d", a.api(), a.InstallationID), "Bearer "+j, nil, &inst); err != nil {
		return nil, nil, err
	}
	return inst.Permissions, inst.Events, nil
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
		limited := resp.StatusCode == 429 || resp.StatusCode == 403 &&
			(resp.Header.Get("X-Ratelimit-Remaining") == "0" || resp.Header.Get("Retry-After") != "" || strings.Contains(strings.ToLower(e.Message), "rate limit"))
		return &HTTPError{Status: resp.StatusCode, Message: e.Message, RateLimited: limited}
	}
	if into == nil {
		return nil // an answer with nothing in it, as 204 No Content
	}
	return json.Unmarshal(raw, into)
}

// Deployment protection: the app is a custom deployment protection rule of an environment.
// GitHub holds a job that names the environment, with no runner, sends the app a
// deployment_protection_rule event, and starts the job when the app says approved.
//
// For this the app needs the repository permissions "Deployments: read and write" and "Actions:
// read", and is subscribed to the event "Deployment protection rule". With "Actions: read" it
// also asks which attempt a run is in.

// Signed reports whether a webhook delivery is GitHub's: the header X-Hub-Signature-256 holds
// "sha256=" and the HMAC-SHA256 of the body as it came, under the webhook's secret, in
// hexadecimal digits. An empty secret signs nothing.
func Signed(secret, body []byte, header string) bool {
	given, ok := strings.CutPrefix(header, "sha256=")
	if !ok || len(secret) == 0 {
		return false
	}
	want, err := hex.DecodeString(given)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	return hmac.Equal(mac.Sum(nil), want)
}

// CallbackRun reads the workflow run out of an event's deployment_callback_url. The address has
// to be this GitHub's own, for that repository: the run is taken from it, and the address
// itself is never called.
func (a *App) CallbackRun(callback, repo string) (int64, error) {
	api, err := a.repoAPI(repo)
	if err != nil {
		return 0, err
	}
	rest, ok := strings.CutPrefix(callback, api+"/actions/runs/")
	run, tail, _ := strings.Cut(rest, "/")
	if !ok || tail != "deployment_protection_rule" || run == "" || len(run) > 18 || strings.Trim(run, "0123456789") != "" || run[0] == '0' {
		return 0, fmt.Errorf("the callback address is not %s/actions/runs/<run>/deployment_protection_rule", api)
	}
	return strconv.ParseInt(run, 10, 64)
}

// RunAttempt asks GitHub which attempt a workflow run is in: 1 for a run that was never run
// again. A job GitHub holds belongs to the attempt the run is in when GitHub asks about it.
func (a *App) RunAttempt(ctx context.Context, repo string, run int64) (int, error) {
	api, err := a.repoAPI(repo)
	if err != nil {
		return 0, err
	}
	if run <= 0 {
		return 0, fmt.Errorf("no workflow run")
	}
	tok, err := a.installationToken(ctx)
	if err != nil {
		return 0, err
	}
	var out struct {
		Attempt int `json:"run_attempt"`
	}
	if err := a.do(ctx, http.MethodGet, fmt.Sprintf("%s/actions/runs/%d", api, run), "Bearer "+tok, nil, &out); err != nil {
		return 0, fmt.Errorf("github workflow run: %w", err)
	}
	if out.Attempt < 1 {
		return 0, fmt.Errorf("github workflow run %d: the answer names no attempt", run)
	}
	return out.Attempt, nil
}

// ReviewDeployment answers the app's own deployment protection rule for one workflow run and
// environment. state is "approved" or "rejected". With no state the comment is a status report,
// which leaves the job waiting.
func (a *App) ReviewDeployment(ctx context.Context, repo string, run int64, environment, state, comment string) error {
	api, err := a.repoAPI(repo)
	if err != nil {
		return err
	}
	if run <= 0 || environment == "" || (state != "" && state != "approved" && state != "rejected") || (state == "" && comment == "") {
		return fmt.Errorf("a review needs a run, an environment, and approved, rejected or a comment")
	}
	body := map[string]string{"environment_name": environment}
	if state != "" {
		body["state"] = state
	}
	if comment != "" {
		body["comment"] = comment
	}
	tok, err := a.installationToken(ctx)
	if err != nil {
		return err
	}
	return a.do(ctx, http.MethodPost, fmt.Sprintf("%s/actions/runs/%d/deployment_protection_rule", api, run), "Bearer "+tok, body, nil)
}

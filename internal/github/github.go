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

// Author is a GitHub user who wrote part of a change.
type Author struct {
	Login string `json:"login"`
	ID    int64  `json:"id"`
}

// ChangeAuthors returns who wrote the change a commit came from, with the pull requests it came
// through: the authors of the pull requests that introduced the commit ("owner/repo"), and the
// authors of their commits (those GitHub can link to an account). A commit pushed without a pull
// request has none. It needs the repository permission "Pull requests: read".
func (a *App) ChangeAuthors(ctx context.Context, repo, sha string) ([]Author, []int, error) {
	owner, name, ok := strings.Cut(repo, "/")
	if !ok || owner == "" || name == "" || strings.ContainsAny(name, "/?#%") || !hexSHA(sha) {
		return nil, nil, fmt.Errorf("change %s@%s: want owner/repo and a commit SHA", repo, sha)
	}
	tok, err := a.installationToken(ctx)
	if err != nil {
		return nil, nil, err
	}
	base := fmt.Sprintf("%s/repos/%s/%s", a.api(), url.PathEscape(owner), url.PathEscape(name))
	var pulls []struct {
		Number int     `json:"number"`
		User   *Author `json:"user"`
	}
	if err := a.do(ctx, http.MethodGet, base+"/commits/"+sha+"/pulls?per_page=100", "Bearer "+tok, nil, &pulls); err != nil {
		return nil, nil, fmt.Errorf("pull requests of %s: %w", sha, err)
	}
	seen := map[int64]bool{}
	var authors []Author
	add := func(u *Author) {
		if u != nil && u.ID != 0 && !seen[u.ID] {
			seen[u.ID] = true
			authors = append(authors, Author{Login: u.Login, ID: u.ID})
		}
	}
	var numbers []int
	for _, pr := range pulls {
		numbers = append(numbers, pr.Number)
		add(pr.User)
		// A pull request lists at most 250 commits.
		for page := 1; page <= 3; page++ {
			var commits []struct {
				Author *Author `json:"author"`
			}
			u := fmt.Sprintf("%s/pulls/%d/commits?per_page=100&page=%d", base, pr.Number, page)
			if err := a.do(ctx, http.MethodGet, u, "Bearer "+tok, nil, &commits); err != nil {
				return nil, nil, fmt.Errorf("commits of pull request %d: %w", pr.Number, err)
			}
			for _, c := range commits {
				add(c.Author)
			}
			if len(commits) < 100 {
				break
			}
		}
	}
	return authors, numbers, nil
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
		return fmt.Errorf("HTTP %s: %s", strconv.Itoa(resp.StatusCode), e.Message)
	}
	return json.Unmarshal(raw, into)
}

package broker

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Eric-Jalal/upds/internal/github"
	"github.com/Eric-Jalal/upds/internal/totp"
)

const teamConfig = `
public_url: https://broker.example
store: memory
issuers:
  - issuer: ISSUER
github: {app_id: "1", installation_id: 2, client_id: Iv1.test, actions_issuer: ISSUER}
approvers:
  - name: alice
    login: alice-gh
teams: [acme/sre]
targets:
  - name: prod
    platform: gcp
    gcp:
      project: my-project
      member: serviceAccount:apply@my-project.iam.gserviceaccount.com
    claims:
      repository: acme/infra
    approvers: [alice, "team:acme/SRE"]
    approvals: 1
    approvals_risky: 1
    distinct_approver: true
`

type fakeTeams struct {
	mu      sync.Mutex
	members map[string]map[int64]string
	fail    error
}

func (f *fakeTeams) Members(_ context.Context, team string) (map[int64]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return nil, f.fail
	}
	m, ok := f.members[team]
	if !ok {
		return nil, errors.New("no such team")
	}
	return m, nil
}

func (f *fakeTeams) set(team string, id int64, login string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if login == "" {
		delete(f.members[team], id)
		return
	}
	f.members[team][id] = login
}

func teamFixture(t *testing.T, config string) (*fixture, *fakeTeams) {
	f := newFixture(t, config)
	teams := &fakeTeams{members: map[string]map[int64]string{"acme/sre": {301: "carol-gh"}}}
	f.svc.Teams = teams
	return f, teams
}

// enrollMember records a team member as an enrolled approver, as a sign-in would.
func enrollMember(t *testing.T, f *fixture, name string, id int64, login string) {
	t.Helper()
	if err := updateApprover(t.Context(), f.svc.Store, name, f.now, func(a *Approver) error {
		a.GitHubID, a.GitHubLogin, a.TOTPSecret = id, login, "sealed"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestTeamMemberDecides(t *testing.T) {
	f, teams := teamFixture(t, teamConfig)
	ctx := t.Context()
	enrollMember(t, f, "carol-gh", 301, "Carol-GH")
	in := planInput(t, "../../examples/gcp-app/plan-create.json")
	req, _, err := f.svc.Create(ctx, f.token(map[string]any{"actor": "dave-gh", "actor_id": "400"}), in)
	if err != nil {
		t.Fatal(err)
	}
	if names, _ := f.svc.deciders(ctx, mustPolicy(t, f), req); strings.Join(names, ",") != "alice,carol-gh" {
		t.Fatalf("deciders: %v", names)
	}
	// Someone enrolled who is in no team decides nothing.
	enrollMember(t, f, "mallory", 999, "mallory")
	if _, err := approve(f, req, "mallory"); status(err) != 403 {
		t.Fatalf("mallory: %v", err)
	}
	// carol leaves the team: she may not decide any more.
	teams.set("acme/sre", 301, "")
	if _, err := approve(f, req, "carol-gh"); status(err) != 403 {
		t.Fatalf("carol after leaving: %v", err)
	}
	teams.set("acme/sre", 301, "carol-gh")
	r, err := approve(f, req, "carol-gh")
	if err != nil || r.Status != StatusGranted {
		t.Fatalf("%v %+v", err, r)
	}
	// GitHub unreadable: nobody from a team can be checked, so the decision is refused.
	req2, _, _ := f.svc.Create(ctx, f.token(map[string]any{"actor": "dave-gh", "run_id": "2"}), in)
	teams.fail = errors.New("github down")
	if _, err := approve(f, req2, "carol-gh"); status(err) != 503 {
		t.Fatalf("github down: %v", err)
	}
}

func TestTeamMemberCannotApproveOwnRunAfterRename(t *testing.T) {
	f, _ := teamFixture(t, teamConfig)
	enrollMember(t, f, "carol-gh", 301, "carol-gh")
	// carol renamed her GitHub account: the run's actor is the new login, the ID is the same.
	req, _, err := f.svc.Create(t.Context(), f.token(map[string]any{"actor": "carol-new", "actor_id": "301"}), planInput(t, "../../examples/gcp-app/plan-create.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := approve(f, req, "carol-gh"); status(err) != 403 || !strings.Contains(err.Error(), "started this run") {
		t.Fatalf("self approval after a rename: %v", err)
	}
}

func TestTeamApprovalStopsCountingWhenTheyLeave(t *testing.T) {
	f, teams := teamFixture(t, strings.Replace(teamConfig, "approvals: 1\n    approvals_risky: 1", "approvals: 2\n    approvals_risky: 2", 1))
	teams.set("acme/sre", 302, "erin-gh")
	enrollMember(t, f, "carol-gh", 301, "carol-gh")
	enrollMember(t, f, "erin-gh", 302, "erin-gh")
	req, _, _ := f.svc.Create(t.Context(), f.token(map[string]any{"actor": "dave-gh"}), planInput(t, "../../examples/gcp-app/plan-create.json"))
	approve(f, req, "carol-gh")
	teams.set("acme/sre", 301, "")
	if r, _ := approve(f, req, "erin-gh"); r.Status != StatusPending {
		t.Fatalf("carol's approval counted after she left the team: %s", r.Status)
	}
	if r, _ := approve(f, req, "alice"); r.Status != StatusGranted {
		t.Fatalf("%s", r.Status)
	}
}

func TestTeamConfigChecks(t *testing.T) {
	for name, c := range map[string]string{
		"team not in teams": strings.Replace(teamConfig, `"team:acme/SRE"`, `"team:acme/ops"`, 1),
		"no github app":     strings.Replace(teamConfig, "github: {app_id: \"1\", installation_id: 2, client_id: Iv1.test, actions_issuer: ISSUER}\n", "", 1),
		"bad team":          strings.Replace(teamConfig, "teams: [acme/sre]", "teams: [acme]", 1),
		"github no client":  strings.Replace(teamConfig, ", client_id: Iv1.test", "", 1),
		"github_id twice":   strings.Replace(teamConfig, "    login: alice-gh\n", "    login: alice-gh\n    github_id: 5\n  - name: bob\n    login: bob-gh\n    github_id: 5\n", 1),
	} {
		if _, err := ParseConfig([]byte(strings.ReplaceAll(c, "ISSUER", "https://issuer.example"))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Teams only, no named approvers: a valid policy; admins default to the teams, two approvals.
	p, err := ParsePolicy([]byte(`
teams: [acme/sre]
admins: {proposers: {repository: acme/policy}}
targets:
  - name: prod
    platform: aws
    aws: {role: apply}
    claims: {repository: acme/infra}
    approvals: 2
`))
	if err != nil || p.Admins.Approvals != 2 || p.Target("prod").ApprovalsRisky != 2 {
		t.Fatalf("%v %+v", err, p)
	}
	// A store broker without the app refuses a proposal that names teams.
	f := policyFixture(t)
	withTeams := strings.Replace(testPolicy, "targets:", "teams: [acme/sre]\ntargets:", 1)
	if _, _, err := f.svc.Propose(t.Context(), f.proposerToken(nil), ProposeInput{Policy: withTeams}); status(err) != 422 {
		t.Fatalf("teams without an app: %v", err)
	}
}

// fakeSignIn is GitHub's sign-in: it checks the PKCE verifier against the challenge it saw.
type fakeSignIn struct {
	challenge string
	user      github.User
}

func (f *fakeSignIn) AuthorizeURL(redirect, state, challenge string) string {
	f.challenge = challenge
	return "https://github.example/login/oauth/authorize?" + url.Values{"state": {state}, "redirect_uri": {redirect}}.Encode()
}

func (f *fakeSignIn) Exchange(_ context.Context, code, verifier, _ string) (*github.User, error) {
	sum := sha256.Sum256([]byte(verifier))
	if code != "ok" || base64.RawURLEncoding.EncodeToString(sum[:]) != f.challenge {
		return nil, errors.New("bad_verification_code")
	}
	u := f.user
	return &u, nil
}

func TestSignInEnrollsFirstFactor(t *testing.T) {
	f, _ := teamFixture(t, teamConfig)
	srv, c := newServer(t, f)
	gh := &fakeSignIn{user: github.User{Login: "Carol-GH", ID: 301}}
	srv.SignIn = gh
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(path string, cookie *http.Cookie) (*http.Response, string) {
		req, _ := http.NewRequest("GET", c.base+path, nil)
		if cookie != nil {
			req.AddCookie(cookie)
		}
		resp, err := noRedirect.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp, readAll(t, resp)
	}
	// signIn runs the redirect and the callback, as the browser would.
	signIn := func(method string) (int, string) {
		resp, _ := get("/enroll/github?method="+method, nil)
		if resp.StatusCode != 303 {
			t.Fatalf("start: %d", resp.StatusCode)
		}
		loc, _ := url.Parse(resp.Header.Get("Location"))
		var ck *http.Cookie
		for _, k := range resp.Cookies() {
			if k.Name == signInCookie {
				ck = k
			}
		}
		if ck == nil || !ck.HttpOnly || ck.SameSite != http.SameSiteLaxMode {
			t.Fatalf("cookie: %+v", ck)
		}
		resp, page := get("/enroll/github/callback?code=ok&state="+loc.Query().Get("state"), ck)
		return resp.StatusCode, page
	}

	if _, page := get("/enroll", nil); !strings.Contains(page, "Sign in with GitHub") {
		t.Fatalf("start page:\n%s", page)
	}
	code, page := signIn("totp")
	if code != 200 || !strings.Contains(page, "Add a one-time code for carol-gh") {
		t.Fatalf("callback: %d\n%s", code, page)
	}
	token := between(page, `data-enroll="`, `"`)
	st, begin := c.do("POST", "/enroll/begin", origin, "", map[string]string{"token": token})
	if st != 200 {
		t.Fatalf("begin: %d %v", st, begin)
	}
	now, _ := totp.Code(begin["secret"].(string), totp.Counter(f.now))
	if st, out := c.do("POST", "/enroll/finish?session="+begin["session"].(string), origin, "", map[string]string{"code": now}); st != 200 {
		t.Fatalf("finish: %d %v", st, out)
	}
	a, _ := loadApprover(t.Context(), f.svc.Store, "carol-gh")
	if a.GitHubID != 301 || a.GitHubLogin != "Carol-GH" || a.TOTPSecret == "" {
		t.Fatalf("record: %+v", a)
	}
	if !strings.Contains(strings.Join(f.notes, "\n"), "carol-gh enrolled a one-time code app after signing in with GitHub as Carol-GH") {
		t.Fatalf("enrollment not announced: %v", f.notes)
	}
	// A second sign-in cannot add a factor: that needs an operator's link.
	if code, page := signIn("passkey"); code != 409 || !strings.Contains(page, "has a passkey or code already") {
		t.Fatalf("second sign-in: %d\n%s", code, page)
	}
	// Someone in no team, or named in the policy, cannot enroll.
	gh.user = github.User{Login: "mallory", ID: 999}
	if code, page := signIn("passkey"); code != 403 || !strings.Contains(page, "is not an approver here") {
		t.Fatalf("stranger: %d\n%s", code, page)
	}
	// A named approver's login alone proves nothing (it can be freed and claimed): without
	// github_id in the policy, they enroll with an operator's link.
	gh.user = github.User{Login: "ALICE-gh", ID: 77}
	if code, page := signIn("passkey"); code != 403 || !strings.Contains(page, "without github_id") {
		t.Fatalf("named approver by login: %d\n%s", code, page)
	}
	// A GitHub user named policy cannot take the reserved name.
	f.svc.Teams.(*fakeTeams).set("acme/sre", 66, "policy")
	gh.user = github.User{Login: "policy", ID: 66}
	if code, page := signIn("passkey"); code != 409 || !strings.Contains(page, "reserved") {
		t.Fatalf("reserved name: %d\n%s", code, page)
	}
	// An operator's link adds a second device for a team member.
	tok := srv.Keys.EnrollToken(Enrollment{Approver: "carol-gh", Method: "passkey", Expires: time.Now().Add(time.Minute), Nonce: newToken(16)})
	if st, out := c.do("POST", "/enroll/begin", origin, "", map[string]string{"token": tok}); st != 200 {
		t.Fatalf("operator link for a team member: %d %v", st, out)
	}
	tok = srv.Keys.EnrollToken(Enrollment{Approver: "mallory", Method: "passkey", Expires: time.Now().Add(time.Minute), Nonce: newToken(16)})
	if st, _ := c.do("POST", "/enroll/begin", origin, "", map[string]string{"token": tok}); st != 403 {
		t.Fatalf("operator link for nobody: %d", st)
	}
	// The answer must come back to the browser and the session that asked.
	if resp, _ := get("/enroll/github/callback?code=ok&state=x", nil); resp.StatusCode != 400 {
		t.Fatalf("no cookie: %d", resp.StatusCode)
	}
	resp, _ := get("/enroll/github?method=passkey", nil)
	ck := resp.Cookies()[0]
	if resp, _ := get("/enroll/github/callback?code=ok&state=wrong", ck); resp.StatusCode != 400 {
		t.Fatalf("wrong state: %d", resp.StatusCode)
	}
	if resp, _ := get("/enroll/github/callback?code=ok&state=wrong", ck); resp.StatusCode != 400 {
		t.Fatalf("session reused: %d", resp.StatusCode)
	}
}

func between(s, from, to string) string {
	i := strings.Index(s, from)
	if i < 0 {
		return ""
	}
	s = s[i+len(from):]
	if j := strings.Index(s, to); j >= 0 {
		return s[:j]
	}
	return s
}

func mustPolicy(t *testing.T, f *fixture) *Policy {
	t.Helper()
	p, err := f.svc.Policy(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// A name enrolled by one GitHub user and later given to another login in the policy decides
// nothing until an operator resets it.
func TestNamedApproverTakenFromTeamMember(t *testing.T) {
	cfg := strings.Replace(teamConfig, "  - name: alice\n    login: alice-gh\n", "  - name: alice\n    login: alice-gh\n  - name: carol-gh\n    login: someone-else\n", 1)
	cfg = strings.Replace(cfg, `approvers: [alice, "team:acme/SRE"]`, `approvers: [alice, carol-gh, "team:acme/SRE"]`, 1)
	f, _ := teamFixture(t, cfg)
	enrollMember(t, f, "carol-gh", 301, "carol-gh")
	req, _, err := f.svc.Create(t.Context(), f.token(map[string]any{"actor": "dave-gh"}), planInput(t, "../../examples/gcp-app/plan-create.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := approve(f, req, "carol-gh"); status(err) != 403 {
		t.Fatalf("a team member's factors acted as another named approver: %v", err)
	}
	if err := ResetApprover(t.Context(), f.svc.Store, "carol-gh"); err != nil {
		t.Fatal(err)
	}
	if a, _ := loadApprover(t.Context(), f.svc.Store, "carol-gh"); a.GitHubID != 0 || a.enrolled() {
		t.Fatalf("reset leaves %+v", a)
	}
}

func TestNamedApproverPinnedSignIn(t *testing.T) {
	f, _ := teamFixture(t, strings.Replace(teamConfig, "    login: alice-gh\n", "    login: alice-gh\n    github_id: 77\n", 1))
	p := mustPolicy(t, f)
	if name, err := f.svc.approverForGitHub(t.Context(), p, "alice-renamed", 77); err != nil || name != "alice" {
		t.Fatalf("pinned by ID: %q %v", name, err)
	}
	if _, err := f.svc.approverForGitHub(t.Context(), p, "alice-gh", 78); status(err) != 403 || !strings.Contains(err.Error(), "pinned to another") {
		t.Fatalf("someone else holding the login: %v", err)
	}
}

// Review finding: a proposal that adds a team says so, as a loosening change.
func TestPolicyNotesTeams(t *testing.T) {
	old, _ := ParsePolicy([]byte(testPolicy))
	next, err := ParsePolicy([]byte(strings.Replace(testPolicy, "targets:", "teams: [acme/everyone]\ntargets:", 1)))
	if err != nil {
		t.Fatal(err)
	}
	ns := policyNotes(old, next)
	if len(ns) != 1 || !ns[0].Weakens || !strings.Contains(ns[0].Text, "approver team acme/everyone added") {
		t.Fatalf("%+v", ns)
	}
	if ns := policyNotes(next, old); len(ns) != 1 || ns[0].Weakens || !strings.Contains(ns[0].Text, "removed") {
		t.Fatalf("%+v", ns)
	}
}

// Review findings: GitHub unreadable does not stop named approvers, and one unreadable team does
// not stop the members of another.
func TestUnreadableTeams(t *testing.T) {
	cfg := strings.Replace(teamConfig, "teams: [acme/sre]", "teams: [acme/sre, acme/gone]", 1)
	cfg = strings.Replace(cfg, "approvals: 1\n    approvals_risky: 1", "approvals: 2\n    approvals_risky: 2", 1)
	cfg = strings.Replace(cfg, `approvers: [alice, "team:acme/SRE"]`, `approvers: [alice, bob, "team:acme/SRE"]`, 1)
	cfg = strings.Replace(cfg, "    login: alice-gh\n", "    login: alice-gh\n  - name: bob\n    login: bob-gh\n", 1)
	f, teams := teamFixture(t, cfg) // acme/gone is unknown to GitHub: every read of it fails
	enrollMember(t, f, "carol-gh", 301, "carol-gh")
	in := planInput(t, "../../examples/gcp-app/plan-create.json")
	req, _, err := f.svc.Create(t.Context(), f.token(map[string]any{"actor": "dave-gh"}), in)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := approve(f, req, "carol-gh"); err != nil || r.Status != StatusPending {
		t.Fatalf("a member of a readable team: %v %+v", err, r)
	}
	// Now GitHub is down: carol's approval cannot be checked and does not count, but alice and bob
	// still decide, and the code form still lists them.
	teams.fail = errors.New("github down")
	if names, err := f.svc.deciders(t.Context(), mustPolicy(t, f), req); err != nil || strings.Join(names, ",") != "alice,bob" {
		t.Fatalf("deciders while GitHub is down: %v %v", names, err)
	}
	if r, err := approve(f, req, "alice"); err != nil || r.Status != StatusPending {
		t.Fatalf("alice while GitHub is down: %v %+v", err, r)
	}
	if r, err := approve(f, req, "bob"); err != nil || r.Status != StatusGranted {
		t.Fatalf("bob: %v %+v", err, r)
	}
}

// Review finding: the self check compares logins too, and IDs only for runs of the app's GitHub.
func TestStartedByAcrossIssuers(t *testing.T) {
	f, _ := teamFixture(t, strings.Replace(teamConfig, ", actions_issuer: ISSUER", ", actions_issuer: https://ghe.example/_services/token", 1))
	enrollMember(t, f, "carol-gh", 301, "carol-gh")
	// A run from another GitHub: its actor_id is from another ID space, the login is hers.
	req, _, err := f.svc.Create(t.Context(), f.token(map[string]any{"actor": "carol-gh", "actor_id": "17"}), planInput(t, "../../examples/gcp-app/plan-create.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := approve(f, req, "carol-gh"); status(err) != 403 {
		t.Fatalf("own run from another issuer: %v", err)
	}
	// Someone else's run whose actor_id happens to equal her ID on another GitHub: no match.
	req, _, _ = f.svc.Create(t.Context(), f.token(map[string]any{"actor": "dave", "actor_id": "301", "run_id": "2"}), planInput(t, "../../examples/gcp-app/plan-create.json"))
	if r, err := approve(f, req, "carol-gh"); err != nil || r.Status != StatusGranted {
		t.Fatalf("another person's run: %v %+v", err, r)
	}
}

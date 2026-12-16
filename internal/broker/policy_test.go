package broker

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Eric-Jalal/upds/internal/github"
	"github.com/Eric-Jalal/upds/internal/totp"
)

const storeConfig = `
public_url: https://broker.example
store: memory
issuers:
  - issuer: ISSUER
policy: store
`

const testPolicy = `
approvers:
  - name: alice
    login: alice-gh
  - name: bob
    login: bob-gh
  - name: carol
    login: carol-gh
admins:
  approvers: [alice, bob, carol]
  approvals: 2
  proposers:
    repository: acme/policy
    ref: refs/heads/main
targets:
  - name: prod
    platform: gcp
    gcp:
      project: my-project
      member: serviceAccount:apply@my-project.iam.gserviceaccount.com
    claims:
      repository: acme/infra
      ref: refs/heads/*
    approvals: 1
    approvals_risky: 1
`

func policyFixture(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t, storeConfig)
	if _, err := SetPolicy(t.Context(), f.svc.Store, []byte(testPolicy), "first policy", f.now, true); err != nil {
		t.Fatal(err)
	}
	return f
}

// proposerToken is a token of the policy repository's main branch, started by dave.
func (f *fixture) proposerToken(claims map[string]any) string {
	base := map[string]any{"sub": "repo:acme/policy:ref:refs/heads/main", "repository": "acme/policy", "ref": "refs/heads/main",
		"run_id": "900", "actor": "dave-gh", "sha": "def456"}
	for k, v := range claims {
		base[k] = v
	}
	return f.issuer.Token("https://broker.example", base)
}

func (f *fixture) propose(t *testing.T, policy string, claims map[string]any) *Request {
	t.Helper()
	r, _, err := f.svc.Propose(t.Context(), f.proposerToken(claims), ProposeInput{Policy: policy})
	if err != nil {
		t.Fatal(err)
	}
	if r == nil {
		t.Fatal("no proposal made")
	}
	return r
}

func approve(f *fixture, r *Request, who string) (*Request, error) {
	return f.svc.Decide(context.Background(), r.ID, Decision{Approver: who, Method: "totp", At: f.now}, true, r.Hash)
}

func TestPolicyNeedsInit(t *testing.T) {
	f := newFixture(t, storeConfig)
	_, _, err := f.svc.Create(t.Context(), f.token(nil), planInput(t, "../../examples/gcp-app/plan-create.json"))
	if status(err) != 503 || !strings.Contains(err.Error(), "policy init") {
		t.Fatalf("a broker with no policy must say so: %v", err)
	}
	if _, err := SetPolicy(t.Context(), f.svc.Store, []byte(testPolicy), "", f.now, true); err == nil {
		t.Fatal("a policy set without a reason")
	}
	if _, err := SetPolicy(t.Context(), f.svc.Store, []byte(testPolicy), "first", f.now, true); err != nil {
		t.Fatal(err)
	}
	if _, err := SetPolicy(t.Context(), f.svc.Store, []byte(testPolicy), "again", f.now, true); err == nil {
		t.Fatal("init over an existing policy")
	}
	if p, err := f.svc.Policy(t.Context()); err != nil || p.Version != 1 || p.Target("prod") == nil {
		t.Fatalf("%v %+v", err, p)
	}
}

func TestPolicyProposeApproveApply(t *testing.T) {
	f := policyFixture(t)
	ctx := t.Context()
	next := strings.Replace(testPolicy, "  - name: carol\n    login: carol-gh\n", "  - name: carol\n    login: carol-gh\n  - name: erin\n    login: erin-gh\n", 1)
	next = strings.Replace(next, "approvals: 1\n    approvals_risky: 1", "approvals: 1\n    approvals_risky: 1\n    ttl: 45m", 1)
	r := f.propose(t, next, nil)
	if r.Status != StatusPending || r.Needed != 2 || r.Policy.From != 1 {
		t.Fatalf("%+v", r)
	}
	notes := []string{}
	for _, n := range r.Policy.Notes {
		notes = append(notes, n.Text)
	}
	joined := strings.Join(notes, "\n")
	if !strings.Contains(joined, "approver erin added") || !strings.Contains(joined, "ttl 30m0s → 45m0s") || r.Policy.Weakens() != 2 {
		t.Fatalf("notes: %v (weakens %d)", notes, r.Policy.Weakens())
	}
	if len(f.notes) != 1 || !strings.Contains(f.notes[0], "proposes policy version 2") {
		t.Fatalf("announcement: %v", f.notes)
	}
	// erin is not an approver yet, so cannot approve the change that adds her.
	if _, err := approve(f, r, "erin"); status(err) != 403 {
		t.Fatalf("erin: %v", err)
	}
	if r, _ = approve(f, r, "alice"); r.Status != StatusPending {
		t.Fatalf("one approval of two applied it: %s", r.Status)
	}
	if _, err := approve(f, r, "alice"); status(err) != 409 {
		t.Fatalf("alice twice: %v", err)
	}
	r, err := approve(f, r, "bob")
	if err != nil || r.Status != StatusApplied || r.Policy.Version != 2 {
		t.Fatalf("%v %+v", err, r)
	}
	p, _ := f.svc.Policy(ctx)
	if p.Version != 2 || p.Approver("erin") == nil || time.Duration(p.Target("prod").TTL) != 45*time.Minute {
		t.Fatalf("policy in force: %+v", p)
	}
	rec, _ := CurrentPolicy(ctx, f.svc.Store)
	if rec.Proposal != r.ID || strings.Join(rec.By, ",") != "alice,bob" || !strings.Contains(rec.Source, "acme/policy") {
		t.Fatalf("record: %+v", rec)
	}
	var v1 PolicyRecord
	if _, err := getJSON(ctx, f.svc.Store, policyVersionKey(1), &v1); err != nil || v1.By[0] != "operator" {
		t.Fatalf("history: %v %+v", err, v1)
	}
	// Proposing the same text again changes nothing.
	if again, _, err := f.svc.Propose(ctx, f.proposerToken(nil), ProposeInput{Policy: next}); err != nil || again != nil {
		t.Fatalf("unchanged text made a proposal: %v %+v", err, again)
	}
}

func TestPolicyProposalRefusals(t *testing.T) {
	f := policyFixture(t)
	ctx := t.Context()
	for name, c := range map[string]struct {
		claims map[string]any
		policy string
		want   int
	}{
		"other repository": {map[string]any{"repository": "acme/infra"}, testPolicy + "\n", 403},
		"other branch":     {map[string]any{"ref": "refs/heads/feature"}, testPolicy + "\n", 403},
		"broken policy":    {nil, "approvers: []\n", 422},
		"unknown field":    {nil, testPolicy + "surprise: 1\n", 422},
		"wildcard target":  {nil, strings.Replace(testPolicy, "repository: acme/infra", "repository: \"*/*\"", 1), 422},
		"admin no login":   {nil, strings.Replace(testPolicy, "  - name: carol\n    login: carol-gh\n", "  - name: carol\n", 1), 422},
		"too big":          {nil, testPolicy + "#" + strings.Repeat("x", maxPolicySize), 413},
	} {
		_, _, err := f.svc.Propose(ctx, f.proposerToken(c.claims), ProposeInput{Policy: c.policy})
		if status(err) != c.want {
			t.Errorf("%s: want %d, got %v", name, c.want, err)
		}
	}
	// The proposer may not approve their own change, even as an admin.
	r := f.propose(t, testPolicy+"# carol proposes\n", map[string]any{"actor": "carol-gh"})
	if _, err := approve(f, r, "carol"); status(err) != 403 || !strings.Contains(err.Error(), "proposed this change") {
		t.Fatalf("self approval: %v", err)
	}
	// A broker with the policy in its configuration file takes no proposals.
	file := newFixture(t, testConfig)
	if _, _, err := file.svc.Propose(ctx, file.proposerToken(nil), ProposeInput{Policy: testPolicy}); status(err) != 409 {
		t.Fatalf("file mode: %v", err)
	}
}

func TestPolicyAdminsOnly(t *testing.T) {
	f := policyFixture(t)
	only := strings.Replace(testPolicy, "approvers: [alice, bob, carol]\n  approvals: 2", "approvers: [alice, bob]\n  approvals: 1", 1)
	r := f.propose(t, only, nil)
	// Lowering the approvals a change needs is itself decided under the current rule: two.
	if r, _ = approve(f, r, "alice"); r.Status != StatusPending {
		t.Fatalf("one approval applied a change that needs two: %s", r.Status)
	}
	if r, _ = approve(f, r, "bob"); r.Status != StatusApplied {
		t.Fatalf("%+v", r)
	}
	// carol is an approver of grants but no longer an admin.
	r = f.propose(t, testPolicy, nil)
	if _, err := approve(f, r, "carol"); status(err) != 403 {
		t.Fatalf("carol decided on a policy change: %v", err)
	}
	if !strings.Contains(r.Policy.Notes[0].Text, "admins") {
		t.Fatalf("notes: %+v", r.Policy.Notes)
	}
}

func TestPolicyStaleAndSuperseded(t *testing.T) {
	f := policyFixture(t)
	ctx := t.Context()
	first := f.propose(t, testPolicy+"# one\n", nil)
	second := f.propose(t, testPolicy+"# two\n", nil)
	if got, _ := f.svc.Get(ctx, first.ID); got.Status != StatusSuperseded {
		t.Fatalf("an older proposal must lapse when a newer one comes: %s", got.Status)
	}
	if _, err := approve(f, first, "alice"); status(err) != 409 {
		t.Fatalf("approving a superseded proposal: %v", err)
	}
	// The operator changes the policy while the second waits: it applies to version 1 only.
	if _, err := SetPolicy(ctx, f.svc.Store, []byte(testPolicy+"# operator\n"), "emergency", f.now, false); err != nil {
		t.Fatal(err)
	}
	resp, err := http.Get(newServerURL(t, f) + "/r/" + second.ID)
	if err != nil {
		t.Fatal(err)
	}
	if page := readAll(t, resp); !strings.Contains(page, "superseded: the policy became version 2") || strings.Contains(page, `id="decide"`) {
		t.Fatalf("a lapsed proposal must not offer a decision:\n%s", page)
	}
	r, err := approve(f, second, "alice")
	if err != nil || r.Status != StatusSuperseded || !strings.Contains(r.Events[len(r.Events)-1].What, "version 2") {
		t.Fatalf("stale proposal: %v %+v", err, r)
	}
	// The store refuses a write onto a version the proposal was not made against.
	third := f.propose(t, testPolicy+"# three\n", nil)
	update(ctx, f.svc.Store, "requests/"+third.ID+".json", func(x *Request) error { x.Status = StatusGranting; return nil })
	SetPolicy(ctx, f.svc.Store, []byte(testPolicy+"# operator again\n"), "again", f.now, false)
	third, _ = f.svc.Get(ctx, third.ID)
	if out, err := f.svc.applyPolicy(ctx, third); err != nil || out.Status != StatusSuperseded {
		t.Fatalf("conditional write: %v %+v", err, out)
	}
	if p, _ := f.svc.Policy(ctx); p.Version != 3 {
		t.Fatalf("version %d", p.Version)
	}
}

func TestPolicyChangeAppliesToPendingRequests(t *testing.T) {
	f := policyFixture(t)
	ctx := t.Context()
	two := strings.Replace(testPolicy, "approvals: 1\n    approvals_risky: 1", "approvals: 2\n    approvals_risky: 2", 1)
	if _, err := SetPolicy(ctx, f.svc.Store, []byte(two), "two approvals", f.now, false); err != nil {
		t.Fatal(err)
	}
	req, _, err := f.svc.Create(ctx, f.token(map[string]any{"actor": "dave-gh"}), planInput(t, "../../examples/gcp-app/plan-create.json"))
	if err != nil {
		t.Fatal(err)
	}
	if r, err := approve(f, req, "alice"); err != nil || r.Status != StatusPending {
		t.Fatalf("%v %+v", err, r)
	}
	// alice leaves: her approval stops counting and she may not decide any more.
	gone := strings.Replace(two, "  - name: alice\n    login: alice-gh\n", "", 1)
	gone = strings.Replace(gone, "approvers: [alice, bob, carol]", "approvers: [bob, carol]", 1)
	p := f.propose(t, gone, nil)
	approve(f, p, "bob")
	if p, _ = approve(f, p, "carol"); p.Status != StatusApplied {
		t.Fatalf("%+v", p)
	}
	if r, _ := approve(f, req, "bob"); r.Status != StatusPending {
		t.Fatalf("alice's approval still counted after she left: %s", r.Status)
	}
	if r, err := approve(f, req, "carol"); err != nil || r.Status != StatusGranted {
		t.Fatalf("%v %+v", err, r)
	}
	// The target goes away while its grant is live: the grant is still taken away.
	other := strings.Replace(gone, "  - name: prod\n", "  - name: staging\n", 1)
	p = f.propose(t, other, nil)
	approve(f, p, "bob")
	approve(f, p, "carol")
	if pol, _ := f.svc.Policy(ctx); pol.Target("prod") != nil {
		t.Fatal("prod still in force")
	}
	r, err := f.svc.Done(ctx, req.ID, mustPoll(t, f, req))
	if err != nil || r.Status != StatusRevoked || len(f.granter.revoked) != 1 {
		t.Fatalf("revoke after the target left: %v %+v", err, r)
	}
}

// mustPoll finds a request's poll token the way the pipeline would know it: tests keep the hash
// only, so give the request a known token.
func mustPoll(t *testing.T, f *fixture, r *Request) string {
	t.Helper()
	poll := newToken(32)
	if _, err := update(t.Context(), f.svc.Store, "requests/"+r.ID+".json", func(x *Request) error {
		x.PollHash = digest(poll)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return poll
}

func TestPolicySweepFinishesApply(t *testing.T) {
	f := policyFixture(t)
	ctx := t.Context()
	r := f.propose(t, testPolicy+"# swept\n", nil)
	// An instance wrote the policy and stopped before recording the proposal as applied.
	update(ctx, f.svc.Store, "requests/"+r.ID+".json", func(x *Request) error { x.Status = StatusGranting; return nil })
	_, ver, _ := f.svc.Store.Get(ctx, policyKey)
	putJSON(ctx, f.svc.Store, policyKey, &PolicyRecord{Version: 2, YAML: r.Policy.YAML, SHA256: r.Policy.SHA256, Proposal: r.ID, By: []string{"alice", "bob"}}, ver)
	f.now = f.now.Add(2 * time.Hour)
	if err := f.svc.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.svc.Get(ctx, r.ID); got.Status != StatusApplied || got.Policy.Version != 2 {
		t.Fatalf("%+v", got)
	}
	// A pending proposal past its deadline expires.
	late := f.propose(t, testPolicy+"# late\n", nil)
	f.now = f.now.Add(2 * time.Hour)
	f.svc.Sweep(ctx)
	if got, _ := f.svc.Get(ctx, late.ID); got.Status != StatusExpired {
		t.Fatalf("%s", got.Status)
	}
}

func TestPolicyNotes(t *testing.T) {
	old, err := ParsePolicy([]byte(testPolicy))
	if err != nil {
		t.Fatal(err)
	}
	weak := strings.NewReplacer(
		"      ref: refs/heads/*\n", "",
		"approvals: 1\n    approvals_risky: 1", "approvals: 1\n    approvals_risky: 1\n    extra: [storage.objects.get]\n    plan_reads: auto\n    max_ttl: 2h",
		"approvals: 2\n  proposers", "approvals: 1\n  proposers",
		"member: serviceAccount:apply@", "member: serviceAccount:other@",
	).Replace(testPolicy)
	next, err := ParsePolicy([]byte(weak))
	if err != nil {
		t.Fatal(err)
	}
	ns := policyNotes(old, next)
	for _, want := range []string{"approvals per change 2 → 1", "no longer requires ref", "also carries storage.objects.get",
		"plan_reads approve → auto", "max_ttl 1h0m0s → 2h0m0s", "grants go to serviceAccount:other@"} {
		found := false
		for _, n := range ns {
			if strings.Contains(n.Text, want) {
				found = true
				if !n.Weakens {
					t.Errorf("%q must be marked as loosening", n.Text)
				}
			}
		}
		if !found {
			t.Errorf("no note %q in %+v", want, ns)
		}
	}
	// Tightening is not marked.
	strict := strings.Replace(testPolicy, "approvals: 1\n    approvals_risky: 1", "approvals: 2\n    approvals_risky: 2\n    deny_risky: true", 1)
	tight, _ := ParsePolicy([]byte(strict))
	for _, n := range policyNotes(old, tight) {
		if n.Weakens {
			t.Errorf("%q marked as loosening", n.Text)
		}
	}
	if ns := policyNotes(old, old); len(ns) != 1 || !strings.Contains(ns[0].Text, "no change in effect") {
		t.Errorf("%+v", ns)
	}
}

func TestLineDiff(t *testing.T) {
	a := "a\nb\nc\nd\ne\nf\ng\nh\ni\nj\n"
	b := "a\nb\nc\nd\nE\nf\ng\nh\ni\nj\nk\n"
	got := []string{}
	for _, d := range lineDiff(a, b) {
		got = append(got, d.Op+d.Text)
	}
	want := "~1 unchanged line| b| c| d|-e|+E| f| g| h| i| j|+k"
	if strings.Join(got, "|") != want {
		t.Fatalf("got  %s\nwant %s", strings.Join(got, "|"), want)
	}
	if d := lineDiff("", "x\n"); len(d) != 1 || d[0].Op != "+" {
		t.Fatalf("%+v", d)
	}
}

func TestPolicyProposalThroughThePage(t *testing.T) {
	f := policyFixture(t)
	srv, c := newServer(t, f)
	secrets := map[string]string{}
	for _, who := range []string{"alice", "bob"} {
		token := srv.Keys.EnrollToken(Enrollment{Approver: who, Method: "totp", Expires: time.Now().Add(15 * time.Minute), Nonce: newToken(16)})
		_, begin := c.do("POST", "/enroll/begin", origin, "", map[string]string{"token": token})
		secrets[who] = begin["secret"].(string)
		code, _ := totp.Code(secrets[who], totp.Counter(f.now))
		if st, out := c.do("POST", "/enroll/finish?session="+begin["session"].(string), origin, "", map[string]string{"code": code}); st != 200 {
			t.Fatalf("enroll %s: %d %v", who, st, out)
		}
	}
	f.now = f.now.Add(time.Minute)
	next := strings.Replace(testPolicy, "approvals: 1\n    approvals_risky: 1", "approvals: 1\n    approvals_risky: 1\n    ttl: 20m", 1)
	st, created := c.do("POST", "/api/v1/policy/proposals", "", f.proposerToken(nil), map[string]string{"policy": next})
	if st != 201 || created["kind"] != KindPolicy || created["poll_token"] == nil {
		t.Fatalf("propose: %d %v", st, created)
	}
	id := created["id"].(string)
	resp, err := http.Get(c.base + "/r/" + id)
	if err != nil {
		t.Fatal(err)
	}
	page := readAll(t, resp)
	for _, want := range []string{"proposes a new policy", "version 1 → 2", "ttl 30m0s → 20m0s", `class="add"`, "Admin", "<option>alice</option>"} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	r, _ := f.svc.Get(t.Context(), id)
	decide := func(who string) int {
		code, _ := totp.Code(secrets[who], totp.Counter(f.now))
		vals := url.Values{"approver": {who}, "code": {code}, "decision": {"approve"}, "hash": {r.Hash}}
		req, _ := http.NewRequest("POST", c.base+"/r/"+id+"/code", strings.NewReader(vals.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", origin)
		cl := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := cl.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if got := decide("alice"); got != 303 {
		t.Fatalf("alice: %d", got)
	}
	if got := decide("bob"); got != 303 {
		t.Fatalf("bob: %d", got)
	}
	st, doc := c.do("GET", "/api/v1/requests/"+id, "", created["poll_token"].(string), nil)
	if st != 200 || doc["status"] != StatusApplied || doc["version"] != float64(2) {
		t.Fatalf("status: %d %v", st, doc)
	}
	// The same text again: nothing to approve.
	if st, out := c.do("POST", "/api/v1/policy/proposals", "", f.proposerToken(nil), map[string]string{"policy": next}); st != 200 || out["status"] != "unchanged" {
		t.Fatalf("unchanged: %d %v", st, out)
	}
}

func readAll(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func newServerURL(t *testing.T, f *fixture) string {
	_, c := newServer(t, f)
	return c.base
}

// Review finding: a revert to the policy in force must close the proposal it reverted.
func TestPolicyRevertClosesOpenProposal(t *testing.T) {
	f := policyFixture(t)
	ctx := t.Context()
	added := strings.Replace(testPolicy, "  - name: carol\n    login: carol-gh\n", "  - name: carol\n    login: carol-gh\n  - name: dave\n    login: dave-gh\n", 1)
	p1 := f.propose(t, added, nil)
	if r, _, err := f.svc.Propose(ctx, f.proposerToken(map[string]any{"run_id": "901"}), ProposeInput{Policy: testPolicy}); err != nil || r != nil {
		t.Fatalf("revert: %v %+v", err, r)
	}
	if got, _ := f.svc.Get(ctx, p1.ID); got.Status != StatusSuperseded {
		t.Fatalf("the reverted proposal is still %s", got.Status)
	}
	if _, err := approve(f, p1, "alice"); status(err) != 409 {
		t.Fatalf("approving the reverted proposal: %v", err)
	}
}

// Review finding: a pending request lapses when what its target grants or who may ask changes.
func TestTargetChangeLapsesPendingRequests(t *testing.T) {
	ctx := context.Background()
	for name, change := range map[string][2]string{
		"claims narrowed": {"      ref: refs/heads/*\n", "      ref: refs/heads/release\n"},
		"project moved":   {"project: my-project", "project: other-project"},
		"deny risky":      {"    approvals_risky: 1\n", "    approvals_risky: 1\n    deny_risky: true\n"},
	} {
		f := policyFixture(t)
		req, _, err := f.svc.Create(ctx, f.token(map[string]any{"actor": "dave-gh"}), planInput(t, "../../examples/gcp-app/plan-create.json"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := SetPolicy(ctx, f.svc.Store, []byte(strings.Replace(testPolicy, change[0], change[1], 1)), name, f.now, false); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		r, err := approve(f, req, "alice")
		if err != nil || r.Status != StatusSuperseded || !strings.Contains(r.Events[len(r.Events)-1].What, "target prod changed") {
			t.Errorf("%s: %v %+v", name, err, r)
		}
		if len(f.granter.grants) != 0 {
			t.Errorf("%s: granted under a changed target", name)
		}
	}
	// A removed target: the request lapses instead of waiting for its deadline.
	f := policyFixture(t)
	req, _, _ := f.svc.Create(ctx, f.token(map[string]any{"actor": "dave-gh"}), planInput(t, "../../examples/gcp-app/plan-create.json"))
	SetPolicy(ctx, f.svc.Store, []byte(strings.Replace(testPolicy, "  - name: prod\n", "  - name: staging\n", 1)), "rename", f.now, false)
	resp, err := http.Get(newServerURL(t, f) + "/r/" + req.ID)
	if err != nil {
		t.Fatal(err)
	}
	if page := readAll(t, resp); !strings.Contains(page, "target prod is no longer in the policy") || strings.Contains(page, `id="decide"`) {
		t.Fatalf("page of a lapsed request:\n%s", page)
	}
	if r, err := approve(f, req, "alice"); err != nil || r.Status != StatusSuperseded {
		t.Fatalf("%v %+v", err, r)
	}
}

// Review finding: the sweep finds a proposal applied even after a later version replaced it.
func TestPolicySweepAfterLaterVersion(t *testing.T) {
	f := policyFixture(t)
	ctx := t.Context()
	a := f.propose(t, testPolicy+"# a\n", nil)
	approve(f, a, "alice")
	if a, _ = approve(f, a, "bob"); a.Status != StatusApplied {
		t.Fatalf("%+v", a)
	}
	// As if recording A as applied had failed: it stays applying.
	update(ctx, f.svc.Store, "requests/"+a.ID+".json", func(x *Request) error { x.Status = StatusGranting; x.Ended = time.Time{}; return nil })
	b := f.propose(t, testPolicy+"# b\n", nil)
	approve(f, b, "alice")
	if b, _ = approve(f, b, "bob"); b.Status != StatusApplied || b.Policy.Version != 3 {
		t.Fatalf("%+v", b)
	}
	f.now = f.now.Add(2 * time.Hour)
	if err := f.svc.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.svc.Get(ctx, a.ID); got.Status != StatusApplied || got.Policy.Version != 2 {
		t.Fatalf("A was version 2: %s %+v", got.Status, got.Policy.Version)
	}
	for v := 1; v <= 3; v++ {
		var rec PolicyRecord
		if _, err := getJSON(ctx, f.svc.Store, policyVersionKey(v), &rec); err != nil || rec.Version != v {
			t.Fatalf("history version %d: %v", v, err)
		}
	}
}

type fakeChanges struct {
	changes     *github.FileChanges
	err         error
	notAncestor bool
	files       map[string]string // path -> text at every commit
	calls       []string
}

func (f *fakeChanges) FileChanges(_ context.Context, repo, path, base, head string) (*github.FileChanges, error) {
	f.calls = append(f.calls, repo+" "+path+" "+base+"..."+head)
	if f.err != nil {
		return nil, f.err
	}
	c := *f.changes
	switch {
	case base == "":
		c.Partial = "there is no commit to read the change from"
	case f.notAncestor:
		c.Partial = "the change bbbbbbbbbbbb is not in the history (rewritten, or another branch)"
	}
	return &c, nil
}

func (f *fakeChanges) FileSHA256(_ context.Context, repo, path, ref string) (string, error) {
	text, ok := f.files[path]
	if !ok {
		return "", &github.HTTPError{Status: 404, Message: "Not Found"}
	}
	return digest(text), nil
}

// Review findings of #4: everyone who changed the policy file since the version in force (pull
// request openers, commit authors and committers) is kept from approving, whoever merged it.
func TestPolicyChangersMayNotApprove(t *testing.T) {
	appConfig := storeConfig + "github: {app_id: \"1\", installation_id: 2, client_id: Iv1.test, actions_issuer: ISSUER}\n"
	f := newFixture(t, appConfig)
	ctx := t.Context()
	base, head, head2 := strings.Repeat("b", 40), strings.Repeat("a", 40), strings.Repeat("e", 40)
	if _, err := SetPolicy(ctx, f.svc.Store, []byte(testPolicy), "first", f.now, true, "acme/policy", base, "upds/policy.yaml"); err != nil {
		t.Fatal(err)
	}
	look := &fakeChanges{changes: &github.FileChanges{Commits: []string{"aaaaaaaaaaaa", "cccccccccccc"}, PullRequests: []int{12},
		Openers: []github.Author{{Login: "Alice-GH", ID: 11}}, Direct: []string{"cccccccccccc"},
		Committers: []github.Author{{Login: "bob-gh", ID: 22}, {Login: "carol-gh", ID: 33}}},
		files: map[string]string{}}
	f.svc.Changes = look
	propose := func(text, sha, path string) (*Request, error) {
		look.files[path] = text // the file in git holds the proposed text
		r, _, err := f.svc.Propose(ctx, f.proposerToken(map[string]any{"sha": sha}), ProposeInput{Policy: text, Path: path})
		return r, err
	}
	r, err := propose(testPolicy+"# alice and carol changed this, dave merged it\n", head, "upds/policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if look.calls[0] != "acme/policy upds/policy.yaml "+base+"..."+head || r.Policy.Unchecked != "" {
		t.Fatalf("lookup %v, unchecked %q", look.calls, r.Policy.Unchecked)
	}
	if _, err := approve(f, r, "alice"); status(err) != 403 || !strings.Contains(err.Error(), "changed the policy file") {
		t.Fatalf("the opener: %v", err)
	}
	resp, err := http.Get(newServerURL(t, f) + "/r/" + r.ID)
	if err != nil {
		t.Fatal(err)
	}
	page := readAll(t, resp)
	for _, want := range []string{"Who changed the file", "pull request #12", "Opened by Alice-GH", "1 commit came in without a pull request", "not known reliably", "name bob-gh, carol-gh as authors", "needs at least two approvals"} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	// bob is named only as a commit author (git metadata anyone can write): shown, not blocking.
	if r, err := approve(f, r, "bob"); err != nil || r.Status != StatusPending {
		t.Fatalf("bob: %v %+v", err, r)
	}
	// A change by nobody among the admins: applied, and its commit becomes the next base.
	look.changes = &github.FileChanges{Commits: []string{"eeeeeeeeeeee"}, PullRequests: []int{13}, Openers: []github.Author{{Login: "dave-gh", ID: 44}}}
	r, err = propose(testPolicy+"# dave's\n", head2, "upds/policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	approve(f, r, "bob")
	if r, _ = approve(f, r, "carol"); r.Status != StatusApplied {
		t.Fatalf("%+v", r)
	}
	rec, _ := CurrentPolicy(ctx, f.svc.Store)
	if rec.Commit != head2 || rec.Repo != "acme/policy" || rec.Path != "upds/policy.yaml" {
		t.Fatalf("record: %+v", rec)
	}
	propose(testPolicy+"# next\n", head, "upds/policy.yaml")
	if last := look.calls[len(look.calls)-1]; last != "acme/policy upds/policy.yaml "+head2+"..."+head {
		t.Fatalf("next proposal's base: %s", last)
	}
	// Another path than the version in force recorded: the range is unknown, said on the page.
	r, _ = propose(testPolicy+"# moved\n", head, "policy/upds.yaml")
	if !strings.Contains(r.Policy.Unchecked, "could not be read in full") || !strings.HasSuffix(look.calls[len(look.calls)-1], " ..."+head) {
		t.Fatalf("unknown range: %q %v", r.Policy.Unchecked, look.calls)
	}
	// The text must be the file's content at the commit: another path (or a doctored text) is
	// refused, so the history read is the policy file's.
	look.files["README.md"] = "# readme\n"
	if _, _, err := f.svc.Propose(ctx, f.proposerToken(map[string]any{"sha": head}), ProposeInput{Policy: testPolicy + "# sneaky\n", Path: "README.md"}); status(err) != 422 || !strings.Contains(err.Error(), "not the content") {
		t.Fatalf("path that does not hold the text: %v", err)
	}
	if _, _, err := f.svc.Propose(ctx, f.proposerToken(map[string]any{"sha": head}), ProposeInput{Policy: testPolicy + "# x\n", Path: "nope.yaml"}); status(err) != 422 {
		t.Fatalf("no such file: %v", err)
	}
	// The recorded commit is not behind this one (history rewritten): the latest change only, said.
	look.notAncestor = true
	r, err = propose(testPolicy+"# after a force push\n", head, "upds/policy.yaml")
	if err != nil || !strings.Contains(r.Policy.Unchecked, "not in the history") || r.Needed < 2 {
		t.Fatalf("not an ancestor: %v %q", err, r.Policy.Unchecked)
	}
	look.notAncestor = false
	// No path, or the lookup failing: refused, never taken without the check.
	if _, err := propose(testPolicy+"# no path\n", head, ""); status(err) != 422 {
		t.Fatalf("no path: %v", err)
	}
	for st, want := range map[int]int{403: 424, 404: 422, 502: 503} {
		look.err = &github.HTTPError{Status: st, Message: "x"}
		if _, err := propose(testPolicy+"# failing\n", head, "upds/policy.yaml"); status(err) != want {
			t.Errorf("GitHub %d: want %d, got %v", st, want, err)
		}
	}
	look.err = errors.New("ffffffffffff is not an ancestor")
	if _, err := propose(testPolicy+"# rewritten\n", head, "upds/policy.yaml"); status(err) != 422 {
		t.Errorf("rewritten history: %v", err)
	}
	// A run from another GitHub is not looked up.
	g := newFixture(t, strings.Replace(appConfig, "actions_issuer: ISSUER", "actions_issuer: https://ghe.example/_services/token", 1))
	SetPolicy(ctx, g.svc.Store, []byte(testPolicy), "first", g.now, true)
	other := &fakeChanges{}
	g.svc.Changes = other
	g.propose(t, testPolicy+"# from elsewhere\n", nil)
	if len(other.calls) != 0 {
		t.Fatal("looked up a run from another GitHub")
	}
}

// Review finding: a pull request's merge ref is not a base later runs build on, so it is not
// recorded.
func TestPolicyRecordsBranchCommitsOnly(t *testing.T) {
	appConfig := storeConfig + "github: {app_id: \"1\", installation_id: 2, client_id: Iv1.test, actions_issuer: ISSUER}\n"
	f := newFixture(t, appConfig)
	ctx := t.Context()
	prPolicy := strings.Replace(testPolicy, "ref: refs/heads/main\ntargets:", "ref: \"refs/pull/*/merge\"\ntargets:", 1)
	if prPolicy == testPolicy {
		t.Fatal("fixture: proposers ref not replaced")
	}
	SetPolicy(ctx, f.svc.Store, []byte(prPolicy), "first", f.now, true)
	look := &fakeChanges{changes: &github.FileChanges{}, files: map[string]string{"upds/policy.yaml": prPolicy + "# pr\n"}}
	f.svc.Changes = look
	r, _, err := f.svc.Propose(ctx, f.proposerToken(map[string]any{"ref": "refs/pull/7/merge", "sha": strings.Repeat("7", 40)}),
		ProposeInput{Policy: prPolicy + "# pr\n", Path: "upds/policy.yaml"})
	if err != nil {
		t.Fatal(err)
	}
	approve(f, r, "alice")
	if r, _ = approve(f, r, "bob"); r.Status != StatusApplied {
		t.Fatalf("%+v", r)
	}
	if rec, _ := CurrentPolicy(ctx, f.svc.Store); rec.Commit != "" || rec.Path != "upds/policy.yaml" {
		t.Fatalf("a merge ref's commit was recorded: %+v", rec)
	}
}

// Review finding: where who changed the file is not known in full (a commit without a pull
// request, a partial history), a policy whose admins need one approval needs two, so at least
// one approver is not the unknown author.
func TestPolicyUncertainChangeNeedsTwo(t *testing.T) {
	appConfig := storeConfig + "github: {app_id: \"1\", installation_id: 2, client_id: Iv1.test, actions_issuer: ISSUER}\n"
	one := strings.Replace(testPolicy, "  approvals: 2\n  proposers", "  approvals: 1\n  proposers", 1)
	f := newFixture(t, appConfig)
	ctx := t.Context()
	base, head := strings.Repeat("b", 40), strings.Repeat("a", 40)
	SetPolicy(ctx, f.svc.Store, []byte(one), "first", f.now, true, "acme/policy", base, "upds/policy.yaml")
	look := &fakeChanges{changes: &github.FileChanges{Commits: []string{"aaaaaaaaaaaa"}, PullRequests: []int{3}, Openers: []github.Author{{Login: "dave-gh", ID: 44}}},
		files: map[string]string{}}
	f.svc.Changes = look
	propose := func(text string) *Request {
		look.files["upds/policy.yaml"] = text
		r, _, err := f.svc.Propose(ctx, f.proposerToken(map[string]any{"sha": head}), ProposeInput{Policy: text, Path: "upds/policy.yaml"})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := propose(one + "# known\n"); r.Needed != 1 {
		t.Fatalf("all known: %d", r.Needed)
	}
	look.changes.Direct = []string{"aaaaaaaaaaaa"}
	r := propose(one + "# a direct push\n")
	if r.Needed != 2 {
		t.Fatalf("a direct push: %d", r.Needed)
	}
	if r, _ = approve(f, r, "alice"); r.Status != StatusPending {
		t.Fatalf("one approval applied an uncertain change: %s", r.Status)
	}
	if r, _ = approve(f, r, "bob"); r.Status != StatusApplied {
		t.Fatalf("%s", r.Status)
	}
	look.changes.Direct = nil
	look.notAncestor = true
	if r := propose(one + "# rewritten history\n"); r.Needed != 2 || r.Policy.Unchecked == "" {
		t.Fatalf("partial: %d %q", r.Needed, r.Policy.Unchecked)
	}
}

// Review findings: the second approval is asked only when two admins who may approve remain; a
// commit in a pull request made by someone besides its opener counts as not known in full; a
// rate limit or a network failure asks to try again.
func TestPolicyUncertaintyEdges(t *testing.T) {
	appConfig := storeConfig + "github: {app_id: \"1\", installation_id: 2, client_id: Iv1.test, actions_issuer: ISSUER}\n"
	two := strings.Replace(testPolicy, "  approvers: [alice, bob, carol]\n  approvals: 2", "  approvers: [alice, bob]\n  approvals: 1", 1)
	f := newFixture(t, appConfig)
	ctx := t.Context()
	base, head := strings.Repeat("b", 40), strings.Repeat("a", 40)
	SetPolicy(ctx, f.svc.Store, []byte(two), "first", f.now, true, "acme/policy", base, "upds/policy.yaml")
	look := &fakeChanges{changes: &github.FileChanges{Commits: []string{"aaaaaaaaaaaa"}, Direct: []string{"aaaaaaaaaaaa"}}, files: map[string]string{}}
	f.svc.Changes = look
	propose := func(text string, claims map[string]any) (*Request, error) {
		look.files["upds/policy.yaml"] = text
		claims["sha"] = head
		r, _, err := f.svc.Propose(ctx, f.proposerToken(claims), ProposeInput{Policy: text, Path: "upds/policy.yaml"})
		return r, err
	}
	// alice pushed it directly: she may not approve, bob alone remains, so one approval stays.
	r, err := propose(two+"# alice's direct push\n", map[string]any{"actor": "alice-gh"})
	if err != nil || r.Needed != 1 {
		t.Fatalf("one eligible admin: %v %d", err, r.Needed)
	}
	if r, _ = approve(f, r, "bob"); r.Status != StatusApplied {
		t.Fatalf("bob alone: %s", r.Status)
	}
	// A commit in dave's pull request names someone else as maker: two approvals.
	look.changes = &github.FileChanges{Commits: []string{"aaaaaaaaaaaa"}, PullRequests: []int{5},
		Openers: []github.Author{{Login: "dave-gh", ID: 44}}, Others: []string{"aaaaaaaaaaaa"}}
	if r, err = propose(two+"# a commit pushed onto dave's pull request\n", map[string]any{}); err != nil || r.Needed != 2 {
		t.Fatalf("someone else's commit in a pull request: %v %d", err, r.Needed)
	}
	// Rate limits and network failures: try again, not "fix the permissions".
	for name, e := range map[string]error{
		"rate limit": &github.HTTPError{Status: 403, Message: "API rate limit exceeded", RateLimited: true},
		"network":    &url.Error{Op: "Get", URL: "https://api.github.com", Err: errors.New("connection reset")},
	} {
		look.err = e
		if _, err := propose(two+"# "+name+"\n", map[string]any{}); status(err) != 503 {
			t.Errorf("%s: %v", name, err)
		}
	}
}

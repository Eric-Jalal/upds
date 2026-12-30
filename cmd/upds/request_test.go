package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Eric-Jalal/upds/internal/broker"
	"github.com/Eric-Jalal/upds/internal/grant"
	"github.com/Eric-Jalal/upds/internal/oidc"
	"github.com/Eric-Jalal/upds/internal/oidc/oidctest"
	"github.com/Eric-Jalal/upds/internal/registry"
	"github.com/Eric-Jalal/upds/internal/totp"
)

type memGranter struct {
	mu      sync.Mutex
	granted int
	revoked int
}

func (g *memGranter) Grant(_ context.Context, t *broker.Target, r *broker.Request) (*grant.Record, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.granted++
	return &grant.Record{ID: "g1", Platform: "gcp", Project: "my-project", Member: r.Grantee, Permissions: r.Permissions,
		Created: time.Now(), Expires: time.Now().Add(30 * time.Minute)}, nil
}

func (g *memGranter) Revoke(context.Context, *grant.Record) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.revoked++
	return nil
}

type loop struct {
	t       *testing.T
	ts      *httptest.Server
	issuer  *oidctest.Issuer
	svc     *broker.Service
	granter *memGranter
	secret  string
	offset  atomic.Int64 // the broker's clock runs ahead by this many seconds
	// job holds what the next tokens say beyond the usual claims: which job of a run asks.
	job atomic.Pointer[map[string]any]
}

func (l *loop) now() time.Time { return time.Now().Add(time.Duration(l.offset.Load()) * time.Second) }

const loopTargets = `targets:
  - name: prod
    platform: gcp
    gcp: {project: my-project, member: "serviceAccount:apply@my-project.iam.gserviceaccount.com"}
    claims: {repository: acme/infra}
`

// loopPolicy is the store policy of newLoop(t, true): bob approves grants and policy changes,
// which the infra repository's main branch proposes.
const loopPolicy = `approvers: [{name: bob, login: bob-gh}]
admins: {approvals: 1, proposers: {repository: acme/infra, ref: refs/heads/main}}
` + loopTargets

// newLoop runs a broker, an OIDC issuer and a GitHub-like token endpoint, and enrolls a one-time
// code for approver bob. With inStore, the policy lives in the store (loopPolicy).
func newLoop(t *testing.T, inStore bool) *loop { return newLoopFor(t, inStore, loopTargets) }

// newLoopFor is newLoop with targets of the test's own, when the policy is in the configuration.
func newLoopFor(t *testing.T, inStore bool, targets string) *loop {
	return newLoopWith(t, inStore, targets, "")
}

// newLoopWith is newLoopFor with more settings of the service itself, such as its GitHub App.
func newLoopWith(t *testing.T, inStore bool, targets, settings string) *loop {
	l := &loop{t: t, granter: &memGranter{}}
	is, err := oidctest.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(is.Server.Close)
	ts := httptest.NewServer(nil)
	t.Cleanup(ts.Close)
	// Passkeys need a domain, not an address: reach the broker as localhost.
	ts.URL = strings.Replace(ts.URL, "127.0.0.1", "localhost", 1)
	tokens := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer request-token" {
			http.Error(w, "no", 401)
			return
		}
		claims := map[string]any{"repository": "acme/infra", "ref": "refs/heads/main", "run_id": "99", "actor": "carol", "sub": "repo:acme/infra:ref:refs/heads/main"}
		if more := l.job.Load(); more != nil {
			for k, v := range *more {
				claims[k] = v
			}
		}
		json.NewEncoder(w).Encode(map[string]string{"value": is.Token(r.URL.Query().Get("audience"), claims)})
	}))
	t.Cleanup(tokens.Close)
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", tokens.URL+"/token?api-version=2.0")
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "request-token")
	t.Setenv("GITHUB_ACTIONS", "")

	policy := "approvers: [{name: bob}]\n" + targets
	if inStore {
		policy = "policy: store\n"
	}
	cfg, err := broker.ParseConfig([]byte(`
public_url: ` + ts.URL + `
store: memory
issuers: [{issuer: ` + is.URL() + `}]
` + settings + policy))
	if err != nil {
		t.Fatal(err)
	}
	reg, err := registry.Load(registry.Options{})
	if err != nil {
		t.Fatal(err)
	}
	l.ts, l.issuer = ts, is
	l.svc = &broker.Service{Config: cfg, Store: broker.NewMemory(), Registry: reg, Granter: l.granter,
		Verifiers: oidc.Set{is.URL(): {Issuer: is.URL(), Audience: ts.URL, AllowHTTP: true}},
		Log:       slog.New(slog.NewTextHandler(io.Discard, nil)), Now: l.now}
	if inStore {
		if _, err := broker.SetPolicy(t.Context(), l.svc.Store, []byte(loopPolicy), "test", time.Now(), true); err != nil {
			t.Fatal(err)
		}
	}
	keys, _ := broker.NewKeys("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	srv, err := broker.NewServer(l.svc, keys)
	if err != nil {
		t.Fatal(err)
	}
	ts.Config.Handler = srv.Handler()

	tok := keys.EnrollToken(broker.Enrollment{Approver: "bob", Method: "totp", Expires: time.Now().Add(time.Minute), Nonce: broker.NewNonce()})
	var begin map[string]string
	l.post("/enroll/begin", map[string]string{"token": tok}, &begin)
	l.secret = begin["secret"]
	code, _ := totp.Code(l.secret, totp.Counter(l.now()))
	l.post("/enroll/finish?session="+begin["session"], map[string]string{"code": code}, nil)
	return l
}

func (l *loop) post(path string, body, into any) {
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", l.ts.URL+path, bytes.NewReader(b))
	req.Header.Set("Origin", l.ts.URL)
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		l.t.Fatalf("%s: %v %v", path, err, resp)
	}
	defer resp.Body.Close()
	if into != nil {
		json.NewDecoder(resp.Body).Decode(into)
	}
}

// decide waits for the pipeline's request and answers it with the next one-time code. If the
// pipeline's command ends first, its error is the failure.
func (l *loop) decide(decision string, done chan error) {
	ctx := context.Background()
	var id string
	for deadline := time.Now().Add(time.Minute); id == "" && time.Now().Before(deadline); {
		select {
		case err := <-done:
			l.t.Fatalf("upds request ended before asking: %v", err)
		default:
		}
		keys, _ := l.svc.Store.List(ctx, "open/")
		for _, k := range keys {
			if r, err := l.svc.Get(ctx, strings.TrimPrefix(k, "open/")); err == nil && r.Status == broker.StatusPending {
				id = r.ID
			}
		}
		if id == "" {
			time.Sleep(50 * time.Millisecond)
		}
	}
	if id == "" {
		l.t.Fatal("the pipeline made no request within a minute")
	}
	r, err := l.svc.Get(ctx, id)
	if err != nil {
		l.t.Fatal(err)
	}
	// The enrollment used this step's code: move the broker's clock to the next step.
	l.offset.Add(30)
	code, _ := totp.Code(l.secret, totp.Counter(l.now()))
	vals := url.Values{"approver": {"bob"}, "code": {code}, "decision": {decision}, "hash": {r.Hash}}
	req, _ := http.NewRequest("POST", l.ts.URL+"/r/"+id+"/code", strings.NewReader(vals.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", l.ts.URL)
	cl := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := cl.Do(req)
	if err != nil || resp.StatusCode != http.StatusSeeOther {
		l.t.Errorf("code decision: %v %v", err, resp)
	}
}

func TestRequestApproveDone(t *testing.T) {
	l := newLoop(t, false)
	dir := t.TempDir()
	rec := filepath.Join(dir, "req.json")
	planFile := filepath.Join(dir, "tf.plan")
	os.WriteFile(planFile, []byte("a saved plan"), 0o600)
	var out bytes.Buffer
	// The plan phase first, recorded in the same file, so the apply request chains to it.
	planDone := make(chan error, 1)
	go func() {
		planDone <- cmdRequest([]string{"--phase", "plan", "--types-from", "../../examples/gcp-app", "--broker", l.ts.URL,
			"--target", "prod", "--wait", "2m", "--wait-iam", "0", "-o", rec}, &out)
	}()
	l.decide("approve", planDone)
	if err := <-planDone; err != nil {
		t.Fatalf("plan phase: %v\n%s", err, out.String())
	}
	out.Reset()
	done := make(chan error, 1)
	go func() {
		done <- cmdRequest([]string{"../../examples/gcp-app/plan-create.json", "--broker", l.ts.URL, "--target", "prod",
			"--plan-file", planFile, "--wait", "2m", "--wait-iam", "0", "-o", rec}, &out)
	}()
	l.decide("approve", done)
	if err := <-done; err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "approve on your phone: "+l.ts.URL+"/r/") || !strings.Contains(out.String(), "approved by bob (totp)") || !strings.Contains(out.String(), "granted") {
		t.Fatalf("output:\n%s", out.String())
	}
	out.Reset()
	if err := cmdDone([]string{"--record", rec}, &out); err != nil || !strings.Contains(out.String(), "is revoked") {
		t.Fatalf("done: %v %s", err, out.String())
	}
	// Two grants (plan reads, then the apply); the plan's was revoked when the apply's was made,
	// the apply's at done.
	if l.granter.granted != 2 || l.granter.revoked != 2 {
		t.Fatalf("granted %d revoked %d", l.granter.granted, l.granter.revoked)
	}
}

func TestRequestDenied(t *testing.T) {
	l := newLoop(t, false)
	var out bytes.Buffer
	done := make(chan error, 1)
	go func() {
		done <- cmdRequest([]string{"--phase", "plan", "--types-from", "../../examples/gcp-app", "--broker", l.ts.URL, "--target", "prod",
			"--wait", "2m", "-o", filepath.Join(t.TempDir(), "r.json")}, &out)
	}()
	l.decide("deny", done)
	err := <-done
	var ec exitCode
	if !errors.As(err, &ec) || ec.code != exitDenied || !strings.Contains(ec.msg, "bob") {
		t.Fatalf("want exit %d naming bob, got %v\n%s", exitDenied, err, out.String())
	}
	if l.granter.granted != 0 {
		t.Fatal("granted after a denial")
	}
}

func TestPolicyPropose(t *testing.T) {
	l := newLoop(t, true)
	dir := t.TempDir()
	file := filepath.Join(dir, "policy.yaml")
	next := strings.Replace(loopPolicy, "[{name: bob, login: bob-gh}]", "[{name: bob, login: bob-gh}, {name: dave, login: dave-gh}]", 1)
	os.WriteFile(file, []byte(next), 0o600)
	var out bytes.Buffer
	done := make(chan error, 1)
	go func() { done <- cmdPolicy([]string{"propose", file, "--broker", l.ts.URL, "--wait", "2m"}, &out) }()
	l.decide("approve", done)
	if err := <-done; err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	for _, want := range []string{"proposed policy version 2", "! approver dave added (login dave-gh)", "approved by bob (totp)", "policy version 2 is in force"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	if p, err := l.svc.Policy(t.Context()); err != nil || p.Approver("dave") == nil {
		t.Fatalf("%v %+v", err, p)
	}
	// The same file again: nothing to approve, and the job succeeds.
	out.Reset()
	if err := cmdPolicy([]string{"propose", file, "--broker", l.ts.URL}, &out); err != nil || !strings.Contains(out.String(), "version 2) is this file already") {
		t.Fatalf("%v %s", err, out.String())
	}
	// Denied: exit 5.
	os.WriteFile(file, []byte(next+"# again\n"), 0o600)
	out.Reset()
	go func() { done <- cmdPolicy([]string{"propose", file, "--broker", l.ts.URL, "--wait", "2m"}, &out) }()
	l.decide("deny", done)
	var ec exitCode
	if err := <-done; !errors.As(err, &ec) || ec.code != exitDenied {
		t.Fatalf("want exit %d, got %v\n%s", exitDenied, err, out.String())
	}
}

func TestRepoPath(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "infra", "upds"), 0o700)
	file := filepath.Join(root, "infra", "upds", "policy.yaml")
	os.WriteFile(file, []byte("x"), 0o600)
	t.Setenv("GITHUB_WORKSPACE", root)
	// Run from a subdirectory: the path is still from the repository's root.
	t.Chdir(filepath.Join(root, "infra"))
	if got := repoPath("upds/policy.yaml"); got != "infra/upds/policy.yaml" {
		t.Fatalf("got %q", got)
	}
	if got := repoPath(filepath.Join(t.TempDir(), "elsewhere.yaml")); got != "" {
		t.Fatalf("outside the repository: %q", got)
	}
}

func TestRepoPathOfACheckoutInASubdirectory(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	ws := t.TempDir()
	repo := filepath.Join(ws, "infra") // actions/checkout with path: infra
	os.MkdirAll(filepath.Join(repo, "upds"), 0o700)
	if out, err := exec.Command("git", "init", "-q", repo).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, out)
	}
	os.WriteFile(filepath.Join(repo, "upds", "policy.yaml"), []byte("x"), 0o600)
	t.Setenv("GITHUB_WORKSPACE", ws)
	t.Chdir(ws)
	if got := repoPath("infra/upds/policy.yaml"); got != "upds/policy.yaml" {
		t.Fatalf("got %q", got)
	}
}

func TestLockCommands(t *testing.T) {
	l := newLoop(t, false)
	dir := t.TempDir()
	plan := filepath.Join(dir, "tf.plan")
	os.WriteFile(plan, []byte("a saved plan"), 0o600)
	head := strings.Repeat("a", 40)
	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := cmdLock(append(args, "--broker", l.ts.URL, "--target", "prod"), &out)
		return out.String(), err
	}
	if out, err := run("take", "--pr", "7", "--head", head); err != nil || !strings.Contains(out, "held for pull request #7") {
		t.Fatalf("take: %v %s", err, out)
	}
	if out, err := run("plan", "--pr", "7", "--head", head, "--plan-file", plan, "--plan-json", "../../examples/gcp-app/plan-create.json"); err != nil || !strings.Contains(out, "keeps the plan") {
		t.Fatalf("plan: %v %s", err, out)
	}
	// The plan comes back as it went in; another pull request gets nothing.
	got := filepath.Join(dir, "fetched.plan")
	if out, err := run("fetch", "--pr", "7", "-o", got); err != nil || !strings.Contains(out, "is in") {
		t.Fatalf("fetch: %v %s", err, out)
	}
	if b, _ := os.ReadFile(got); string(b) != "a saved plan" {
		t.Fatalf("fetched %q", b)
	}
	if _, err := run("fetch", "--pr", "8", "-o", got); err == nil || !strings.Contains(err.Error(), "no plan recorded for pull request #8") {
		t.Fatalf("fetch for another pull request: %v", err)
	}
	// The stored copy is sealed: the bytes in the store are not the plan.
	keys, _ := l.svc.Store.List(t.Context(), "plans/")
	if len(keys) != 1 {
		t.Fatalf("stored plans: %v", keys)
	}
	if b, _, _ := l.svc.Store.Get(t.Context(), keys[0]); strings.Contains(string(b), "a saved plan") {
		t.Fatal("the plan is stored in the clear")
	}
	out, err := run("show")
	var lock struct {
		PR         int    `json:"pr"`
		PlanSHA256 string `json:"plan_sha256"`
		PlanRun    string `json:"plan_run"`
		HeadSHA    string `json:"head_sha"`
	}
	if err != nil || json.Unmarshal([]byte(out), &lock) != nil || lock.PR != 7 || lock.PlanRun != "99" || lock.HeadSHA != head || len(lock.PlanSHA256) != 64 {
		t.Fatalf("show: %v %s", err, out)
	}
	if _, err := run("take", "--pr", "8", "--head", head); err == nil || !strings.Contains(err.Error(), "held by pull request #7") {
		t.Fatalf("another pull request: %v", err)
	}
	if out, err := run("release", "--pr", "7"); err != nil || !strings.Contains(out, "is free") {
		t.Fatalf("release: %v %s", err, out)
	}
	if keys, _ := l.svc.Store.List(t.Context(), "plans/"); len(keys) != 0 {
		t.Fatalf("the plan outlived its lock: %v", keys)
	}
	if out, _ := run("show"); strings.TrimSpace(out) != "null" {
		t.Fatalf("after release: %s", out)
	}
}

// The repeat rule, from the pipeline's side: the first request waits for a person, and the same
// permissions asked for again are granted without anyone deciding. The command's output and the
// request's page say on what that rests.
func TestRequestGrantedAsARepeat(t *testing.T) {
	l := newLoopFor(t, false, `targets:
  - name: prod
    platform: gcp
    gcp: {project: my-project, member: "serviceAccount:apply@my-project.iam.gserviceaccount.com"}
    claims: {repository: acme/infra}
    repeat_within: 168h
`)
	dir := t.TempDir()
	plan := filepath.Join(dir, "plan.json")
	// A topic and a bucket: nothing risky, nothing destroyed.
	if err := os.WriteFile(plan, []byte(`{"format_version":"1.2","terraform_version":"1.9.8","resource_changes":[
{"address":"google_pubsub_topic.events","mode":"managed","type":"google_pubsub_topic","name":"events","provider_name":"registry.terraform.io/hashicorp/google","change":{"actions":["create"],"before":null,"after":{}}},
{"address":"google_storage_bucket.uploads","mode":"managed","type":"google_storage_bucket","name":"uploads","provider_name":"registry.terraform.io/hashicorp/google","change":{"actions":["create"],"before":null,"after":{}}}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	ask := func(record string, out *bytes.Buffer) chan error {
		done := make(chan error, 1)
		go func() {
			done <- cmdRequest([]string{plan, "--broker", l.ts.URL, "--target", "prod", "--wait", "2m", "--wait-iam", "0", "-o", filepath.Join(dir, record)}, out)
		}()
		return done
	}
	var first bytes.Buffer
	done := ask("first.json", &first)
	l.decide("approve", done)
	if err := <-done; err != nil {
		t.Fatalf("the first request: %v\n%s", err, first.String())
	}
	if !strings.Contains(first.String(), "approved by bob (totp)") {
		t.Fatalf("the first request's output:\n%s", first.String())
	}

	// Again, and nobody decides: the command comes back by itself.
	var again bytes.Buffer
	select {
	case err := <-ask("again.json", &again):
		if err != nil {
			t.Fatalf("the same permissions again: %v\n%s", err, again.String())
		}
	case <-time.After(time.Minute):
		t.Fatalf("the same permissions again waited for a person:\n%s", again.String())
	}
	if !strings.Contains(again.String(), "approved by policy (repeat_within: request ") || !strings.Contains(again.String(), "granted") {
		t.Errorf("the repeat's output:\n%s", again.String())
	}
	if l.granter.granted != 2 {
		t.Errorf("%d grant(s) made", l.granter.granted)
	}
	// Its page says that no person approved it, and links to the request that people did.
	var rec requestRecord
	raw, _ := os.ReadFile(filepath.Join(dir, "again.json"))
	_ = json.Unmarshal(raw, &rec)
	var earlier requestRecord
	raw, _ = os.ReadFile(filepath.Join(dir, "first.json"))
	_ = json.Unmarshal(raw, &earlier)
	resp, err := http.Get(l.ts.URL + "/r/" + rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	for _, want := range []string{"no person: everything it asks for was approved in", `href="/r/` + earlier.ID + `"`, "The plan of this request was not looked at here"} {
		if !strings.Contains(string(page), want) {
			t.Errorf("the page of a repeat does not say %q", want)
		}
	}
}

// A request with a permission Google's list does not have: the run's own output says so when
// the request is made. If Google refuses the grant after the approval, the cause stands there.
// The name is made up and comes with every grant of the target.
func TestRequestSaysWhatGooglesListDoesNotHave(t *testing.T) {
	l := newLoopFor(t, false, loopTargets+"    extra: [storage.buckets.fly]\n")
	dir := t.TempDir()
	planFile := filepath.Join(dir, "tf.plan")
	os.WriteFile(planFile, []byte("a saved plan"), 0o600)
	var out bytes.Buffer
	done := make(chan error, 1)
	go func() {
		done <- cmdRequest([]string{"../../examples/gcp-app/plan-create.json", "--broker", l.ts.URL, "--target", "prod", "--plan-file", planFile,
			"--wait", "2m", "--wait-iam", "0", "-o", filepath.Join(dir, "r.json")}, &out)
	}()
	l.decide("deny", done)
	<-done
	if !strings.Contains(out.String(), "upds: 1 permission(s) are not in Google's list of permissions: storage.buckets.fly. If one of them is no permission, Google refuses the whole grant after the approval") {
		t.Errorf("the run's output:\n%s", out.String())
	}
	// A request whose permissions are all in the list says nothing of it.
	plain := newLoop(t, false)
	out.Reset()
	again := make(chan error, 1)
	go func() {
		again <- cmdRequest([]string{"../../examples/gcp-app/plan-create.json", "--broker", plain.ts.URL, "--target", "prod", "--plan-file", planFile,
			"--wait", "2m", "--wait-iam", "0", "-o", filepath.Join(dir, "r2.json")}, &out)
	}()
	plain.decide("deny", again)
	<-again
	if strings.Contains(out.String(), "Google's list") {
		t.Errorf("a request with listed permissions only:\n%s", out.String())
	}
}

// A plan that needs something above the project: the run's own output names it when the request
// is made, before anyone decides and whatever is decided.
func TestRequestSaysWhatLiesAboveTheProject(t *testing.T) {
	l := newLoop(t, false)
	dir := t.TempDir()
	plan := filepath.Join(dir, "plan.json")
	var changes []map[string]any
	for _, kind := range []string{"google_billing_budget", "google_pubsub_topic"} {
		changes = append(changes, map[string]any{"address": kind + ".x", "mode": "managed", "type": kind, "name": "x",
			"provider_name": "registry.terraform.io/hashicorp/google",
			"change":        map[string]any{"actions": []string{"create"}, "before": nil, "after": map[string]any{}}})
	}
	raw, _ := json.Marshal(map[string]any{"format_version": "1.2", "terraform_version": "1.9.8", "resource_changes": changes})
	os.WriteFile(plan, raw, 0o600)
	planFile := filepath.Join(dir, "tf.plan")
	os.WriteFile(planFile, []byte("a saved plan"), 0o600)
	var out bytes.Buffer
	done := make(chan error, 1)
	go func() {
		done <- cmdRequest([]string{plan, "--broker", l.ts.URL, "--target", "prod", "--plan-file", planFile, "--wait", "2m", "--wait-iam", "0",
			"-o", filepath.Join(dir, "r.json")}, &out)
	}()
	l.decide("deny", done)
	<-done
	if !strings.Contains(out.String(), "apply above the project and are left out of the grant: ") || !strings.Contains(out.String(), "billing.budgets.create") ||
		strings.Contains(out.String(), "left out of the grant: pubsub") {
		t.Errorf("the run's output:\n%s", out.String())
	}
}

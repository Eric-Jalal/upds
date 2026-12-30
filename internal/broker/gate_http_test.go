package broker

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Eric-Jalal/upds/internal/github"
)

// gitHubServer stands in for GitHub's API, for the two calls a gate makes: a token for the
// app's installation, and the answer about a job GitHub holds. It takes the answer as GitHub's
// page describes it: the environment is required, the state is approved or rejected, and a
// comment is required when there is no state. The answer to a good one has no content.
type gitHubServer struct {
	mu      sync.Mutex
	reviews []map[string]string // each with "path" beside the body's members
	srv     *httptest.Server
}

func newGitHubServer(t *testing.T) *gitHubServer {
	t.Helper()
	g := &gitHubServer{}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /app/installations/42/access_tokens", func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ey") {
			http.Error(w, `{"message":"A JSON web token could not be decoded"}`, 401)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"token": "inst-token", "expires_at": time.Now().Add(time.Hour)})
	})
	mux.HandleFunc("POST /repos/{owner}/{repo}/actions/runs/{run}/deployment_protection_rule", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer inst-token" {
			http.Error(w, `{"message":"Bad credentials"}`, 401)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		var body map[string]string
		if err := json.Unmarshal(raw, &body); err != nil {
			http.Error(w, `{"message":"Problems parsing JSON"}`, 400)
			return
		}
		state, hasState := body["state"]
		if body["environment_name"] == "" || (hasState && state != "approved" && state != "rejected") || (!hasState && body["comment"] == "") {
			http.Error(w, `{"message":"Validation Failed"}`, 422)
			return
		}
		body["path"] = r.URL.Path
		g.mu.Lock()
		g.reviews = append(g.reviews, body)
		g.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	g.srv = httptest.NewServer(mux)
	t.Cleanup(g.srv.Close)
	return g
}

func (g *gitHubServer) told() []map[string]string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]map[string]string(nil), g.reviews...)
}

// app is the service's GitHub App client, pointed at the stand-in.
func (g *gitHubServer) app(t *testing.T) *github.App {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return &github.App{ID: "12345", InstallationID: 42, Key: key, ClientID: "Iv1.client", API: g.srv.URL, Web: g.srv.URL}
}

// deploymentEvent is a deployment_protection_rule event with the members GitHub's page lists.
func deploymentEvent(api string, change func(map[string]any)) []byte {
	ev := map[string]any{
		"action":                  "requested",
		"environment":             "production",
		"event":                   "push",
		"sha":                     "abc123",
		"ref":                     "main",
		"deployment_callback_url": api + "/repos/acme/infra/actions/runs/777/deployment_protection_rule",
		"deployment":              map[string]any{"id": 1001, "environment": "production", "task": "deploy"},
		"pull_requests":           []any{},
		"repository":              map[string]any{"id": 9, "name": "infra", "full_name": "acme/infra", "private": false},
		"organization":            map[string]any{"login": "acme"},
		"installation":            map[string]any{"id": 42, "node_id": "MDIzOkludGVncmF0aW9uSW5zdGFsbGF0aW9uNDI="},
		"sender":                  map[string]any{"login": "carol", "id": 5},
	}
	if change != nil {
		change(ev)
	}
	b, _ := json.Marshal(ev)
	return b
}

func signature(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// sendEvent posts an event to the service as GitHub does, with the payload as JSON.
func (c *client) sendEvent(kind, delivery, sig string, body []byte) (int, map[string]any) {
	c.t.Helper()
	return c.sendEventAs("application/json", kind, delivery, sig, body)
}

// sendEventAs is sendEvent with a content type: GitHub delivers JSON, or a form that holds it.
func (c *client) sendEventAs(contentType, kind, delivery, sig string, body []byte) (int, map[string]any) {
	c.t.Helper()
	req, _ := http.NewRequest("POST", c.base+"/api/v1/github/webhook", bytes.NewReader(body))
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("User-Agent", "GitHub-Hookshot/test")
	if kind != "" {
		req.Header.Set("X-GitHub-Event", kind)
	}
	if delivery != "" {
		req.Header.Set("X-GitHub-Delivery", delivery)
	}
	if sig != "" {
		req.Header.Set("X-Hub-Signature-256", sig)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	json.Unmarshal(raw, &out)
	if out == nil {
		out = map[string]any{"body": string(raw)}
	}
	return resp.StatusCode, out
}

// sendBytes sends a body as it is, with a bearer token, and returns the answer as it is.
func (c *client) sendBytes(method, path, auth string, body []byte) (int, []byte, http.Header) {
	c.t.Helper()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, _ := http.NewRequest(method, c.base+path, rd)
	req.Header.Set("Content-Type", "application/octet-stream")
	if auth != "" {
		req.Header.Set("Authorization", "Bearer "+auth)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw, resp.Header
}

// The gate over HTTP, on both sides: GitHub's event comes in signed, and the service's answer
// goes out through the GitHub App client to GitHub's API.
func TestGateOverHTTP(t *testing.T) {
	const secret = "a webhook secret of the app"
	f := newGateFixture(t)
	gh := newGitHubServer(t)
	f.svc.Deployments = gh.app(t)
	srv, c := newServer(t, f.fixture)
	srv.WebhookSecret = []byte(secret)
	ctx := t.Context()
	const kind = "deployment_protection_rule"

	// The job that plans asks. The answer says that the target has a gate.
	in := planInput(t, "../../examples/gcp-app/plan-create.json")
	code, created := c.do("POST", "/api/v1/requests", "", f.planJob("1", nil), in)
	if code != 201 {
		t.Fatalf("create: %d %v", code, created)
	}
	id, planPoll := created["id"].(string), created["poll_token"].(string)
	if gate, _ := created["gate"].(map[string]any); gate["environment"] != "production" || gate["claimed"] != false {
		t.Fatalf("the answer to the asking job does not tell of the gate: %v", created["gate"])
	}

	// The asking job sends the saved plan, which the service keeps for the job that applies.
	// (In these tests the plan's digest is taken over the plan JSON, so that is the plan.)
	saved := []byte(in.Plan)
	planPath := "/api/v1/requests/" + id + "/plan"
	if code, _, _ := c.sendBytes("POST", planPath, "another-token", saved); code != 404 {
		t.Errorf("a plan sent with another token: %d", code)
	}
	if code, _, _ := c.sendBytes("POST", planPath, "", saved); code != 404 {
		t.Errorf("a plan sent with no token: %d", code)
	}
	if code, raw, _ := c.sendBytes("POST", planPath, planPoll, []byte("another plan")); code != 409 {
		t.Errorf("another plan: %d %s", code, raw)
	}
	if code, raw, _ := c.sendBytes("POST", planPath, planPoll, []byte{}); code != 400 {
		t.Errorf("no plan: %d %s", code, raw)
	}
	if code, raw, _ := c.sendBytes("POST", planPath, planPoll, bytes.Repeat([]byte("x"), maxPlanFile+1)); code != 413 {
		t.Errorf("a plan beyond the size the service keeps: %d %.80s", code, raw)
	}
	code, raw, _ := c.sendBytes("POST", planPath, planPoll, saved)
	var keptDoc map[string]any
	json.Unmarshal(raw, &keptDoc)
	if gate, _ := keptDoc["gate"].(map[string]any); code != 200 || gate["plan_kept"] != true {
		t.Fatalf("keeping the plan: %d %s", code, raw)
	}
	if code, _, _ := c.sendBytes("GET", planPath, planPoll, nil); code != 403 {
		t.Errorf("the plan before the request was taken over: %d", code)
	}

	// Events that are not GitHub's.
	event := deploymentEvent(gh.srv.URL, nil)
	for name, sig := range map[string]string{
		"no signature":                   "",
		"signed with another secret":     signature("another secret of an app", event),
		"the signature of another event": signature(secret, deploymentEvent(gh.srv.URL, func(ev map[string]any) { ev["environment"] = "staging" })),
		"the older header's form":        strings.Replace(signature(secret, event), "sha256=", "sha1=", 1),
		"a signature cut short":          signature(secret, event)[:20],
	} {
		if code, out := c.sendEvent(kind, "d-bad", sig, event); code != 401 {
			t.Errorf("%s: %d %v", name, code, out)
		}
	}
	if keys, _ := f.svc.Store.List(ctx, "gate/"); len(keys) != 0 || len(gh.told()) != 0 {
		t.Fatalf("an event that was not signed did something: %v, GitHub was told %v", keys, gh.told())
	}

	// Events that are GitHub's and are not acted on.
	ping := []byte(`{"zen":"Keep it logically awesome.","hook_id":1}`)
	if code, out := c.sendEvent("ping", "d-ping", signature(secret, ping), ping); code != 200 || out["result"] != "ignored" {
		t.Errorf("a ping: %d %v", code, out)
	}
	// The same payload under the name of another event is not GitHub's question about a job.
	if code, out := c.sendEvent("deployment_status", "d-kind", signature(secret, event), event); code != 200 || out["result"] != "ignored" {
		t.Errorf("another event with the same payload: %d %v", code, out)
	}
	if code, out := c.sendEvent("", "d-nokind", signature(secret, event), event); code != 200 || out["result"] != "ignored" {
		t.Errorf("a payload with no event name: %d %v", code, out)
	}
	other := deploymentEvent(gh.srv.URL, func(ev map[string]any) { ev["action"] = "cancelled" })
	if code, out := c.sendEvent(kind, "d-other", signature(secret, other), other); code != 200 || out["result"] != "ignored" {
		t.Errorf("another action: %d %v", code, out)
	}
	notJSON := []byte("payload=%7B%22action%22%3A%22requested%22%7D")
	if code, out := c.sendEvent(kind, "d-notjson", signature(secret, notJSON), notJSON); code != 400 || !strings.Contains(out["error"].(string), "not JSON") {
		t.Errorf("an event whose body is no JSON: %d %v", code, out)
	}
	for name, body := range map[string][]byte{"a form with no payload": []byte("other=1"), "a form that cannot be read": []byte("payload=%zz"), "a form with a payload that is no JSON": []byte("payload=hello")} {
		if code, out := c.sendEventAs("application/x-www-form-urlencoded", kind, "d-form", signature(secret, body), body); code != 400 {
			t.Errorf("%s: %d %v", name, code, out)
		}
	}
	large := append(bytes.Repeat([]byte(" "), maxEventBody), event...)
	if code, out := c.sendEvent(kind, "d-large", signature(secret, large), large); code != 413 {
		t.Errorf("an event beyond the size the service reads: %d %v", code, out)
	}
	elsewhere := deploymentEvent(gh.srv.URL, func(ev map[string]any) {
		ev["deployment_callback_url"] = "https://collector.example/repos/acme/infra/actions/runs/777/deployment_protection_rule"
	})
	if code, out := c.sendEvent(kind, "d-else", signature(secret, elsewhere), elsewhere); code != 400 {
		t.Errorf("an event with a callback address that is not GitHub's: %d %v", code, out)
	}
	stranger := deploymentEvent(gh.srv.URL, func(ev map[string]any) { ev["installation"] = map[string]any{"id": 43} })
	if code, out := c.sendEvent(kind, "d-stranger", signature(secret, stranger), stranger); code != 403 {
		t.Errorf("an event of another installation: %d %v", code, out)
	}
	if keys, _ := f.svc.Store.List(ctx, "gate/"); len(keys) != 0 || len(gh.told()) != 0 {
		t.Fatalf("an event that is not acted on did something: %v, GitHub was told %v", keys, gh.told())
	}

	// GitHub asks. The request waits, so GitHub gets the one line for the run's page: a
	// review with no state, for the run and the environment the event named.
	if code, out := c.sendEvent(kind, "d-1", signature(secret, event), event); code != 200 || out["result"] != GateWaiting {
		t.Fatalf("the event: %d %v", code, out)
	}
	told := gh.told()
	if len(told) != 1 || told[0]["path"] != "/repos/acme/infra/actions/runs/777/deployment_protection_rule" || told[0]["environment_name"] != "production" ||
		!strings.Contains(told[0]["comment"], "/r/"+id) {
		t.Fatalf("the status report at GitHub: %v", told)
	}
	if _, has := told[0]["state"]; has {
		t.Fatalf("the status report carries a state: %v", told[0])
	}

	// The same event as a form, as GitHub delivers it when the webhook is set to that: taken
	// the same way. It is the same question, so nothing more is told.
	asForm := []byte(url.Values{"payload": {string(event)}}.Encode())
	if code, out := c.sendEventAs("application/x-www-form-urlencoded; charset=utf-8", kind, "d-1", signature(secret, asForm), asForm); code != 200 || out["result"] != GateWaiting || len(gh.told()) != 1 {
		t.Fatalf("the event as a form: %d %v, GitHub was told %d times", code, out, len(gh.told()))
	}
	// A form signed as its JSON would be is not GitHub's: the signature is over the body.
	if code, _ := c.sendEventAs("application/x-www-form-urlencoded", kind, "d-1", signature(secret, event), asForm); code != 401 {
		t.Errorf("a form with the signature of its payload: %d", code)
	}

	// A person approves, and GitHub is told to start the job.
	r, _ := f.svc.Get(ctx, id)
	f.approve(r)
	told = gh.told()
	if len(told) != 2 || told[1]["state"] != "approved" || told[1]["environment_name"] != "production" || told[1]["path"] != told[0]["path"] {
		t.Fatalf("the answer at GitHub: %v", told)
	}
	// The same event delivered again changes nothing.
	if code, out := c.sendEvent(kind, "d-1", signature(secret, event), event); code != 200 || out["result"] != GateApproved || len(gh.told()) != 2 {
		t.Fatalf("the event again: %d %v, GitHub was told %d times", code, out, len(gh.told()))
	}

	// The job that applies takes the request over.
	claim := map[string]string{"target": "prod", "plan_sha256": in.PlanSHA256}
	if code, out := c.do("POST", "/api/v1/gate/claim", "", "", claim); code != 401 {
		t.Errorf("a claim with no token: %d %v", code, out)
	}
	if code, out := c.do("POST", "/api/v1/gate/claim", "", f.planJob("1", nil), claim); code != 403 {
		t.Errorf("a claim by the job that asked: %d %v", code, out)
	}
	if code, out := c.do("POST", "/api/v1/gate/claim", "", f.applyJob("1", nil), map[string]string{"target": "prod", "plan_sha256": in.PlanSHA256, "request": id}); code != 400 {
		t.Errorf("a claim with a member the service does not know: %d %v", code, out)
	}
	code, taken := c.do("POST", "/api/v1/gate/claim", "", f.applyJob("1", nil), claim)
	if code != 200 || taken["id"] != id || taken["status"] != StatusGranted || taken["poll_token"] == "" || taken["poll_token"] == planPoll {
		t.Fatalf("the claim: %d %v", code, taken)
	}
	if gate, _ := taken["gate"].(map[string]any); gate["claimed"] != true {
		t.Fatalf("the answer to the claim: %v", taken["gate"])
	}
	poll := taken["poll_token"].(string)
	if code, out := c.do("GET", "/api/v1/requests/"+id, "", poll, nil); code != 200 || out["status"] != StatusGranted {
		t.Errorf("the claiming job reads its request: %d %v", code, out)
	}
	// It gets the saved plan, with the digest that was approved, and the asking job's token
	// gets nothing any more.
	if taken["plan_sha256"] != in.PlanSHA256 {
		t.Errorf("the answer to the claim does not carry the approved plan's digest: %v", taken["plan_sha256"])
	}
	code, got, hdr := c.sendBytes("GET", planPath, poll, nil)
	if code != 200 || !bytes.Equal(got, saved) || hdr.Get("X-Plan-SHA256") != in.PlanSHA256 || hdr.Get("Content-Type") != "application/octet-stream" {
		t.Errorf("the plan for the claiming job: %d, %d bytes, digest %s", code, len(got), hdr.Get("X-Plan-SHA256"))
	}
	if code, _, _ := c.sendBytes("GET", planPath, planPoll, nil); code != 404 {
		t.Errorf("the plan for the asking job's token after the claim: %d", code)
	}
	if code, _ := c.do("GET", "/api/v1/requests/"+id, "", planPoll, nil); code != 404 {
		t.Errorf("the asking job reads the request after the claim: %d", code)
	}
	if code, out := c.do("POST", "/api/v1/requests/"+id+"/done", "", poll, nil); code != 200 || out["status"] != StatusRevoked {
		t.Errorf("the claiming job ends its request: %d %v", code, out)
	}
	if len(gh.told()) != 2 {
		t.Fatalf("GitHub was told %d times in the end", len(gh.told()))
	}

	// A service with no webhook secret takes no events.
	srv.WebhookSecret = nil
	if code, _ := c.sendEvent(kind, "d-2", signature(secret, event), event); code != 404 {
		t.Errorf("an event for a service with no secret: %d", code)
	}
}

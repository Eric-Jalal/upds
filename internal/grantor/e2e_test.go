package grantor_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Eric-Jalal/upds/internal/broker"
	"github.com/Eric-Jalal/upds/internal/grant"
	"github.com/Eric-Jalal/upds/internal/grantor"
	"github.com/Eric-Jalal/upds/internal/kube"
	"github.com/Eric-Jalal/upds/internal/oidc"
	"github.com/Eric-Jalal/upds/internal/oidc/oidctest"
	"github.com/Eric-Jalal/upds/internal/order"
	"github.com/Eric-Jalal/upds/internal/registry"
)

// together is the real broker and a real grantor, joined over HTTPS. The broker has no cloud
// granter at all: whatever is granted in these tests, the grantor wrote.
type together struct {
	t       *testing.T
	svc     *broker.Service
	store   broker.Store
	issuer  *oidctest.Issuer
	url     string
	client  *http.Client
	keys    *broker.Keys
	grantor ed25519.PrivateKey
	stop    func()
}

// newTogether starts a broker whose one target is written by the caller. GRANTOR in the target
// stands for the grantor's public key.
func newTogether(t *testing.T, target string) *together {
	t.Helper()
	issuer, err := oidctest.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(issuer.Server.Close)
	// The broker's address has to be known before its configuration is written.
	var handler http.Handler
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	ts.StartTLS()
	t.Cleanup(ts.Close)
	// The broker's passkeys need a host name, and the test server's certificate is good for
	// example.com. So the broker is "example.com" on the test server's port, and the grantor's
	// HTTP client reaches the test server whatever name it asks for.
	_, port, _ := net.SplitHostPort(ts.Listener.Addr().String())
	x := &together{t: t, issuer: issuer, url: "https://example.com:" + port}
	transport := ts.Client().Transport.(*http.Transport).Clone()
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, ts.Listener.Addr().String())
	}
	x.client = &http.Client{Transport: transport, Timeout: 10 * time.Second}

	grantorPub, grantorKey, _ := order.NewKey()
	x.grantor = grantorKey
	cfg, err := broker.ParseConfig([]byte(`
public_url: ` + x.url + `
store: memory
issuers:
  - issuer: ` + issuer.URL() + `
approvers:
  - name: alex
    login: alex-gh
targets:
` + strings.ReplaceAll(target, "GRANTOR", order.FormatPublic(grantorPub))))
	if err != nil {
		t.Fatal(err)
	}
	reg, err := registry.Load(registry.Options{})
	if err != nil {
		t.Fatal(err)
	}
	x.keys, _ = broker.NewKeys(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)))
	x.store = broker.NewMemory()
	x.svc = &broker.Service{
		Config: cfg, Store: x.store, Registry: reg, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Granter:   &broker.OrderGranter{Store: x.store, Key: x.keys.OrderKey(), Issuer: cfg.PublicURL, Wait: 10 * time.Second, Tick: 5 * time.Millisecond},
		Verifiers: oidc.Set{issuer.URL(): {Issuer: issuer.URL(), Audience: cfg.PublicURL, AllowHTTP: true}},
	}
	srv, err := broker.NewServer(x.svc, x.keys)
	if err != nil {
		t.Fatal(err)
	}
	handler = srv.Handler()
	return x
}

// run starts the grantor beside its platform: it asks for orders until the test ends.
func (x *together) run(config string, platform grantor.Platform) {
	x.t.Helper()
	cfg, err := grantor.ParseConfig([]byte("broker: " + x.url + "\nbroker_keys: [\"" +
		order.FormatPublic(x.keys.OrderKey().Public().(ed25519.PublicKey)) + "\"]\ntarget: prod\n" + config))
	if err != nil {
		x.t.Fatal(err)
	}
	trusted, _ := cfg.Trusted()
	g := &grantor.Grantor{Config: cfg, Key: x.grantor, Trusted: trusted, Ledger: grantor.NewMemory(), HTTP: x.client,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Platform: platform}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			_ = g.Once(ctx)
			time.Sleep(5 * time.Millisecond)
		}
	}()
	x.stop = func() { stop(); <-done }
	x.t.Cleanup(x.stop)
}

// ask sends a pipeline's request for the plan, and has a person approve it. The approval call
// returns when the grantor has answered.
func (x *together) ask(plan string, before func()) (*broker.Request, string) {
	x.t.Helper()
	raw, err := os.ReadFile(plan)
	if err != nil {
		x.t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	ctx := context.Background()
	token := x.issuer.Token(x.svc.Config.PublicURL, map[string]any{"sub": "repo:acme/infra:ref:refs/heads/main", "repository": "acme/infra",
		"ref": "refs/heads/main", "run_id": "9001", "actor": "carol", "sha": "abc123"})
	req, poll, err := x.svc.Create(ctx, token, broker.CreateInput{Target: "prod", Phase: broker.PhaseApply, Plan: raw, PlanSHA256: hex.EncodeToString(sum[:])})
	if err != nil {
		x.t.Fatal(err)
	}
	if before != nil {
		before() // nothing may be written before anyone approved
	}
	granted, err := x.svc.Decide(ctx, req.ID, broker.Decision{Approver: "alex", Method: "passkey", At: time.Now()}, true, req.Hash)
	if err != nil || granted.Status != broker.StatusGranted || granted.Grant == nil || granted.Grant.Grantor != "prod" {
		x.t.Fatalf("after the approval: %v %+v", err, granted)
	}
	return granted, poll
}

// done ends the run, waits until the grantor has answered the order to end, and checks the
// record: both orders kept with their receipts, and nothing left waiting.
func (x *together) done(req *broker.Request, poll string, gone func() bool) {
	x.t.Helper()
	ctx := context.Background()
	if _, err := x.svc.Done(ctx, req.ID, poll); err != nil {
		x.t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	var final *broker.Request
	for time.Now().Before(deadline) {
		final, _ = x.svc.Get(ctx, req.ID)
		if final != nil && strings.Contains(final.Events[len(final.Events)-1].What, "answered the order to end the grant: ended") && gone() {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !gone() {
		x.t.Fatal("the grant is still there after the run was done")
	}
	if final == nil || !strings.Contains(final.Events[len(final.Events)-1].What, "answered the order to end the grant: ended") {
		x.t.Errorf("the request's history: %+v", final.Events)
	}
	x.stop()
	if kept, _ := x.store.List(ctx, "receipts/"); len(kept) != 2 {
		x.t.Errorf("records of the two orders: %v", kept)
	}
	if left, _ := x.store.List(ctx, "orders/"); len(left) != 0 {
		x.t.Errorf("orders still waiting: %v", left)
	}
}

// The whole way on AWS: a pipeline asks, a person approves, the broker signs an order and holds
// no AWS credentials, the grantor fetches the order over HTTPS, writes the inline policy and
// answers, the run is told it holds its grant, and when the run is done the grant is removed
// the same way.
func TestBrokerAndGrantorTogether(t *testing.T) {
	x := newTogether(t, `
  - name: prod
    platform: aws
    aws:
      role: terraform-apply
    claims:
      repository: acme/infra
    approvals: 1
    approvals_risky: 1
    grantor:
      keys: ["GRANTOR"]
`)
	role := &fakeIAM{policies: map[string]string{}}
	x.run("platform: aws\naws: {role: terraform-apply}\n", grantor.OnAWS{API: &grant.AWS{IAM: role, Now: time.Now}})
	granted, poll := x.ask("../../examples/aws-localstack/plan-create.json", func() {
		if len(role.policies) != 0 {
			t.Fatal("something was written before anyone approved")
		}
	})
	// The role holds the request's permissions, under the name the broker's record says.
	doc, ok := role.policies["terraform-apply/"+granted.Grant.PolicyName]
	if !ok || granted.Grant.PolicyName != "upds-prod" {
		t.Fatalf("no policy %q on the role: %v", granted.Grant.PolicyName, role.policies)
	}
	for _, p := range granted.Permissions {
		if !strings.Contains(doc, `"`+p+`"`) {
			t.Errorf("the policy lacks %s", p)
		}
	}
	statements, _ := role.policy("terraform-apply/upds-prod")["Statement"].([]any)
	if len(statements) == 0 {
		t.Fatal("the policy has no statements")
	}
	for _, st := range statements {
		cond, _ := st.(map[string]any)["Condition"].(map[string]any)
		end, _ := cond["DateLessThan"].(map[string]any)
		at, err := time.Parse(time.RFC3339, end["aws:CurrentTime"].(string))
		if err != nil || !at.After(time.Now()) || at.After(granted.Grant.Expires.Add(time.Second)) {
			t.Errorf("a statement ends at %v, the grant at %s", end["aws:CurrentTime"], granted.Grant.Expires)
		}
	}
	if role.puts != 1 {
		t.Errorf("the policy was written %d times", role.puts)
	}
	x.done(granted, poll, func() bool {
		role.mu.Lock()
		defer role.mu.Unlock()
		return len(role.policies) == 0
	})
}

// The whole way on Kubernetes: the plan names its objects, the request holds permissions placed
// in two namespaces, and the grantor in the cluster writes a role and a binding in each, for the
// run's own user, and removes them when the run is done.
func TestBrokerAndGrantorTogetherOnKubernetes(t *testing.T) {
	x := newTogether(t, `
  - name: prod
    platform: kubernetes
    kubernetes:
      subject: "User:ci:{run_id}"
    claims:
      repository: acme/infra
      run_id: "*"
    approvals: 1
    approvals_risky: 1
    grantor:
      keys: ["GRANTOR"]
`)
	cluster := newFakeCluster(t)
	cluster.bound = []string{"shop", "billing"}
	x.run("platform: kubernetes\nkubernetes:\n  subject: \"User:ci:{run_id}\"\n  namespaces: [shop, billing]\n",
		grantor.KubernetesAt(cluster.srv.URL, cluster.srv.Client(), "pod-token"))
	granted, poll := x.ask("../derive/testdata/kubernetes-plan.json", func() {
		if len(cluster.paths()) != 0 {
			t.Fatal("something was written before anyone approved")
		}
	})
	if granted.Grantee != "User:ci:9001" || granted.Grant.Member != "User:ci:9001" {
		t.Errorf("the grant goes to %q", granted.Grantee)
	}
	// A role and a binding in each of the plan's namespaces.
	paths := cluster.paths()
	if len(paths) != 4 {
		t.Fatalf("objects: %v", paths)
	}
	// Together the roles give what was approved: nothing more, and each approved permission as
	// itself or by the same verb on every name of its namespace.
	var roles []kube.Role
	for _, p := range paths {
		if !strings.Contains(p, "/roles/") {
			// The binding gives the role to the run's own user.
			subjects, _ := json.Marshal(cluster.get(p)["subjects"])
			if string(subjects) != `[{"apiGroup":"rbac.authorization.k8s.io","kind":"User","name":"ci:9001"}]` {
				t.Errorf("%s binds %s", p, subjects)
			}
			continue
		}
		var rules []kube.Rule
		raw, _ := json.Marshal(cluster.get(p)["rules"])
		_ = json.Unmarshal(raw, &rules)
		roles = append(roles, kube.Role{Namespace: strings.Split(p, "/")[1], Rules: rules})
	}
	given := map[string]bool{}
	for _, p := range kube.Granted(roles) {
		given[p] = true
	}
	approved := map[string]bool{}
	for _, p := range granted.Permissions {
		approved[p] = true
		parsed, _ := kube.Parse(p)
		parsed.Name = ""
		if !given[p] && !given[parsed.String()] {
			t.Errorf("the roles do not give %s", p)
		}
	}
	for p := range given {
		if !approved[p] {
			t.Errorf("the roles give %s, which was not approved", p)
		}
	}
	x.done(granted, poll, func() bool { return len(cluster.paths()) == 0 })
}

// fakeGoogle is the two Google Cloud APIs the grant code uses: custom roles, and a project's
// allow policy with its etag.
type fakeGoogle struct {
	mu     sync.Mutex
	roles  map[string]map[string]any
	policy map[string]any
	etag   int
	srv    *httptest.Server
}

func newFakeGoogle(t *testing.T) *fakeGoogle {
	t.Helper()
	f := &fakeGoogle{roles: map[string]map[string]any{}, policy: map[string]any{"bindings": []any{}}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeGoogle) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	var in map[string]any
	_ = json.Unmarshal(body, &in)
	reply := func(code int, v any) {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	path := r.URL.Path
	switch {
	case strings.HasPrefix(path, "/iam/v1/projects/shop-prod/roles/") && r.Method == http.MethodGet:
		role, ok := f.roles[path]
		if !ok {
			reply(404, map[string]any{"error": map[string]any{"message": "role not found"}})
			return
		}
		reply(200, role)
	case path == "/iam/v1/projects/shop-prod/roles" && r.Method == http.MethodPost:
		role := in["role"].(map[string]any)
		role["etag"] = "r1"
		f.roles["/iam/v1/projects/shop-prod/roles/"+in["roleId"].(string)] = role
		reply(200, role)
	case strings.HasPrefix(path, "/iam/v1/projects/shop-prod/roles/") && r.Method == http.MethodPatch:
		role := f.roles[path]
		role["includedPermissions"] = in["includedPermissions"]
		reply(200, role)
	case path == "/crm/v1/projects/shop-prod:getIamPolicy":
		p := map[string]any{"bindings": f.policy["bindings"], "etag": fmt.Sprintf("e%d", f.etag), "version": 3}
		reply(200, p)
	case path == "/crm/v1/projects/shop-prod:setIamPolicy":
		p := in["policy"].(map[string]any)
		if p["etag"] != fmt.Sprintf("e%d", f.etag) {
			reply(409, map[string]any{"error": map[string]any{"message": "stale etag"}})
			return
		}
		f.etag++
		f.policy = p
		reply(200, p)
	default:
		reply(404, map[string]any{"error": map[string]any{"message": "unexpected " + r.Method + " " + path}})
	}
}

// bindings are the role bindings of the project that upds made.
func (f *fakeGoogle) bindings() []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []map[string]any
	list, _ := f.policy["bindings"].([]any)
	for _, b := range list {
		if m, ok := b.(map[string]any); ok && strings.Contains(fmt.Sprint(m["role"]), "/roles/upds_") {
			out = append(out, m)
		}
	}
	return out
}

// The whole way on Google Cloud: the grantor in the project puts the request's permissions into
// the custom role and binds it to the apply identity until the grant's end, and unbinds it when
// the run is done.
func TestBrokerAndGrantorTogetherOnGoogleCloud(t *testing.T) {
	const member = "serviceAccount:terraform-apply@shop-prod.iam.gserviceaccount.com"
	x := newTogether(t, `
  - name: prod
    platform: gcp
    gcp:
      project: shop-prod
      member: `+member+`
    claims:
      repository: acme/infra
    approvals: 1
    approvals_risky: 1
    grantor:
      keys: ["GRANTOR"]
`)
	google := newFakeGoogle(t)
	api := &grant.GCP{Client: google.srv.Client(), IAMBase: google.srv.URL + "/iam/v1/", CRMBase: google.srv.URL + "/crm/v1/", Now: time.Now}
	x.run("platform: gcp\ngcp: {project: shop-prod, member: \""+member+"\", role_id: upds_prod}\n", grantor.OnGCP{API: api})
	granted, poll := x.ask("../../examples/gcp-app/plan-create.json", func() {
		if len(google.bindings()) != 0 || len(google.roles) != 0 {
			t.Fatal("something was written before anyone approved")
		}
	})
	// The custom role holds the request's permissions that a project role can hold.
	role := google.roles["/iam/v1/projects/shop-prod/roles/upds_prod"]
	if role == nil {
		t.Fatalf("no role upds_prod: %v", google.roles)
	}
	held := map[string]bool{}
	for _, p := range role["includedPermissions"].([]any) {
		held[p.(string)] = true
	}
	projectLevel, _ := grant.SplitProjectLevel(granted.Permissions)
	if len(held) != len(projectLevel) {
		t.Errorf("the role holds %d permissions, the request has %d for the project", len(held), len(projectLevel))
	}
	for _, p := range projectLevel {
		if !held[p] {
			t.Errorf("the role lacks %s", p)
		}
	}
	// It is bound to the apply identity, and the binding ends at the grant's end.
	bindings := google.bindings()
	if len(bindings) != 1 || fmt.Sprint(bindings[0]["members"]) != "["+member+"]" {
		t.Fatalf("bindings: %v", bindings)
	}
	cond, _ := bindings[0]["condition"].(map[string]any)
	want := fmt.Sprintf("request.time < timestamp(%q)", granted.Grant.Expires.UTC().Truncate(time.Second).Format(time.RFC3339))
	if cond["expression"] != want {
		t.Errorf("the binding's condition is %v, want %s", cond["expression"], want)
	}
	x.done(granted, poll, func() bool { return len(google.bindings()) == 0 })
}

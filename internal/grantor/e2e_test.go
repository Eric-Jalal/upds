package grantor_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Eric-Jalal/upds/internal/broker"
	"github.com/Eric-Jalal/upds/internal/grant"
	"github.com/Eric-Jalal/upds/internal/grantor"
	"github.com/Eric-Jalal/upds/internal/oidc"
	"github.com/Eric-Jalal/upds/internal/oidc/oidctest"
	"github.com/Eric-Jalal/upds/internal/order"
	"github.com/Eric-Jalal/upds/internal/registry"
)

// The whole way, with the real broker and the real grantor: a pipeline asks, people approve,
// the broker signs an order and holds no AWS credentials, the grantor fetches the order over
// HTTPS, writes the inline policy and answers, the run is told it holds its grant, and when the
// run is done the grant is removed the same way.
func TestBrokerAndGrantorTogether(t *testing.T) {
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
	brokerURL := "https://example.com:" + port
	transport := ts.Client().Transport.(*http.Transport).Clone()
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, ts.Listener.Addr().String())
	}
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second}

	grantorPub, grantorKey, _ := order.NewKey()
	cfg, err := broker.ParseConfig([]byte(`
public_url: ` + brokerURL + `
store: memory
issuers:
  - issuer: ` + issuer.URL() + `
approvers:
  - name: alex
    login: alex-gh
targets:
  - name: prod
    platform: aws
    aws:
      role: terraform-apply
    claims:
      repository: acme/infra
    approvals: 1
    approvals_risky: 1
    grantor:
      keys: ["` + order.FormatPublic(grantorPub) + `"]
`))
	if err != nil {
		t.Fatal(err)
	}
	reg, err := registry.Load(registry.Options{})
	if err != nil {
		t.Fatal(err)
	}
	keys, _ := broker.NewKeys(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)))
	store := broker.NewMemory()
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	// The broker has no cloud granter at all: Cloud is nil.
	svc := &broker.Service{
		Config: cfg, Store: store, Registry: reg, Log: quiet,
		Granter:   &broker.OrderGranter{Store: store, Key: keys.OrderKey(), Issuer: cfg.PublicURL, Wait: 10 * time.Second, Tick: 5 * time.Millisecond},
		Verifiers: oidc.Set{issuer.URL(): {Issuer: issuer.URL(), Audience: cfg.PublicURL, AllowHTTP: true}},
	}
	srv, err := broker.NewServer(svc, keys)
	if err != nil {
		t.Fatal(err)
	}
	handler = srv.Handler()

	// The grantor, beside the account: it knows the broker's public key and its own role.
	gcfg, err := grantor.ParseConfig([]byte(`
broker: ` + brokerURL + `
broker_keys: ["` + order.FormatPublic(keys.OrderKey().Public().(ed25519.PublicKey)) + `"]
target: prod
platform: aws
aws: {role: terraform-apply}
`))
	if err != nil {
		t.Fatal(err)
	}
	trusted, _ := gcfg.Trusted()
	role := &fakeIAM{policies: map[string]string{}}
	g := &grantor.Grantor{
		Config: gcfg, Key: grantorKey, Trusted: trusted, Ledger: grantor.NewMemory(), HTTP: client, Log: quiet,
		Platform: grantor.OnAWS{API: &grant.AWS{IAM: role, Now: time.Now}},
	}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	gcfg.Poll = grantor.Duration(time.Second)
	rounds := make(chan struct{})
	go func() {
		defer close(rounds)
		for ctx.Err() == nil {
			_ = g.Once(ctx)
			time.Sleep(5 * time.Millisecond)
		}
	}()

	// A pipeline asks for what its plan needs.
	plan, err := os.ReadFile("../../examples/aws-localstack/plan-create.json")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(plan)
	token := issuer.Token(cfg.PublicURL, map[string]any{"sub": "repo:acme/infra:ref:refs/heads/main", "repository": "acme/infra",
		"ref": "refs/heads/main", "run_id": "9001", "actor": "carol", "sha": "abc123"})
	req, poll, err := svc.Create(ctx, token, broker.CreateInput{Target: "prod", Phase: broker.PhaseApply, Plan: plan, PlanSHA256: hex.EncodeToString(sum[:])})
	if err != nil {
		t.Fatal(err)
	}
	if len(role.policies) != 0 {
		t.Fatal("something was written before anyone approved")
	}

	// A person approves. The call returns when the grantor has answered.
	granted, err := svc.Decide(ctx, req.ID, broker.Decision{Approver: "alex", Method: "passkey", At: time.Now()}, true, req.Hash)
	if err != nil || granted.Status != broker.StatusGranted || granted.Grant == nil || granted.Grant.Grantor != "prod" {
		t.Fatalf("after the approval: %v %+v", err, granted)
	}
	// The role holds the request's permissions, under the name the broker's record says.
	doc, ok := role.policies["terraform-apply/"+granted.Grant.PolicyName]
	if !ok || granted.Grant.PolicyName != "upds-prod" {
		t.Fatalf("no policy %q on the role: %v", granted.Grant.PolicyName, role.policies)
	}
	for _, p := range req.Permissions {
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

	// The run is done: the broker orders the end, and the grantor removes the policy.
	if _, err := svc.Done(ctx, req.ID, poll); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		role.mu.Lock()
		left := len(role.policies)
		role.mu.Unlock()
		if left == 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if len(role.policies) != 0 {
		t.Fatalf("the grant is still on the role after the run was done: %v", role.policies)
	}
	// Both answers are in the request's history, and both orders are kept with their receipts.
	deadline = time.Now().Add(5 * time.Second)
	var final *broker.Request
	for time.Now().Before(deadline) {
		final, _ = svc.Get(ctx, req.ID)
		if final != nil && strings.Contains(final.Events[len(final.Events)-1].What, "answered the order to end the grant: ended") {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if final == nil || !strings.Contains(final.Events[len(final.Events)-1].What, "answered the order to end the grant: ended") {
		t.Errorf("the request's history: %+v", final.Events)
	}
	stop()
	<-rounds
	kept, _ := store.List(context.Background(), "receipts/")
	if len(kept) != 2 {
		t.Errorf("records of the two orders: %v", kept)
	}
	if left, _ := store.List(context.Background(), "orders/"); len(left) != 0 {
		t.Errorf("orders still waiting: %v", left)
	}
}

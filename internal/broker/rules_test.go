package broker

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/Eric-Jalal/upds/internal/derive"
	"github.com/Eric-Jalal/upds/internal/manifest"
	"github.com/Eric-Jalal/upds/internal/registry"
)

// A plan-phase request on a target with plan_reads: auto is granted at once, by a rule of the
// policy. If that decision cannot be taken, the request is stored all the same. It must not
// stay there with nobody told and its run holding no token for it: it waits for a person, like
// a request that no rule decides.
func TestAPlanRequestThatCannotBeGrantedAtOnceWaitsForAPerson(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, strings.Replace(testConfig, "distinct_approver: true", "distinct_approver: true\n    plan_reads: auto", 1))
	var log bytes.Buffer
	f.svc.Log = slog.New(slog.NewTextHandler(&log, nil))
	inner := f.svc.Store
	// The request itself is written. The decision's write of it is not.
	f.svc.Store = &failingStore{Store: inner, putPrefix: "requests/", putSkip: 1}
	plan, poll, err := f.svc.Create(ctx, f.token(map[string]any{"actor": "carol"}), CreateInput{Target: "prod", Phase: PhasePlan, Types: []string{"google_pubsub_topic"}})
	if err != nil || plan == nil || plan.Status != StatusPending || poll == "" {
		t.Fatalf("a plan request whose decision could not be written: %v, %+v", err, plan)
	}
	if len(f.notes) != 1 || !strings.Contains(f.notes[0], "asks for") {
		t.Errorf("the approvers were not told of a request that waits: %v", f.notes)
	}
	if !strings.Contains(log.String(), "event=request.plan_reads_lapsed") || !strings.Contains(log.String(), "the store is away") {
		t.Errorf("the log does not say why the request waits:\n%s", log.String())
	}
	if len(f.granter.grants) != 0 {
		t.Error("a grant was made for a decision that was not recorded")
	}
	// A person decides it, and the run's token is the one it was given.
	f.svc.Store = inner
	got, err := f.svc.Decide(ctx, plan.ID, Decision{Approver: "bob", Method: "passkey", At: f.now}, true, plan.Hash)
	if err != nil || got.Status != StatusGranted {
		t.Fatalf("a person approves the request that waited: %v", err)
	}
	if done, err := f.svc.Done(ctx, plan.ID, poll); err != nil || done.Status != StatusRevoked {
		t.Errorf("the run ends its grant with the token it was given: %v, %+v", err, done)
	}

	// Where the decision can be taken, nothing of this happens: granted at once, nobody asked.
	g := newFixture(t, strings.Replace(testConfig, "distinct_approver: true", "distinct_approver: true\n    plan_reads: auto", 1))
	at, _, err := g.svc.Create(ctx, g.token(map[string]any{"actor": "carol"}), CreateInput{Target: "prod", Phase: PhasePlan, Types: []string{"google_pubsub_topic"}})
	if err != nil || at.Status != StatusGranted || len(g.notes) != 0 {
		t.Errorf("a plan request granted at once: %v, notes %v", err, g.notes)
	}

	// Where the request is no longer waiting after the failed decision, the error is the answer
	// and nobody is asked: here another decision on it landed in between.
	h := newFixture(t, strings.Replace(testConfig, "distinct_approver: true", "distinct_approver: true\n    plan_reads: auto", 1))
	h.svc.Store = &meddlingStore{Store: h.svc.Store, t: t}
	if r, _, err := h.svc.Create(ctx, h.token(map[string]any{"actor": "carol"}), CreateInput{Target: "prod", Phase: PhasePlan, Types: []string{"google_pubsub_topic"}}); status(err) != 409 || r != nil {
		t.Errorf("a plan request that was decided otherwise in between: %v, %+v", err, r)
	}
	if len(h.notes) != 0 {
		t.Errorf("approvers were told of a request that no longer waits: %v", h.notes)
	}
}

// meddlingStore ends a request behind the service's back, just before the service writes it the
// second time: the first write makes the request, the second is its decision.
type meddlingStore struct {
	Store
	t    *testing.T
	puts int
}

func (s *meddlingStore) Put(ctx context.Context, key string, value []byte, ifVersion string) (string, error) {
	if strings.HasPrefix(key, "requests/") {
		if s.puts++; s.puts == 2 {
			var r Request
			ver, err := getJSON(ctx, s.Store, key, &r)
			if err != nil {
				s.t.Fatal(err)
			}
			r.Status = StatusDenied
			if _, err := putJSON(ctx, s.Store, key, &r, ver); err != nil {
				s.t.Fatal(err)
			}
		}
	}
	return s.Store.Put(ctx, key, value, ifVersion)
}

// A manifest can mark a permission as sensitive that no rule of upds knows as risky. The
// manifest's author asks for a second look, and gets one: such a read is not granted by the
// rule for a plan's reads, and the request needs as many approvals as a risky one.
func TestAPermissionItsManifestMarksIsRisky(t *testing.T) {
	ctx := context.Background()
	ledger := func(risk string) *manifest.Manifest {
		m, err := manifest.ParseYAML([]byte(`upds: "1.1"
resource: gcp/demo/ledger
platform: gcp
permission_model: gcp-iam
aliases:
  terraform: [example_ledger]
provider: {name: example/example}
actions:
  read:
    operations:
      - call: demo.ledgers.get
        permissions: [demo.ledgers.get]
`+risk+`provenance:
  method: documentation
`), "ledger.yaml")
		if err != nil {
			t.Fatal(err)
		}
		if errs := manifest.Validate(m); len(errs) > 0 {
			t.Fatal(errs)
		}
		return m
	}
	config := strings.Replace(testConfig, "distinct_approver: true", "distinct_approver: true\n    plan_reads: auto", 1)
	ask := func(m *manifest.Manifest) (*fixture, *Request) {
		f := newFixture(t, config)
		f.svc.Registry = registry.FromLayers(registry.Layers{Operator: []*manifest.Manifest{m}})
		r, _, err := f.svc.Create(ctx, f.token(map[string]any{"actor": "carol"}), CreateInput{Target: "prod", Phase: PhasePlan, Types: []string{"example_ledger"}})
		if err != nil {
			t.Fatal(err)
		}
		return f, r
	}
	// The control: the same read with no mark is a plain read, granted by the rule.
	if _, r := ask(ledger("")); r.Status != StatusGranted || r.Risky != 0 {
		t.Fatalf("a plain read under plan_reads: auto: status %s, %d risky", r.Status, r.Risky)
	}
	f, r := ask(ledger("risk:\n  sensitive_permissions: [demo.ledgers.get]\n"))
	if r.Status != StatusPending || r.Risky != 1 || r.Needed != 2 {
		t.Fatalf("a read its manifest marks as sensitive: status %s, %d risky, %d approvals needed", r.Status, r.Risky, r.Needed)
	}
	if len(f.granter.grants) != 0 {
		t.Error("a sensitive read was granted with no person")
	}
	marked := false
	for _, u := range r.Usages {
		marked = marked || (u.Permission == "demo.ledgers.get" && u.Risk == derive.MarkedSensitive)
	}
	if !marked {
		t.Errorf("the people who approve are not shown the mark: %+v", r.Usages)
	}
}

// A declaration in the configuration is a path, or a path with the provider it belongs to.
func TestDeclarationsInTheConfiguration(t *testing.T) {
	parse := func(declarations string) (*Config, error) {
		return ParseConfig([]byte(strings.ReplaceAll(testConfig, "ISSUER", "https://issuer.example") + "declarations:\n" + declarations))
	}
	cfg, err := parse(`  - /etc/upds/manifests
  - {path: /opt/providers/terraform-provider-google, provider: registry.terraform.io/hashicorp/google}
  - path: /opt/providers/demo.bundle
`)
	if err != nil {
		t.Fatal(err)
	}
	want := []Declaration{
		{Path: "/etc/upds/manifests"},
		{Path: "/opt/providers/terraform-provider-google", Provider: "registry.terraform.io/hashicorp/google"},
		{Path: "/opt/providers/demo.bundle"},
	}
	if len(cfg.Declarations) != len(want) {
		t.Fatalf("declarations: %+v", cfg.Declarations)
	}
	for i, d := range cfg.Declarations {
		if d != want[i] {
			t.Errorf("declaration %d: %+v, want %+v", i+1, d, want[i])
		}
	}
	for name, text := range map[string]string{
		"a provider and no path":          "  - {provider: registry.terraform.io/hashicorp/google}\n",
		"a member it has not":             "  - {path: /x, trust: always}\n",
		"a list":                          "  - [/x, /y]\n",
		"an empty path":                   "  - \"\"\n",
		"nothing":                         "  - ~\n",
		"a path twice":                    "  - {path: /x, path: /y}\n",
		"an empty path beside a provider": "  - {path: \"\", provider: registry.terraform.io/hashicorp/google}\n",
	} {
		if _, err := parse(text); err == nil || !strings.Contains(err.Error(), "declarations") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The rule for a plan's reads does not rest on what is stored with a request alone. A risky
// read is refused by upds' own rules as they are now, also when the request's list of usages
// says nothing of it.
func TestPlanReadsRuleAsksItsOwnRulesToo(t *testing.T) {
	f := newFixture(t, strings.Replace(testConfig, "distinct_approver: true", "distinct_approver: true\n    plan_reads: auto", 1))
	target := f.svc.Config.Target("prod")
	if target == nil {
		t.Fatal("no target prod")
	}
	plain := &Request{Phase: PhasePlan, Permissions: []string{"pubsub.topics.get", "storage.objects.get"},
		Usages: []derive.Usage{{Permission: "pubsub.topics.get", Platform: "gcp"}}}
	if !f.svc.autoGrantable(target, plain) {
		t.Fatal("plain reads are not granted by the rule")
	}
	for name, r := range map[string]*Request{
		"a risky read with no usage on record": {Phase: PhasePlan, Permissions: []string{"iam.serviceAccounts.getAccessToken", "pubsub.topics.get"}},
		"a risky read whose usage lost its risk": {Phase: PhasePlan, Permissions: []string{"iam.serviceAccounts.getAccessToken"},
			Usages: []derive.Usage{{Permission: "iam.serviceAccounts.getAccessToken", Platform: "gcp"}}},
		"a read its manifest marks": {Phase: PhasePlan, Permissions: []string{"demo.ledgers.get"},
			Usages: []derive.Usage{{Permission: "demo.ledgers.get", Platform: "gcp", Risk: derive.MarkedSensitive}}},
		"a write":  {Phase: PhasePlan, Permissions: []string{"pubsub.topics.create"}},
		"an apply": {Phase: PhaseApply, Permissions: []string{"pubsub.topics.get"}},
	} {
		if f.svc.autoGrantable(target, r) {
			t.Errorf("%s is granted by the rule for a plan's reads", name)
		}
	}
}

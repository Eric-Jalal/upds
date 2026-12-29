package grantor_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Eric-Jalal/upds/internal/grantor"
	"github.com/Eric-Jalal/upds/internal/kube"
	"github.com/Eric-Jalal/upds/internal/order"
)

// fakeCluster is an API server that keeps roles and bindings, and writes down every call.
type fakeCluster struct {
	mu      sync.Mutex
	objects map[string]map[string]any // path of the object to the object
	calls   []string
	token   string
	deny    string // a path prefix the server refuses to write under
	srv     *httptest.Server
}

func newFakeCluster(t *testing.T) *fakeCluster {
	t.Helper()
	c := &fakeCluster{objects: map[string]map[string]any{}, token: "pod-token"}
	c.srv = httptest.NewServer(http.HandlerFunc(c.serve))
	t.Cleanup(c.srv.Close)
	return c
}

func (c *fakeCluster) serve(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, r.Method+" "+r.URL.Path)
	fail := func(code int, msg string) {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]any{"kind": "Status", "message": msg, "code": code})
	}
	if r.Header.Get("Authorization") != "Bearer "+c.token {
		fail(401, "Unauthorized")
		return
	}
	if !strings.HasPrefix(r.URL.Path, "/apis/rbac.authorization.k8s.io/v1/") {
		fail(404, "the grantor asked for something that is no role or binding")
		return
	}
	switch r.Method {
	case http.MethodPost:
		if c.deny != "" && strings.HasPrefix(r.URL.Path, c.deny) {
			fail(403, "roles.rbac.authorization.k8s.io is forbidden: admission policy denied the request")
			return
		}
		var obj map[string]any
		raw, _ := io.ReadAll(r.Body)
		if json.Unmarshal(raw, &obj) != nil {
			fail(400, "not an object")
			return
		}
		name, _ := obj["metadata"].(map[string]any)["name"].(string)
		key := r.URL.Path + "/" + name
		if _, exists := c.objects[key]; exists {
			fail(409, "already exists")
			return
		}
		c.objects[key] = obj
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(obj)
	case http.MethodGet:
		obj, ok := c.objects[r.URL.Path]
		if !ok {
			fail(404, "not found")
			return
		}
		_ = json.NewEncoder(w).Encode(obj)
	case http.MethodDelete:
		if _, ok := c.objects[r.URL.Path]; !ok {
			fail(404, "not found")
			return
		}
		delete(c.objects, r.URL.Path)
		_ = json.NewEncoder(w).Encode(map[string]any{"kind": "Status", "status": "Success"})
	default:
		fail(405, "the grantor used a method it has no business with")
	}
}

func (c *fakeCluster) paths() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for p := range c.objects {
		out = append(out, strings.TrimPrefix(p, "/apis/rbac.authorization.k8s.io/v1/"))
	}
	sort.Strings(out)
	return out
}

func (c *fakeCluster) get(path string) map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.objects["/apis/rbac.authorization.k8s.io/v1/"+path]
}

type kubeBench struct {
	b       *fakeBroker
	cluster *fakeCluster
	g       *grantor.Grantor
	clock   *time.Time
}

// newKubeBench is a grantor for the namespaces shop and billing of one cluster.
func newKubeBench(t *testing.T, extra string) *kubeBench {
	t.Helper()
	b := newFakeBroker(t)
	pub, key, _ := order.NewKey()
	b.grantorPub = pub
	cfg, err := grantor.ParseConfig([]byte(`
broker: ` + b.srv.URL + `
broker_keys: ["` + order.FormatPublic(b.key.Public().(ed25519.PublicKey)) + `"]
target: prod
platform: kubernetes
kubernetes:
  subject: "User:ci:{run_id}"
  namespaces: [shop, billing]
` + extra))
	if err != nil {
		t.Fatal(err)
	}
	clock := now
	b.clock = func() time.Time { return clock }
	cluster := newFakeCluster(t)
	trusted, _ := cfg.Trusted()
	platform := grantor.KubernetesAt(cluster.srv.URL, cluster.srv.Client(), "pod-token")
	platform.Now = func() time.Time { return clock }
	g := &grantor.Grantor{
		Config: cfg, Key: key, Trusted: trusted, Ledger: grantor.NewMemory(), HTTP: b.srv.Client(),
		Platform: platform,
		Now:      func() time.Time { return clock },
		Log:      slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	return &kubeBench{b: b, cluster: cluster, g: g, clock: &clock}
}

// kubeOrder is an order for a run of the pipeline: its own user, in the cluster.
func (x *kubeBench) kubeOrder(permissions []string, change func(*order.Order)) *order.Order {
	return x.b.order(func(o *order.Order) {
		o.Platform, o.Grantee, o.Permissions = "kubernetes", "User:ci:9001", permissions
		if change != nil {
			change(o)
		}
	})
}

var kubePermissions = []string{
	"apps/deployments:get@shop#web",
	"apps/deployments:patch@shop#web",
	"core/secrets:create@shop",
	"core/secrets:get@billing#key",
	"core/secrets:get@shop#token",
}

func TestKubernetesGrantAndEnd(t *testing.T) {
	x := newKubeBench(t, "")
	o := x.kubeOrder(kubePermissions, nil)
	x.b.queue(o, nil)
	if err := x.g.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	r := x.b.last()
	if r == nil || r.Status != order.StatusGranted || !strings.Contains(r.Detail, "for User:ci:9001 in namespace billing, namespace shop") {
		t.Fatalf("receipt: %+v", r)
	}
	// A role and a binding in each namespace the order names, and nothing for the cluster.
	paths := x.cluster.paths()
	if len(paths) != 4 || !strings.HasPrefix(paths[0], "namespaces/billing/rolebindings/upds-o-") || !strings.HasPrefix(paths[3], "namespaces/shop/roles/upds-o-") {
		t.Fatalf("objects: %v", paths)
	}
	name := paths[0][strings.LastIndex(paths[0], "/")+1:]

	// The role in shop gives exactly the order's permissions for shop.
	role := x.cluster.get("namespaces/shop/roles/" + name)
	var rules []kube.Rule
	raw, _ := json.Marshal(role["rules"])
	_ = json.Unmarshal(raw, &rules)
	granted := kube.Granted([]kube.Role{{Namespace: "shop", Rules: rules}})
	want := []string{"apps/deployments:get@shop#web", "apps/deployments:patch@shop#web", "core/secrets:create@shop", "core/secrets:get@shop#token"}
	if strings.Join(granted, " ") != strings.Join(want, " ") {
		t.Errorf("the role in shop gives %v, want %v", granted, want)
	}
	meta := role["metadata"].(map[string]any)
	labels, notes := meta["labels"].(map[string]any), meta["annotations"].(map[string]any)
	if labels["app.kubernetes.io/managed-by"] != "upds-grantor" || labels["upds.dev/grant"] == "" || notes["upds.dev/order"] != o.ID {
		t.Errorf("the role does not say whose it is: %v %v", labels, notes)
	}
	if end, err := time.Parse(time.RFC3339, notes["upds.dev/expires"].(string)); err != nil || !end.Equal(o.Expires.UTC().Truncate(time.Second)) {
		t.Errorf("the role says it ends at %v, the order at %s", notes["upds.dev/expires"], o.Expires)
	}
	// The binding gives the role to the run, and to nobody else.
	binding := x.cluster.get("namespaces/shop/rolebindings/" + name)
	subjects, _ := json.Marshal(binding["subjects"])
	ref, _ := json.Marshal(binding["roleRef"])
	if string(subjects) != `[{"apiGroup":"rbac.authorization.k8s.io","kind":"User","name":"ci:9001"}]` ||
		string(ref) != `{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":"`+name+`"}` {
		t.Errorf("the binding: %s %s", subjects, ref)
	}
	// The role was written before its binding.
	var writes []string
	for _, c := range x.cluster.calls {
		if strings.HasPrefix(c, "POST") && strings.Contains(c, "/shop/") {
			writes = append(writes, c[strings.LastIndex(c, "/")+1:])
		}
	}
	if strings.Join(writes, ",") != "roles,rolebindings" {
		t.Errorf("writes in shop: %v", writes)
	}

	// The same order again writes nothing.
	before := len(x.cluster.calls)
	if err := x.g.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(x.cluster.calls) != before {
		t.Errorf("a second round called the cluster: %v", x.cluster.calls[before:])
	}

	// An order to end removes the bindings, then the roles.
	x.b.queue(x.b.order(func(e *order.Order) {
		e.Platform, e.Grantee, e.Action, e.Permissions, e.Expires, e.Approvals, e.RequestHash = "kubernetes", "User:ci:9001", order.ActionEnd, nil, time.Time{}, nil, ""
	}), nil)
	x.cluster.calls = nil
	if err := x.g.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if left := x.cluster.paths(); len(left) != 0 {
		t.Fatalf("objects after the end: %v", left)
	}
	var kinds []string
	for _, c := range x.cluster.calls {
		if strings.HasPrefix(c, "DELETE") {
			parts := strings.Split(c, "/")
			kinds = append(kinds, parts[len(parts)-2])
		}
	}
	if strings.Join(kinds, ",") != "rolebindings,rolebindings,roles,roles" {
		t.Errorf("removed in the order %v, want the bindings first", kinds)
	}
}

// Kubernetes has no end on a binding. The grantor removes the grant when its time is up.
func TestKubernetesGrantIsRemovedAtItsEnd(t *testing.T) {
	x := newKubeBench(t, "")
	x.b.queue(x.kubeOrder(kubePermissions, nil), nil)
	if err := x.g.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(x.cluster.paths()) != 4 {
		t.Fatalf("objects: %v", x.cluster.paths())
	}
	x.b.mu.Lock()
	x.b.waiting = nil
	x.b.mu.Unlock()
	// A minute before its end the grant is there. A minute after, it is gone.
	*x.clock = now.Add(29 * time.Minute)
	if err := x.g.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(x.cluster.paths()) != 4 {
		t.Fatalf("the grant was removed before its end: %v", x.cluster.paths())
	}
	*x.clock = now.Add(31 * time.Minute)
	if err := x.g.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if left := x.cluster.paths(); len(left) != 0 {
		t.Errorf("the grant is still in the cluster a minute after its end: %v", left)
	}
}

func TestKubernetesOrdersTheGrantorDoesNotCarryOut(t *testing.T) {
	for name, c := range map[string]struct {
		extra       string
		permissions []string
		change      func(*order.Order)
		want        string
	}{
		"another namespace": {"", []string{"core/secrets:get@kube-system#admin"}, nil,
			"this grantor grants in shop, billing only, and core/secrets:get@kube-system#admin is for another namespace"},
		"the whole cluster": {"", []string{"core/secrets:get"}, nil,
			"this grantor grants inside namespaces only, and core/secrets:get is for the whole cluster"},
		"a role binding": {"", []string{"rbac.authorization.k8s.io/rolebindings:create@shop"}, nil,
			"this grantor does not grant rbac.authorization.k8s.io/rolebindings:create@shop (permission-management)"},
		"acting as someone else": {"", []string{"core/serviceaccounts:impersonate@shop#admin"}, nil,
			"this grantor does not grant core/serviceaccounts:impersonate@shop#admin (impersonation)"},
		"another subject": {"", kubePermissions, func(o *order.Order) { o.Grantee = "Group:system:masters" },
			"this grantor grants to User:ci:{run_id} only, and the order names Group:system:masters"},
		"a subject that only looks like the run's": {"", kubePermissions, func(o *order.Order) { o.Grantee = "User:ci:9001:admin" },
			"this grantor grants to User:ci:{run_id} only"},
		"something that is no permission": {"", []string{"core/secrets:get@shop#a/b"}, nil, "is not a Kubernetes permission"},
	} {
		x := newKubeBench(t, c.extra)
		x.b.queue(x.kubeOrder(c.permissions, c.change), nil)
		if err := x.g.Once(context.Background()); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if r := x.b.last(); r == nil || r.Status != order.StatusFailed || !strings.Contains(r.Detail, c.want) {
			t.Errorf("%s: receipt %+v, want failed with %q", name, r, c.want)
		}
		if left := x.cluster.paths(); len(left) != 0 {
			t.Errorf("%s: something was written: %v", name, left)
		}
	}
	// With the cluster and the kinds allowed in its own configuration, it does.
	x := newKubeBench(t, "  cluster: true\n  allow: [permission-management]\n")
	x.b.queue(x.kubeOrder([]string{"core/namespaces:get#shop", "rbac.authorization.k8s.io/roles:create@shop"}, nil), nil)
	if err := x.g.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r := x.b.last(); r == nil || r.Status != order.StatusGranted {
		t.Fatalf("receipt: %+v", r)
	}
	paths := x.cluster.paths()
	if len(paths) != 4 || !strings.HasPrefix(paths[0], "clusterrolebindings/") || !strings.HasPrefix(paths[1], "clusterroles/") {
		t.Errorf("objects: %v", paths)
	}
	if kind := x.cluster.get(paths[0])["roleRef"].(map[string]any)["kind"]; kind != "ClusterRole" {
		t.Errorf("the cluster's binding refers to a %v", kind)
	}
}

// The cluster's own ceiling says no (an admission policy): that is the answer, and nothing is
// left half written.
func TestKubernetesClusterRefuses(t *testing.T) {
	x := newKubeBench(t, "")
	x.cluster.deny = "/apis/rbac.authorization.k8s.io/v1/namespaces/shop/rolebindings"
	x.b.queue(x.kubeOrder(kubePermissions, nil), nil)
	if err := x.g.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	r := x.b.last()
	if r == nil || r.Status != order.StatusFailed || !strings.Contains(r.Detail, "admission policy denied the request") {
		t.Fatalf("receipt: %+v", r)
	}
	// What was written before the refusal gives nothing without its binding, and an order to end
	// removes it: where the grantor was about to write was written down first.
	x.b.queue(x.b.order(func(e *order.Order) {
		e.Platform, e.Grantee, e.Action, e.Permissions, e.Expires, e.Approvals, e.RequestHash = "kubernetes", "User:ci:9001", order.ActionEnd, nil, time.Time{}, nil, ""
	}), nil)
	if err := x.g.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, p := range x.cluster.paths() {
		if strings.Contains(p, "rolebindings") {
			t.Errorf("a binding is in the cluster after a refused grant: %s", p)
		}
	}
}

func TestKubernetesConfig(t *testing.T) {
	pub, _, _ := order.NewKey()
	head := "broker: https://approve.example.com\nbroker_keys: [\"" + order.FormatPublic(pub) + "\"]\ntarget: prod\nplatform: kubernetes\n"
	good := head + "kubernetes:\n  subject: \"ServiceAccount:shop:deployer\"\n  namespaces: [shop]\n"
	if _, err := grantor.ParseConfig([]byte(good)); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"no subject":                          head + "kubernetes:\n  namespaces: [shop]\n",
		"a subject of no kind":                head + "kubernetes:\n  subject: \"deployer\"\n  namespaces: [shop]\n",
		"a service account with no namespace": head + "kubernetes:\n  subject: \"ServiceAccount:deployer\"\n  namespaces: [shop]\n",
		"no namespace and no cluster":         head + "kubernetes:\n  subject: \"User:ci\"\n",
		"a namespace that is none":            head + "kubernetes:\n  subject: \"User:ci\"\n  namespaces: [\"*\"]\n",
		"a kind it does not know":             good + "  allow: [everything]\n",
		"another platform's block":            good + "aws: {role: x}\n",
	} {
		if _, err := grantor.ParseConfig([]byte(text)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The two files in deploy/kubernetes-grantor are held against each other and against what the
// grantor writes. No API server reads them here: this checks what can be checked without one.
func TestKubernetesManifestsFitTheGrantor(t *testing.T) {
	read := func(name string) []map[string]any {
		raw, err := os.ReadFile("../../deploy/kubernetes-grantor/" + name)
		if err != nil {
			t.Fatal(err)
		}
		var out []map[string]any
		dec := yaml.NewDecoder(bytes.NewReader(raw))
		for {
			var doc map[string]any
			if err := dec.Decode(&doc); err == io.EOF {
				break
			} else if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if doc != nil {
				out = append(out, doc)
			}
		}
		return out
	}
	find := func(docs []map[string]any, kind, name string) map[string]any {
		for _, d := range docs {
			if d["kind"] == kind && d["metadata"].(map[string]any)["name"] == name {
				return d
			}
		}
		t.Fatalf("no %s %s", kind, name)
		return nil
	}
	grantorDocs, ceilingDocs := read("grantor.yaml"), read("ceiling.yaml")

	// The policies name the service account the grantor runs as.
	account := find(grantorDocs, "ServiceAccount", "upds-grantor")["metadata"].(map[string]any)
	user := "system:serviceaccount:" + account["namespace"].(string) + ":" + account["name"].(string)
	deployment := find(grantorDocs, "Deployment", "upds-grantor")
	pod := deployment["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	if pod["serviceAccountName"] != account["name"] {
		t.Errorf("the grantor's pod runs as %v", pod["serviceAccountName"])
	}
	for _, policy := range []string{"upds-grantor-roles", "upds-grantor-bindings"} {
		spec := find(ceilingDocs, "ValidatingAdmissionPolicy", policy)["spec"].(map[string]any)
		cond := spec["matchConditions"].([]any)[0].(map[string]any)["expression"].(string)
		if !strings.Contains(cond, `"`+user+`"`) {
			t.Errorf("%s is for %s, the grantor runs as %s", policy, cond, user)
		}
		if spec["failurePolicy"] != "Fail" {
			t.Errorf("%s lets a request through when it cannot be judged", policy)
		}
		for _, v := range spec["validations"].([]any) {
			m := v.(map[string]any)
			if m["expression"] == "" || m["message"] == "" || m["message"] == nil {
				t.Errorf("%s has a rule with no expression or no message: %v", policy, m)
			}
		}
		binding := find(ceilingDocs, "ValidatingAdmissionPolicyBinding", policy)["spec"].(map[string]any)
		if binding["policyName"] != policy || fmt.Sprint(binding["validationActions"]) != "[Deny]" {
			t.Errorf("%s is not bound to deny: %v", policy, binding)
		}
	}

	// The grantor holds the verbs it needs and no others, in namespaces only.
	role := find(grantorDocs, "ClusterRole", "upds-grantor")
	verbs := map[string]bool{}
	for _, r := range role["rules"].([]any) {
		rule := r.(map[string]any)
		if fmt.Sprint(rule["apiGroups"]) != "[rbac.authorization.k8s.io]" {
			t.Errorf("the grantor has a rule outside roles and bindings: %v", rule)
		}
		for _, res := range rule["resources"].([]any) {
			for _, v := range rule["verbs"].([]any) {
				verbs[res.(string)+":"+v.(string)] = true
			}
		}
	}
	want := []string{"roles:create", "roles:get", "roles:delete", "rolebindings:create", "rolebindings:get", "rolebindings:delete", "roles:escalate", "roles:bind"}
	if len(verbs) != len(want) {
		t.Errorf("the grantor's verbs: %v", verbs)
	}
	for _, v := range want {
		if !verbs[v] {
			t.Errorf("the grantor lacks %s", v)
		}
	}
	for _, d := range grantorDocs {
		if d["kind"] == "ClusterRoleBinding" {
			t.Error("the grantor is bound across the cluster")
		}
	}

	// The configuration in the ConfigMap is one the grantor accepts, with a real key in place.
	pub, _, _ := order.NewKey()
	config := find(grantorDocs, "ConfigMap", "upds-grantor")["data"].(map[string]any)["grantor.yaml"].(string)
	cfg, err := grantor.ParseConfig([]byte(strings.Replace(config, "ed25519:REPLACE", order.FormatPublic(pub), 1)))
	if err != nil {
		t.Fatalf("the ConfigMap's configuration: %v", err)
	}
	bound := find(grantorDocs, "RoleBinding", "upds-grantor")["metadata"].(map[string]any)["namespace"]
	if len(cfg.Kubernetes.Namespaces) != 1 || cfg.Kubernetes.Namespaces[0] != bound {
		t.Errorf("the configuration grants in %v, the grantor is bound in %v", cfg.Kubernetes.Namespaces, bound)
	}
	// The subjects the ceiling lets through are the ones the configuration grants to.
	prefix := find(ceilingDocs, "ConfigMap", "upds-grantor-ceiling")["data"].(map[string]any)["subjectPrefix"].(string)
	if !strings.HasPrefix(cfg.Kubernetes.Subject, prefix) {
		t.Errorf("the configuration grants to %s, the ceiling lets %s… through", cfg.Kubernetes.Subject, prefix)
	}

	// What the grantor writes for a grant has what the policies ask for: the name, the label,
	// a binding to the role of the same name, and a subject under the prefix.
	x := newKubeBench(t, "")
	x.b.queue(x.kubeOrder([]string{"apps/deployments:patch@shop#web"}, nil), nil)
	if err := x.g.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, p := range x.cluster.paths() {
		obj := x.cluster.get(p)
		meta := obj["metadata"].(map[string]any)
		name := meta["name"].(string)
		if !strings.HasPrefix(name, "upds-o-") || meta["labels"].(map[string]any)["app.kubernetes.io/managed-by"] != "upds-grantor" {
			t.Errorf("%s: name %s, labels %v", p, name, meta["labels"])
		}
		if strings.Contains(p, "rolebindings") {
			ref := obj["roleRef"].(map[string]any)
			subject := obj["subjects"].([]any)[0].(map[string]any)
			if ref["kind"] != "Role" || ref["name"] != name || !strings.HasPrefix(fmt.Sprint(subject["kind"])+":"+fmt.Sprint(subject["name"]), prefix) {
				t.Errorf("%s: roleRef %v, subject %v", p, ref, subject)
			}
		}
	}
	for _, text := range []string{"object.metadata.name.startsWith('upds-o-')", "object.roleRef.name == object.metadata.name"} {
		raw, _ := os.ReadFile("../../deploy/kubernetes-grantor/ceiling.yaml")
		if !strings.Contains(string(raw), text) {
			t.Errorf("the ceiling no longer says %s", text)
		}
	}
}

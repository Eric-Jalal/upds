package grantor_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Eric-Jalal/upds/internal/grantor"
	"github.com/Eric-Jalal/upds/internal/kube"
	"github.com/Eric-Jalal/upds/internal/order"
)

// fakeCluster is an API server that keeps roles and bindings, and writes down every call. Like
// a real one it refuses whatever the grantor's service account has no right to: every call in a
// namespace the grantor is not bound in.
type fakeCluster struct {
	mu      sync.Mutex
	objects map[string]map[string]any // path of the object to the object
	calls   []string
	token   string
	// bound are the namespaces the grantor's service account is bound in. "" is the cluster.
	bound []string
	// refuse gives a reason to refuse a call, as an admission policy or a lost right would.
	refuse func(method, path string) string
	// hang is a path prefix under which a write is never answered.
	hang string
	// page is how many objects a list returns at a time. 0: all of them.
	page int
	// done is closed when the test is over, so a call that is never answered lets go.
	done chan struct{}
	srv  *httptest.Server
}

func newFakeCluster(t *testing.T) *fakeCluster {
	t.Helper()
	c := &fakeCluster{objects: map[string]map[string]any{}, token: "pod-token", done: make(chan struct{})}
	c.srv = httptest.NewServer(http.HandlerFunc(c.serve))
	t.Cleanup(c.srv.Close)
	// Registered last, so it runs first: the server cannot close while a call hangs.
	t.Cleanup(func() { close(c.done) })
	return c
}

const rbacBase = "/apis/rbac.authorization.k8s.io/v1/"

// placeOf splits a path into its namespace, its kind and the object's name.
func placeOf(path string) (namespace, kind, name string, ok bool) {
	parts := strings.Split(strings.TrimPrefix(path, rbacBase), "/")
	if len(parts) >= 3 && parts[0] == "namespaces" {
		namespace, parts = parts[1], parts[2:]
	}
	if len(parts) < 1 || len(parts) > 2 {
		return "", "", "", false
	}
	if len(parts) == 2 {
		name = parts[1]
	}
	switch kind = parts[0]; kind {
	case "roles", "rolebindings":
		return namespace, kind, name, namespace != ""
	case "clusterroles", "clusterrolebindings":
		return namespace, kind, name, namespace == ""
	}
	return "", "", "", false
}

func (c *fakeCluster) serve(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	unlock := sync.OnceFunc(c.mu.Unlock)
	defer unlock()
	c.calls = append(c.calls, r.Method+" "+r.URL.Path)
	fail := func(code int, msg string) {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]any{"kind": "Status", "message": msg, "code": code})
	}
	if r.Header.Get("Authorization") != "Bearer "+c.token {
		fail(401, "Unauthorized")
		return
	}
	namespace, kind, name, ok := placeOf(r.URL.Path)
	if !strings.HasPrefix(r.URL.Path, rbacBase) || !ok {
		fail(404, "the grantor asked for something that is no role or binding")
		return
	}
	if !slices.Contains(c.bound, namespace) {
		fail(403, fmt.Sprintf("%s is forbidden: User \"system:serviceaccount:upds-system:upds-grantor\" cannot %s resource \"%s\" in the namespace \"%s\"", kind, strings.ToLower(r.Method), kind, namespace))
		return
	}
	if c.refuse != nil {
		if why := c.refuse(r.Method, r.URL.Path); why != "" {
			fail(403, why)
			return
		}
	}
	switch {
	case r.Method == http.MethodPost && name == "":
		raw, _ := io.ReadAll(r.Body)
		if c.hang != "" && strings.HasPrefix(r.URL.Path, c.hang) {
			// Never answered: the caller gives up after its own time.
			unlock()
			select {
			case <-r.Context().Done():
			case <-c.done:
			}
			return
		}
		var obj map[string]any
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
	case r.Method == http.MethodGet && name == "":
		// A list, with the label selector a real server honours, a page at a time.
		want, value, _ := strings.Cut(r.URL.Query().Get("labelSelector"), "=")
		var keys []string
		for key, obj := range c.objects {
			if !strings.HasPrefix(key, r.URL.Path+"/") {
				continue
			}
			labels, _ := obj["metadata"].(map[string]any)["labels"].(map[string]any)
			if want == "" || labels[want] == value {
				keys = append(keys, key)
			}
		}
		sort.Strings(keys)
		from, _ := strconv.Atoi(r.URL.Query().Get("continue"))
		next := ""
		if c.page > 0 && from+c.page < len(keys) {
			next = strconv.Itoa(from + c.page)
			keys = keys[:from+c.page]
		}
		items := []any{}
		for _, key := range keys[min(from, len(keys)):] {
			items = append(items, c.objects[key])
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"kind": "List", "metadata": map[string]any{"continue": next}, "items": items})
	case r.Method == http.MethodGet:
		obj, ok := c.objects[r.URL.Path]
		if !ok {
			fail(404, "not found")
			return
		}
		_ = json.NewEncoder(w).Encode(obj)
	case r.Method == http.MethodDelete && name != "":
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

// put places an object in the cluster as someone else would have.
func (c *fakeCluster) put(path string, labels, annotations map[string]any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.objects[rbacBase+path] = map[string]any{"metadata": map[string]any{"name": path[strings.LastIndex(path, "/")+1:], "labels": labels, "annotations": annotations}}
}

// called returns the calls that match, without the base of the path.
func (c *fakeCluster) called(match func(method, path string) bool) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for _, call := range c.calls {
		method, path, _ := strings.Cut(call, " ")
		if path = strings.TrimPrefix(path, rbacBase); match(method, path) {
			out = append(out, method+" "+path)
		}
	}
	return out
}

func (c *fakeCluster) forget() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = nil
}

func (c *fakeCluster) paths() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for p := range c.objects {
		out = append(out, strings.TrimPrefix(p, rbacBase))
	}
	sort.Strings(out)
	return out
}

func (c *fakeCluster) get(path string) map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.objects[rbacBase+path]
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
	// The grantor's service account is bound where its configuration says it grants.
	cluster.bound = append([]string{}, cfg.Kubernetes.Namespaces...)
	if cfg.Kubernetes.Cluster {
		cluster.bound = append(cluster.bound, "")
	}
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

// endOrder is the order to end the grant of the bench's order.
func (x *kubeBench) endOrder() *order.Order {
	return x.b.order(func(e *order.Order) {
		e.Platform, e.Grantee, e.Action, e.Permissions, e.Expires, e.Approvals, e.RequestHash = "kubernetes", "User:ci:9001", order.ActionEnd, nil, time.Time{}, nil, ""
	})
}

// noOrders empties the approval service's queue.
func (x *kubeBench) noOrders() {
	x.b.mu.Lock()
	x.b.waiting = nil
	x.b.mu.Unlock()
}

// writesAndRemovals are the calls that change the cluster.
func writesAndRemovals(method, _ string) bool { return method != http.MethodGet }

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
	writes := x.cluster.called(func(method, path string) bool {
		return method == http.MethodPost && strings.HasPrefix(path, "namespaces/shop/")
	})
	if strings.Join(writes, ",") != "POST namespaces/shop/roles,POST namespaces/shop/rolebindings" {
		t.Errorf("writes in shop: %v", writes)
	}

	// The same order again writes nothing.
	x.cluster.forget()
	if err := x.g.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if again := x.cluster.called(func(string, string) bool { return true }); len(again) != 0 {
		t.Errorf("a second round called the cluster: %v", again)
	}

	// An order to end removes the bindings, then the roles.
	x.b.queue(x.endOrder(), nil)
	x.cluster.forget()
	if err := x.g.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if left := x.cluster.paths(); len(left) != 0 {
		t.Fatalf("objects after the end: %v", left)
	}
	var kinds []string
	for _, c := range x.cluster.called(writesAndRemovals) {
		parts := strings.Split(c, "/")
		kinds = append(kinds, parts[len(parts)-2])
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
	x.noOrders()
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
		r := x.b.last()
		if r == nil || r.Status != order.StatusFailed || !strings.Contains(r.Detail, c.want) {
			t.Errorf("%s: receipt %+v, want failed with %q", name, r, c.want)
			continue
		}
		// Refused before the cluster was asked for anything: no write, no removal, no call in a
		// namespace that is not the grantor's, and no word of something left behind.
		if strings.Contains(r.Detail, "removed") {
			t.Errorf("%s: the receipt speaks of something to remove: %s", name, r.Detail)
		}
		if stray := x.cluster.called(func(method, path string) bool {
			return method != http.MethodGet || !(strings.HasPrefix(path, "namespaces/shop/") || strings.HasPrefix(path, "namespaces/billing/"))
		}); len(stray) != 0 {
			t.Errorf("%s: the cluster was called: %v", name, stray)
		}
		if left := x.cluster.paths(); len(left) != 0 {
			t.Errorf("%s: something was written: %v", name, left)
		}
		// Nothing is kept of it either: an order to end finds no grant to remove.
		x.noOrders()
		x.b.queue(x.endOrder(), nil)
		if err := x.g.Once(context.Background()); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if r := x.b.last(); r == nil || r.Status != order.StatusEnded || !strings.Contains(r.Detail, "refused here before anything was written") {
			t.Errorf("%s: the answer to its end: %+v", name, r)
		}
	}
	// A slot is a place for a grant on AWS and Google Cloud. On Kubernetes every grant has
	// objects of its own, so an order's slot is no reason to refuse it.
	high := newKubeBench(t, "")
	high.b.queue(high.kubeOrder(kubePermissions, func(o *order.Order) { o.Slot = 7 }), nil)
	if err := high.g.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r := high.b.last(); r == nil || r.Status != order.StatusGranted {
		t.Errorf("an order in slot 7: %+v", r)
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
// left half written. What was written before the refusal is taken back at once.
func TestKubernetesClusterRefuses(t *testing.T) {
	x := newKubeBench(t, "")
	x.cluster.refuse = func(method, path string) string {
		if method == http.MethodPost && strings.HasSuffix(path, "/namespaces/shop/rolebindings") {
			return "rolebindings.rbac.authorization.k8s.io is forbidden: admission policy denied the request"
		}
		return ""
	}
	x.b.queue(x.kubeOrder(kubePermissions, nil), nil)
	if err := x.g.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	r := x.b.last()
	if r == nil || r.Status != order.StatusFailed || !strings.Contains(r.Detail, "admission policy denied the request") || strings.Contains(r.Detail, "removed") {
		t.Fatalf("receipt: %+v", r)
	}
	if left := x.cluster.paths(); len(left) != 0 {
		t.Fatalf("after a refused grant the cluster holds %v", left)
	}
	// The three objects that were written are removed, the last first: so the binding in billing
	// goes before its role.
	var removed []string
	for _, c := range x.cluster.called(func(method, _ string) bool { return method == http.MethodDelete }) {
		removed = append(removed, c[strings.Index(c, "namespaces/"):strings.LastIndex(c, "/")])
	}
	if strings.Join(removed, ",") != "namespaces/shop/roles,namespaces/billing/rolebindings,namespaces/billing/roles" {
		t.Errorf("taken back: %v", removed)
	}
	// Nothing is kept of the grant, so an order to end has nothing to remove.
	x.noOrders()
	x.b.queue(x.endOrder(), nil)
	x.cluster.forget()
	if err := x.g.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r := x.b.last(); r == nil || r.Status != order.StatusEnded || !strings.Contains(r.Detail, "refused here before anything was written") {
		t.Errorf("the answer to its end: %+v", r)
	}
	if calls := x.cluster.called(writesAndRemovals); len(calls) != 0 {
		t.Errorf("the end of a grant that is not there called the cluster: %v", calls)
	}
}

// The cluster refuses part of a grant, and then refuses to let go of what was written before.
// The receipt says so, the grantor remembers, and every round tries again until it is gone.
func TestKubernetesGrantLeftInPart(t *testing.T) {
	x := newKubeBench(t, "")
	stuck := true
	x.cluster.refuse = func(method, path string) string {
		switch {
		case method == http.MethodPost && strings.HasSuffix(path, "/namespaces/shop/rolebindings"):
			return "admission policy denied the request"
		case method == http.MethodDelete && strings.Contains(path, "/namespaces/billing/") && stuck:
			return "the API server is not letting go"
		}
		return ""
	}
	x.b.queue(x.kubeOrder(kubePermissions, nil), nil)
	if err := x.g.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	r := x.b.last()
	if r == nil || r.Status != order.StatusFailed || !strings.Contains(r.Detail, "admission policy denied the request") ||
		!strings.Contains(r.Detail, "could not be removed yet and is removed as soon as it can be") || !strings.Contains(r.Detail, "not letting go") {
		t.Fatalf("receipt: %+v", r)
	}
	left := x.cluster.paths()
	if len(left) != 2 || !strings.HasPrefix(left[0], "namespaces/billing/rolebindings/") || !strings.HasPrefix(left[1], "namespaces/billing/roles/") {
		t.Fatalf("left in the cluster: %v", left)
	}
	// The next round tries again, long before the grant's end, and says that it failed.
	x.noOrders()
	if err := x.g.Once(context.Background()); err == nil || !strings.Contains(err.Error(), "not letting go") {
		t.Errorf("a round that could not remove it: %v", err)
	}
	stuck = false
	if err := x.g.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if left := x.cluster.paths(); len(left) != 0 {
		t.Errorf("still in the cluster: %v", left)
	}
}

// An order to end that cannot be carried out is not the end of it: the receipt says the grant is
// still there, that nothing else ends it on Kubernetes, and every round tries again.
func TestKubernetesEndThatFails(t *testing.T) {
	x := newKubeBench(t, "")
	x.b.queue(x.kubeOrder(kubePermissions, nil), nil)
	if err := x.g.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	stuck := true
	x.cluster.refuse = func(method, _ string) string {
		if method == http.MethodDelete && stuck {
			return "the API server is not letting go"
		}
		return ""
	}
	x.noOrders()
	x.b.queue(x.endOrder(), nil)
	if err := x.g.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	r := x.b.last()
	if r == nil || r.Status != order.StatusFailed || !strings.Contains(r.Detail, "could not be removed yet, and the grantor keeps trying") ||
		!strings.Contains(r.Detail, "Nothing else ends it here") || strings.Contains(r.Detail, "by itself") {
		t.Fatalf("receipt: %+v", r)
	}
	if len(x.cluster.paths()) != 4 {
		t.Fatalf("objects: %v", x.cluster.paths())
	}
	// Twenty-eight minutes before the grant's own end, the next round removes it.
	x.noOrders()
	stuck = false
	*x.clock = now.Add(2 * time.Minute)
	if err := x.g.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if left := x.cluster.paths(); len(left) != 0 {
		t.Errorf("still in the cluster after its end was ordered: %v", left)
	}
}

// A grant that cannot be removed is never given up. On AWS and Google Cloud an entry may be
// forgotten a day after the grant's end, because the grant gives nothing by then. On Kubernetes
// it would give what it gives for good.
func TestKubernetesGrantIsNeverForgotten(t *testing.T) {
	x := newKubeBench(t, "")
	x.b.queue(x.kubeOrder(kubePermissions, nil), nil)
	if err := x.g.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	x.noOrders()
	stuck := true
	x.cluster.refuse = func(method, path string) string {
		if method == http.MethodDelete && strings.Contains(path, "/namespaces/billing/") && stuck {
			return "the API server is not letting go"
		}
		return ""
	}
	// Two days after its end the grantor still knows the grant and still tries.
	for _, after := range []time.Duration{time.Hour, 26 * time.Hour, 48 * time.Hour} {
		*x.clock = now.Add(30*time.Minute + after)
		if err := x.g.Once(context.Background()); err == nil || !strings.Contains(err.Error(), "not letting go") {
			t.Fatalf("%s after the end: %v", after, err)
		}
		entries, _ := x.g.Ledger.All()
		if len(entries) != 1 || entries[0].Record == nil || entries[0].Removed {
			t.Fatalf("%s after the end the ledger holds %+v", after, entries)
		}
	}
	if left := x.cluster.paths(); len(left) != 2 {
		t.Fatalf("in the cluster: %v", left)
	}
	stuck = false
	if err := x.g.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if left := x.cluster.paths(); len(left) != 0 {
		t.Errorf("still in the cluster: %v", left)
	}
	if entries, _ := x.g.Ledger.All(); len(entries) != 0 {
		t.Errorf("the ledger still holds %+v", entries)
	}
}

// The cluster itself says which grants are on it: each object carries the grantor's label and
// the grant's end. So a grant ends also when the grantor's own record of it is lost.
func TestKubernetesGrantEndsWithoutTheLedger(t *testing.T) {
	x := newKubeBench(t, "")
	x.cluster.page = 1 // a list comes a page at a time
	x.b.queue(x.kubeOrder(kubePermissions, nil), nil)
	if err := x.g.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	x.noOrders()
	// Others' objects, and odd ones.
	grantOf := func(id string) map[string]any {
		return map[string]any{"app.kubernetes.io/managed-by": "upds-grantor", "upds.dev/grant": id}
	}
	mine, later := map[string]any{"app.kubernetes.io/managed-by": "upds-grantor"}, map[string]any{"upds.dev/expires": now.Add(2 * time.Hour).Format(time.RFC3339)}
	past := map[string]any{"upds.dev/expires": now.Add(-time.Hour).Format(time.RFC3339)}
	// A grant that has not ended.
	x.cluster.put("namespaces/shop/roles/upds-o-live", grantOf("o-live"), later)
	// A grant with no end that can be read.
	x.cluster.put("namespaces/shop/roles/upds-o-no-end", grantOf("o-no-end"), map[string]any{"upds.dev/expires": "tomorrow"})
	// Someone else's, under a grant's name.
	x.cluster.put("namespaces/shop/roles/upds-o-not-mine", map[string]any{"app.kubernetes.io/managed-by": "helm", "upds.dev/grant": "o-not-mine"}, past)
	// Named after one grant and labelled as another.
	x.cluster.put("namespaces/shop/roles/upds-o-mislabelled", grantOf("o-another"), past)
	// The grantor's label, but no grant's name.
	x.cluster.put("namespaces/shop/roles/admin", mine, past)
	// Someone else's.
	x.cluster.put("namespaces/shop/rolebindings/team", nil, nil)
	// The grantor's own binding, which someone labelled like everything else of the grantor's.
	// It has no end written on it, and it is not a grant: removing it would take the grantor's
	// own rights in the namespace away.
	x.cluster.put("namespaces/shop/rolebindings/upds-grantor", mine, nil)

	// The grantor comes back with nothing: a new process and an empty state.
	fresh := *x.g
	fresh.Ledger = grantor.NewMemory()
	x.cluster.forget()
	*x.clock = now.Add(29 * time.Minute)
	g := &grantor.Grantor{Config: fresh.Config, Key: fresh.Key, Trusted: fresh.Trusted, Ledger: fresh.Ledger, HTTP: fresh.HTTP, Platform: fresh.Platform, Now: fresh.Now, Log: fresh.Log}
	if err := g.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Before the grant's end: the grant is there, and the one with no end is gone.
	if got := len(x.cluster.paths()); got != 4+6 {
		t.Fatalf("a minute before the end the cluster holds %v", x.cluster.paths())
	}
	if x.cluster.get("namespaces/shop/roles/upds-o-no-end") != nil {
		t.Error("an object of the grantor's with no end that can be read stayed")
	}
	// After its end: gone, bindings first, with nothing in the ledger to say so.
	*x.clock = now.Add(36 * time.Minute)
	x.cluster.forget()
	if err := g.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	left := strings.Join(x.cluster.paths(), " ")
	if left != "namespaces/shop/rolebindings/team namespaces/shop/rolebindings/upds-grantor namespaces/shop/roles/admin namespaces/shop/roles/upds-o-live namespaces/shop/roles/upds-o-mislabelled namespaces/shop/roles/upds-o-not-mine" {
		t.Errorf("after the end the cluster holds %s", left)
	}
	var kinds []string
	for _, c := range x.cluster.called(func(method, _ string) bool { return method == http.MethodDelete }) {
		parts := strings.Split(c, "/")
		kinds = append(kinds, parts[len(parts)-2])
	}
	if strings.Join(kinds, ",") != "rolebindings,rolebindings,roles,roles" {
		t.Errorf("removed in the order %v, want the bindings first", kinds)
	}
	// It does not ask more often than every few minutes.
	x.cluster.forget()
	if err := g.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if calls := x.cluster.called(func(string, string) bool { return true }); len(calls) != 0 {
		t.Errorf("the next round asked the cluster again: %v", calls)
	}
}

// An order to end names a grant the grantor has no record of. On Kubernetes that does not mean
// there is none: the record may be lost, and the grant stays until someone removes it. A grant's
// objects are named after it, so the grantor looks for them and removes them.
func TestKubernetesEndWithNoRecord(t *testing.T) {
	x := newKubeBench(t, "")
	o := x.kubeOrder(kubePermissions, nil)
	x.b.queue(o, nil)
	if err := x.g.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(x.cluster.paths()) != 4 {
		t.Fatalf("objects: %v", x.cluster.paths())
	}
	// The grantor comes back with an empty state, long before the grant's end. The run is
	// over, and the approval service orders the end.
	g := &grantor.Grantor{Config: x.g.Config, Key: x.g.Key, Trusted: x.g.Trusted, Ledger: grantor.NewMemory(), HTTP: x.g.HTTP, Platform: x.g.Platform, Now: x.g.Now, Log: x.g.Log}
	x.noOrders()
	x.b.queue(x.endOrder(), nil)
	x.cluster.forget()
	if err := g.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	r := x.b.last()
	if r == nil || r.Status != order.StatusEnded || !strings.Contains(r.Detail, "had no record of it and found it on the platform") {
		t.Fatalf("receipt: %+v", r)
	}
	if left := x.cluster.paths(); len(left) != 0 {
		t.Fatalf("still in the cluster: %v", left)
	}
	var kinds []string
	for _, c := range x.cluster.called(func(method, _ string) bool { return method == http.MethodDelete }) {
		parts := strings.Split(c, "/")
		kinds = append(kinds, parts[len(parts)-2])
	}
	if strings.Join(kinds, ",") != "rolebindings,rolebindings,roles,roles" {
		t.Errorf("removed in the order %v, want the bindings first", kinds)
	}

	// An order to end a grant that is nowhere: nothing is found, and it says so. Someone else's
	// object under the name that order's grant would have is left alone.
	other := newKubeBench(t, "")
	end := other.endOrder()
	sum := sha256.Sum256([]byte(end.ID))
	imposter := "namespaces/shop/roles/upds-o-" + hex.EncodeToString(sum[:12])
	other.cluster.put(imposter, map[string]any{"app.kubernetes.io/managed-by": "helm"}, nil)
	other.b.queue(end, nil)
	if err := other.g.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r := other.b.last(); r == nil || r.Status != order.StatusEnded || !strings.Contains(r.Detail, "no grant was written under that id here") {
		t.Errorf("an end with nothing to find: %+v", r)
	}
	if other.cluster.get(imposter) == nil {
		t.Error("someone else's object under a grant's name was removed")
	}
	if calls := other.cluster.called(writesAndRemovals); len(calls) != 0 {
		t.Errorf("looking for a grant changed the cluster: %v", calls)
	}
}

// flakyLedger is a ledger whose next writes fail, as on a full disk.
type flakyLedger struct {
	grantor.Ledger
	fail int
}

func (l *flakyLedger) Put(e *grantor.Entry) error {
	if l.fail > 0 {
		l.fail--
		return errors.New("no space left on device")
	}
	return l.Ledger.Put(e)
}

// The grantor was stopped in the middle of a grant, and when it comes back it cannot write its
// ledger. Nothing is granted then, and what the first try wrote is not left behind over it.
func TestKubernetesStoppedMidwayAndThenTheLedgerFails(t *testing.T) {
	x := newKubeBench(t, "")
	x.cluster.hang = rbacBase + "namespaces/shop/roles"
	x.cluster.srv.Client().Timeout = 300 * time.Millisecond
	x.b.queue(x.kubeOrder(kubePermissions, nil), nil)
	if err := x.g.Once(context.Background()); err == nil || !strings.Contains(err.Error(), "not finished") {
		t.Fatalf("a round whose write was never answered: %v", err)
	}
	if left := x.cluster.paths(); len(left) != 2 {
		t.Fatalf("the first try left %v", left)
	}
	x.cluster.hang = ""
	x.cluster.srv.Client().Timeout = 0
	x.g.Ledger = &flakyLedger{Ledger: x.g.Ledger, fail: 1}
	if err := x.g.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	r := x.b.last()
	if r == nil || r.Status != order.StatusFailed || !strings.Contains(r.Detail, "the ledger could not be written, so nothing was granted") {
		t.Fatalf("receipt: %+v", r)
	}
	if left := x.cluster.paths(); len(left) != 0 {
		t.Errorf("the receipt says nothing was granted, and the cluster holds %v", left)
	}
}

// The grantor was stopped in the middle of a grant, and its configuration no longer lets it
// carry the order out when it comes back. What the first try wrote is taken away.
func TestKubernetesStoppedMidwayAndThenRefused(t *testing.T) {
	x := newKubeBench(t, "")
	x.cluster.hang = rbacBase + "namespaces/shop/roles"
	x.cluster.srv.Client().Timeout = 300 * time.Millisecond
	o := x.kubeOrder(kubePermissions, nil)
	x.b.queue(o, nil)
	if err := x.g.Once(context.Background()); err == nil || !strings.Contains(err.Error(), "not finished") {
		t.Fatalf("a round whose write was never answered: %v", err)
	}
	if left := x.cluster.paths(); len(left) != 2 {
		t.Fatalf("the first try left %v", left)
	}
	if r := x.b.last(); r != nil {
		t.Fatalf("an order that was not finished was answered: %+v", r)
	}
	// It comes back set up for another subject.
	x.cluster.hang = ""
	x.cluster.srv.Client().Timeout = 0
	changed := *x.g.Config
	k := *changed.Kubernetes
	k.Subject = "User:deploy:{run_id}"
	changed.Kubernetes = &k
	g := &grantor.Grantor{Config: &changed, Key: x.g.Key, Trusted: x.g.Trusted, Ledger: x.g.Ledger, HTTP: x.g.HTTP, Platform: x.g.Platform, Now: x.g.Now, Log: x.g.Log}
	if err := g.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	r := x.b.last()
	if r == nil || r.Status != order.StatusFailed || !strings.Contains(r.Detail, "this grantor grants to User:deploy:{run_id} only") || strings.Contains(r.Detail, "removed") {
		t.Fatalf("receipt: %+v", r)
	}
	if left := x.cluster.paths(); len(left) != 0 {
		t.Errorf("what the first try wrote is still there: %v", left)
	}
}

// A ceiling of the grantor's own on Kubernetes, beside the namespaces it grants in: here it may
// change Deployments in shop and nothing else, and never read a Secret.
func TestKubernetesGrantorsOwnCeiling(t *testing.T) {
	x := newKubeBench(t, "ceiling:\n  allow: [\"apps/deployments:*@shop\"]\n  deny: [\"core/secrets:get\"]\n")
	x.b.queue(x.kubeOrder(kubePermissions, nil), nil)
	if err := x.g.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	r := x.b.last()
	if r == nil || r.Status != order.StatusFailed ||
		!strings.Contains(r.Detail, "3 permission(s) are outside this grantor's own ceiling and are never written here: core/secrets:create@shop, core/secrets:get@billing#key, core/secrets:get@shop#token") {
		t.Fatalf("receipt: %+v", r)
	}
	if calls := x.cluster.called(writesAndRemovals); len(calls) != 0 || len(x.cluster.paths()) != 0 {
		t.Errorf("the cluster was changed: %v", calls)
	}
	x.noOrders()
	x.b.queue(x.kubeOrder([]string{"apps/deployments:get@shop#web", "apps/deployments:patch@shop#web"}, func(o *order.Order) { o.ID = "req-0002" }), nil)
	if err := x.g.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r := x.b.last(); r == nil || r.Status != order.StatusGranted || len(x.cluster.paths()) != 2 {
		t.Fatalf("an order under the ceiling: %+v, %v", r, x.cluster.paths())
	}
}

func TestKubernetesConfig(t *testing.T) {
	pub, _, _ := order.NewKey()
	head := "broker: https://approve.example.com\nbroker_keys: [\"" + order.FormatPublic(pub) + "\"]\ntarget: prod\nplatform: kubernetes\n"
	good := head + "kubernetes:\n  subject: \"ServiceAccount:shop:deployer\"\n  namespaces: [shop]\n"
	if _, err := grantor.ParseConfig([]byte(good)); err != nil {
		t.Fatal(err)
	}
	// A ceiling's pattern may name the namespace it grants in, a part of its name, or no place.
	for _, ceilingText := range []string{"ceiling:\n  deny: [\"core/secrets:get@shop\"]\n", "ceiling:\n  allow: [\"*/*:*@sh*\"]\n", "ceiling:\n  deny: [\"core/secrets:get\"]\n"} {
		if _, err := grantor.ParseConfig([]byte(good + ceilingText)); err != nil {
			t.Errorf("%q: %v", ceilingText, err)
		}
	}
	// A grantor that also grants across the cluster: a grant there reaches every namespace, so
	// a pattern for any namespace can match.
	if _, err := grantor.ParseConfig([]byte(good + "  cluster: true\nceiling:\n  deny: [\"core/secrets:get@kube-system\"]\n")); err != nil {
		t.Errorf("a pattern for another namespace, with the cluster: %v", err)
	}
	for name, text := range map[string]string{
		"no subject":                          head + "kubernetes:\n  namespaces: [shop]\n",
		"a subject of no kind":                head + "kubernetes:\n  subject: \"deployer\"\n  namespaces: [shop]\n",
		"a service account with no namespace": head + "kubernetes:\n  subject: \"ServiceAccount:deployer\"\n  namespaces: [shop]\n",
		"no namespace and no cluster":         head + "kubernetes:\n  subject: \"User:ci\"\n",
		"a namespace that is none":            head + "kubernetes:\n  subject: \"User:ci\"\n  namespaces: [\"*\"]\n",
		"a namespace with no name":            head + "kubernetes:\n  subject: \"User:ci\"\n  namespaces: [\"\"]\n",
		"a namespace in capitals":             head + "kubernetes:\n  subject: \"User:ci\"\n  namespaces: [Shop]\n",
		"a kind it does not know":             good + "  allow: [everything]\n",
		"another platform's block":            good + "aws: {role: x}\n",
		// A ceiling's pattern for a namespace this grantor never grants in can match nothing: a
		// misspelled name in a deny pattern would deny nothing.
		"a ceiling for a namespace it does not grant in": good + "ceiling:\n  deny: [\"core/secrets:get@shpo\"]\n",
		"an allow pattern for another namespace":         good + "ceiling:\n  allow: [\"*/*:*@billing\"]\n",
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
	want := []string{"roles:create", "roles:get", "roles:list", "roles:delete", "rolebindings:create", "rolebindings:get", "rolebindings:list", "rolebindings:delete", "roles:escalate", "roles:bind"}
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

	// The file that is applied first makes the namespace everything else lives in. Applied in
	// that order, no object comes before its namespace, and the ceiling's parameter is there
	// when the first binding is judged.
	if first := ceilingDocs[0]; first["kind"] != "Namespace" {
		t.Errorf("ceiling.yaml starts with a %v, not with the namespace", first["kind"])
	}
	made := ceilingDocs[0]["metadata"].(map[string]any)["name"]
	for _, d := range append(append([]map[string]any{}, ceilingDocs...), grantorDocs...) {
		meta := d["metadata"].(map[string]any)
		// The grantor's binding lives in a namespace of the cluster's own, where it grants.
		if ns, has := meta["namespace"]; has && ns != made && !(d["kind"] == "RoleBinding" && meta["name"] == "upds-grantor") {
			t.Errorf("%v %v is in the namespace %v, which neither file makes", d["kind"], meta["name"], ns)
		}
	}
	// The pod runs as the image's user, and says so by number: the kubelet cannot tell from a
	// name that a user is not root.
	docker, err := os.ReadFile("../../Dockerfile.grantor")
	if err != nil {
		t.Fatal(err)
	}
	security := pod["securityContext"].(map[string]any)
	if security["runAsNonRoot"] != true || !strings.Contains(string(docker), fmt.Sprintf("\nUSER %v:%v\n", security["runAsUser"], security["runAsGroup"])) {
		t.Errorf("the pod runs as %v:%v, and the image does not say the same", security["runAsUser"], security["runAsGroup"])
	}

	// The state is kept in a directory of the grantor's own inside the volume, not at the
	// volume's root: that one belongs to root, and the grantor could not close it to others.
	var mount string
	for _, c := range pod["containers"].([]any) {
		for _, m := range c.(map[string]any)["volumeMounts"].([]any) {
			if m.(map[string]any)["name"] == "state" {
				mount = m.(map[string]any)["mountPath"].(string)
			}
		}
	}

	// The configuration in the ConfigMap is one the grantor accepts, with a real key in place.
	pub, _, _ := order.NewKey()
	config := find(grantorDocs, "ConfigMap", "upds-grantor")["data"].(map[string]any)["grantor.yaml"].(string)
	cfg, err := grantor.ParseConfig([]byte(strings.Replace(config, "ed25519:REPLACE", order.FormatPublic(pub), 1)))
	if err != nil {
		t.Fatalf("the ConfigMap's configuration: %v", err)
	}
	if mount == "" || !strings.HasPrefix(cfg.State, mount+"/") {
		t.Errorf("the state directory %q is not a directory inside the volume mounted at %q", cfg.State, mount)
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
	for _, text := range []string{"object.metadata.name.startsWith('upds-o-')", "object.roleRef.name == object.metadata.name",
		"r.resources.exists(x, x.contains('*'))", "r.verbs.exists(v, v.contains('*'))", "r.apiGroups.exists(g, g.contains('*'))"} {
		raw, _ := os.ReadFile("../../deploy/kubernetes-grantor/ceiling.yaml")
		if !strings.Contains(string(raw), text) {
			t.Errorf("the ceiling no longer says %s", text)
		}
	}
}

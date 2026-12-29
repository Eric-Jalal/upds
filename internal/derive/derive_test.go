package derive

import (
	"os"
	"testing"

	"github.com/Eric-Jalal/upds/internal/plan"
	"github.com/Eric-Jalal/upds/internal/registry"
)

func load(t *testing.T, path string) *Report {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	p, err := plan.Parse(f, "terraform", true)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := registry.Load(registry.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return Derive(p, reg)
}

func TestS3CreatePermissions(t *testing.T) {
	rep := load(t, "../../examples/aws-localstack/plan-create.json")
	perms := map[string]bool{}
	actions := map[string]bool{}
	for _, r := range rep.Records {
		if r.Type != "aws_s3_bucket" {
			continue
		}
		actions[r.Action] = true
		for _, p := range r.Permissions {
			perms[p] = true
		}
	}
	if !perms["s3:CreateBucket"] || !perms["s3:PutBucketTagging"] {
		t.Errorf("missing create or tagging permission: %v", perms)
	}
	if perms["s3:PutBucketPolicy"] {
		t.Error("s3:PutBucketPolicy derived although no policy is configured")
	}
	if !actions["create"] || !actions["read"] || len(actions) != 2 {
		t.Errorf("want create and read-back, got %v", actions)
	}
}

func TestDestroyUsesPriorState(t *testing.T) {
	rep := load(t, "../../examples/aws-localstack/plan-destroy.json")
	sawDelete := false
	for _, r := range rep.Records {
		if r.Action == "delete" {
			sawDelete = true
			if !r.Destructive {
				t.Errorf("%s %s not marked destructive", r.Address, r.Call)
			}
		}
	}
	if !sawDelete {
		t.Fatal("no delete operations derived for the destroy plan")
	}
}

func TestUsagesRankRiskFirst(t *testing.T) {
	rep := load(t, "../../examples/aws-localstack/plan-create.json")
	us := rep.Usages()
	if len(us) == 0 {
		t.Fatal("no usages")
	}
	if us[0].Risk == "" {
		t.Errorf("first usage should be a risky permission (iam:PassRole is in the plan), got %s", us[0].Permission)
	}
}

func TestReadsKeepsConditionalReads(t *testing.T) {
	reg, err := registry.Load(registry.Options{})
	if err != nil {
		t.Fatal(err)
	}
	rep := Reads("terraform", []string{"google_pubsub_topic", "no_such_type"}, []string{"google_client_config", "google_storage_bucket"}, reg)
	if len(rep.UndeclaredData) != 1 || rep.UndeclaredData[0] != "google_client_config" {
		t.Fatalf("undeclared data sources: %v", rep.UndeclaredData)
	}
	if len(rep.Missing) != 1 || rep.Missing[0].Type != "no_such_type" {
		t.Fatalf("missing: %+v", rep.Missing)
	}
	perms := rep.Permissions(false)["gcp"]
	found := false
	for _, p := range perms {
		if p == "pubsub.topics.get" {
			found = true
		}
		if !IsReadPermission("gcp", p) {
			t.Errorf("plan-time read derivation produced a write permission: %s", p)
		}
	}
	if !found {
		t.Fatalf("pubsub.topics.get not derived: %v", perms)
	}
}

// On Kubernetes a plan names every object, so a permission is placed: in the object's namespace,
// and on its name where a rule can carry one.
func TestKubernetesPermissionsArePlaced(t *testing.T) {
	rep := load(t, "testdata/kubernetes-plan.json")
	if len(rep.Missing) != 0 {
		t.Fatalf("missing declarations: %+v", rep.Missing)
	}
	got := map[string][]string{}
	for _, r := range rep.Records {
		for _, p := range r.Permissions {
			if !contains(got[r.Address], p) {
				got[r.Address] = append(got[r.Address], p)
			}
		}
	}
	for address, want := range map[string][]string{
		// Creating: the name is not part of a create request, so the rule is for the namespace.
		// Reading the new Secret back is by its name.
		"kubernetes_secret_v1.token": {"core/secrets:create@shop", "core/secrets:get@shop#token"},
		// A name the API server makes up is not known before the apply: the namespace is.
		"kubernetes_secret_v1.generated": {"core/secrets:create@shop", "core/secrets:get@shop"},
		"kubernetes_deployment_v1.web":   {"apps/deployments:get@shop#web", "apps/deployments:patch@shop#web"},
		// A destroyed object is read from the prior state.
		"kubernetes_deployment_v1.old": {"apps/deployments:get@shop#old", "apps/deployments:delete@shop#old"},
		// The refresh of an object that does not change reads it, in its own namespace.
		"kubernetes_secret_v1.other": {"core/secrets:get@billing#key"},
	} {
		if len(got[address]) != len(want) {
			t.Errorf("%s: %v, want %v", address, got[address], want)
			continue
		}
		for _, p := range want {
			if !contains(got[address], p) {
				t.Errorf("%s: %v lacks %s", address, got[address], p)
			}
		}
	}
	// Reading a Secret is reading secret material, with or without a place, and a placed read
	// is still a read.
	for _, u := range rep.Usages() {
		switch {
		case u.Permission == "core/secrets:get@shop#token" && (u.Risk != "secret-access" || u.Write):
			t.Errorf("reading a Secret: %+v", u)
		case u.Permission == "apps/deployments:patch@shop#web" && !u.Write:
			t.Errorf("patching a Deployment is a write: %+v", u)
		case u.Permission == "apps/deployments:get@shop#web" && u.Write:
			t.Errorf("reading a Deployment is a read: %+v", u)
		}
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// kubeChange derives one Kubernetes change against the built-in declarations and the test's own.
func kubeChange(t *testing.T, ch *plan.Change) map[string][]string {
	t.Helper()
	reg, err := registry.Load(registry.Options{UserDirs: []string{"testdata"}})
	if err != nil {
		t.Fatal(err)
	}
	rep := Derive(&plan.Plan{Tool: "terraform", Changes: []*plan.Change{ch}}, reg)
	if len(rep.Missing) != 0 {
		t.Fatalf("no declaration: %+v", rep.Missing)
	}
	byAction := map[string][]string{}
	for _, r := range rep.Records {
		for _, p := range r.Permissions {
			if !contains(byAction[r.Action], p) {
				byAction[r.Action] = append(byAction[r.Action], p)
			}
		}
	}
	return byAction
}

func kubeObject(namespace, name string) map[string]any {
	return map[string]any{"metadata": []any{map[string]any{"namespace": namespace, "name": name}}, "wait_for_rollout": true}
}

// A replacement that moves an object to another namespace deletes the old one where it is and
// creates the new one where it will be. The read covers both: the refresh and the read-back.
func TestKubernetesReplacementKeepsBothPlaces(t *testing.T) {
	got := kubeChange(t, &plan.Change{
		Address: "kubernetes_deployment_v1.web", Type: "kubernetes_deployment_v1",
		Actions: []string{"read", "delete", "create"}, RawActions: []string{"delete", "create"}, Replace: true,
		Before: kubeObject("shop", "web"), After: kubeObject("store", "web"),
	})
	if !contains(got["delete"], "apps/deployments:delete@shop#web") || contains(got["delete"], "apps/deployments:delete@store#web") {
		t.Errorf("the delete is placed %v, the object to delete is shop/web", got["delete"])
	}
	if !contains(got["create"], "apps/deployments:create@store") || contains(got["create"], "apps/deployments:create@shop") {
		t.Errorf("the create is placed %v, the new object is in store", got["create"])
	}
	if !contains(got["read"], "apps/deployments:get@shop#web") || !contains(got["read"], "apps/deployments:get@store#web") {
		t.Errorf("the read is placed %v, it reads the old object and the new one", got["read"])
	}
	// The poll after the delete is of the old object too.
	if !contains(got["delete"], "apps/deployments:get@shop#web") {
		t.Errorf("the delete's own read is placed %v", got["delete"])
	}
}

// A permission for a resource that is in no namespace keeps no place, even in the manifest of an
// object that lives in one. A rule for it in a namespace's Role would grant nothing.
func TestKubernetesClusterResourceInANamespacedManifest(t *testing.T) {
	got := kubeChange(t, &plan.Change{
		Address: "kubernetes_persistent_volume_claim_v1.data", Type: "kubernetes_persistent_volume_claim_v1",
		Actions: []string{"create", "read"}, RawActions: []string{"create"},
		After: kubeObject("shop", "data"),
	})
	for _, want := range []string{"core/persistentvolumeclaims:create@shop", "core/persistentvolumes:get", "core/events:list@shop"} {
		if !contains(got["create"], want) {
			t.Errorf("create is placed %v, want %s among them", got["create"], want)
		}
	}
	if contains(got["create"], "core/persistentvolumes:get@shop") || contains(got["create"], "core/persistentvolumes:get@shop#data") {
		t.Errorf("a volume, which is in no namespace, was placed in one: %v", got["create"])
	}
}

// A name Kubernetes takes and DNS does not, and a name that cannot be written at all: neither
// makes the permission reach the whole cluster.
func TestKubernetesNamesThatAreNoDNSNames(t *testing.T) {
	got := kubeChange(t, &plan.Change{
		Address: "kubernetes_deployment_v1.x", Type: "kubernetes_deployment_v1",
		Actions: []string{"read", "update"}, RawActions: []string{"update"},
		Before: kubeObject("shop", "CI:Deployer"), After: kubeObject("shop", "CI:Deployer"),
	})
	if !contains(got["update"], "apps/deployments:patch@shop#CI:Deployer") {
		t.Errorf("a name with a colon and capitals: %v", got["update"])
	}
	got = kubeChange(t, &plan.Change{
		Address: "kubernetes_deployment_v1.x", Type: "kubernetes_deployment_v1",
		Actions: []string{"read", "update"}, RawActions: []string{"update"},
		Before: kubeObject("shop", "a b"), After: kubeObject("shop", "a b"),
	})
	if !contains(got["update"], "apps/deployments:patch@shop") || contains(got["update"], "apps/deployments:patch") {
		t.Errorf("a name that cannot be written: %v, want the namespace and no wider", got["update"])
	}
}

package kube

import (
	"strings"
	"testing"
)

func TestParseAndString(t *testing.T) {
	for text, want := range map[string]Permission{
		"apps/deployments:patch@shop#web":  {"apps", "deployments", "patch", "shop", "web"},
		"core/secrets:create@shop":         {"core", "secrets", "create", "shop", ""},
		"core/namespaces:delete#shop":      {"core", "namespaces", "delete", "", "shop"},
		"core/nodes:list":                  {"core", "nodes", "list", "", ""},
		"apps/deployments/scale:patch@a#b": {"apps", "deployments/scale", "patch", "a", "b"},
		// Create on a subresource names an object that exists.
		"core/pods/exec:create@shop#web-0": {"core", "pods/exec", "create", "shop", "web-0"},
		// Kubernetes takes names that are no DNS names for some kinds: a role with colons, capitals.
		"rbac.authorization.k8s.io/clusterroles:get#system:auth-delegator": {"rbac.authorization.k8s.io", "clusterroles", "get", "", "system:auth-delegator"},
		"rbac.authorization.k8s.io/roles:delete@shop#CI:Deployer":          {"rbac.authorization.k8s.io", "roles", "delete", "shop", "CI:Deployer"},
		"rbac.authorization.k8s.io/roles:get@kube-system#x.y":              {"rbac.authorization.k8s.io", "roles", "get", "kube-system", "x.y"},
	} {
		got, err := Parse(text)
		if err != nil || got != want {
			t.Errorf("Parse(%q) = %+v, %v", text, got, err)
		}
		if got.String() != text {
			t.Errorf("%q written back as %q", text, got.String())
		}
	}
	for _, bad := range []string{
		"", "secrets:get", "core/secrets", "core/secrets:get@", "core/secrets:get#", "core/secrets:get@Shop",
		"core/secrets:get@a/b", "core/secrets:get@shop#a%b", "core/secrets:get@shop#..", "core/secrets:get@shop#a*",
		"core/secrets:get@" + strings.Repeat("n", 64) + "#x", "core/secrets:get@shop#a/b", "core/secrets:get@shop.prod",
		"core/secrets:*", "core/*:get", "core/secrets:get@*", "core/secrets:get @shop", "Core/secrets:get",
		// RBAC cannot tell objects apart by name for these verbs, so a name on them means nothing.
		"core/secrets:create@shop#token", "core/secrets:list@shop#token", "core/pods:watch#x", "core/pods:deletecollection@a#b",
	} {
		if p, err := Parse(bad); err == nil {
			t.Errorf("Parse(%q) = %+v, want an error", bad, p)
		}
	}
}

func TestPlace(t *testing.T) {
	for _, c := range []struct {
		plain           string
		namespaced      bool
		namespace, name string
		want            string
	}{
		{"apps/deployments:patch", true, "shop", "web", "apps/deployments:patch@shop#web"},
		{"apps/deployments:get", true, "shop", "web", "apps/deployments:get@shop#web"},
		{"apps/deployments:delete", true, "shop", "web", "apps/deployments:delete@shop#web"},
		// The name is not part of a create or a list request, so RBAC cannot use it.
		{"apps/deployments:create", true, "shop", "web", "apps/deployments:create@shop"},
		{"core/events:list", true, "shop", "web", "core/events:list@shop"},
		// A name that is not known before the apply (generate_name) leaves the namespace.
		{"core/secrets:get", true, "shop", "", "core/secrets:get@shop"},
		// The provider's default namespace.
		{"core/secrets:get", true, "", "token", "core/secrets:get@default#token"},
		// Not in a namespace at all.
		{"core/namespaces:delete", false, "", "shop", "core/namespaces:delete#shop"},
		{"core/namespaces:create", false, "", "shop", "core/namespaces:create"},
	} {
		got, err := Place(c.plain, c.namespaced, c.namespace, c.name)
		if err != nil || got != c.want {
			t.Errorf("Place(%q, %v, %q, %q) = %q, %v, want %q", c.plain, c.namespaced, c.namespace, c.name, got, err, c.want)
		}
	}
	for _, c := range []struct{ plain, namespace, name string }{
		{"core/secrets:get@shop", "shop", "x"}, // has a place already
		{"not a permission", "shop", "x"},
		{"core/secrets:get", "Shop", "x"},
		{"core/secrets:get", "a@b", "x"},
		{"core/secrets:get", "shop.prod", "x"},
		// Parse refuses a namespace of more than 63 characters, so Place does too.
		{"core/secrets:get", strings.Repeat("n", 64), "x"},
	} {
		if got, err := Place(c.plain, true, c.namespace, c.name); err == nil {
			t.Errorf("Place(%q, %q, %q) = %q, want an error", c.plain, c.namespace, c.name, got)
		}
	}
}

// A name that cannot be written in a permission is left out. The permission then reaches the
// namespace, never the whole cluster.
func TestPlaceLeavesOutANameItCannotWrite(t *testing.T) {
	for name, want := range map[string]string{
		"a/b":                   "core/secrets:get@shop",
		"with space":            "core/secrets:get@shop",
		"a*":                    "core/secrets:get@shop",
		"..":                    "core/secrets:get@shop",
		"system:auth-delegator": "core/secrets:get@shop#system:auth-delegator",
		"Web":                   "core/secrets:get@shop#Web",
	} {
		got, err := Place("core/secrets:get", true, "shop", name)
		if err != nil || got != want {
			t.Errorf("Place with the name %q = %q, %v, want %q", name, got, err, want)
		}
		if _, err := Parse(got); err != nil {
			t.Errorf("Place wrote %q, which Parse refuses: %v", got, err)
		}
	}
}

func TestNamespaced(t *testing.T) {
	for resource, want := range map[string]bool{
		"core/secrets": true, "core/events": true, "apps/deployments": true, "apps/deployments/scale": true,
		"core/pods/exec": true, "rbac.authorization.k8s.io/roles": true,
		"core/persistentvolumes": false, "core/nodes": false, "core/namespaces": false,
		"storage.k8s.io/storageclasses": false, "rbac.authorization.k8s.io/clusterroles": false,
		"example.com/widgets": false,
	} {
		if got := Namespaced(resource); got != want {
			t.Errorf("Namespaced(%q) = %v, want %v", resource, got, want)
		}
	}
}

func TestPlainAndVerb(t *testing.T) {
	if Plain("apps/deployments:patch@shop#web") != "apps/deployments:patch" || Plain("core/nodes:list") != "core/nodes:list" {
		t.Error("Plain")
	}
	if Verb("apps/deployments:patch@shop#web") != "patch" || Verb("core/secrets:get#x") != "get" || Verb("core/nodes:list") != "list" {
		t.Error("Verb")
	}
}

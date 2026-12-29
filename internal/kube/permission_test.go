package kube

import "testing"

func TestParseAndString(t *testing.T) {
	for text, want := range map[string]Permission{
		"apps/deployments:patch@shop#web":  {"apps", "deployments", "patch", "shop", "web"},
		"core/secrets:create@shop":         {"core", "secrets", "create", "shop", ""},
		"core/namespaces:delete#shop":      {"core", "namespaces", "delete", "", "shop"},
		"core/nodes:list":                  {"core", "nodes", "list", "", ""},
		"apps/deployments/scale:patch@a#b": {"apps", "deployments/scale", "patch", "a", "b"},
		// Create on a subresource names an object that exists.
		"core/pods/exec:create@shop#web-0":                    {"core", "pods/exec", "create", "shop", "web-0"},
		"rbac.authorization.k8s.io/roles:get@kube-system#x.y": {"rbac.authorization.k8s.io", "roles", "get", "kube-system", "x.y"},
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
		"core/secrets:get@shop#Web", "core/secrets:get@a/b", "core/secrets:get@shop#a/b", "core/secrets:get@shop.prod",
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
		{"core/secrets:get", "shop", "a/b"},
		{"core/secrets:get", "shop", "x#y"},
		{"core/secrets:get", "a@b", "x"},
	} {
		if got, err := Place(c.plain, true, c.namespace, c.name); err == nil {
			t.Errorf("Place(%q, %q, %q) = %q, want an error", c.plain, c.namespace, c.name, got)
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

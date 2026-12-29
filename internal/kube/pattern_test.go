package kube

import "testing"

func TestPatterns(t *testing.T) {
	// pattern, permission, is the permission inside it (allow), does it touch it (deny)
	cases := []struct {
		pattern, permission string
		covers, touches     bool
	}{
		// A namespace is its own part: shop is not shop-admin.
		{"*/*:*@shop", "core/secrets:create@shop", true, true},
		{"*/*:*@shop", "core/secrets:create@shop-admin", false, false},
		{"*/*:*@shop", "apps/deployments:patch@shop#web", true, true},
		{"*/*:*@shop-*", "core/secrets:create@shop-admin", true, true},
		{"*/*:*@shop-*", "core/secrets:create@shop", false, false},
		// Everything means the subresources too.
		{"*/*:*@shop", "apps/deployments/scale:patch@shop#web", true, true},
		{"*/*:*@shop", "core/pods/exec:create@shop#web-0", true, true},
		// A resource is not its subresources, as in RBAC.
		{"core/pods:*", "core/pods/exec:create@shop#web-0", false, false},
		{"core/pods/*:*", "core/pods/exec:create@shop#web-0", true, true},
		{"core/pods/*:*", "core/pods:get@shop#web-0", false, false},
		{"*/*/scale:*", "apps/deployments/scale:patch@shop#web", true, true},
		{"*/*/scale:*", "apps/deployments:patch@shop#web", false, false},
		{"apps/deploy*:get", "apps/deployments:get@shop#web", true, true},
		{"apps/deploy*:get", "apps/deployments/scale:get@shop#web", false, false},
		// No place in the pattern: every place, and what is in none.
		{"core/secrets:get", "core/secrets:get@shop#token", true, true},
		{"core/secrets:get", "core/secrets:get@shop", true, true},
		{"core/secrets:get", "core/secrets:get", true, true},
		{"core/secrets:get", "core/secrets:list@shop", false, false},
		{"core/secrets:*", "core/secrets:list@shop", true, true},
		{"core/namespaces:delete#shop", "core/namespaces:delete#shop", true, true},
		{"core/namespaces:delete#shop", "core/namespaces:delete#payments", false, false},
		// A wider permission is not inside a narrower pattern, but it touches it.
		{"core/secrets:get@shop#token", "core/secrets:get@shop#token", true, true},
		{"core/secrets:get@shop#token", "core/secrets:get@shop#other", false, false},
		{"core/secrets:get@shop#token", "core/secrets:get@shop", false, true},
		{"core/secrets:get@shop#token", "core/secrets:get", false, true},
		{"core/secrets:get@shop", "core/secrets:get", false, true},
		{"core/secrets:get@shop", "core/secrets:get@payments", false, false},
		{"core/secrets:get#tok*", "core/secrets:get@shop#token", true, true},
		// Groups and verbs.
		{"*.k8s.io/*:*@shop", "networking.k8s.io/ingresses:create@shop", true, true},
		{"*.k8s.io/*:*@shop", "apps/deployments:create@shop", false, false},
		{"apps/deployments:get*", "apps/deployments:get@shop#web", true, true},
		{"apps/deployments:get*", "apps/deployments:delete@shop#web", false, false},
	}
	for _, c := range cases {
		p, err := ParsePattern(c.pattern)
		if err != nil {
			t.Errorf("%s: %v", c.pattern, err)
			continue
		}
		perm, err := Parse(c.permission)
		if err != nil {
			t.Errorf("%s: %v", c.permission, err)
			continue
		}
		if got := p.Covers(perm); got != c.covers {
			t.Errorf("%s covers %s: %v, want %v", c.pattern, c.permission, got, c.covers)
		}
		if got := p.Touches(perm); got != c.touches {
			t.Errorf("%s touches %s: %v, want %v", c.pattern, c.permission, got, c.touches)
		}
		// What is inside a pattern always touches it.
		if p.Covers(perm) && !p.Touches(perm) {
			t.Errorf("%s covers %s and does not touch it", c.pattern, c.permission)
		}
	}
}

func TestPatternsThatAreNone(t *testing.T) {
	for _, bad := range []string{
		"", "*", "*:*", "apps/deployments", "deployments:get", "apps/deployments:get@", "apps/deployments:get@Shop",
		"apps/deployments:get@shop#", "apps/deployments:get#a/b", "apps/deployments:get@shop@other", "apps/deployments/scale/x:get",
		"apps/deployments:get?", "apps/[a-z]*:get", "apps/deployments:get @shop", "Apps/deployments:get",
	} {
		if _, err := ParsePattern(bad); err == nil {
			t.Errorf("%q was taken for a pattern", bad)
		}
	}
	for _, good := range []string{"*/*:*", "*/*:*@*", "core/secrets:get#system:token", "rbac.authorization.k8s.io/roles:*@shop"} {
		if _, err := ParsePattern(good); err != nil {
			t.Errorf("%q: %v", good, err)
		}
	}
}

func TestGlob(t *testing.T) {
	for _, c := range []struct {
		pattern, s string
		want       bool
	}{
		{"", "", true}, {"", "a", false}, {"*", "", true}, {"*", "anything", true}, {"shop", "shop", true}, {"shop", "shop-admin", false},
		{"shop*", "shop-admin", true}, {"*admin", "shop-admin", true}, {"s*p*n", "shop-admin", true}, {"s*x*n", "shop-admin", false},
		{"**", "a", true}, {"a*a", "a", false}, {"a*a", "aa", true}, {"*a*", "bab", true}, {"a?c", "abc", false}, {"a[b]c", "abc", false},
	} {
		if got := glob(c.pattern, c.s); got != c.want {
			t.Errorf("glob(%q, %q) = %v, want %v", c.pattern, c.s, got, c.want)
		}
	}
}

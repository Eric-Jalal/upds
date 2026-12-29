package kube

import (
	"encoding/json"
	"math/rand"
	"sort"
	"strings"
	"testing"
)

func TestRoles(t *testing.T) {
	roles, err := Roles([]string{
		"apps/deployments:create@shop",
		"apps/deployments:get@shop#web",
		"apps/deployments:patch@shop#web",
		"apps/deployments:get@shop#api",
		"apps/deployments:patch@shop#api",
		"apps/deployments:delete@shop#old",
		"core/secrets:create@shop",
		"core/secrets:get@shop#token",
		"core/events:list@shop",
		"core/secrets:get@billing#key",
		"core/namespaces:get#shop",
		"core/nodes:list",
	})
	if err != nil {
		t.Fatal(err)
	}
	got, _ := json.Marshal(roles)
	want := `[` +
		// The cluster: what is not in a namespace.
		`{"Namespace":"","Rules":[` +
		`{"apiGroups":[""],"resources":["namespaces"],"verbs":["get"],"resourceNames":["shop"]},` +
		`{"apiGroups":[""],"resources":["nodes"],"verbs":["list"]}]},` +
		`{"Namespace":"billing","Rules":[` +
		`{"apiGroups":[""],"resources":["secrets"],"verbs":["get"],"resourceNames":["key"]}]},` +
		`{"Namespace":"shop","Rules":[` +
		`{"apiGroups":[""],"resources":["events"],"verbs":["list"]},` +
		`{"apiGroups":[""],"resources":["secrets"],"verbs":["create"]},` +
		`{"apiGroups":[""],"resources":["secrets"],"verbs":["get"],"resourceNames":["token"]},` +
		// api and web share their verbs and so share a rule. old has its own.
		`{"apiGroups":["apps"],"resources":["deployments"],"verbs":["create"]},` +
		`{"apiGroups":["apps"],"resources":["deployments"],"verbs":["get","patch"],"resourceNames":["api","web"]},` +
		`{"apiGroups":["apps"],"resources":["deployments"],"verbs":["delete"],"resourceNames":["old"]}]}]`
	if string(got) != want {
		t.Errorf("roles:\n%s\nwant:\n%s", got, want)
	}
	if _, err := Roles([]string{"core/secrets:get@shop", "not a permission"}); err == nil {
		t.Error("something that is no permission became a role")
	}
}

// A verb that is allowed on every name of a resource is not listed per name again, and the
// roles still give exactly what was asked.
func TestRolesDoNotRepeatWhatAWiderRuleGives(t *testing.T) {
	in := []string{"core/configmaps:get@shop", "core/configmaps:get@shop#a", "core/configmaps:patch@shop#a"}
	roles, err := Roles(in)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := json.Marshal(roles)
	want := `[{"Namespace":"shop","Rules":[` +
		`{"apiGroups":[""],"resources":["configmaps"],"verbs":["get"]},` +
		`{"apiGroups":[""],"resources":["configmaps"],"verbs":["patch"],"resourceNames":["a"]}]}]`
	if string(got) != want {
		t.Errorf("roles:\n%s", got)
	}
}

// Whatever the permissions, the roles give exactly them: nothing more, nothing less. A permission
// on one name that is also given for every name counts as given.
func TestRolesAreExact(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	groups := []string{"core", "apps", "batch"}
	resources := []string{"secrets", "deployments", "jobs", "configmaps", "pods/log"}
	verbs := []string{"get", "list", "create", "patch", "delete", "watch", "update"}
	namespaces := []string{"", "shop", "billing", "kube-system"}
	names := []string{"", "a", "b", "c"}
	for round := 0; round < 300; round++ {
		set := map[string]bool{}
		for n := rng.Intn(40) + 1; n > 0; n-- {
			p := Permission{Group: groups[rng.Intn(len(groups))], Resource: resources[rng.Intn(len(resources))],
				Verb: verbs[rng.Intn(len(verbs))], Namespace: namespaces[rng.Intn(len(namespaces))]}
			if Named(p.Resource, p.Verb) {
				p.Name = names[rng.Intn(len(names))]
			}
			set[p.String()] = true
		}
		var in []string
		for p := range set {
			in = append(in, p)
		}
		sort.Strings(in)
		roles, err := Roles(in)
		if err != nil {
			t.Fatal(err)
		}
		granted := map[string]bool{}
		for _, p := range Granted(roles) {
			granted[p] = true
		}
		// Nothing more: every granted permission was asked for.
		for p := range granted {
			if !set[p] {
				t.Fatalf("round %d: the roles give %s, which was not asked for\nasked: %v", round, p, in)
			}
		}
		// Nothing less: every asked permission is granted, as itself or by the same verb on every name.
		for p := range set {
			parsed, _ := Parse(p)
			wider := parsed
			wider.Name = ""
			if !granted[p] && !granted[wider.String()] {
				t.Fatalf("round %d: the roles do not give %s\nroles: %+v", round, p, roles)
			}
		}
		// The same permissions in another order give the same roles.
		rng.Shuffle(len(in), func(i, j int) { in[i], in[j] = in[j], in[i] })
		again, _ := Roles(in)
		a, _ := json.Marshal(roles)
		b, _ := json.Marshal(again)
		if string(a) != string(b) {
			t.Fatalf("round %d: the order of the permissions changed the roles", round)
		}
		// No rule holds a wildcard, and none names more than one group or resource.
		for _, role := range roles {
			for _, rule := range role.Rules {
				if len(rule.APIGroups) != 1 || len(rule.Resources) != 1 || strings.Contains(strings.Join(rule.Verbs, "")+rule.Resources[0]+rule.APIGroups[0], "*") {
					t.Fatalf("round %d: a rule that is wider than one resource: %+v", round, rule)
				}
			}
		}
	}
}

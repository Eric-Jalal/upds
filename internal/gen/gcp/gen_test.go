package gcp

import (
	"sort"
	"strings"
	"testing"

	"github.com/Eric-Jalal/upds/internal/manifest"
)

// extractDemo runs the source walk and discovery matching on the fixture provider.
func extractDemo(t *testing.T) map[string]map[string][]string {
	t.Helper()
	src, err := loadSource("testdata/provider", "test")
	if err != nil {
		t.Fatal(err)
	}
	disc := newDiscovery("testdata/cache")
	out := map[string]map[string][]string{} // type -> action -> "method [guards]"
	for _, r := range newWalker(src).extract() {
		out[r.name] = map[string][]string{}
		for action, reqs := range r.actions {
			for _, q := range reqs {
				ids, err := disc.matchRequest(q)
				label := strings.Join(ids, ",")
				if err != nil {
					label = "ERR " + err.Error()
				}
				var gs []string
				for _, g := range q.guards {
					gs = append(gs, g.op+"("+strings.Join(g.attrs, "|")+")")
				}
				if len(gs) > 0 {
					label += " [" + strings.Join(gs, " & ") + "]"
				}
				out[r.name][action] = append(out[r.name][action], label)
			}
			sort.Strings(out[r.name][action])
		}
	}
	return out
}

func has(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func TestExtractResource(t *testing.T) {
	got := extractDemo(t)["google_demo_widget"]
	if got == nil {
		t.Fatal("google_demo_widget not registered")
	}
	cases := []struct{ action, want string }{
		{"create", "demo.projects.widgets.create"},                         // BaseUrl(Product) + template, query dropped
		{"create", "demo.projects.widgets.setLabels [exists(labels)]"},     // GetOk guard, {{DemoBasePath}}
		{"create", "demo.projects.locations.operations.get"},               // operation waiter's QueryOp
		{"create", "demo.projects.widgets.get"},                            // read back through the read function
		{"read", "demo.projects.widgets.get"},                              // fmt.Sprintf URL
		{"update", "demo.projects.widgets.patch"},                          // AddQueryParams keeps the template
		{"update", "demo.projects.widgets.transfer [changed(owner|team)]"}, // typed client in a sub-package, OR guard
		{"delete", "demo.projects.widgets.delete"},                         // both branches of an if/else
	}
	for _, c := range cases {
		if !has(got[c.action], c.want) {
			t.Errorf("%s: want %q, got %v", c.action, c.want, got[c.action])
		}
	}
	// Both branches reach the request; they differ only in the query string, which is dropped,
	// so they are one request to one method.
	if n := len(got["delete"]); n != 1 {
		t.Errorf("delete: want the two branches merged into one request, got %d: %v", n, got["delete"])
	}
}

func TestExtractIAMResource(t *testing.T) {
	got := extractDemo(t)["google_demo_widget_iam_member"]
	if !has(got["read"], "demo.projects.widgets.getIamPolicy") {
		t.Errorf("read: %v", got["read"])
	}
	for _, a := range []string{"create", "update", "delete"} {
		if !has(got[a], "demo.projects.widgets.getIamPolicy") || !has(got[a], "demo.projects.widgets.setIamPolicy") {
			t.Errorf("%s should read then write the policy: %v", a, got[a])
		}
	}
}

func TestSprintfTemplates(t *testing.T) {
	got := sprintfTemplates("%sprojects/%s/zones/%s", [][]string{{"https://x/"}, {wildcard}, {"a", "b"}})
	want := []string{"https://x/projects/{*}/zones/a", "https://x/projects/{*}/zones/b"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("got %v", got)
	}
}

func TestNormaliseAttr(t *testing.T) {
	for in, want := range map[string]string{
		"network_interface.0.access_config": "network_interface.access_config",
		"boot_disk.0.initialize_params.0":   "boot_disk.initialize_params",
		"labels":                            "labels",
	} {
		if got := normaliseAttr(in); got != want {
			t.Errorf("%s: got %s", in, got)
		}
	}
}

func TestConditionFromGuards(t *testing.T) {
	if c := condition([]alternative{{}, {{op: "changed", attrs: []string{"labels"}}}}); c != nil {
		t.Error("a method reached on an unguarded path always runs")
	}
	c := condition([]alternative{{{op: "changed", attrs: []string{"owner", "team"}}}})
	if c == nil || len(c.Any) != 2 || c.Any[0].Op != manifest.OpChanged {
		t.Errorf("want any(changed owner, changed team), got %+v", c)
	}
	c = condition([]alternative{{{op: "exists", attrs: []string{"a"}}, {op: "truthy", attrs: []string{"b"}}}})
	if c == nil || len(c.All) != 2 {
		t.Errorf("want all(exists a, truthy b), got %+v", c)
	}
}

func TestPermissionConvention(t *testing.T) {
	idx := &permIndex{
		byMethod: map[string][]string{"sql.instances.insert": {"cloudsql.instances.create"}},
		valid:    map[string]bool{"cloudsql.databases.create": true, "pubsub.topics.update": true, "apihub.pluginInstances.create": true},
		prefix:   map[string]string{"sql": "cloudsql"},
	}
	cases := map[string][]string{
		"sql.instances.insert":                               {"cloudsql.instances.create"}, // documented
		"sql.databases.insert":                               {"cloudsql.databases.create"}, // prefix vote + verb rule
		"pubsub.projects.topics.patch":                       {"pubsub.topics.update"},      // patch -> update
		"apihub.projects.locations.plugins.instances.create": {"apihub.pluginInstances.create"},
		"pubsub.projects.topics.testIamPermissions":          nil,
		"pubsub.projects.snapshots.get":                      nil, // not in the valid list: no guess
	}
	for method, want := range cases {
		got, _ := idx.permissions(method)
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("%s: got %v want %v", method, got, want)
		}
	}
}

func TestSingular(t *testing.T) {
	for in, want := range map[string]string{"policies": "policy", "instances": "instance", "addresses": "address", "access": "access"} {
		if got := singular(in); got != want {
			t.Errorf("%s: got %s want %s", in, got, want)
		}
	}
}

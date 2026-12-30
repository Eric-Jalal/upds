package gcp

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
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

// A manifest built from the fixture resource, with what is known of its methods' permissions
// given by the test. A method that is documented to need none has no permissions and is no gap.
// A method of which nothing is known has none either, and is a gap. The format takes both.
func TestAMethodThatNeedsNothingIsNoGap(t *testing.T) {
	src, err := loadSource("testdata/provider", "test")
	if err != nil {
		t.Fatal(err)
	}
	var widget *resourceOps
	for _, r := range newWalker(src).extract() {
		if r.name == "google_demo_widget" {
			widget = r
		}
	}
	if widget == nil {
		t.Fatal("google_demo_widget not registered")
	}
	perms := &permIndex{
		byMethod: map[string][]string{"demo.projects.widgets.create": {"demo.widgets.create"}, "demo.projects.widgets.get": {"demo.widgets.get"},
			"demo.projects.widgets.patch": {"demo.widgets.update"}, "demo.projects.widgets.delete": {"demo.widgets.delete"}},
		// The reference says setting labels needs no permission. The naming rule would make a
		// name for it, and that name is even a real permission: it must not be used.
		nothing: map[string]bool{"demo.projects.widgets.setLabels": true},
		valid:   map[string]bool{"demo.widgets.setLabels": true},
		prefix:  map[string]string{},
	}
	cov := &Coverage{MethodsByPerm: map[string]int{}, GapReasons: map[string]int{}}
	m, gaps := buildManifest(widget, resourceMeta{}, newDiscovery("testdata/cache"), perms, Options{ProviderVersion: "test", Generated: "2026-12-30", IAMDatasetRef: "ref"}, cov)
	found := map[string]*manifest.Operation{}
	for _, a := range m.Actions {
		for _, op := range a.Operations {
			found[op.Call] = op
		}
	}
	labels, transfer := found["demo.projects.widgets.setLabels"], found["demo.projects.widgets.transfer"]
	if labels == nil || len(labels.Permissions) != 0 || labels.PermissionSource != permNone {
		t.Fatalf("the method that needs nothing: %+v", labels)
	}
	if transfer == nil || len(transfer.Permissions) != 0 || transfer.PermissionSource != permNone {
		t.Fatalf("the method of which nothing is known: %+v", transfer)
	}
	all := strings.Join(gaps, "\n")
	if strings.Contains(all, "widgets.setLabels") {
		t.Errorf("a method that is known to need nothing is called a gap:\n%s", all)
	}
	if !strings.Contains(all, "no permission known for method: demo.projects.widgets.transfer") {
		t.Errorf("a method of which nothing is known is no gap:\n%s", all)
	}
	for _, problem := range manifest.Validate(m) {
		if strings.Contains(problem, "no permissions") {
			t.Errorf("the format refuses the generator's own manifest: %s", problem)
		}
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
		valid: map[string]bool{"cloudsql.databases.create": true, "pubsub.topics.update": true, "apihub.pluginInstances.create": true,
			// Google writes these with the service's address, and two of them plainly as well.
			"iam.googleapis.com/workloadIdentityPools.update": true, "iam.googleapis.com/workloadIdentityPools.setIamPolicy": true,
			"iam.googleapis.com/workloadIdentityPoolNamespaces.create": true,
			"logging.settings.get": true, "logging.googleapis.com/settings.get": true},
		prefix: map[string]string{"sql": "cloudsql"},
	}
	cases := map[string][]string{
		"sql.instances.insert":                               {"cloudsql.instances.create"}, // documented
		"sql.databases.insert":                               {"cloudsql.databases.create"}, // prefix vote + verb rule
		"pubsub.projects.topics.patch":                       {"pubsub.topics.update"},      // patch -> update
		"apihub.projects.locations.plugins.instances.create": {"apihub.pluginInstances.create"},
		"pubsub.projects.topics.testIamPermissions":          nil,
		"pubsub.projects.snapshots.get":                      nil, // not in the valid list: no guess
		// Where the plain name is no permission, the name with the service's address is tried,
		// by the same rule: the collection, a nested collection as one noun, the verb's rule.
		"iam.projects.locations.workloadIdentityPools.patch":                {"iam.googleapis.com/workloadIdentityPools.update"},
		"iam.projects.locations.workloadIdentityPools.setIamPolicy":         {"iam.googleapis.com/workloadIdentityPools.setIamPolicy"},
		"iam.projects.locations.workloadIdentityPools.namespaces.create":    {"iam.googleapis.com/workloadIdentityPoolNamespaces.create"},
		"iam.projects.locations.workloadIdentityPools.listAttestationRules": nil, // no such permission in either spelling: no guess
		// Where both spellings are permissions, the plain one is taken, as before.
		"logging.projects.settings.get": {"logging.settings.get"},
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

// The dataset misnames some permissions in three ways. Each was held against Google's own table.
func TestDocumentedName(t *testing.T) {
	for in, want := range map[string]string{
		"storage.buckets.create":                           "storage.buckets.create",
		"iam.googleapis.com-workloadIdentityPools.create":  "iam.googleapis.com/workloadIdentityPools.create",
		"iam.googleapis.com-workforcePoolProviderKeys.get": "iam.googleapis.com/workforcePoolProviderKeys.get",
		"looker.googleapis.com/looker.instances.get":       "looker.instances.get",
		"alloydb.googleapis.com/alloydb.clusters.export":   "alloydb.clusters.export",
		"iam.googleapis.com/workloadIdentityPools.create":  "iam.googleapis.com/workloadIdentityPools.create",
		"cloudonefs.isiloncloud.com/clusters.get":          "cloudonefs.isiloncloud.com/clusters.get",
	} {
		if got, ok := documentedName(in); !ok || got != want {
			t.Errorf("%s: %q, %v, want %q", in, got, ok, want)
		}
	}
	for _, none := range []string{"", "CALLBACK", "No permissions required.", "<service>.<resource>.getIamPolicy"} {
		if got, ok := documentedName(none); ok {
			t.Errorf("%q was taken for a permission: %q", none, got)
		}
	}
	// The dataset's mark for a permission it does not know is no name either.
	if got, ok := documentedName("iam.permissions.none"); ok {
		t.Errorf("the dataset's mark was taken for a permission: %q", got)
	}
	// The dataset has the patch methods of the two kinds of pool provider the wrong way round.
	// A method is given the permission of its own kind of pool.
	for _, c := range [][3]string{
		{"iam.locations.workforcePools.providers.patch", "iam.googleapis.com/workloadIdentityPoolProviders.update", "iam.googleapis.com/workforcePoolProviders.update"},
		{"iam.projects.locations.workloadIdentityPools.providers.patch", "iam.googleapis.com/workforcePoolProviders.get", "iam.googleapis.com/workloadIdentityPoolProviders.get"},
		{"iam.projects.locations.workloadIdentityPools.providers.create", "iam.googleapis.com/workloadIdentityPoolProviders.create", "iam.googleapis.com/workloadIdentityPoolProviders.create"},
		{"iam.locations.workforcePools.operations.get", "iam.operations.get", "iam.operations.get"},
		{"storage.buckets.get", "storage.buckets.get", "storage.buckets.get"},
	} {
		if got := forMethod(c[0], c[1]); got != c[2] {
			t.Errorf("%s with %s: %s, want %s", c[0], c[1], got, c[2])
		}
	}
	// "No permissions required." is no name, and it is knowledge: such a method is documented
	// as needing nothing, and no name is made up for it by the naming rule.
	if !needsNothing("No permissions required.") || needsNothing("CALLBACK") || needsNothing("storage.buckets.get") {
		t.Error("which entries say that a method needs nothing")
	}
	idx := &permIndex{byMethod: map[string][]string{}, nothing: map[string]bool{"storage.things.peek": true}, valid: map[string]bool{"storage.things.peek": true}, prefix: map[string]string{}}
	// It is written with no permissions and the source "none", the one shape the format takes
	// for an operation without permissions, and it is no gap: it is known to need none.
	if ps, source := idx.permissions("storage.things.peek"); len(ps) != 0 || source != permNone || !idx.known("storage.things.peek") {
		t.Errorf("a method documented as needing nothing: %v, %s", ps, source)
	}
	if idx.known("storage.things.poke") || !idx.known("storage.things.testIamPermissions") {
		t.Error("which methods without permissions are known to need none")
	}
	op := &manifest.Operation{Call: "storage.things.peek", Permissions: []string{}, PermissionSource: permNone}
	m := &manifest.Manifest{UPDS: "1.1", Resource: "gcp/storage/thing", Platform: "gcp", PermissionModel: "gcp-iam",
		Actions: map[string]*manifest.Action{"read": {Operations: []*manifest.Operation{op}}}}
	for _, problem := range manifest.Validate(m) {
		if strings.Contains(problem, "no permissions") {
			t.Errorf("the format refuses what the generator writes for such a method: %s", problem)
		}
	}
	op.PermissionSource = permDocumented
	refused := false
	for _, problem := range manifest.Validate(m) {
		refused = refused || strings.Contains(problem, "no permissions")
	}
	if !refused {
		t.Error("the format takes an operation with no permissions under the source documented: this test no longer shows why the source is none")
	}
}

// The index of permissions, read from the dataset's two files as the generator reads them: names
// are corrected on the way in, so that no later step sees the dataset's own spelling.
func TestPermissionIndexCorrectsTheDataset(t *testing.T) {
	dir := t.TempDir()
	at := filepath.Join(dir, "iam-dataset", "ref", "gcp")
	if err := os.MkdirAll(at, 0o755); err != nil {
		t.Fatal(err)
	}
	methods := map[string][]string{
		"iam.locations.workforcePools.providers.patch":                 {"iam.googleapis.com-workloadIdentityPoolProviders.get", "iam.googleapis.com-workloadIdentityPoolProviders.update"},
		"iam.projects.locations.workloadIdentityPools.providers.patch": {"iam.googleapis.com-workforcePoolProviders.update"},
		"iam.projects.locations.workloadIdentityPools.create":          {"iam.googleapis.com-workloadIdentityPools.create"},
		"networkservices.projects.locations.agentGateways.create":      {"iam.permissions.none"},
		"dataplex.projects.locations.dataScans.get":                    {"dataplex.datascans.get", "iam.permissions.none"},
		"storage.things.peek":                                          {"No permissions required."},
		"storage.buckets.get":                                          {"storage.buckets.get"},
	}
	api := map[string]any{}
	for id, names := range methods {
		var list []map[string]string
		for _, n := range names {
			list = append(list, map[string]string{"name": n})
		}
		api[id] = map[string]any{"permissions": list}
	}
	raw, _ := json.Marshal(map[string]any{"api": map[string]any{"x": map[string]any{"methods": api}}})
	os.WriteFile(filepath.Join(at, "map.json"), raw, 0o644)
	// The dataset's list of permissions has its own spelling too: a dash for Google's slash.
	os.WriteFile(filepath.Join(at, "permissions.json"), []byte(`{"networkservices.agentGateways.create":{},"storage.things.peek":{},"storage.buckets.get":{},
		"iam.googleapis.com-workloadIdentityPools.update":{},"CALLBACK":{}}`), 0o644)
	methods["iam.projects.locations.workloadIdentityPools.patch"] = nil // nothing documented: the naming rule is asked
	idx, err := loadPermIndex(dir, "ref")
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]struct {
		perms  []string
		source string
	}{
		// Each kind of pool its own, whichever the dataset wrote.
		"iam.locations.workforcePools.providers.patch":                 {[]string{"iam.googleapis.com/workforcePoolProviders.get", "iam.googleapis.com/workforcePoolProviders.update"}, permDocumented},
		"iam.projects.locations.workloadIdentityPools.providers.patch": {[]string{"iam.googleapis.com/workloadIdentityPoolProviders.update"}, permDocumented},
		"iam.projects.locations.workloadIdentityPools.create":          {[]string{"iam.googleapis.com/workloadIdentityPools.create"}, permDocumented},
		// The placeholder is no name: the naming rule is asked, and finds Google's name.
		"networkservices.projects.locations.agentGateways.create": {[]string{"networkservices.agentGateways.create"}, permConvention},
		// Beside a real name the placeholder is dropped.
		"dataplex.projects.locations.dataScans.get": {[]string{"dataplex.datascans.get"}, permDocumented},
		// The naming rule finds the name with the address in the dataset's list, which writes it
		// with a dash.
		"iam.projects.locations.workloadIdentityPools.patch": {[]string{"iam.googleapis.com/workloadIdentityPools.update"}, permConvention},
		// Documented as needing nothing: no name is made up, although the naming rule has one.
		"storage.things.peek": {nil, permNone},
		"storage.buckets.get": {[]string{"storage.buckets.get"}, permDocumented},
	} {
		got, source := idx.permissions(id)
		if !reflect.DeepEqual(got, want.perms) || source != want.source {
			t.Errorf("%s: %v (%s), want %v (%s)", id, got, source, want.perms, want.source)
		}
	}
}

// A list of Google's role pages that the earlier reader compiled holds ids where names with a
// slash should be. It is not used: with it, no name with an address would ever be found.
func TestACompiledListOfIDsIsNotUsed(t *testing.T) {
	if !compiledFromIDs(&googleRoles{Permissions: []string{"storage.buckets.get", "cloudonefs.isiloncloud.com_clusters.create"}}) {
		t.Error("a list with an id for a name is used")
	}
	if compiledFromIDs(&googleRoles{Permissions: []string{"storage.buckets.get", "iam.googleapis.com/workloadIdentityPools.create", "networkservices.route_views.get"}}) {
		t.Error("a list of names is not used")
	}
	// From the cache: a list of names is read, a list of ids is not. The list of ids makes the
	// loader go to Google, which this test does not: it only shows that the file was refused.
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "google-roles"), 0o755); err != nil {
		t.Fatal(err)
	}
	good, _ := json.Marshal(googleRoles{Fetched: "2026-12-30", Permissions: []string{"iam.googleapis.com/workloadIdentityPools.create"}, Roles: map[string][]string{}})
	os.WriteFile(filepath.Join(dir, "google-roles", "2026-12-30.json"), good, 0o644)
	if gr, err := loadGoogleRoles(dir, "2026-12-30"); err != nil || len(gr.Permissions) != 1 {
		t.Errorf("a compiled list of names: %v", err)
	}
}

// Google's role pages give a permission's name in data-text where its id cannot hold it.
func TestRolePagesGiveNamesWithASlash(t *testing.T) {
	page := `<h3 class="permission-name add-link" id="iam.googleapis.com_workloadIdentityPools.create" data-text="iam.googleapis.com/workloadIdentityPools.create" tabindex="-1">x</h3>
<h3 class="permission-name add-link" id="iam.roles.create" data-text="iam.roles.create" tabindex="-1">y</h3>
<h3 class="permission-name add-link" id="storage.buckets.get">z</h3>
<h2 class="role-title add-link" id="iam.workloadIdentityPoolAdmin">Admin</h2>
<td class="role-permissions"><code translate="no" dir="ltr">iam.<wbr>googleapis.<wbr>com/<wbr>workloadIdentityPools.<wbr>create</code>
<code translate="no" dir="ltr">iam.<wbr>roles.<wbr>create</code><code translate="no" dir="ltr">iam.<wbr>roles.*</code></td>`
	perms, roles := map[string]bool{}, map[string][]string{}
	parseRolesPage(page, perms, roles)
	for _, want := range []string{"iam.googleapis.com/workloadIdentityPools.create", "iam.roles.create", "storage.buckets.get"} {
		if !perms[want] {
			t.Errorf("the page's permissions lack %s: %v", want, perms)
		}
	}
	if perms["iam.googleapis.com_workloadIdentityPools.create"] {
		t.Error("the id was taken for the name")
	}
	// A heading whose name does not stand where the reader looks for it: the id of a name with a
	// slash is no permission's name, and is left out and not taken for one.
	moved, none := map[string]bool{}, map[string][]string{}
	parseRolesPage(`<h3 class="permission-name add-link" id="iam.googleapis.com_workforcePools.get" tabindex="-1" data-text="iam.googleapis.com/workforcePools.get">x</h3>
<h3 class="permission-name add-link" id="storage.buckets.get" tabindex="-1" data-text="storage.buckets.get">y</h3>`, moved, none)
	if moved["iam.googleapis.com_workforcePools.get"] || !moved["storage.buckets.get"] {
		t.Errorf("a heading with its attributes in another order: %v", moved)
	}
	if got := roles["roles/iam.workloadIdentityPoolAdmin"]; len(got) != 2 || got[0] != "iam.googleapis.com/workloadIdentityPools.create" || got[1] != "iam.roles.create" {
		t.Errorf("the role's permissions: %v", got)
	}
}

// Google's table of custom role support, from its page and into the file the grant code carries.
func TestCustomRoleSupportTable(t *testing.T) {
	row := func(name, level string) string {
		return `<tr>
      <td class="column1-class"><code translate="no" dir="ltr">` + name + `</code></td>
      <td class="column2-class"><code translate="no" dir="ltr">` + level + `</code></td>
    </tr>`
	}
	var page strings.Builder
	page.WriteString(`<table><thead><tr><th>Support level</th><th>Description</th></tr></thead><tbody><tr><td><code>SUPPORTED</code></td><td>The permission is fully supported in custom roles.</td></tr></tbody></table><table><tbody class="list">`)
	for i := 0; i < 10000; i++ {
		page.WriteString(row(fmt.Sprintf("storage.things.verb%d", i), "SUPPORTED"))
	}
	page.WriteString(row("iam.googleapis.com/workloadIdentityPools.create", "SUPPORTED"))
	page.WriteString(row("gkehub.fleet.create", "NOT_SUPPORTED"))
	page.WriteString(row("apigee.things.get", "TESTING"))
	page.WriteString(`</tbody></table>`)
	table, err := ParseCustomRoleSupport(page.String())
	if err != nil {
		t.Fatal(err)
	}
	if len(table) != 10003 || table["gkehub.fleet.create"] != "NOT_SUPPORTED" || table["iam.googleapis.com/workloadIdentityPools.create"] != "SUPPORTED" || table["apigee.things.get"] != "TESTING" {
		t.Fatalf("%d rows, %v", len(table), table["gkehub.fleet.create"])
	}
	var out strings.Builder
	if err := WriteCustomRoleSupport(&out, table, "2026-12-29"); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{"# Read: 2026-12-29\n", "# 10003 permissions: 10001 supported (S), 1 in testing (T), 1 not supported (N).\n", "\nN gkehub.fleet.create\n",
		"\nS iam.googleapis.com/workloadIdentityPools.create\n", "\nT apigee.things.get\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("the file lacks %q", want)
		}
	}
	// A row written another way than the reader knows is not passed over: the count of rows
	// and the count of what was read have to agree.
	odd := `<tr><td class="column1-class"><code translate="no" dir="ltr">gkehub.<wbr>fleet.<wbr>delete</code></td><td class="column2-class"><code>NOT_SUPPORTED</code></td></tr>`
	if _, err := ParseCustomRoleSupport(page.String() + odd); err == nil || !strings.Contains(err.Error(), "10004 rows and 10003 were read") {
		t.Errorf("a row the reader cannot read: %v", err)
	}
	// A page that has lost most of its rows, or holds something that is no name, is refused.
	if _, err := ParseCustomRoleSupport(row("storage.buckets.get", "SUPPORTED")); err == nil {
		t.Error("a page with one row was taken for the table")
	}
	if _, err := ParseCustomRoleSupport(page.String() + row("not a permission", "SUPPORTED")); err == nil {
		t.Error("a row that is no permission's name was taken")
	}
}

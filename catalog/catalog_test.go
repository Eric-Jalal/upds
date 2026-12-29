package catalog_test

import (
	"bufio"
	"encoding/json"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/Eric-Jalal/upds/catalog"
	"github.com/Eric-Jalal/upds/internal/grant"
)

// gcpPermissions returns every permission the Google catalog names, in operations and in the
// lists of sensitive ones.
func gcpPermissions(t *testing.T) map[string]bool {
	t.Helper()
	f, err := catalog.Files.Open("gcp.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	perms := map[string]bool{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		var m struct {
			Actions map[string]struct {
				Operations []struct {
					Permissions []string `json:"permissions"`
				} `json:"operations"`
			} `json:"actions"`
			Risk struct {
				Sensitive []string `json:"sensitive_permissions"`
			} `json:"risk"`
		}
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		for _, a := range m.Actions {
			for _, op := range a.Operations {
				for _, p := range op.Permissions {
					perms[p] = true
				}
			}
		}
		for _, p := range m.Risk.Sensitive {
			perms[p] = true
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return perms
}

// A permission's name as Google writes it.
var gcpName = regexp.MustCompile(`^([a-z][a-z0-9-]*(\.[a-z0-9-]+)+/)?[a-zA-Z][a-zA-Z0-9]*(\.[a-zA-Z0-9_]+)+$`)

// Every permission the Google catalog names has the shape of one, and is in Google's own table
// of permissions, except the ones written down as known to be missing there. A grant is a custom
// role that names these permissions, and Google refuses a role that names something else.
func TestGoogleCatalogNamesRealPermissions(t *testing.T) {
	perms := gcpPermissions(t)
	if len(perms) < 2000 {
		t.Fatalf("the catalog names only %d permissions", len(perms))
	}
	raw, err := os.ReadFile("gcp-unlisted.txt")
	if err != nil {
		t.Fatal(err)
	}
	known := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			known[line] = true
		}
	}
	var odd, unlisted, fixed []string
	for p := range perms {
		if !gcpName.MatchString(p) {
			odd = append(odd, p)
		}
		if grant.GCPCustomRoleSupport(p) == grant.Unlisted && !known[p] {
			unlisted = append(unlisted, p)
		}
	}
	for p := range known {
		if !perms[p] || grant.GCPCustomRoleSupport(p) != grant.Unlisted {
			fixed = append(fixed, p)
		}
	}
	sort.Strings(odd)
	sort.Strings(unlisted)
	sort.Strings(fixed)
	if len(odd) > 0 {
		t.Errorf("%d name(s) in the catalog are no permission's name: %v", len(odd), odd)
	}
	if len(unlisted) > 0 {
		t.Errorf("%d permission(s) in the catalog are not in Google's table (read %s) and not in gcp-unlisted.txt: %v", len(unlisted), grant.GCPSupportRead(), unlisted)
	}
	if len(fixed) > 0 {
		t.Errorf("gcp-unlisted.txt names %d permission(s) that are no longer missing: take them off the list: %v", len(fixed), fixed)
	}
}

// The site's facts about the catalog and custom roles are counted here, so they cannot go stale.
func TestFactsAboutCustomRolesAgree(t *testing.T) {
	perms := gcpPermissions(t)
	counts := map[grant.Support]int{}
	for p := range perms {
		counts[grant.GCPCustomRoleSupport(p)]++
	}
	raw, err := os.ReadFile("../site/data/facts.json")
	if err != nil {
		t.Fatal(err)
	}
	var facts map[string]struct {
		Value float64 `json:"value"`
		Read  string  `json:"read"`
	}
	if err := json.Unmarshal(raw, &facts); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]int{
		"gcp_catalog_permissions":     len(perms),
		"gcp_custom_role_supported":   counts[grant.Supported],
		"gcp_custom_role_testing":     counts[grant.Testing],
		"gcp_custom_role_unsupported": counts[grant.NotSupported],
		"gcp_custom_role_unlisted":    counts[grant.Unlisted],
		"gcp_permissions_listed":      grant.GCPListed(),
	} {
		fact, ok := facts[name]
		if !ok || int(fact.Value) != want {
			t.Errorf("the fact %s is %v, counted %d", name, fact.Value, want)
		}
		if name != "gcp_catalog_permissions" && fact.Read != grant.GCPSupportRead() {
			t.Errorf("the fact %s was read %q, Google's table %q", name, fact.Read, grant.GCPSupportRead())
		}
	}
}

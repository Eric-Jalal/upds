package catalog_test

import (
	"bufio"
	"encoding/json"
	"sort"
	"testing"

	"github.com/Eric-Jalal/upds/catalog"
	"github.com/Eric-Jalal/upds/internal/risk"
)

// A manifest of the Google catalog names its sensitive permissions. They are the ones the risk
// rules call risky: a permission of a manifest that the rules call risky and the manifest does
// not name would be shown as an ordinary one where the manifest is read by itself.
func TestGoogleManifestsNameTheirSensitivePermissions(t *testing.T) {
	f, err := catalog.Files.Open("gcp.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	missing := map[string][]string{}
	for sc.Scan() {
		var m struct {
			Resource string `json:"resource"`
			Actions  map[string]struct {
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
		named := map[string]bool{}
		for _, p := range m.Risk.Sensitive {
			named[p] = true
		}
		seen := map[string]bool{}
		for _, a := range m.Actions {
			for _, op := range a.Operations {
				for _, p := range op.Permissions {
					if !seen[p] && !named[p] && risk.Classify("gcp", p) != "" {
						missing[m.Resource] = append(missing[m.Resource], p)
					}
					seen[p] = true
				}
			}
		}
	}
	if len(missing) > 0 {
		var lines []string
		for resource, perms := range missing {
			sort.Strings(perms)
			lines = append(lines, resource+": "+join(perms))
		}
		sort.Strings(lines)
		t.Errorf("%d manifest(s) do not name a sensitive permission they hold:\n%s", len(lines), join(lines[:min(len(lines), 12)]))
	}
}

func join(list []string) string {
	out := ""
	for i, s := range list {
		if i > 0 {
			out += "\n  "
		}
		out += s
	}
	return out
}

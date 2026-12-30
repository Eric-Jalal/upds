package catalog_test

import (
	"bufio"
	"encoding/json"
	"sort"
	"strings"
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
	missing, manifests := map[string][]string{}, 0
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
		manifests++
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if manifests < 1000 {
		t.Fatalf("only %d manifests of the Google catalog were looked at", manifests)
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

// Google has two kinds of pool: workload identity pools, which belong to a project, and workforce
// pools, which belong to an organization. Their permissions have names that differ in one word,
// and the dataset the catalog is made from has had them the wrong way round. A method on one
// kind of pool needs no permission of the other kind.
func TestPoolsNeedPermissionsOfTheirOwnKind(t *testing.T) {
	f, err := catalog.Files.Open("gcp.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	methods := 0
	for sc.Scan() {
		var m struct {
			Resource string `json:"resource"`
			Actions  map[string]struct {
				Operations []struct {
					Call        string   `json:"call"`
					Permissions []string `json:"permissions"`
				} `json:"operations"`
			} `json:"actions"`
		}
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		for action, a := range m.Actions {
			for _, op := range a.Operations {
				other := ""
				switch {
				case strings.Contains(op.Call, ".workforcePools.") && !strings.Contains(op.Call, ".operations."):
					other = "workloadIdentityPool"
				case strings.Contains(op.Call, ".workloadIdentityPools."):
					other = "workforcePool"
				default:
					continue
				}
				methods++
				for _, p := range op.Permissions {
					if strings.Contains(p, other) {
						t.Errorf("%s, %s: the method %s is given %s", m.Resource, action, op.Call, p)
					}
				}
			}
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if methods < 20 {
		t.Errorf("only %d methods on pools were looked at", methods)
	}
}

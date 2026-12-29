package gcp

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Permission sources, from strongest to weakest.
const (
	permDocumented = "documented" // the platform reference names the permission for this method
	permConvention = "convention" // naming rule, checked against the platform's permission list
	permNone       = "none"       // no permission found
)

// permIndex maps Google API methods to IAM permissions.
type permIndex struct {
	byMethod map[string][]string // method id -> documented permissions
	nothing  map[string]bool     // method id -> the reference says it needs no permission
	valid    map[string]bool     // every permission the platform knows
	prefix   map[string]string   // method id prefix (sql) -> permission prefix (cloudsql)
	ref      string              // dataset commit
}

// iamDatasetFiles are the iann0036/iam-dataset (MIT) files the generator reads.
var iamDatasetFiles = []string{"gcp/map.json", "gcp/permissions.json"}

// loadPermIndex reads the dataset at a commit, downloading it into the cache once.
func loadPermIndex(cacheDir, ref string) (*permIndex, error) {
	raw := map[string][]byte{}
	for _, name := range iamDatasetFiles {
		path := filepath.Join(cacheDir, "iam-dataset", ref, name)
		b, err := os.ReadFile(path)
		if err != nil {
			b, err = download("https://raw.githubusercontent.com/iann0036/iam-dataset/" + ref + "/" + name)
			if err != nil {
				return nil, fmt.Errorf("iam-dataset %s: %w", name, err)
			}
			_ = os.MkdirAll(filepath.Dir(path), 0o755)
			if err := os.WriteFile(path, b, 0o644); err != nil {
				return nil, err
			}
		}
		raw[name] = b
	}
	idx := &permIndex{byMethod: map[string][]string{}, nothing: map[string]bool{}, valid: map[string]bool{}, prefix: map[string]string{}, ref: ref}

	var m struct {
		API map[string]struct {
			Methods map[string]struct {
				Permissions []struct {
					Name string `json:"name"`
				} `json:"permissions"`
			} `json:"methods"`
		} `json:"api"`
	}
	if err := json.Unmarshal(raw["gcp/map.json"], &m); err != nil {
		return nil, fmt.Errorf("gcp/map.json: %w", err)
	}
	prefixVotes := map[string]map[string]int{}
	for _, api := range m.API {
		for id, method := range api.Methods {
			idPrefix, _, _ := strings.Cut(id, ".")
			for _, p := range method.Permissions {
				if needsNothing(p.Name) {
					// Not a name, and not nothing either: the reference says the method
					// needs no permission, which is knowledge and not a gap.
					idx.nothing[id] = true
					continue
				}
				name, ok := documentedName(p.Name)
				if !ok {
					continue
				}
				idx.byMethod[id] = append(idx.byMethod[id], name)
				permPrefix, _, _ := strings.Cut(name, ".")
				if prefixVotes[idPrefix] == nil {
					prefixVotes[idPrefix] = map[string]int{}
				}
				prefixVotes[idPrefix][permPrefix]++
			}
		}
	}
	for idPrefix, votes := range prefixVotes {
		idx.prefix[idPrefix] = argmax(votes)
	}
	for id := range idx.byMethod {
		idx.byMethod[id] = dedupe(idx.byMethod[id])
		sort.Strings(idx.byMethod[id])
	}

	var perms map[string]json.RawMessage
	if err := json.Unmarshal(raw["gcp/permissions.json"], &perms); err != nil {
		return nil, fmt.Errorf("gcp/permissions.json: %w", err)
	}
	for p := range perms {
		idx.valid[p] = true
	}
	return idx, nil
}

// needsNothing reports whether the dataset's entry says that a method needs no permission.
func needsNothing(name string) bool {
	return strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(name), "."), "No permissions required")
}

// documentedName turns a permission's name as the dataset writes it into the name Google gives
// it, or says that it is no permission.
//
// The dataset has a few entries that are notes, not names: "CALLBACK", "No permissions
// required.", "<service>.<resource>.getIamPolicy". It writes the permissions Google names with a
// service's address with a dash where Google has a slash
// (iam.googleapis.com-workloadIdentityPools.create for
// iam.googleapis.com/workloadIdentityPools.create). And it puts a service's address before some
// names that have none (looker.googleapis.com/looker.instances.get for looker.instances.get).
// Each of these was held against Google's own table of permissions on 2026-12-29.
func documentedName(name string) (string, bool) {
	if name == "" || strings.ContainsAny(name, " <>") || !strings.Contains(name, ".") {
		return "", false
	}
	if service, rest, ok := strings.Cut(name, ".googleapis.com-"); ok && service != "" && rest != "" {
		return service + ".googleapis.com/" + rest, true
	}
	if service, rest, ok := strings.Cut(name, ".googleapis.com/"); ok && strings.HasPrefix(rest, service+".") {
		return rest, true
	}
	return name, true
}

// permPrefixAliases are APIs whose permissions use another service name than their method ids.
var permPrefixAliases = map[string]string{
	"sql":                  "cloudsql",
	"cloudresourcemanager": "resourcemanager",
	"bigqueryreservation":  "bigquery",
	"bigquerydatatransfer": "bigquery",
	"bigqueryconnection":   "bigquery",
	"bigquerydatapolicy":   "bigquery",
	"bigtableadmin":        "bigtable",
	"servicenetworking":    "servicenetworking",
	"cloudfunctions":       "cloudfunctions",
	"cloudidentity":        "cloudidentity",
	"identitytoolkit":      "firebaseauth",
	"firebasedatabase":     "firebasedatabase",
	"accesscontextmanager": "accesscontextmanager",
	"essentialcontacts":    "essentialcontacts",
	"sqladmin":             "cloudsql",
}

// verbRules maps REST method verbs to the IAM permission verbs Google uses for them.
var verbRules = map[string][]string{
	"insert":         {"create"},
	"patch":          {"update"},
	"update":         {"update"},
	"aggregatedList": {"list"},
	"get":            {"get"},
	"list":           {"list"},
	"delete":         {"delete"},
	"create":         {"create"},
}

// permissions returns the permissions a method needs and how they were found.
func (idx *permIndex) permissions(methodID string) ([]string, string) {
	if ps := idx.byMethod[methodID]; len(ps) > 0 {
		return ps, permDocumented
	}
	if idx.nothing[methodID] {
		return nil, permDocumented // documented as needing none: no name is guessed for it
	}
	parts := strings.Split(methodID, ".")
	if len(parts) < 3 {
		return nil, permNone
	}
	verb := parts[len(parts)-1]
	if verb == "testIamPermissions" {
		return nil, permNone // answered for any caller
	}
	collections := []string{parts[len(parts)-2]}
	if len(parts) >= 4 {
		// Nested collections are often one permission noun: plugins.instances -> pluginInstances.
		parent, child := parts[len(parts)-3], parts[len(parts)-2]
		collections = append(collections, singular(parent)+upperFirst(child))
	}
	prefixes := []string{parts[0]}
	if p, ok := idx.prefix[parts[0]]; ok && p != parts[0] {
		prefixes = append([]string{p}, prefixes...)
	}
	if p, ok := permPrefixAliases[parts[0]]; ok {
		prefixes = append([]string{p}, prefixes...)
	}
	verbs := append(append([]string{}, verbRules[verb]...), verb)
	for _, prefix := range prefixes {
		for _, collection := range collections {
			for _, v := range verbs {
				candidate := prefix + "." + collection + "." + v
				if idx.valid[candidate] {
					return []string{candidate}, permConvention
				}
			}
		}
	}
	return nil, permNone
}

// singular turns a REST collection name into its singular: policies -> policy, instances -> instance.
func singular(s string) string {
	switch {
	case strings.HasSuffix(s, "ies"):
		return s[:len(s)-3] + "y"
	case strings.HasSuffix(s, "sses"), strings.HasSuffix(s, "xes"):
		return s[:len(s)-2]
	case strings.HasSuffix(s, "s") && !strings.HasSuffix(s, "ss"):
		return s[:len(s)-1]
	}
	return s
}

func upperFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func argmax(votes map[string]int) string {
	best, bestN := "", -1
	for k, n := range votes {
		if n > bestN || (n == bestN && k < best) {
			best, bestN = k, n
		}
	}
	return best
}

func download(u string) ([]byte, error) {
	client := &http.Client{Timeout: 120 * time.Second}
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "upds-gen/1 (+https://github.com/Eric-Jalal/upds)")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", u, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 256<<20))
}

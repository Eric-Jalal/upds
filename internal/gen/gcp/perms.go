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
	idx := &permIndex{byMethod: map[string][]string{}, valid: map[string]bool{}, prefix: map[string]string{}, ref: ref}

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
				if p.Name == "" {
					continue
				}
				idx.byMethod[id] = append(idx.byMethod[id], p.Name)
				permPrefix, _, _ := strings.Cut(p.Name, ".")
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
	parts := strings.Split(methodID, ".")
	if len(parts) < 3 {
		return nil, permNone
	}
	verb := parts[len(parts)-1]
	if verb == "testIamPermissions" {
		return nil, permNone // answered for any caller
	}
	collection := parts[len(parts)-2]
	prefixes := []string{parts[0]}
	if p, ok := idx.prefix[parts[0]]; ok && p != parts[0] {
		prefixes = append([]string{p}, prefixes...)
	}
	verbs := append(append([]string{}, verbRules[verb]...), verb)
	for _, prefix := range prefixes {
		for _, v := range verbs {
			candidate := prefix + "." + collection + "." + v
			if idx.valid[candidate] {
				return []string{candidate}, permConvention
			}
		}
	}
	return nil, permNone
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

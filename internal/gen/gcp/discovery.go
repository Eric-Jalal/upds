package gcp

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// apiMethod is one Google API discovery method, as a path pattern.
type apiMethod struct {
	ID       string
	Verb     string
	patterns [][]string // flatPath and path, each as segments under the host
}

// apiDoc is the part of a discovery document the matcher needs.
type apiDoc struct {
	Host    string
	Version string
	Name    string
	Methods []*apiMethod
}

// discovery fetches and caches discovery documents and matches URL templates against them.
type discovery struct {
	cacheDir string
	client   *http.Client
	mu       sync.Mutex
	docs     map[string]*apiDoc // host|version -> doc (nil when unavailable)
	dir      []dirItem          // discovery directory, loaded on demand
}

type dirItem struct {
	Name             string `json:"name"`
	Version          string `json:"version"`
	DiscoveryRestURL string `json:"discoveryRestUrl"`
}

func newDiscovery(cacheDir string) *discovery {
	return &discovery{cacheDir: cacheDir, client: &http.Client{Timeout: 60 * time.Second}, docs: map[string]*apiDoc{}}
}

var versionSeg = regexp.MustCompile(`^v\d+((alpha|beta)\d*)?(p\d+beta\d*)?$`)

// hostAndVersion returns the API host and version of an absolute URL template.
func hostAndVersion(template string) (host, version string, segs []string, ok bool) {
	u, err := url.Parse(strings.ReplaceAll(template, wildcard, "WILDCARD"))
	if err != nil || u.Host == "" {
		return "", "", nil, false
	}
	host = strings.ReplaceAll(u.Host, "WILDCARD", wildcard)
	if i := strings.Index(host, wildcard+"-"); i == 0 {
		host = host[len(wildcard)+1:] // regional endpoints: {location}-run.googleapis.com
	}
	// Locational endpoints: secretmanager.{location}.rep.googleapis.com serves the global API.
	if svc, rest, ok := strings.Cut(host, "."+wildcard+"."); ok && strings.HasSuffix(rest, "googleapis.com") {
		host = svc + ".googleapis.com"
	}
	if strings.Contains(host, wildcard) {
		return "", "", nil, false
	}
	path := strings.Trim(strings.ReplaceAll(u.Path, "WILDCARD", wildcard), "/")
	segs = splitPath(path)
	for _, s := range segs {
		if versionSeg.MatchString(s) {
			version = s
			break
		}
	}
	return host, version, segs, true
}

// splitPath splits a path into segments; a custom verb (":setIamPolicy") becomes its own segment.
func splitPath(path string) []string {
	var out []string
	for _, s := range strings.Split(path, "/") {
		if s == "" {
			continue
		}
		if i := strings.LastIndex(s, ":"); i > 0 && !strings.Contains(s[i:], "}") {
			out = append(out, s[:i], s[i:])
			continue
		}
		out = append(out, s)
	}
	return out
}

// doc returns the discovery document for a host and version, fetching it once.
func (d *discovery) doc(host, version string) *apiDoc {
	key := host + "|" + version
	d.mu.Lock()
	if doc, ok := d.docs[key]; ok {
		d.mu.Unlock()
		return doc
	}
	d.mu.Unlock()
	doc := d.load(host, version)
	d.mu.Lock()
	d.docs[key] = doc
	d.mu.Unlock()
	return doc
}

func (d *discovery) load(host, version string) *apiDoc {
	if version == "" {
		return nil
	}
	cache := filepath.Join(d.cacheDir, "discovery", host+"_"+version+".json")
	raw, err := os.ReadFile(cache)
	if err != nil {
		raw = d.fetchDoc(host, version)
		if raw == nil {
			return nil
		}
		_ = os.MkdirAll(filepath.Dir(cache), 0o755)
		_ = os.WriteFile(cache, raw, 0o644)
	}
	doc, err := parseDoc(raw)
	if err != nil {
		return nil
	}
	doc.Host = host
	return doc
}

func (d *discovery) fetchDoc(host, version string) []byte {
	if raw := d.get("https://" + host + "/$discovery/rest?version=" + version); raw != nil {
		return raw
	}
	// Fall back to the discovery directory: an API whose document lives elsewhere.
	for _, it := range d.directory() {
		if it.Version != version {
			continue
		}
		if strings.HasPrefix(host, it.Name+".") || strings.Contains(it.DiscoveryRestURL, "//"+host+"/") {
			if raw := d.get(it.DiscoveryRestURL); raw != nil {
				return raw
			}
		}
	}
	return nil
}

func (d *discovery) directory() []dirItem {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.dir != nil {
		return d.dir
	}
	cache := filepath.Join(d.cacheDir, "discovery", "_directory.json")
	raw, err := os.ReadFile(cache)
	if err != nil {
		raw = d.get("https://discovery.googleapis.com/discovery/v1/apis")
		if raw != nil {
			_ = os.MkdirAll(filepath.Dir(cache), 0o755)
			_ = os.WriteFile(cache, raw, 0o644)
		}
	}
	var list struct {
		Items []dirItem `json:"items"`
	}
	if raw != nil && json.Unmarshal(raw, &list) == nil {
		d.dir = list.Items
	} else {
		d.dir = []dirItem{}
	}
	return d.dir
}

func (d *discovery) get(u string) []byte {
	resp, err := d.client.Get(u)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil || !json.Valid(raw) {
		return nil
	}
	return raw
}

type rawResource struct {
	Methods   map[string]rawMethod   `json:"methods"`
	Resources map[string]rawResource `json:"resources"`
}

type rawMethod struct {
	ID         string `json:"id"`
	Path       string `json:"path"`
	FlatPath   string `json:"flatPath"`
	HTTPMethod string `json:"httpMethod"`
}

func parseDoc(raw []byte) (*apiDoc, error) {
	var doc struct {
		Name        string                 `json:"name"`
		Version     string                 `json:"version"`
		ServicePath string                 `json:"servicePath"`
		Methods     map[string]rawMethod   `json:"methods"`
		Resources   map[string]rawResource `json:"resources"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	out := &apiDoc{Name: doc.Name, Version: doc.Version}
	var add func(methods map[string]rawMethod, resources map[string]rawResource)
	add = func(methods map[string]rawMethod, resources map[string]rawResource) {
		for _, m := range methods {
			am := &apiMethod{ID: m.ID, Verb: m.HTTPMethod}
			for _, p := range []string{m.FlatPath, m.Path} {
				if p == "" {
					continue
				}
				am.patterns = append(am.patterns, splitPath(strings.Trim(doc.ServicePath+p, "/")))
			}
			out.Methods = append(out.Methods, am)
		}
		for _, r := range resources {
			add(r.Methods, r.Resources)
		}
	}
	add(doc.Methods, doc.Resources)
	sort.Slice(out.Methods, func(i, j int) bool { return out.Methods[i].ID < out.Methods[j].ID })
	return out, nil
}

// match returns the discovery methods a request can be, best matches only.
func (d *discovery) match(verb, template string) ([]string, error) {
	host, version, segs, ok := hostAndVersion(template)
	if !ok {
		return nil, fmt.Errorf("not an API URL")
	}
	doc := d.doc(host, version)
	if doc == nil {
		return nil, fmt.Errorf("no discovery document for %s %s", host, version)
	}
	if verb == "GET" && isOperationPoll(segs) {
		if id := operationsGet(doc); id != "" {
			return []string{id}, nil
		}
	}
	best := -1
	var ids []string
	for _, m := range doc.Methods {
		if m.Verb != verb {
			continue
		}
		for _, p := range m.patterns {
			score, ok := matchSegs(segs, p)
			if !ok {
				continue
			}
			switch {
			case score > best:
				best, ids = score, []string{m.ID}
			case score == best && !contains(ids, m.ID):
				ids = append(ids, m.ID)
			}
		}
	}
	if len(ids) == 0 {
		return nil, fmt.Errorf("no %s method matches", verb)
	}
	sort.Strings(ids)
	if len(ids) > maxAmbiguous {
		return ids, &ambiguousError{verb: verb, candidates: ids}
	}
	return ids, nil
}

// ambiguousError carries the tied candidates so the caller can choose by context.
type ambiguousError struct {
	verb       string
	candidates []string
}

func (e *ambiguousError) Error() string {
	return fmt.Sprintf("ambiguous: %d %s methods match equally", len(e.candidates), e.verb)
}

// maxAmbiguous is the most equally good matches kept (their permissions are all granted); more
// means the template says too little, and the request is reported as a gap instead.
const maxAmbiguous = 3

// isOperationPoll recognises GET <base>/<version>/{operation name}: an operation waiter polling
// the long-running operation a call returned.
func isOperationPoll(segs []string) bool {
	for i, s := range segs {
		if versionSeg.MatchString(s) {
			rest := segs[i+1:]
			return len(rest) == 1 && rest[0] == wildcard
		}
	}
	return len(segs) == 1 && segs[0] == wildcard
}

// operationsGet returns the API's operations.get method, preferring the location-scoped one.
func operationsGet(doc *apiDoc) string {
	var found []string
	for _, m := range doc.Methods {
		if m.Verb == "GET" && strings.HasSuffix(m.ID, ".operations.get") {
			found = append(found, m.ID)
		}
	}
	sort.Slice(found, func(i, j int) bool {
		li, lj := strings.Contains(found[i], ".locations."), strings.Contains(found[j], ".locations.")
		if li != lj {
			return li
		}
		return found[i] < found[j]
	})
	if len(found) == 0 {
		return ""
	}
	return found[0]
}

// matchTyped finds the discovery method of a typed client call such as storage v1 buckets.insert.
func (d *discovery) matchTyped(ref apiRef, method string) ([]string, error) {
	doc := d.doc(ref.name+".googleapis.com", ref.version)
	if doc == nil {
		return nil, fmt.Errorf("no discovery document for %s %s", ref.name, ref.version)
	}
	var ids []string
	for _, m := range doc.Methods {
		if _, rest, ok := strings.Cut(m.ID, "."); ok && rest == method {
			ids = append(ids, m.ID)
		}
	}
	if len(ids) == 0 {
		return nil, fmt.Errorf("no method %s in %s %s", method, ref.name, ref.version)
	}
	return ids, nil
}

// matchRequest matches either kind of request.
func (d *discovery) matchRequest(r request) ([]string, error) {
	if r.method != "" {
		return d.matchTyped(r.api, r.method)
	}
	if r.template == "" {
		return nil, fmt.Errorf("URL not recoverable from source")
	}
	if r.verb == "?" {
		return nil, fmt.Errorf("HTTP method not recoverable from source")
	}
	return d.match(r.verb, r.template)
}

// matchSegs matches template segments against a method pattern. Literal segments must agree,
// {x} matches one segment, {+x} matches one or more, and a template wildcard may stand for
// several pattern segments (a full resource name). The score counts literal agreements, minus
// literals a wildcard had to swallow.
func matchSegs(t, p []string) (int, bool) {
	type key struct{ i, j int }
	memo := map[key]int{}
	const fail = -1 << 30
	var rec func(i, j int) int
	rec = func(i, j int) int {
		if i == len(t) && j == len(p) {
			return 0
		}
		if i == len(t) || j == len(p) {
			return fail
		}
		k := key{i, j}
		if v, ok := memo[k]; ok {
			return v
		}
		best := fail
		ts, ps := t[i], p[j]
		tVerb, pVerb := strings.HasPrefix(ts, ":"), strings.HasPrefix(ps, ":")
		switch {
		case tVerb || pVerb:
			if tVerb && pVerb && ts == ps {
				best = max(best, add(rec(i+1, j+1), 1))
			}
		case strings.HasPrefix(ps, "{+"):
			for n := i + 1; n <= len(t) && !strings.HasPrefix(t[n-1], ":"); n++ {
				best = max(best, rec(n, j+1))
			}
		case ts == wildcard:
			// One pattern segment, or several when the wildcard is a full resource name.
			for n := j + 1; n <= len(p) && !strings.HasPrefix(p[n-1], ":"); n++ {
				penalty := 0
				for _, s := range p[j:n] {
					if !isParam(s) {
						penalty++
					}
				}
				best = max(best, add(rec(i+1, n), -penalty))
			}
		case isParam(ps):
			best = max(best, rec(i+1, j+1))
		case ts == ps:
			best = max(best, add(rec(i+1, j+1), 1))
		}
		memo[k] = best
		return best
	}
	score := rec(0, 0)
	if score <= fail/2 {
		return 0, false
	}
	return score, true
}

func add(v, d int) int {
	if v < -1<<29 {
		return v
	}
	return v + d
}

func isParam(s string) bool {
	return strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}")
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

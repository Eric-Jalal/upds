package gcp

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Eric-Jalal/upds/internal/manifest"
	"github.com/Eric-Jalal/upds/internal/risk"
	"gopkg.in/yaml.v3"
)

// Options configure one generator run.
type Options struct {
	ProviderRoot    string // terraform-provider-google checkout
	ProviderVersion string // its release tag, e.g. v8.12.0
	CacheDir        string // discovery documents and dataset downloads
	IAMDatasetRef   string // iann0036/iam-dataset commit
	Generated       string // date stamped into provenance (YYYY-MM-DD)
}

// Result is the generated catalog and what the generator could not resolve.
type Result struct {
	Manifests []*manifest.Manifest
	Coverage  Coverage
	// Methods indexes the URL patterns of every API method the manifests use, so observed
	// requests can be mapped back to methods without fetching discovery documents.
	Methods []MethodPattern
}

// MethodPattern is one API method and the URL paths it answers.
type MethodPattern struct {
	ID       string   `json:"id"`
	Verb     string   `json:"verb"`
	Host     string   `json:"host"`
	Patterns []string `json:"patterns"`
}

// Coverage counts how much of the provider the catalog explains.
type Coverage struct {
	Provider        string         `json:"provider"`
	ProviderVersion string         `json:"provider_version"`
	IAMDatasetRef   string         `json:"iam_dataset_ref"`
	Generated       string         `json:"generated"`
	Types           int            `json:"types"`
	TypesComplete   int            `json:"types_complete"`
	TypesWithGaps   int            `json:"types_with_gaps"`
	TypesEmpty      int            `json:"types_empty"`
	Requests        int            `json:"requests"`
	RequestsMatched int            `json:"requests_matched"`
	Methods         int            `json:"methods"`
	MethodsByPerm   map[string]int `json:"methods_by_permission_source"`
	GapReasons      map[string]int `json:"gap_reasons"`
	Gaps            []TypeGaps     `json:"gaps"`
}

// TypeGaps lists the requests of one type that could not be mapped to permissions.
type TypeGaps struct {
	Type string   `json:"type"`
	Gaps []string `json:"gaps"`
}

// Generate analyses the provider and returns one manifest per resource and IAM resource type.
func Generate(opts Options) (*Result, error) {
	if opts.Generated == "" {
		opts.Generated = time.Now().UTC().Format("2006-01-02")
	}
	src, err := loadSource(opts.ProviderRoot, opts.ProviderVersion)
	if err != nil {
		return nil, err
	}
	perms, err := loadPermIndex(opts.CacheDir, opts.IAMDatasetRef)
	if err != nil {
		return nil, err
	}
	roles, err := loadGoogleRoles(opts.CacheDir, opts.Generated)
	if err != nil {
		return nil, err
	}
	for _, p := range roles.Permissions {
		perms.valid[p] = true
	}
	meta, err := loadMeta(opts.ProviderRoot)
	if err != nil {
		return nil, err
	}
	disc := newDiscovery(opts.CacheDir)
	w := newWalker(src)
	res := &Result{Coverage: Coverage{Provider: "hashicorp/google", ProviderVersion: opts.ProviderVersion,
		IAMDatasetRef: opts.IAMDatasetRef, Generated: opts.Generated,
		MethodsByPerm: map[string]int{}, GapReasons: map[string]int{}}}
	for _, r := range w.extract() {
		m, gaps := buildManifest(r, meta[r.name], disc, perms, opts, &res.Coverage)
		res.Manifests = append(res.Manifests, m)
		res.Coverage.Types++
		switch {
		case len(m.AllPermissions()) == 0:
			res.Coverage.TypesEmpty++
		case len(gaps) > 0:
			res.Coverage.TypesWithGaps++
		default:
			res.Coverage.TypesComplete++
		}
		if len(gaps) > 0 {
			res.Coverage.Gaps = append(res.Coverage.Gaps, TypeGaps{Type: r.name, Gaps: gaps})
		}
	}
	res.Methods = methodIndex(res.Manifests, disc)
	return res, nil
}

// methodIndex collects the patterns of the methods the manifests use.
func methodIndex(ms []*manifest.Manifest, disc *discovery) []MethodPattern {
	used := map[string]bool{}
	for _, m := range ms {
		for _, a := range m.Actions {
			for _, op := range a.Operations {
				used[op.Call] = true
			}
		}
	}
	var out []MethodPattern
	seen := map[string]bool{}
	for _, doc := range disc.docs {
		if doc == nil {
			continue
		}
		for _, meth := range doc.Methods {
			if !used[meth.ID] || seen[meth.ID] {
				continue
			}
			seen[meth.ID] = true
			mp := MethodPattern{ID: meth.ID, Verb: meth.Verb, Host: doc.Host}
			for _, p := range meth.patterns {
				mp.Patterns = append(mp.Patterns, strings.Join(p, "/"))
			}
			out = append(out, mp)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// alternative is one way a method gets called: the guards on that path (empty = always).
type alternative []guard

func buildManifest(r *resourceOps, meta resourceMeta, disc *discovery, perms *permIndex, opts Options, cov *Coverage) (*manifest.Manifest, []string) {
	m := &manifest.Manifest{
		UPDS:            manifest.Version,
		Resource:        resourceID(r),
		Platform:        "gcp",
		PermissionModel: "gcp-iam",
		Aliases:         map[string][]string{"terraform": {r.name}, "opentofu": {r.name}},
		Provider: &manifest.Provider{Name: "hashicorp/google", IaC: "terraform",
			Source: "registry.terraform.io/hashicorp/google", Versions: opts.ProviderVersion},
		Actions: map[string]*manifest.Action{},
		Provenance: manifest.Provenance{
			Method:    manifest.MethodGenerated,
			Generator: "upds-gen gcp",
			Sources: []string{
				"terraform-provider-google " + opts.ProviderVersion + " source (" + meta.generationType() + ")",
				"Google API discovery documents",
				"Google IAM roles and permissions index (" + opts.Generated + ")",
				"iann0036/iam-dataset@" + shortRef(opts.IAMDatasetRef) + " (MIT)",
			},
			LastReviewed: opts.Generated,
		},
	}
	var gaps []string
	gapSeen := map[string]bool{}
	addGap := func(reason, detail string) {
		key := reason + ": " + detail
		if !gapSeen[key] {
			gapSeen[key] = true
			gaps = append(gaps, key)
			cov.GapReasons[reason]++
		}
	}
	for _, a := range r.missing {
		addGap("entry function not found", a)
	}
	for _, action := range []string{"create", "read", "update", "delete"} {
		reqs := r.actions[action]
		if len(reqs) == 0 {
			continue
		}
		byMethod := map[string][]alternative{}
		evidence := map[string]map[string]bool{}
		var order []string
		addMethod := func(id string, q request) {
			if _, ok := byMethod[id]; !ok {
				order = append(order, id)
				evidence[id] = map[string]bool{}
			}
			byMethod[id] = append(byMethod[id], alternative(q.guards))
			evidence[id][q.evidence] = true
		}
		var ambiguous []request
		var tied [][]string
		for _, q := range reqs {
			cov.Requests++
			ids, err := disc.matchRequest(q)
			var amb *ambiguousError
			if errors.As(err, &amb) {
				ambiguous = append(ambiguous, q)
				tied = append(tied, amb.candidates)
				continue
			}
			if err != nil {
				addGap(gapReason(err), describe(q)+" ["+q.evidence+"]")
				continue
			}
			cov.RequestsMatched++
			for _, id := range ids {
				addMethod(id, q)
			}
		}
		// A tie is broken by the collections the resource's other calls use.
		collections := map[string]bool{}
		for _, id := range order {
			collections[id[:strings.LastIndex(id, ".")]] = true
		}
		for i, q := range ambiguous {
			var pick []string
			for _, id := range tied[i] {
				if collections[id[:strings.LastIndex(id, ".")]] {
					pick = append(pick, id)
				}
			}
			if len(pick) == 0 || len(pick) > maxAmbiguous {
				addGap("ambiguous discovery match", describe(q)+" ["+q.evidence+"]")
				continue
			}
			cov.RequestsMatched++
			for _, id := range pick {
				addMethod(id, q)
			}
		}
		act := &manifest.Action{}
		for _, id := range order {
			ps, source := perms.permissions(id)
			if ps == nil {
				ps = []string{} // the format wants a list, empty when nothing is known
			}
			cov.Methods++
			cov.MethodsByPerm[source]++
			if source == permNone && !needsNoPermission(id) {
				addGap("no permission known for method", id)
			}
			act.Operations = append(act.Operations, &manifest.Operation{
				Call:             id,
				Permissions:      ps,
				When:             condition(byMethod[id]),
				Destructive:      action == "delete" && isDestructive(id),
				Evidence:         strings.Join(manifest.SortedKeys(evidence[id]), ", "),
				PermissionSource: source,
			})
		}
		if len(act.Operations) > 0 {
			m.Actions[action] = act
		}
	}
	applyRules(m, meta.Fields, perms.valid)
	if len(m.Actions) == 0 && len(gaps) == 0 {
		// The resource talks to its API through a client the generator does not analyse
		// (DCL, gRPC admin clients): say so instead of declaring nothing.
		gaps = append(gaps, "no requests found: the resource uses a client the generator does not analyse")
		cov.GapReasons["client not analysed"]++
	}
	m.Gaps = gaps
	markCrossService(m)
	m.Risk = riskOf(m)
	return m, gaps
}

// condition turns the guard alternatives of a method into a plan-time condition. A method that is
// reached on any unguarded path always runs.
func condition(alts []alternative) *manifest.Condition {
	var options []*manifest.Condition
	seen := map[string]bool{}
	for _, alt := range alts {
		if len(alt) == 0 {
			return nil
		}
		c := guardsCondition(alt)
		key := fmt.Sprintf("%v", conditionKey(c))
		if !seen[key] {
			seen[key] = true
			options = append(options, c)
		}
	}
	switch {
	case len(options) == 0:
		return nil
	case len(options) == 1:
		return options[0]
	case len(options) > 8:
		return nil // too many paths to state usefully: treat as always
	}
	return &manifest.Condition{Any: options}
}

func guardsCondition(gs []guard) *manifest.Condition {
	var all []*manifest.Condition
	seen := map[string]bool{}
	for _, g := range gs {
		c := guardCondition(g)
		key := conditionKey(c)
		if !seen[key] {
			seen[key] = true
			all = append(all, c)
		}
	}
	if len(all) == 1 {
		return all[0]
	}
	return &manifest.Condition{All: all}
}

func guardCondition(g guard) *manifest.Condition {
	if len(g.attrs) == 1 {
		return &manifest.Condition{Attr: g.attrs[0], Op: g.op}
	}
	var any []*manifest.Condition
	for _, a := range dedupe(g.attrs) {
		any = append(any, &manifest.Condition{Attr: a, Op: g.op})
	}
	if len(any) == 1 {
		return any[0]
	}
	return &manifest.Condition{Any: any}
}

func conditionKey(c *manifest.Condition) string {
	if c == nil {
		return ""
	}
	var parts []string
	for _, x := range c.All {
		parts = append(parts, conditionKey(x))
	}
	for _, x := range c.Any {
		parts = append(parts, conditionKey(x))
	}
	sort.Strings(parts)
	return c.Attr + "|" + c.Op + "|" + strings.Join(parts, ",") + fmt.Sprintf("|%d|%d", len(c.All), len(c.Any))
}

// needsNoPermission covers methods Google answers for any caller that started the operation or
// can see the resource: permission checks and long-running operation polling.
func needsNoPermission(methodID string) bool {
	return strings.HasSuffix(methodID, ".testIamPermissions") ||
		strings.HasSuffix(methodID, ".operations.get") || strings.HasSuffix(methodID, "Operations.get") ||
		strings.HasSuffix(methodID, ".operations.wait")
}

func gapReason(err error) string {
	msg := err.Error()
	switch {
	case strings.HasPrefix(msg, "no discovery document"):
		return "no discovery document"
	case strings.HasPrefix(msg, "ambiguous"):
		return "ambiguous discovery match"
	case strings.HasPrefix(msg, "no method"), strings.HasSuffix(msg, "method matches"):
		return "no discovery method matches"
	case strings.Contains(msg, "URL not recoverable"):
		return "URL not recoverable from source"
	case strings.Contains(msg, "HTTP method not recoverable"):
		return "HTTP method not recoverable from source"
	}
	return msg
}

func describe(q request) string {
	if q.method != "" {
		return q.api.name + "/" + q.api.version + " " + q.method
	}
	if q.template == "" {
		return q.verb + " <dynamic URL>"
	}
	return q.verb + " " + q.template
}

func isDestructive(methodID string) bool {
	verb := methodID[strings.LastIndex(methodID, ".")+1:]
	return verb == "delete" || strings.HasPrefix(verb, "delete") || verb == "purge" || verb == "destroy"
}

// resourceID is the canonical, tool-independent id: gcp/<service package>/<rest of the type name>.
func resourceID(r *resourceOps) string {
	rest := strings.TrimPrefix(r.name, "google_")
	rest = strings.TrimPrefix(rest, r.pkg.name+"_")
	return "gcp/" + r.pkg.name + "/" + strings.ReplaceAll(rest, "_", "-")
}

// markCrossService flags operations whose permissions belong to another service.
func markCrossService(m *manifest.Manifest) {
	own := map[string]bool{}
	for _, a := range m.Actions {
		for _, op := range a.Operations {
			own[strings.SplitN(op.Call, ".", 2)[0]] = true
		}
	}
	for _, a := range m.Actions {
		for _, op := range a.Operations {
			callService := strings.SplitN(op.Call, ".", 2)[0]
			for _, p := range op.Permissions {
				ps := strings.SplitN(p, ".", 2)[0]
				if ps != callService && !own[ps] && !samePermFamily(callService, ps) {
					op.CrossService = true
				}
			}
		}
	}
}

// samePermFamily covers APIs whose permissions use another prefix (sql -> cloudsql).
func samePermFamily(api, permPrefix string) bool {
	return strings.Contains(permPrefix, api) || strings.Contains(api, permPrefix)
}

func shortRef(ref string) string {
	if len(ref) > 12 {
		return ref[:12]
	}
	return ref
}

// resourceMeta is the part of a provider *_meta.yaml file the generator uses.
type resourceMeta struct {
	Resource       string      `yaml:"resource"`
	GenerationType string      `yaml:"generation_type"`
	APIServiceName string      `yaml:"api_service_name"`
	Fields         []metaField `yaml:"fields"`
}

func (m resourceMeta) generationType() string {
	if m.GenerationType == "" {
		return "no meta file"
	}
	return m.GenerationType
}

func loadMeta(root string) (map[string]resourceMeta, error) {
	out := map[string]resourceMeta{}
	err := filepath.WalkDir(filepath.Join(root, "google", "services"), func(path string, e os.DirEntry, err error) error {
		if err != nil || e.IsDir() || !strings.HasSuffix(path, "_meta.yaml") {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var m resourceMeta
		if err := yamlUnmarshal(b, &m); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if m.Resource != "" {
			out[m.Resource] = m
		}
		return nil
	})
	return out, err
}

// riskOf lists the manifest's escalation-capable permissions.
func riskOf(m *manifest.Manifest) *manifest.Risk {
	var sensitive []string
	for _, p := range m.AllPermissions() {
		if risk.Classify("gcp", p) != "" {
			sensitive = append(sensitive, p)
		}
	}
	var destructive []string
	if len(m.Operations("delete")) > 0 {
		destructive = []string{"delete"}
	}
	if len(sensitive) == 0 && len(destructive) == 0 {
		return nil
	}
	return &manifest.Risk{SensitivePermissions: sensitive, DestructiveActions: destructive}
}

func yamlUnmarshal(b []byte, v any) error {
	return yaml.Unmarshal(b, v)
}

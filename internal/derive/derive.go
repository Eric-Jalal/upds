// Package derive turns a plan into the permission set it needs, with the operation chain that
// justifies every permission.
package derive

import (
	"slices"
	"sort"
	"strings"

	"github.com/Eric-Jalal/upds/internal/cond"
	"github.com/Eric-Jalal/upds/internal/kube"
	"github.com/Eric-Jalal/upds/internal/manifest"
	"github.com/Eric-Jalal/upds/internal/plan"
	"github.com/Eric-Jalal/upds/internal/registry"
	"github.com/Eric-Jalal/upds/internal/risk"
)

// Record is one operation the runner will perform, and the permissions it needs.
type Record struct {
	Address          string   `json:"address"`
	Type             string   `json:"type"`
	Resource         string   `json:"resource"`
	Platform         string   `json:"platform"`
	Action           string   `json:"action"`
	Call             string   `json:"call"`
	Purpose          string   `json:"purpose,omitempty"`
	Permissions      []string `json:"permissions"`
	Condition        string   `json:"condition"` // always | met | unknown
	CrossService     bool     `json:"cross_service,omitempty"`
	Destructive      bool     `json:"destructive,omitempty"`
	Risk             string   `json:"risk,omitempty"` // risk category of the most severe permission
	PermissionSource string   `json:"permission_source,omitempty"`
	// Marked are the permissions of this operation that its manifest lists as sensitive.
	Marked []string `json:"marked_sensitive,omitempty"`
}

// MarkedSensitive is the risk of a permission that no rule of upds knows as risky and that its
// manifest lists under risk.sensitive_permissions: the manifest's author asks for a second look.
const MarkedSensitive = "sensitive"

// Missing is a planned resource with no manifest.
type Missing struct {
	Address string   `json:"address"`
	Type    string   `json:"type"`
	Actions []string `json:"actions"`
}

// Gap is a manifest that says part of its behaviour is unknown.
type Gap struct {
	Address string   `json:"address"`
	Type    string   `json:"type"`
	Gaps    []string `json:"gaps"`
}

// Report is the derivation result.
type Report struct {
	Tool     string    `json:"tool"`
	Records  []Record  `json:"operations"`
	Missing  []Missing `json:"missing_manifests,omitempty"`
	Gaps     []Gap     `json:"incomplete_manifests,omitempty"`
	Replaced []string  `json:"replacements,omitempty"`
	Changes  []Change  `json:"changes"`
	// UndeclaredData are data sources with no declaration. Many make no calls at all; one that
	// does fails the plan for lack of permission, so they never widen a grant.
	UndeclaredData []string `json:"data_sources_without_declaration,omitempty"`
}

// Change summarises one planned resource.
type Change struct {
	Address string   `json:"address"`
	Type    string   `json:"type"`
	Actions []string `json:"actions"` // raw Terraform actions
}

// Derive maps every planned change to its manifest and evaluates each operation's condition.
func Derive(p *plan.Plan, reg *registry.Registry) *Report {
	rep := &Report{Tool: p.Tool}
	for _, ch := range p.Changes {
		// The plan says which provider the resource belongs to. What another provider ships in
		// its binary does not speak for it.
		m := reg.For(p.Tool, ch.Type, ch.Provider)
		if m == nil && ch.Data {
			// A data source is read like the managed resource of the same type name. One with
			// no declaration is listed apart, not as a resource whose permissions are unknown:
			// many make no call at all, and one that does fails for lack of a permission, so
			// it never widens a grant.
			if !slices.Contains(rep.UndeclaredData, ch.Type) {
				rep.UndeclaredData = append(rep.UndeclaredData, ch.Type)
			}
			continue
		}
		rep.Changes = append(rep.Changes, Change{Address: ch.Address, Type: ch.Type, Actions: ch.RawActions})
		if m == nil {
			rep.Missing = append(rep.Missing, Missing{Address: ch.Address, Type: ch.Type, Actions: ch.RawActions})
			continue
		}
		if len(m.Gaps) > 0 {
			rep.Gaps = append(rep.Gaps, Gap{Address: ch.Address, Type: ch.Type, Gaps: m.Gaps})
		}
		if ch.Replace {
			rep.Replaced = append(rep.Replaced, ch.Address)
		}
		for _, action := range ch.Actions {
			for _, op := range m.Operations(action) {
				result := evaluate(op, action, ch)
				if result == cond.No {
					continue
				}
				rep.Records = append(rep.Records, record(ch, m, action, op, result))
			}
		}
	}
	return rep
}

// evaluate decides an operation's condition. Conditions are evaluated on the planned
// configuration; a resource being destroyed has none, so delete and its refresh read use the
// prior state.
func evaluate(op *manifest.Operation, action string, ch *plan.Change) cond.Result {
	destroying := ch.After == nil
	in := cond.Input{After: ch.After, Before: ch.Before, AfterUnknown: ch.AfterUnknown, Configured: ch.Configured}
	if action == manifest.ActionDelete || destroying {
		in = cond.Input{After: ch.Before, Before: ch.Before}
	}
	r, err := cond.Evaluate(op.When, in)
	if err != nil {
		return cond.Unknown // a malformed condition never hides an operation
	}
	return r
}

func record(ch *plan.Change, m *manifest.Manifest, action string, op *manifest.Operation, result cond.Result) Record {
	condition := "always"
	if op.When != nil {
		condition = "met"
		if result == cond.Unknown {
			condition = "unknown"
		}
	}
	rec := Record{
		Address:          ch.Address,
		Type:             ch.Type,
		Resource:         m.Resource,
		Platform:         m.Platform,
		Action:           action,
		Call:             op.Call,
		Purpose:          op.Purpose,
		Permissions:      append([]string{}, op.Permissions...),
		Condition:        condition,
		CrossService:     op.CrossService,
		Destructive:      op.Destructive || action == manifest.ActionDelete,
		PermissionSource: op.PermissionSource,
	}
	for _, p := range op.Permissions {
		if c := risk.Classify(m.Platform, p); c != "" && severity(c) > severity(rec.Risk) {
			rec.Risk = c
		} else if c == "" && m.Sensitive(p) && rec.Risk == "" {
			rec.Risk = MarkedSensitive
		}
	}
	if m.Platform == "kubernetes" {
		rec.Permissions = kubePlaced(rec.Permissions, action, ch, m)
	}
	for _, p := range rec.Permissions {
		if m.Sensitive(p) {
			rec.Marked = append(rec.Marked, p)
		}
	}
	return rec
}

func severity(category string) int {
	switch category {
	case risk.Wildcard:
		return 6
	case risk.PermissionManagement:
		return 5
	case risk.Impersonation:
		return 4
	case risk.CodeAsIdentity:
		return 3
	case risk.SecretAccess:
		return 2
	case MarkedSensitive:
		return 1
	}
	return 0
}

// Set is a permission set per platform.
type Set map[string][]string

// Permissions returns the distinct permissions per platform. Unknown operations are included
// unless certainOnly is set: an undecidable operation may run.
func (r *Report) Permissions(certainOnly bool) Set {
	sets := map[string]map[string]bool{}
	for _, rec := range r.Records {
		if certainOnly && rec.Condition == "unknown" {
			continue
		}
		if sets[rec.Platform] == nil {
			sets[rec.Platform] = map[string]bool{}
		}
		for _, p := range rec.Permissions {
			sets[rec.Platform][p] = true
		}
	}
	out := Set{}
	for platform, set := range sets {
		out[platform] = manifest.SortedKeys(set)
	}
	return out
}

// ReadPermissions returns what a read-only plan identity needs: the refresh reads.
func (r *Report) ReadPermissions() Set {
	sets := map[string]map[string]bool{}
	for _, rec := range r.Records {
		if rec.Action != manifest.ActionRead {
			continue
		}
		if sets[rec.Platform] == nil {
			sets[rec.Platform] = map[string]bool{}
		}
		for _, p := range rec.Permissions {
			sets[rec.Platform][p] = true
		}
	}
	out := Set{}
	for platform, set := range sets {
		out[platform] = manifest.SortedKeys(set)
	}
	return out
}

// Usage says which operations need a permission.
type Usage struct {
	Permission string   `json:"permission"`
	Platform   string   `json:"platform"`
	Write      bool     `json:"write"`
	Risk       string   `json:"risk,omitempty"`
	Unknown    bool     `json:"unknown,omitempty"` // only needed by operations undecidable at plan time
	NeededBy   []string `json:"needed_by"`         // "address: action call"
}

// Usages lists every permission with the operations that need it, risky ones first.
func (r *Report) Usages() []Usage {
	byPerm := map[string]*Usage{}
	certain := map[string]bool{}
	for _, rec := range r.Records {
		for _, p := range rec.Permissions {
			key := rec.Platform + "|" + p
			u := byPerm[key]
			if u == nil {
				u = &Usage{Permission: p, Platform: rec.Platform, Unknown: true}
				byPerm[key] = u
			}
			u.Write = !IsReadPermission(rec.Platform, p)
			if rec.Condition != "unknown" {
				certain[key] = true
			}
			if c := risk.Classify(rec.Platform, p); severity(c) > severity(u.Risk) {
				u.Risk = c
			}
			if u.Risk == "" && slices.Contains(rec.Marked, p) {
				// No rule here knows it as risky, and the manifest's author says it is. The
				// people who approve see it with the risky ones, and the rules count it so.
				u.Risk = MarkedSensitive
			}
			use := rec.Address + ": " + rec.Action + " " + rec.Call
			if rec.Purpose != "" {
				use += " (" + rec.Purpose + ")"
			}
			u.NeededBy = append(u.NeededBy, use)
		}
	}
	out := make([]Usage, 0, len(byPerm))
	for key, u := range byPerm {
		u.Unknown = !certain[key]
		u.NeededBy = dedupe(u.NeededBy)
		out = append(out, *u)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if severity(a.Risk) != severity(b.Risk) {
			return severity(a.Risk) > severity(b.Risk)
		}
		if a.Write != b.Write {
			return a.Write
		}
		if a.Platform != b.Platform {
			return a.Platform < b.Platform
		}
		return a.Permission < b.Permission
	})
	return out
}

// readVerbs are permission verbs that only read.
var readVerbs = []string{"get", "list", "describe", "head", "view", "search", "lookup", "read", "query", "test", "check", "batchget", "fetch"}

// IsReadPermission reports whether a permission only reads, judged by its verb: the AWS action
// name (s3:GetBucketPolicy) or the last part of a Google Cloud permission (pubsub.topics.get).
func IsReadPermission(platform, permission string) bool {
	var verb string
	switch platform {
	case "aws":
		_, verb, _ = strings.Cut(permission, ":")
	case "gcp":
		verb = permission[strings.LastIndex(permission, ".")+1:]
	case "azure":
		return strings.HasSuffix(permission, "/read")
	case "kubernetes":
		verb = kube.Verb(permission)
		return verb == "get" || verb == "list" || verb == "watch"
	default:
		verb = permission[strings.LastIndexAny(permission, ".:/")+1:]
	}
	lower := strings.ToLower(verb)
	if strings.HasSuffix(lower, "iampolicy") && strings.HasPrefix(lower, "set") {
		return false
	}
	for _, rv := range readVerbs {
		if strings.HasPrefix(lower, rv) {
			return true
		}
	}
	return false
}

// Counts summarises the plan's actions.
func (r *Report) Counts() map[string]int {
	out := map[string]int{}
	for _, c := range r.Changes {
		out[actionLabel(c.Actions)]++
	}
	return out
}

func actionLabel(actions []string) string {
	s := strings.Join(actions, ",")
	switch s {
	case "create":
		return "create"
	case "update":
		return "update"
	case "delete":
		return "destroy"
	case "delete,create", "create,delete":
		return "replace"
	case "read":
		return "read"
	}
	return "no-op"
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// Reads derives what reading resources of these types needs: the refresh reads Terraform makes
// during a plan. It is used before a plan exists, so every condition counts as undecidable and
// every conditional read is kept. A data source is read like the managed resource of the same
// type name; one with no declaration is listed apart, not as a missing resource.
func Reads(tool string, types, dataTypes []string, reg *registry.Registry) *Report {
	rep := &Report{Tool: tool}
	managed := map[string]bool{}
	for _, typ := range types {
		managed[typ] = true
	}
	for _, typ := range dataTypes {
		if managed[typ] {
			continue
		}
		if reg.Lookup(tool, typ) == nil {
			rep.UndeclaredData = append(rep.UndeclaredData, typ)
			continue
		}
		types = append(types, typ)
	}
	for _, typ := range types {
		address := typ + " (every instance)"
		rep.Changes = append(rep.Changes, Change{Address: address, Type: typ, Actions: []string{"read"}})
		m := reg.Lookup(tool, typ)
		if m == nil {
			rep.Missing = append(rep.Missing, Missing{Address: address, Type: typ, Actions: []string{"read"}})
			continue
		}
		if len(m.Gaps) > 0 {
			rep.Gaps = append(rep.Gaps, Gap{Address: address, Type: typ, Gaps: m.Gaps})
		}
		ch := &plan.Change{Address: address, Type: typ, Actions: []string{manifest.ActionRead}}
		for _, op := range m.Operations(manifest.ActionRead) {
			result := cond.Yes
			if op.When != nil {
				result = cond.Unknown
			}
			rep.Records = append(rep.Records, record(ch, m, manifest.ActionRead, op, result))
		}
	}
	return rep
}

// kubePlaced gives a Kubernetes change's permissions the place the plan names: the object's
// namespace, and its name where a rule can carry one. A manifest declares "apps/deployments:patch".
// The plan says which Deployment, so the permission becomes "apps/deployments:patch@shop#web".
//
// Which object depends on the action. A create is of the planned object, a delete of the one
// that exists. A read is of both when a change has both: the refresh reads the existing object
// and the read-back reads the new one, and they differ when a replacement moves or renames it.
//
// The namespace and the name go onto permissions for the resource the manifest is about, which
// is the one its read action reads. Another resource in the same manifest gets the namespace
// only when it is known to live in one (a Secret's manifest lists Events), and never the name. A
// permission that cannot be placed stays as the manifest wrote it, which is wider.
func kubePlaced(permissions []string, action string, ch *plan.Change, m *manifest.Manifest) []string {
	var places []kubePlace
	switch {
	case action == manifest.ActionDelete:
		places = append(places, placeOf(ch.Before, nil))
	case action == manifest.ActionRead && ch.Before != nil && ch.After != nil:
		places = append(places, placeOf(ch.Before, nil), placeOf(ch.After, ch.AfterUnknown))
	case ch.After != nil:
		places = append(places, placeOf(ch.After, ch.AfterUnknown))
	default:
		places = append(places, placeOf(ch.Before, nil))
	}
	own := ""
	if ops := m.Operations(manifest.ActionRead); len(ops) > 0 && len(ops[0].Permissions) > 0 {
		own, _, _ = strings.Cut(ops[0].Permissions[0], ":")
	}
	var out []string
	seen := map[string]bool{}
	for _, p := range permissions {
		resource, _, _ := strings.Cut(p, ":")
		isOwn := own != "" && (resource == own || strings.HasPrefix(resource, own+"/"))
		for _, at := range places {
			placed := p
			switch {
			case at.unknown:
				// The namespace itself is known only after the apply.
			case isOwn:
				if s, err := kube.Place(p, at.namespaced, at.namespace, at.name); err == nil {
					placed = s
				}
			case at.namespaced && kube.Namespaced(resource):
				if s, err := kube.Place(p, true, at.namespace, ""); err == nil {
					placed = s
				}
			}
			if !seen[placed] {
				seen[placed] = true
				out = append(out, placed)
			}
		}
	}
	return out
}

// kubePlace is where a plan's object is.
type kubePlace struct {
	namespaced      bool
	namespace, name string
	// unknown: the namespace is known only after the apply, so nothing can be placed.
	unknown bool
}

// placeOf reads an object's namespace and name from a plan's values.
func placeOf(object, unknown any) kubePlace {
	meta := firstMap(field(object, "metadata"))
	var at kubePlace
	at.namespace, _ = meta["namespace"].(string)
	_, at.namespaced = meta["namespace"]
	at.name, _ = meta["name"].(string)
	u := firstMap(field(unknown, "metadata"))
	if u["name"] == true {
		at.name = ""
	}
	at.unknown = u["namespace"] == true
	return at
}

// field returns a named field of a JSON object, or nil.
func field(v any, name string) any {
	m, _ := v.(map[string]any)
	return m[name]
}

// firstMap returns a JSON object, or the first object of a list: a Terraform block is a list.
func firstMap(v any) map[string]any {
	switch x := v.(type) {
	case map[string]any:
		return x
	case []any:
		if len(x) > 0 {
			m, _ := x[0].(map[string]any)
			return m
		}
	}
	return nil
}

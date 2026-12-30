// Package registry assembles the manifests upds uses: the generated catalog, the curated
// manifests that refine it, and any manifests the user supplies, in that order.
package registry

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"sort"
	"strings"

	"github.com/Eric-Jalal/upds/catalog"
	"github.com/Eric-Jalal/upds/internal/manifest"
	"github.com/Eric-Jalal/upds/manifests"
)

// Registry maps IaC type names to merged manifests.
type Registry struct {
	// byType holds every manifest under "<tool>|<type>". It is what a caller sees that does not
	// know which provider a resource belongs to: what a provider ships is in it for the type
	// names that begin with that provider's own name, and for no other.
	byType map[string]*manifest.Manifest
	// shipped holds, for each provider that ships declarations of its own, the manifests as a
	// resource of that provider sees them: with that provider's declarations and no other's.
	// The key is ProviderKey of the provider's address.
	shipped map[string]map[string]*manifest.Manifest
	// plain is what a resource sees whose provider ships no declarations: no provider's.
	plain map[string]*manifest.Manifest
}

// Options say where manifests come from.
type Options struct {
	NoCatalog bool     // skip the generated catalog
	NoCurated bool     // skip the curated manifests
	UserDirs  []string // extra manifest directories; they refine everything else
	// Vendor holds declarations providers ship in their own binaries. They refine the catalog
	// and the curated manifests; user directories refine them.
	Vendor []*manifest.Manifest
	// Types are the type names that will be looked up. When set, only catalog manifests that
	// declare one of them are decoded: a plan uses a few types, the catalogs hold thousands, and
	// decoding all of them is most of the time a small plan takes. Empty loads everything.
	Types []string
}

// Load builds a registry.
func Load(opts Options) (*Registry, error) {
	// The manifests that refine the catalog are read first, although they are added after it:
	// which catalog manifests are wanted depends on them.
	var curated, user []*manifest.Manifest
	if !opts.NoCurated {
		ms, err := manifest.LoadDir(manifests.Files, ".")
		if err != nil {
			return nil, err
		}
		for _, m := range ms {
			m.Origin = "manifests/" + m.Origin
		}
		curated = ms
	}
	for _, dir := range opts.UserDirs {
		ms, err := manifest.LoadDir(os.DirFS(dir), ".")
		if err != nil {
			return nil, fmt.Errorf("manifests in %s: %w", dir, err)
		}
		for _, m := range ms {
			if errs := manifest.Validate(m); len(errs) > 0 {
				return nil, fmt.Errorf("%s/%s: %s", dir, m.Origin, strings.Join(errs, "; "))
			}
		}
		user = append(user, ms...)
	}
	wanted := wantedNames(opts.Types, curated, opts.Vendor, user)
	var generated []*manifest.Manifest
	if !opts.NoCatalog {
		entries, err := fs.Glob(catalog.Files, "*.jsonl")
		if err != nil {
			return nil, err
		}
		for _, name := range entries {
			f, err := catalog.Files.Open(name)
			if err != nil {
				return nil, err
			}
			ms, err := manifest.ParseJSONLFor(f, "catalog/"+name, wanted)
			f.Close()
			if err != nil {
				return nil, err
			}
			generated = append(generated, ms...)
		}
	}
	return FromLayers(Layers{Generated: generated, Curated: curated, Shipped: opts.Vendor, Operator: user}), nil
}

// Layers are the manifests a registry combines, in the order in which each layer refines the
// ones before it.
type Layers struct {
	Generated []*manifest.Manifest // made by a program: the catalog
	Curated   []*manifest.Manifest // written by a person
	Shipped   []*manifest.Manifest // what providers ship in their own binaries
	Operator  []*manifest.Manifest // what the operator of the deriver supplies
}

// FromLayers builds a registry from manifests that are already read and validated.
func FromLayers(l Layers) *Registry {
	index := func(shipped []*manifest.Manifest) map[string]*manifest.Manifest {
		view := &Registry{byType: map[string]*manifest.Manifest{}}
		for _, list := range [][]*manifest.Manifest{l.Generated, l.Curated, shipped, l.Operator} {
			for _, m := range list {
				view.add(m)
			}
		}
		return view.byType
	}
	r := &Registry{byType: index(implied(l))}
	if len(l.Shipped) == 0 {
		r.plain = r.byType
		return r
	}
	// A provider's declarations speak for that provider's resources and for no other's. So
	// there is one view for each provider that ships any, and one without any.
	r.plain = index(nil)
	r.shipped = map[string]map[string]*manifest.Manifest{}
	byProvider := map[string][]*manifest.Manifest{}
	for _, m := range l.Shipped {
		if m.Provider == nil || m.Provider.Source == "" {
			continue // it says for no provider that it speaks, so it speaks for none
		}
		key := ProviderKey(m.Provider.Source)
		byProvider[key] = append(byProvider[key], m)
	}
	for key, ms := range byProvider {
		r.shipped[key] = index(ms)
	}
	return r
}

// implied returns the shipped manifests as a caller sees them that does not know which provider
// a resource belongs to, as before a plan exists. Then a type name is all there is, and a
// shipped manifest is heard for a name only when three things hold:
//
//   - the name begins with the provider's own name and an underscore, or is that name. This is
//     how Terraform and OpenTofu find the provider of a resource that names none:
//     google_storage_bucket belongs to a provider called google,
//   - no other provider that ships declarations has the same name and claims the type too. Two
//     providers called google, of two namespaces, cannot both be meant, and nothing says which,
//   - the catalog, the curated manifests and the operator's own manifests do not say that the
//     type is another provider's. The catalog's google_storage_bucket is hashicorp/google's, so
//     a provider somebody/google is not heard for it.
//
// In each case of doubt the shipped manifest is left out. A caller that knows the provider,
// from a plan, uses For and none of this applies.
func implied(l Layers) []*manifest.Manifest {
	keyOf := func(m *manifest.Manifest) string {
		switch {
		case m.Provider == nil:
			return ""
		case m.Provider.Source != "":
			return ProviderKey(m.Provider.Source)
		}
		return ProviderKey(m.Provider.Name)
	}
	add := func(into map[string]map[string]bool, id, key string) {
		if into[id] == nil {
			into[id] = map[string]bool{}
		}
		into[id][key] = true
	}
	// A type is named for a tool. Terraform and OpenTofu share their names, and a lookup for
	// one falls back to the other, so a name under either is one name here. Otherwise a
	// manifest that lists a type under opentofu alone would pass by one that lists it under
	// terraform.
	idOf := func(tool, n string) string {
		if tool == "opentofu" {
			tool = "terraform"
		}
		return tool + "|" + strings.ToLower(n)
	}
	// Whose type the catalog, the curated manifests and the operator's own say a name is.
	owners := map[string]map[string]bool{}
	for _, list := range [][]*manifest.Manifest{l.Generated, l.Curated, l.Operator} {
		for _, m := range list {
			for tool, names := range m.Aliases {
				for _, n := range names {
					add(owners, idOf(tool, n), keyOf(m))
				}
			}
		}
	}
	// Which providers that ship declarations claim a name as one of their own.
	ownName := func(m *manifest.Manifest, n string) bool {
		key := keyOf(m)
		name := key[strings.LastIndex(key, "/")+1:]
		lower := strings.ToLower(n)
		return name != "" && (lower == name || strings.HasPrefix(lower, name+"_"))
	}
	claims := map[string]map[string]bool{}
	for _, m := range l.Shipped {
		if m.Provider == nil || m.Provider.Source == "" {
			continue
		}
		for tool, names := range m.Aliases {
			for _, n := range names {
				if ownName(m, n) {
					add(claims, idOf(tool, n), keyOf(m))
				}
			}
		}
	}
	var out []*manifest.Manifest
	for _, m := range l.Shipped {
		if m.Provider == nil || m.Provider.Source == "" {
			continue
		}
		key := keyOf(m)
		heard := map[string][]string{}
		for tool, names := range m.Aliases {
			for _, n := range names {
				id := idOf(tool, n)
				switch {
				case !ownName(m, n):
				case len(claims[id]) != 1: // another provider of the same name claims it too
				case len(owners[id]) > 0 && !(len(owners[id]) == 1 && owners[id][key]): // the catalog says it is another's
				default:
					heard[tool] = append(heard[tool], n)
				}
			}
		}
		if len(heard) == 0 {
			continue
		}
		view := *m
		view.Aliases = heard
		out = append(out, &view)
	}
	return out
}

// ProviderKey is the form in which two addresses of a provider are compared. Addresses are not
// case sensitive. The two public registries, registry.terraform.io and registry.opentofu.org,
// publish the same providers under the same namespace and name, so an address at either one is
// the namespace and the name alone. A provider at any other host keeps its host.
func ProviderKey(address string) string {
	key := strings.ToLower(strings.TrimSpace(address))
	for _, host := range []string{"registry.terraform.io/", "registry.opentofu.org/"} {
		if rest, ok := strings.CutPrefix(key, host); ok {
			return rest
		}
	}
	return key
}

// wantedNames returns the type names whose catalog manifests have to be decoded: the types that
// will be looked up, and every other name of a refining manifest that declares one of them. A
// refining manifest merges with the catalog manifests of all its names, so a plan type that
// reaches a catalog type only through such a manifest still needs that catalog manifest. Nil
// means everything is wanted.
func wantedNames(types []string, refining ...[]*manifest.Manifest) map[string]bool {
	if len(types) == 0 {
		return nil
	}
	wanted := map[string]bool{}
	for _, t := range types {
		wanted[t] = true
	}
	for grew := true; grew; { // a name pulled in by one manifest can pull in another
		grew = false
		for _, list := range refining {
			for _, m := range list {
				declares := false
				for _, names := range m.Aliases {
					for _, n := range names {
						declares = declares || wanted[n]
					}
				}
				if !declares {
					continue
				}
				for _, names := range m.Aliases {
					for _, n := range names {
						if !wanted[n] {
							wanted[n], grew = true, true
						}
					}
				}
			}
		}
	}
	return wanted
}

// add indexes a manifest by every type name it declares, refining what is there already. Each
// earlier manifest is merged in once, however many of the new manifest's aliases point to it.
func (r *Registry) add(m *manifest.Manifest) {
	var previous []*manifest.Manifest
	seen := map[*manifest.Manifest]bool{}
	for _, tool := range sortedTools(m.Aliases) {
		for _, name := range m.Aliases[tool] {
			if prev, ok := r.byType[tool+"|"+name]; ok && !seen[prev] {
				seen[prev] = true
				previous = append(previous, prev)
			}
		}
	}
	merged := m
	for i := len(previous) - 1; i >= 0; i-- {
		merged = Merge(previous[i], merged)
	}
	for tool, names := range merged.Aliases {
		for _, name := range names {
			r.byType[tool+"|"+name] = merged
		}
	}
}

// Lookup returns the manifest for a type name of an IaC tool. OpenTofu shares Terraform's names.
// It is for a caller that does not know which provider the resource belongs to. What a provider
// ships is in the manifest only if the type name begins with that provider's own name, the way
// the tools themselves find a resource's provider. A caller that knows the provider uses For.
func (r *Registry) Lookup(tool, typeName string) *manifest.Manifest {
	return lookup(r.byType, tool, typeName)
}

// For returns the manifest for a resource of one provider: a type name of an IaC tool, and the
// provider's address as the plan gives it. What that provider ships in its own binary is in
// the manifest. What another provider ships is not, whatever type names it claims: a
// declaration inside a provider speaks for that provider's resources. An empty address is a
// resource whose provider is not known, and gets what Lookup returns.
func (r *Registry) For(tool, typeName, provider string) *manifest.Manifest {
	if provider == "" {
		return r.Lookup(tool, typeName)
	}
	view := r.plain
	if own, ok := r.shipped[ProviderKey(provider)]; ok {
		view = own
	}
	return lookup(view, tool, typeName)
}

func lookup(byType map[string]*manifest.Manifest, tool, typeName string) *manifest.Manifest {
	if m := byType[tool+"|"+typeName]; m != nil {
		return m
	}
	if tool == "opentofu" {
		return byType["terraform|"+typeName]
	}
	if tool == "terraform" {
		return byType["opentofu|"+typeName]
	}
	return nil
}

// Manifests returns the distinct merged manifests, sorted by resource id.
func (r *Registry) Manifests() []*manifest.Manifest {
	seen := map[*manifest.Manifest]bool{}
	var out []*manifest.Manifest
	for _, m := range r.byType {
		if !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Resource < out[j].Resource })
	return out
}

// Merge refines base with over. Operations are matched by call: over's condition, purpose and
// flags win, permissions are the union so a refinement never makes a deployment fail. Calls only
// one side knows are kept. Lifecycle, risk notes and the canonical id come from over.
func Merge(base, over *manifest.Manifest) *manifest.Manifest {
	out := *over
	out.Aliases = mergeAliases(base.Aliases, over.Aliases)
	out.Actions = map[string]*manifest.Action{}
	for _, action := range manifest.Actions {
		b, o := base.Actions[action], over.Actions[action]
		switch {
		case b == nil && o == nil:
			continue
		case b == nil:
			out.Actions[action] = o
		case o == nil:
			out.Actions[action] = b
		default:
			out.Actions[action] = mergeAction(b, o)
		}
	}
	if out.Lifecycle == nil {
		out.Lifecycle = base.Lifecycle
	}
	out.Risk = mergeRisk(base.Risk, over.Risk)
	out.Gaps = append(append([]string{}, base.Gaps...), over.Gaps...)
	notes := strings.TrimSpace(base.Provenance.Notes + " " + over.Provenance.Notes)
	if over.Provenance.Method != manifest.MethodGenerated && base.Provenance.Method == manifest.MethodGenerated {
		// A person reviewed the whole type: their declaration settles what the generator could
		// not resolve. The generator's gaps stay visible in the provenance notes.
		out.Gaps = append([]string{}, over.Gaps...)
		if len(base.Gaps) > 0 {
			notes = strings.TrimSpace(notes + " Generator gaps settled by the curated declaration: " + strings.Join(base.Gaps, "; ") + ".")
		}
	}
	out.Provenance = manifest.Provenance{
		Method:       manifest.MethodHybrid,
		Sources:      append(append([]string{}, base.Provenance.Sources...), over.Provenance.Sources...),
		Generator:    base.Provenance.Generator,
		LastReviewed: over.Provenance.LastReviewed,
		Notes:        notes,
	}
	if base.Provenance.Method == over.Provenance.Method {
		out.Provenance.Method = over.Provenance.Method
	}
	out.Origin = base.Origin + " + " + over.Origin
	return &out
}

// mergeAction combines a generated (b) and a curated (o) action. The curated side is
// authoritative for every permission it mentions, with its conditions; the generated side adds
// the calls and permissions the curated side never mentions. A call can appear several times on
// the curated side (an API call and the checks made inside it): the first unconditional one
// absorbs the generated call.
func mergeAction(b, o *manifest.Action) *manifest.Action {
	out := &manifest.Action{Notes: o.Notes}
	if out.Notes == "" {
		out.Notes = b.Notes
	}
	mentioned := map[string]bool{}
	primary := map[string]int{} // call -> index in o.Operations
	for i, op := range o.Operations {
		for _, p := range op.Permissions {
			mentioned[p] = true
		}
		if _, ok := primary[op.Call]; !ok || (op.When == nil && o.Operations[primary[op.Call]].When != nil) {
			primary[op.Call] = i
		}
	}
	extra := map[int][]string{} // curated index -> generated permissions it absorbs
	for _, op := range b.Operations {
		rest := without(op.Permissions, mentioned)
		if i, ok := primary[op.Call]; ok {
			extra[i] = union(extra[i], rest)
			continue
		}
		if len(rest) == 0 && len(op.Permissions) > 0 {
			continue // every permission is declared, with its condition, on the curated side
		}
		kept := *op
		kept.Permissions = rest
		out.Operations = append(out.Operations, &kept)
	}
	for i, op := range o.Operations {
		merged := *op
		merged.Permissions = union(op.Permissions, extra[i])
		out.Operations = append(out.Operations, &merged)
	}
	return out
}

func without(perms []string, drop map[string]bool) []string {
	var out []string
	for _, p := range perms {
		if !drop[p] {
			out = append(out, p)
		}
	}
	return out
}

func sortedTools(aliases map[string][]string) []string {
	out := make([]string, 0, len(aliases))
	for t := range aliases {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

func mergeAliases(a, b map[string][]string) map[string][]string {
	out := map[string][]string{}
	for k, v := range a {
		out[k] = append(out[k], v...)
	}
	for k, v := range b {
		out[k] = union(out[k], v)
	}
	return out
}

func mergeRisk(a, b *manifest.Risk) *manifest.Risk {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	return &manifest.Risk{
		SensitivePermissions: union(a.SensitivePermissions, b.SensitivePermissions),
		DestructiveActions:   union(a.DestructiveActions, b.DestructiveActions),
		Notes:                strings.TrimSpace(a.Notes + " " + b.Notes),
	}
}

func union(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, list := range [][]string{a, b} {
		for _, s := range list {
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return out
}

// CatalogInfo names what each embedded catalog was generated from, per platform.
func CatalogInfo() map[string]string {
	out := map[string]string{}
	names, _ := fs.Glob(catalog.Files, "*-coverage.json")
	for _, name := range names {
		b, err := fs.ReadFile(catalog.Files, name)
		if err != nil {
			continue
		}
		var c struct {
			Provider        string `json:"provider"`
			ProviderVersion string `json:"provider_version"`
			Generated       string `json:"generated"`
		}
		if json.Unmarshal(b, &c) == nil {
			out[strings.TrimSuffix(name, "-coverage.json")] = fmt.Sprintf("%s %s, generated %s", c.Provider, c.ProviderVersion, c.Generated)
		}
	}
	return out
}

// FromManifests builds a registry from manifests alone (a provider's own declarations), in order:
// later manifests refine earlier ones.
func FromManifests(ms []*manifest.Manifest) *Registry {
	r := &Registry{byType: map[string]*manifest.Manifest{}}
	for _, m := range ms {
		r.add(m)
	}
	r.plain = r.byType // one provider's declarations, read by that provider
	return r
}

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
	byType map[string]*manifest.Manifest // "<tool>|<type>"
}

// Options say where manifests come from.
type Options struct {
	NoCatalog bool     // skip the generated catalog
	NoCurated bool     // skip the curated manifests
	UserDirs  []string // extra manifest directories; they refine everything else
}

// Load builds a registry.
func Load(opts Options) (*Registry, error) {
	r := &Registry{byType: map[string]*manifest.Manifest{}}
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
			ms, err := manifest.ParseJSONL(f, "catalog/"+name)
			f.Close()
			if err != nil {
				return nil, err
			}
			for _, m := range ms {
				r.add(m)
			}
		}
	}
	if !opts.NoCurated {
		ms, err := manifest.LoadDir(manifests.Files, ".")
		if err != nil {
			return nil, err
		}
		for _, m := range ms {
			m.Origin = "manifests/" + m.Origin
			r.add(m)
		}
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
			r.add(m)
		}
	}
	return r, nil
}

// add indexes a manifest by every type name it declares, refining what is there already.
func (r *Registry) add(m *manifest.Manifest) {
	merged := m
	for tool, names := range m.Aliases {
		for _, name := range names {
			key := tool + "|" + name
			if prev, ok := r.byType[key]; ok && prev != merged {
				merged = Merge(prev, merged)
			}
		}
	}
	for tool, names := range merged.Aliases {
		for _, name := range names {
			r.byType[tool+"|"+name] = merged
		}
	}
}

// Lookup returns the manifest for a type name of an IaC tool. OpenTofu shares Terraform's names.
func (r *Registry) Lookup(tool, typeName string) *manifest.Manifest {
	if m := r.byType[tool+"|"+typeName]; m != nil {
		return m
	}
	if tool == "opentofu" {
		return r.byType["terraform|"+typeName]
	}
	if tool == "terraform" {
		return r.byType["opentofu|"+typeName]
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
	out.Provenance = manifest.Provenance{
		Method:       manifest.MethodHybrid,
		Sources:      append(append([]string{}, base.Provenance.Sources...), over.Provenance.Sources...),
		Generator:    base.Provenance.Generator,
		LastReviewed: over.Provenance.LastReviewed,
		Notes:        strings.TrimSpace(base.Provenance.Notes + " " + over.Provenance.Notes),
	}
	if base.Provenance.Method == over.Provenance.Method {
		out.Provenance.Method = over.Provenance.Method
	}
	out.Origin = base.Origin + " + " + over.Origin
	return &out
}

func mergeAction(b, o *manifest.Action) *manifest.Action {
	out := &manifest.Action{Notes: o.Notes}
	if out.Notes == "" {
		out.Notes = b.Notes
	}
	overByCall := map[string]*manifest.Operation{}
	for _, op := range o.Operations {
		overByCall[op.Call] = op
	}
	used := map[string]bool{}
	for _, op := range b.Operations {
		if ov, ok := overByCall[op.Call]; ok {
			merged := *ov
			merged.Permissions = union(ov.Permissions, op.Permissions)
			if merged.Evidence == "" {
				merged.Evidence = op.Evidence
			}
			out.Operations = append(out.Operations, &merged)
			used[op.Call] = true
			continue
		}
		out.Operations = append(out.Operations, op)
	}
	for _, op := range o.Operations {
		if !used[op.Call] {
			out.Operations = append(out.Operations, op)
		}
	}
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

// Package report renders a derivation for people (Markdown, as a pull-request comment) and for
// machines (JSON).
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/Eric-Jalal/upds/internal/derive"
)

// Meta describes where a report came from.
type Meta struct {
	Version string            `json:"upds_version"`
	Title   string            `json:"-"`
	Catalog map[string]string `json:"catalog,omitempty"` // platform -> provider and version the catalog was generated from
}

// Baseline is a previously approved permission set (the JSON report's "permissions").
type Baseline map[string][]string

// Doc is the JSON report.
type Doc struct {
	Meta        Meta             `json:"meta"`
	Summary     Summary          `json:"summary"`
	Permissions derive.Set       `json:"permissions"`
	ReadOnly    derive.Set       `json:"read_permissions"`
	Added       derive.Set       `json:"added_since_baseline,omitempty"`
	Removed     derive.Set       `json:"removed_since_baseline,omitempty"`
	Usages      []derive.Usage   `json:"usages"`
	Operations  []derive.Record  `json:"operations"`
	Missing     []derive.Missing `json:"missing_manifests,omitempty"`
	Incomplete  []derive.Gap     `json:"incomplete_manifests,omitempty"`
	Replaced    []string         `json:"replacements,omitempty"`
	// UndeclaredData are the types of data sources the apply reads that have no declaration.
	// Nothing is derived for them: if one makes a call, the apply is refused that call.
	UndeclaredData []string `json:"data_sources_without_declaration,omitempty"`
}

// Summary counts what a reviewer needs at a glance.
type Summary struct {
	Changes      map[string]int `json:"changes"`
	Permissions  int            `json:"permissions"`
	Write        int            `json:"write_permissions"`
	Risky        int            `json:"risky_permissions"`
	Unknown      int            `json:"undecidable_permissions"`
	Missing      int            `json:"resources_without_manifest"`
	Incomplete   int            `json:"resources_with_incomplete_manifest"`
	Destructive  []string       `json:"destructive_changes,omitempty"`
	Platforms    []string       `json:"platforms"`
	Operations   int            `json:"operations"`
	CertainPerms int            `json:"certain_permissions"`
}

// Build assembles the JSON document.
func Build(rep *derive.Report, meta Meta, base Baseline) *Doc {
	usages := rep.Usages()
	doc := &Doc{
		Meta:        meta,
		Permissions: rep.Permissions(false),
		ReadOnly:    rep.ReadPermissions(),
		Usages:      usages,
		Operations:  rep.Records,
		Missing:     rep.Missing,
		Incomplete:  rep.Gaps,
		Replaced:    rep.Replaced,

		UndeclaredData: rep.UndeclaredData,
	}
	s := Summary{Changes: rep.Counts(), Missing: len(rep.Missing), Incomplete: len(rep.Gaps), Operations: len(rep.Records)}
	for _, u := range usages {
		s.Permissions++
		if u.Write {
			s.Write++
		}
		if u.Risk != "" {
			s.Risky++
		}
		if u.Unknown {
			s.Unknown++
		}
	}
	for platform := range doc.Permissions {
		s.Platforms = append(s.Platforms, platform)
	}
	sort.Strings(s.Platforms)
	for _, perms := range rep.Permissions(true) {
		s.CertainPerms += len(perms)
	}
	for _, c := range rep.Changes {
		joined := strings.Join(c.Actions, ",")
		if strings.Contains(joined, "delete") {
			s.Destructive = append(s.Destructive, c.Address)
		}
	}
	doc.Summary = s
	if base != nil {
		doc.Added, doc.Removed = diff(base, doc.Permissions)
	}
	return doc
}

// ReadBaseline reads the permissions of an earlier JSON report.
func ReadBaseline(r io.Reader) (Baseline, error) {
	var d struct {
		Permissions Baseline `json:"permissions"`
	}
	if err := json.NewDecoder(io.LimitReader(r, 64<<20)).Decode(&d); err != nil {
		return nil, fmt.Errorf("baseline is not an upds JSON report: %w", err)
	}
	if d.Permissions == nil {
		return Baseline{}, nil
	}
	return d.Permissions, nil
}

func diff(base Baseline, now derive.Set) (added, removed derive.Set) {
	added, removed = derive.Set{}, derive.Set{}
	platforms := map[string]bool{}
	for p := range base {
		platforms[p] = true
	}
	for p := range now {
		platforms[p] = true
	}
	for p := range platforms {
		was, is := toSet(base[p]), toSet(now[p])
		for perm := range is {
			if !was[perm] {
				added[p] = append(added[p], perm)
			}
		}
		for perm := range was {
			if !is[perm] {
				removed[p] = append(removed[p], perm)
			}
		}
		sort.Strings(added[p])
		sort.Strings(removed[p])
		if len(added[p]) == 0 {
			delete(added, p)
		}
		if len(removed[p]) == 0 {
			delete(removed, p)
		}
	}
	return added, removed
}

func toSet(list []string) map[string]bool {
	out := map[string]bool{}
	for _, s := range list {
		out[s] = true
	}
	return out
}

// WriteJSON writes the document.
func WriteJSON(w io.Writer, doc *Doc) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(doc)
}

// Package plan reads `terraform show -json` and `tofu show -json` output.
package plan

import (
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
)

// Change is one managed resource in a plan, with the lifecycle actions the runner will perform,
// or a data source the apply will read.
type Change struct {
	Address  string
	Type     string
	Provider string
	// Actions are UPDS actions: create, read, update, delete. Terraform reads every managed
	// resource during plan and apply, and reads a resource back after creating it.
	Actions    []string
	RawActions []string
	Replace    bool
	// Data marks a data source that the plan could not read yet, because what it asks for is
	// known only after the apply. The apply reads it.
	Data   bool
	Before any
	After  any
	// AfterUnknown marks attributes known only after apply.
	AfterUnknown any
	// Configured holds the attribute paths written in source, or nil when the plan has no
	// configuration block for the resource.
	Configured map[string]bool
}

// Plan is the part of a plan document upds uses.
type Plan struct {
	Tool             string
	TerraformVersion string
	Changes          []*Change
}

type document struct {
	FormatVersion    string           `json:"format_version"`
	TerraformVersion string           `json:"terraform_version"`
	ResourceChanges  []resourceChange `json:"resource_changes"`
	Configuration    struct {
		RootModule module `json:"root_module"`
	} `json:"configuration"`
}

type resourceChange struct {
	Address      string `json:"address"`
	Mode         string `json:"mode"`
	Type         string `json:"type"`
	ProviderName string `json:"provider_name"`
	Change       struct {
		Actions      []string `json:"actions"`
		Before       any      `json:"before"`
		After        any      `json:"after"`
		AfterUnknown any      `json:"after_unknown"`
	} `json:"change"`
}

type module struct {
	Resources []struct {
		Address     string                     `json:"address"`
		Expressions map[string]json.RawMessage `json:"expressions"`
	} `json:"resources"`
	ModuleCalls map[string]struct {
		Module module `json:"module"`
	} `json:"module_calls"`
}

// maxPlanBytes bounds what Parse reads: large enough for any real plan, small enough to refuse junk.
const maxPlanBytes = 512 << 20

// Parse reads a plan document. includeRefresh keeps the refresh read of unchanged resources.
func Parse(r io.Reader, tool string, includeRefresh bool) (*Plan, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxPlanBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxPlanBytes {
		return nil, fmt.Errorf("plan larger than %d MiB", maxPlanBytes>>20)
	}
	var doc document
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("not a plan JSON document (terraform show -json): %w", err)
	}
	if doc.FormatVersion == "" {
		return nil, fmt.Errorf("not a plan JSON document: no format_version (use terraform show -json <planfile>)")
	}
	configured := configuredByAddress(doc.Configuration.RootModule, "")
	p := &Plan{Tool: tool, TerraformVersion: doc.TerraformVersion}
	for _, rc := range doc.ResourceChanges {
		if rc.Mode == "data" && len(rc.Change.Actions) == 1 && rc.Change.Actions[0] == "read" {
			// A data source stands among a plan's changes when the plan could not read it yet.
			// The apply reads it, and needs the permission to. The ones a plan did read are not
			// among its changes.
			p.Changes = append(p.Changes, &Change{
				Address: rc.Address, Type: rc.Type, Provider: rc.ProviderName, Data: true,
				Actions: []string{"read"}, RawActions: rc.Change.Actions,
				Before: rc.Change.Before, After: rc.Change.After, AfterUnknown: rc.Change.AfterUnknown,
				Configured: configured[stripIndex(rc.Address)],
			})
			continue
		}
		if rc.Mode != "managed" {
			continue
		}
		actions, replace := Classify(rc.Change.Actions, includeRefresh)
		if len(actions) == 0 {
			continue
		}
		p.Changes = append(p.Changes, &Change{
			Address:      rc.Address,
			Type:         rc.Type,
			Provider:     rc.ProviderName,
			Actions:      actions,
			RawActions:   rc.Change.Actions,
			Replace:      replace,
			Before:       rc.Change.Before,
			After:        rc.Change.After,
			AfterUnknown: rc.Change.AfterUnknown,
			Configured:   configured[stripIndex(rc.Address)],
		})
	}
	return p, nil
}

// Classify maps Terraform change actions to UPDS actions and reports a replacement.
func Classify(actions []string, includeRefresh bool) ([]string, bool) {
	set := map[string]bool{}
	for _, a := range actions {
		set[a] = true
	}
	switch {
	case len(set) == 1 && set["create"]:
		return []string{"create", "read"}, false // providers read a new resource back
	case len(set) == 1 && set["delete"]:
		return []string{"read", "delete"}, false
	case len(set) == 1 && set["update"]:
		return []string{"read", "update"}, false
	case len(set) == 2 && set["create"] && set["delete"]:
		return []string{"read", "delete", "create"}, true
	case len(set) == 1 && set["read"]:
		return []string{"read"}, false
	case len(set) == 1 && set["no-op"]:
		if includeRefresh {
			return []string{"read"}, false
		}
		return nil, false
	}
	var out []string
	for _, a := range []string{"create", "read", "update", "delete"} {
		if set[a] {
			out = append(out, a)
		}
	}
	return out, false
}

// configuredByAddress maps resource addresses (without index) to the attribute paths written in
// source, from the plan's configuration block.
func configuredByAddress(m module, prefix string) map[string]map[string]bool {
	out := map[string]map[string]bool{}
	for _, r := range m.Resources {
		paths := map[string]bool{}
		flattenExpressions(r.Expressions, "", paths)
		out[prefix+r.Address] = paths
	}
	names := make([]string, 0, len(m.ModuleCalls))
	for name := range m.ModuleCalls {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		for k, v := range configuredByAddress(m.ModuleCalls[name].Module, prefix+"module."+name+".") {
			out[k] = v
		}
	}
	return out
}

// flattenExpressions collects attribute paths from configuration expressions. Nested blocks
// appear as lists of objects, attributes as objects with constant_value or references.
func flattenExpressions(exprs map[string]json.RawMessage, prefix string, out map[string]bool) {
	for key, raw := range exprs {
		path := prefix + key
		out[path] = true
		var asList []map[string]json.RawMessage
		if json.Unmarshal(raw, &asList) == nil {
			for _, block := range asList {
				flattenExpressions(block, path+".", out)
			}
			continue
		}
		var asMap map[string]json.RawMessage
		if json.Unmarshal(raw, &asMap) == nil {
			_, constant := asMap["constant_value"]
			_, refs := asMap["references"]
			if !constant && !refs {
				flattenExpressions(asMap, path+".", out)
			}
		}
	}
}

var indexPattern = regexp.MustCompile(`\[[^\]]*\]`)

func stripIndex(address string) string {
	return indexPattern.ReplaceAllString(address, "")
}

// TypeNames returns the distinct resource types of a plan, sorted.
func (p *Plan) TypeNames() []string {
	set := map[string]bool{}
	for _, c := range p.Changes {
		set[c.Type] = true
	}
	out := make([]string, 0, len(set))
	for t := range set {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// ProviderShortName turns registry.terraform.io/hashicorp/google into google.
func ProviderShortName(provider string) string {
	return provider[strings.LastIndex(provider, "/")+1:]
}

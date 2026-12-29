// Package manifest holds the UPDS manifest model: what a provider does, per resource type, for
// each lifecycle action, and which permissions every operation needs.
package manifest

import (
	"sort"
	"strings"

	"github.com/Eric-Jalal/upds/internal/kube"
)

// Version is the manifest format this build writes. Readers accept every version in Accepted.
const Version = "1.1"

// Accepted lists the manifest versions this build reads.
var Accepted = []string{"1.0", "1.1"}

// Lifecycle actions, in the order a report lists them.
const (
	ActionCreate = "create"
	ActionRead   = "read"
	ActionUpdate = "update"
	ActionDelete = "delete"
	ActionImport = "import"
)

// Actions is the canonical action order.
var Actions = []string{ActionCreate, ActionRead, ActionUpdate, ActionDelete, ActionImport}

// Manifest describes one cloud resource type.
type Manifest struct {
	UPDS            string              `json:"upds" yaml:"upds"`
	Resource        string              `json:"resource" yaml:"resource"`
	Platform        string              `json:"platform" yaml:"platform"`
	PermissionModel string              `json:"permission_model" yaml:"permission_model"`
	Aliases         map[string][]string `json:"aliases,omitempty" yaml:"aliases,omitempty"`
	Provider        *Provider           `json:"provider,omitempty" yaml:"provider,omitempty"`
	Lifecycle       *Lifecycle          `json:"lifecycle,omitempty" yaml:"lifecycle,omitempty"`
	Actions         map[string]*Action  `json:"actions" yaml:"actions"`
	Risk            *Risk               `json:"risk,omitempty" yaml:"risk,omitempty"`
	Provenance      Provenance          `json:"provenance" yaml:"provenance"`
	// Gaps lists provider requests whose permissions could not be determined. A report shows
	// them so nobody mistakes an incomplete declaration for a complete one.
	Gaps []string `json:"gaps,omitempty" yaml:"gaps,omitempty"`

	// Origin is where the manifest was loaded from (a file path or "catalog:<platform>"). Not serialised.
	Origin string `json:"-" yaml:"-"`
}

// Provider names the plugin a manifest describes.
type Provider struct {
	Name     string `json:"name" yaml:"name"`
	IaC      string `json:"iac,omitempty" yaml:"iac,omitempty"`
	Source   string `json:"source,omitempty" yaml:"source,omitempty"`
	Versions string `json:"versions,omitempty" yaml:"versions,omitempty"`
}

// Lifecycle says how updates are carried out.
type Lifecycle struct {
	UpdateStrategy    string   `json:"update_strategy,omitempty" yaml:"update_strategy,omitempty"`
	ReplaceTriggers   []string `json:"replace_triggers,omitempty" yaml:"replace_triggers,omitempty"`
	DataLossOnReplace bool     `json:"data_loss_on_replace,omitempty" yaml:"data_loss_on_replace,omitempty"`
	Notes             string   `json:"notes,omitempty" yaml:"notes,omitempty"`
}

// Action is the ordered operation chain behind one lifecycle action.
type Action struct {
	Notes      string       `json:"notes,omitempty" yaml:"notes,omitempty"`
	Operations []*Operation `json:"operations" yaml:"operations"`
}

// Operation is one API call (or one authorization check a service makes inside another call).
type Operation struct {
	Call         string     `json:"call" yaml:"call"`
	Purpose      string     `json:"purpose,omitempty" yaml:"purpose,omitempty"`
	Permissions  []string   `json:"permissions" yaml:"permissions"`
	When         *Condition `json:"when,omitempty" yaml:"when,omitempty"`
	CrossService bool       `json:"cross_service,omitempty" yaml:"cross_service,omitempty"`
	Destructive  bool       `json:"destructive,omitempty" yaml:"destructive,omitempty"`
	// Evidence says where the operation was found: a provider function for generated manifests,
	// a document for curated ones.
	Evidence string `json:"evidence,omitempty" yaml:"evidence,omitempty"`
	// PermissionSource is how the permissions were obtained: documented (platform reference),
	// convention (naming rule checked against the platform's permission list), curated, observed.
	PermissionSource string `json:"permission_source,omitempty" yaml:"permission_source,omitempty"`
}

// Condition decides at plan time whether an operation runs. Exactly one form is set:
// a leaf (Attr + Op [+ Value]) or a combinator (All, Any, Not).
type Condition struct {
	Attr  string       `json:"attr,omitempty" yaml:"attr,omitempty"`
	Op    string       `json:"op,omitempty" yaml:"op,omitempty"`
	Value any          `json:"value,omitempty" yaml:"value,omitempty"`
	All   []*Condition `json:"all,omitempty" yaml:"all,omitempty"`
	Any   []*Condition `json:"any,omitempty" yaml:"any,omitempty"`
	Not   *Condition   `json:"not,omitempty" yaml:"not,omitempty"`
}

// Condition operators.
const (
	OpExists  = "exists"
	OpAbsent  = "absent"
	OpTruthy  = "truthy"
	OpFalsy   = "falsy"
	OpEq      = "eq"
	OpNe      = "ne"
	OpIn      = "in"
	OpChanged = "changed"
)

// ConditionOps lists every leaf operator.
var ConditionOps = []string{OpExists, OpAbsent, OpTruthy, OpFalsy, OpEq, OpNe, OpIn, OpChanged}

// Risk marks permissions and actions a reviewer must look at twice.
type Risk struct {
	SensitivePermissions []string `json:"sensitive_permissions,omitempty" yaml:"sensitive_permissions,omitempty"`
	DestructiveActions   []string `json:"destructive_actions,omitempty" yaml:"destructive_actions,omitempty"`
	Notes                string   `json:"notes,omitempty" yaml:"notes,omitempty"`
}

// Provenance records how the declaration was obtained.
type Provenance struct {
	Method       string   `json:"method" yaml:"method"`
	Sources      []string `json:"sources,omitempty" yaml:"sources,omitempty"`
	Generator    string   `json:"generator,omitempty" yaml:"generator,omitempty"`
	LastReviewed string   `json:"last_reviewed,omitempty" yaml:"last_reviewed,omitempty"`
	ReviewedBy   string   `json:"reviewed_by,omitempty" yaml:"reviewed_by,omitempty"`
	Notes        string   `json:"notes,omitempty" yaml:"notes,omitempty"`
}

// Provenance methods.
const (
	MethodDocumentation  = "documentation"
	MethodObserved       = "observed"
	MethodHybrid         = "hybrid"
	MethodVendorDeclared = "vendor-declared"
	MethodGenerated      = "generated"
)

// Operations returns the operations of an action, or nil.
func (m *Manifest) Operations(action string) []*Operation {
	if m == nil || m.Actions == nil || m.Actions[action] == nil {
		return nil
	}
	return m.Actions[action].Operations
}

// TypeNames returns the names a tool uses for this resource. OpenTofu falls back to Terraform's.
func (m *Manifest) TypeNames(tool string) []string {
	names := m.Aliases[tool]
	if len(names) == 0 && tool == "opentofu" {
		names = m.Aliases["terraform"]
	}
	return names
}

// Sensitive reports whether the manifest marks a permission as sensitive.
func (m *Manifest) Sensitive(permission string) bool {
	if m.Risk == nil {
		return false
	}
	if m.Platform == "kubernetes" {
		// A manifest names a permission without a place. A planned change's permission has one.
		permission = kube.Plain(permission)
	}
	for _, p := range m.Risk.SensitivePermissions {
		if p == permission {
			return true
		}
	}
	return false
}

// Service is the lower-case service token of the resource id: gcp/pubsub/topic -> pubsub.
func (m *Manifest) Service() string {
	parts := strings.Split(m.Resource, "/")
	if len(parts) < 2 {
		return ""
	}
	return strings.ToLower(parts[1])
}

// AllPermissions returns every permission any operation of the manifest declares, sorted.
func (m *Manifest) AllPermissions() []string {
	set := map[string]bool{}
	for _, a := range m.Actions {
		if a == nil {
			continue
		}
		for _, op := range a.Operations {
			for _, p := range op.Permissions {
				set[p] = true
			}
		}
	}
	return SortedKeys(set)
}

// SortedKeys returns the keys of a set in order.
func SortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

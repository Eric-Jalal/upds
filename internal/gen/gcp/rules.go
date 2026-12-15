package gcp

import (
	"strings"
	"unicode"

	"github.com/Eric-Jalal/upds/internal/manifest"
)

// permRule marks permissions that come from an authorization rule rather than an API call.
const permRule = "rule"

// metaField is one field entry of a provider *_meta.yaml file.
type metaField struct {
	APIField     string `yaml:"api_field"`
	Field        string `yaml:"field"`
	ProviderOnly bool   `yaml:"provider_only"`
}

// tfPath is the Terraform attribute path of a field: explicit, or the snake case of the API field.
func (f metaField) tfPath() string {
	if f.Field != "" {
		return normaliseAttr(f.Field)
	}
	parts := strings.Split(f.APIField, ".")
	for i, p := range parts {
		parts[i] = snake(p)
	}
	return strings.Join(parts, ".")
}

func (f metaField) apiLast() string {
	parts := strings.Split(f.APIField, ".")
	return parts[len(parts)-1]
}

func snake(s string) string {
	var b strings.Builder
	for i, r := range s {
		if unicode.IsUpper(r) {
			if i > 0 {
				b.WriteByte('_')
			}
			b.WriteRune(unicode.ToLower(r))
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// Google Cloud checks some permissions inside a call on resources the request references: the
// service account a resource runs as, the tag values bound to it, the network it joins. The
// provider sends no request of its own for these, so source analysis cannot see them. These rules
// add them, guarded by the attribute that triggers the check, and only when the permission exists.

// attachedIdentity lists API field names that attach a service account to a resource.
var attachedIdentity = map[string]bool{"serviceAccount": true, "serviceAccountEmail": true, "gcpServiceAccount": true}

// computeUses maps compute API reference fields to the permission on the referenced resource.
var computeUses = map[string]string{
	"network":                "compute.networks.use",
	"subnetwork":             "compute.subnetworks.use",
	"natIP":                  "compute.addresses.use",
	"accessConfigs":          "compute.subnetworks.useExternalIp",
	"image":                  "compute.images.useReadOnly",
	"sourceImage":            "compute.images.useReadOnly",
	"snapshot":               "compute.snapshots.useReadOnly",
	"sourceSnapshot":         "compute.snapshots.useReadOnly",
	"resourcePolicies":       "compute.resourcePolicies.use",
	"sourceInstanceTemplate": "compute.instanceTemplates.useReadOnly",
	"sourceMachineImage":     "compute.machineImages.useReadOnly",
	"storagePool":            "compute.storagePools.use",
	"source":                 "compute.disks.use",
}

// computeInsertSetters: a compute insert that carries these fields also needs the matching set permission.
var computeInsertSetters = map[string]string{
	"labels":             "setLabels",
	"tags.items":         "setTags",
	"metadata":           "setMetadata",
	"deletionProtection": "setDeletionProtection",
	"serviceAccounts":    "setServiceAccount",
}

// applyRules adds the authorization checks of the rules above to create and update.
func applyRules(m *manifest.Manifest, fields []metaField, valid map[string]bool) {
	for _, action := range []string{"create", "update"} {
		act := m.Actions[action]
		if act == nil || len(act.Operations) == 0 {
			continue
		}
		op := manifest.OpExists
		if action == "update" {
			op = manifest.OpChanged
		}
		var added []*manifest.Operation
		var actAs []string
		uses := map[string][]string{}
		var tagAttrs []string
		for _, f := range fields {
			if f.ProviderOnly || f.APIField == "" {
				continue
			}
			path := f.tfPath()
			last := f.apiLast()
			switch {
			case attachedIdentity[last] || (last == "email" && strings.Contains(strings.ToLower(f.APIField), "serviceaccount")):
				actAs = append(actAs, path)
			case f.APIField == "tags" || last == "resourceManagerTags":
				tagAttrs = append(tagAttrs, path)
			}
			if p, ok := computeUses[last]; ok && m.Service() == "compute" && valid[p] {
				uses[p] = append(uses[p], path)
			}
		}
		if len(actAs) > 0 {
			added = append(added, ruleOp("iam.serviceAccounts.actAs", "Attach the service account the resource runs as",
				[]string{"iam.serviceAccounts.actAs"}, attrsCondition(actAs, op)))
		}
		for _, p := range manifest.SortedKeys(keysOf(uses)) {
			added = append(added, ruleOp(p, "Use the referenced resource ("+strings.Join(dedupe(uses[p]), ", ")+")",
				[]string{p}, attrsCondition(uses[p], op)))
		}
		if len(tagAttrs) > 0 {
			perms := []string{"resourcemanager.tagValueBindings.create"}
			if base := createPermissionBase(m); base != "" && valid[base+".createTagBinding"] {
				perms = append([]string{base + ".createTagBinding"}, perms...)
			}
			added = append(added, ruleOp("resourcemanager.tagValueBindings.create", "Bind the Resource Manager tag values the resource carries",
				perms, attrsCondition(tagAttrs, op)))
		}
		if action == "create" {
			added = append(added, computeSetters(m, fields, valid)...)
		}
		supersede(act, added, m.Service() == "compute")
		act.Operations = append(act.Operations, added...)
	}
}

// supersede removes from the API calls of an action the permissions a rule now states with a
// condition: the platform reference lists them for the call unconditionally, but they are only
// checked when the request carries the referencing field. For compute, a use permission on a
// kind of resource this type cannot reference at all is dropped as well.
func supersede(act *manifest.Action, rules []*manifest.Operation, compute bool) {
	conditional := map[string]bool{}
	for _, r := range rules {
		for _, p := range r.Permissions {
			conditional[p] = true
		}
	}
	unreachable := map[string]bool{}
	if compute {
		for _, p := range computeUses {
			if !conditional[p] && (strings.HasSuffix(p, ".useReadOnly") || strings.HasSuffix(p, ".use")) {
				unreachable[p] = true
			}
		}
	}
	for _, op := range act.Operations {
		if op.PermissionSource != permDocumented {
			continue
		}
		var keep []string
		for _, p := range op.Permissions {
			if conditional[p] && !isPrimary(op.Call, p) {
				continue
			}
			if unreachable[p] {
				continue
			}
			keep = append(keep, p)
		}
		if len(keep) > 0 {
			op.Permissions = keep
		}
	}
}

// isPrimary reports whether a permission is the call's own (pubsub.topics.create for
// pubsub.projects.topics.create), which a rule never replaces.
func isPrimary(call, perm string) bool {
	parts := strings.Split(call, ".")
	if len(parts) < 2 {
		return false
	}
	return strings.Contains(perm, "."+parts[len(parts)-2]+".")
}

// computeSetters handles compute inserts that set labels, network tags, metadata or deletion protection.
func computeSetters(m *manifest.Manifest, fields []metaField, valid map[string]bool) []*manifest.Operation {
	base := createPermissionBase(m)
	if !strings.HasPrefix(base, "compute.") {
		return nil
	}
	var out []*manifest.Operation
	for _, f := range fields {
		verb, ok := computeInsertSetters[f.APIField]
		if !ok || f.ProviderOnly {
			continue
		}
		perm := base + "." + verb
		if !valid[perm] {
			continue
		}
		op := manifest.OpExists
		if verb == "setDeletionProtection" {
			op = manifest.OpTruthy
		}
		out = append(out, ruleOp(perm, "Insert checks "+verb+" when the request carries "+f.tfPath(),
			[]string{perm}, &manifest.Condition{Attr: f.tfPath(), Op: op}))
	}
	return out
}

// createPermissionBase returns service.collection of the primary create permission, e.g.
// pubsub.topics: the create permission whose collection matches the create call's collection.
func createPermissionBase(m *manifest.Manifest) string {
	for _, op := range m.Operations("create") {
		parts := strings.Split(op.Call, ".")
		verb := parts[len(parts)-1]
		if len(parts) < 3 || (verb != "insert" && verb != "create") || op.PermissionSource == permRule {
			continue
		}
		collection := parts[len(parts)-2]
		for _, p := range op.Permissions {
			if strings.HasSuffix(p, "."+collection+".create") {
				return strings.TrimSuffix(p, ".create")
			}
		}
	}
	return ""
}

func ruleOp(call, purpose string, perms []string, when *manifest.Condition) *manifest.Operation {
	crossService := false
	for _, p := range perms {
		if strings.HasPrefix(p, "iam.") || strings.HasPrefix(p, "resourcemanager.") {
			crossService = true
		}
	}
	return &manifest.Operation{Call: call, Purpose: purpose, Permissions: perms, When: when,
		CrossService: crossService, Evidence: "authorization rule", PermissionSource: permRule}
}

func attrsCondition(attrs []string, op string) *manifest.Condition {
	attrs = dedupe(attrs)
	if len(attrs) == 1 {
		return &manifest.Condition{Attr: attrs[0], Op: op}
	}
	var any []*manifest.Condition
	for _, a := range attrs {
		any = append(any, &manifest.Condition{Attr: a, Op: op})
	}
	return &manifest.Condition{Any: any}
}

func keysOf(m map[string][]string) map[string]bool {
	out := map[string]bool{}
	for k := range m {
		out[k] = true
	}
	return out
}

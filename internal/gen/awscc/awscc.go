// Package awscc converts the permission declarations AWS already publishes into UPDS manifests
// for the hashicorp/awscc Terraform provider.
//
// A CloudFormation resource type schema lists, for each of its handlers (create, read, update,
// delete, list), the IAM permissions the handler needs, and the properties whose change replaces
// the resource. The awscc provider is generated from these schemas and manages every resource
// through the Cloud Control API, which runs the handlers with the caller's credentials. So for
// this provider the vendor's own declaration exists, in another format. This package reads it.
//
// What the conversion can and cannot say: the schema gives a flat list per handler. It names no
// order, no condition under which a permission is needed, and no reason. The manifests say so.
package awscc

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/Eric-Jalal/upds/internal/manifest"
	"github.com/Eric-Jalal/upds/internal/risk"
)

// Options are the inputs of a conversion.
type Options struct {
	ProviderRoot    string // checkout of hashicorp/terraform-provider-awscc at a release tag
	ProviderVersion string // that tag, e.g. v1.112.0
	Generated       string // YYYY-MM-DD, stamped into provenance
	// KnownAction looks an IAM action up in AWS's published reference, whatever its letter case,
	// and returns the reference's own spelling. Nil skips the check.
	KnownAction func(action string) (spelling string, listed bool)
}

// Result is the catalog and its coverage.
type Result struct {
	Manifests []*manifest.Manifest
	Coverage  Coverage
}

// Coverage says what the conversion produced and what it could not.
type Coverage struct {
	Provider        string `json:"provider"`
	ProviderVersion string `json:"provider_version"`
	Generated       string `json:"generated"`
	// Schemas is the number of CloudFormation schemas the provider maps to a name.
	Schemas int `json:"schemas"`
	// Types is the number of Terraform resource types with a manifest.
	Types int `json:"types"`
	// TypesComplete have permissions declared for create, read and delete, and for update where
	// the type has an update handler.
	TypesComplete int `json:"types_complete"`
	TypesWithGaps int `json:"types_with_gaps"`
	// NotGenerated counts schemas that gave no manifest, by reason.
	NotGenerated map[string]int `json:"not_generated,omitempty"`
	// WithoutUpdate are types whose every change is a replacement: the schema has no update handler.
	WithoutUpdate int `json:"types_without_update_handler"`
	// ReplaceTriggers is the number of properties, over all types, whose change replaces the resource.
	ReplaceTriggers int `json:"replace_triggers"`
	Operations      int `json:"operations"`
	// Permissions is the number of distinct permissions the handlers declare.
	Permissions int `json:"permissions"`
	// Wildcards is how many of them hold a wildcard, such as s3:*. A grant made from one is
	// broader than a list of actions.
	Wildcards int `json:"wildcard_permissions"`
	// TypesWithWildcards is the number of types that declare at least one wildcard.
	TypesWithWildcards int `json:"types_with_wildcards"`
	// Unlisted is how many declared permissions without a wildcard are not in AWS's published
	// reference of IAM actions. Zero when the check was not run (see Checked).
	Unlisted int            `json:"permissions_not_in_service_reference"`
	Checked  bool           `json:"checked_against_service_reference"`
	Gaps     map[string]int `json:"gap_reasons,omitempty"`
}

// schema is the part of a CloudFormation resource type schema the conversion reads.
type schema struct {
	TypeName   string   `json:"typeName"`
	CreateOnly []string `json:"createOnlyProperties"`
	Handlers   map[string]struct {
		Permissions []string `json:"permissions"`
	} `json:"handlers"`
}

// mapping is one resource_schema block of the provider's all_schemas.hcl.
type mapping struct {
	name           string // aws_s3_bucket
	cfType         string // AWS::S3::Bucket
	suppressed     bool   // the provider generates no resource for it
	nonProvisional bool
}

var (
	blockPattern  = regexp.MustCompile(`(?ms)^resource_schema\s+"([a-z0-9_]+)"\s*\{(.*?)^\}`)
	cfTypePattern = regexp.MustCompile(`cloudformation_type_name\s*=\s*"([^"]+)"`)
	truePattern   = func(key string) *regexp.Regexp { return regexp.MustCompile(`(?m)^\s*` + key + `\s*=\s*true\b`) }
	suppressedKey = truePattern("suppress_resource_generation")
	nonProvKey    = truePattern("non_provisionable")
	// An IAM action, with an optional wildcard in its name. The service prefix is matched in any
	// case: AWS ignores case there, and some schemas write Batch: or EC2:. A name may hold a
	// hyphen: AWS's reference lists one such action (vpc-lattice:AssociateViaAWSService-EventsAndStates).
	permissionPattern = regexp.MustCompile(`^[A-Za-z0-9-]+:[A-Za-z0-9*-]+$`)
)

// The Cloud Control calls the provider's generic resource makes for each action, read from
// internal/generic/resource.go of the provider: the request, the wait for it, and the read back
// into state. Cloud Control's IAM actions carry the cloudformation prefix.
var controlCalls = map[string][]struct{ call, purpose string }{
	"create": {
		{"cloudformation:CreateResource", "Ask Cloud Control to create the resource"},
		{"cloudformation:GetResourceRequestStatus", "Wait until the create request has finished"},
		{"cloudformation:GetResource", "Read the new resource back into state"},
	},
	"read": {
		{"cloudformation:GetResource", "Read the resource"},
	},
	"update": {
		{"cloudformation:UpdateResource", "Ask Cloud Control to change the resource"},
		{"cloudformation:GetResourceRequestStatus", "Wait until the update request has finished"},
		{"cloudformation:GetResource", "Read the changed resource back into state"},
	},
	"delete": {
		{"cloudformation:DeleteResource", "Ask Cloud Control to delete the resource"},
		{"cloudformation:GetResourceRequestStatus", "Wait until the delete request has finished"},
	},
}

// The handlers Cloud Control runs for each action. Create and update read the resource back, so
// they also run the read handler.
var handlersOf = map[string][]string{
	"create": {"create", "read"},
	"read":   {"read"},
	"update": {"update", "read"},
	"delete": {"delete"},
}

// Generate converts every schema the provider maps to a resource type.
func Generate(opts Options) (*Result, error) {
	if opts.ProviderRoot == "" || opts.ProviderVersion == "" {
		return nil, fmt.Errorf("awscc: a provider checkout and its version are required")
	}
	maps, err := readMappings(filepath.Join(opts.ProviderRoot, "internal", "provider", "all_schemas.hcl"))
	if err != nil {
		return nil, err
	}
	cov := Coverage{Provider: "hashicorp/awscc", ProviderVersion: opts.ProviderVersion, Generated: opts.Generated,
		Schemas: len(maps), NotGenerated: map[string]int{}, Gaps: map[string]int{}, Checked: opts.KnownAction != nil}
	res := &Result{}
	distinct, wild, unlisted := map[string]bool{}, map[string]bool{}, map[string]bool{}
	schemaDir := filepath.Join(opts.ProviderRoot, "internal", "service", "cloudformation", "schemas")
	for _, mp := range maps {
		switch {
		case mp.suppressed:
			cov.NotGenerated["the provider generates no resource for it"]++
			continue
		case mp.nonProvisional:
			cov.NotGenerated["the type is not provisionable"]++
			continue
		}
		sc, err := readSchema(filepath.Join(schemaDir, strings.ReplaceAll(mp.cfType, "::", "_")+".json"))
		if os.IsNotExist(err) {
			cov.NotGenerated["the provider carries no schema file for it"]++
			continue
		}
		if err != nil {
			return nil, err
		}
		if sc.TypeName != mp.cfType {
			return nil, fmt.Errorf("awscc: the schema file of %s names the type %q", mp.cfType, sc.TypeName)
		}
		if len(sc.Handlers) == 0 {
			cov.NotGenerated["the schema declares no handlers"]++
			continue
		}
		m, gaps := convert(mp, sc, opts)
		for _, g := range gaps {
			cov.Gaps[g]++
		}
		hasWild := false
		for _, p := range m.AllPermissions() {
			if strings.HasPrefix(p, "cloudformation:") && isControlAction(p) {
				continue
			}
			distinct[p] = true
			if strings.Contains(p, "*") {
				wild[p], hasWild = true, true
			} else if opts.KnownAction != nil {
				if _, listed := opts.KnownAction(p); !listed {
					unlisted[p] = true
				}
			}
		}
		if hasWild {
			cov.TypesWithWildcards++
		}
		if len(m.Gaps) > 0 {
			cov.TypesWithGaps++
		} else {
			cov.TypesComplete++
		}
		if _, ok := sc.Handlers["update"]; !ok {
			cov.WithoutUpdate++
		}
		if m.Lifecycle != nil {
			cov.ReplaceTriggers += len(m.Lifecycle.ReplaceTriggers)
		}
		for _, a := range m.Actions {
			cov.Operations += len(a.Operations)
		}
		res.Manifests = append(res.Manifests, m)
	}
	sort.Slice(res.Manifests, func(i, j int) bool { return res.Manifests[i].Resource < res.Manifests[j].Resource })
	cov.Types = len(res.Manifests)
	cov.Permissions, cov.Wildcards, cov.Unlisted = len(distinct), len(wild), len(unlisted)
	res.Coverage = cov
	return res, nil
}

func isControlAction(p string) bool {
	for _, calls := range controlCalls {
		for _, c := range calls {
			if c.call == p {
				return true
			}
		}
	}
	return false
}

// convert builds the manifest of one resource type and names what the schema left open.
func convert(mp mapping, sc *schema, opts Options) (*manifest.Manifest, []string) {
	rest := strings.TrimPrefix(mp.name, "aws_")
	service, typ, found := strings.Cut(rest, "_")
	if !found {
		typ = service
	}
	m := &manifest.Manifest{
		UPDS:            "1.1",
		Resource:        "aws/" + service + "/" + strings.ReplaceAll(typ, "_", "-"),
		Platform:        "aws",
		PermissionModel: "aws-iam",
		Aliases:         map[string][]string{"terraform": {"awscc_" + rest}, "opentofu": {"awscc_" + rest}},
		Provider:        &manifest.Provider{Name: "hashicorp/awscc", IaC: "terraform", Source: "registry.terraform.io/hashicorp/awscc", Versions: opts.ProviderVersion},
		Actions:         map[string]*manifest.Action{},
		Provenance: manifest.Provenance{
			Method:    "generated",
			Generator: "upds-gen awscc",
			// What holds for every manifest of this catalog is said once, in catalog/README.md: how
			// the Cloud Control calls were found, and what changes with the provider's role_arn.
			Sources:      []string{fmt.Sprintf("CloudFormation schema %s in terraform-provider-awscc %s", sc.TypeName, opts.ProviderVersion)},
			LastReviewed: opts.Generated,
		},
	}
	var gaps []string
	gap := func(reason, detail string) {
		gaps = append(gaps, reason)
		m.Gaps = append(m.Gaps, detail)
	}

	_, canUpdate := sc.Handlers["update"]
	for _, action := range []string{"create", "read", "update", "delete"} {
		if action == "update" && !canUpdate {
			continue // every change is a replacement: delete and create cover it
		}
		if _, ok := sc.Handlers[action]; !ok {
			gap("the schema has no "+action+" handler", fmt.Sprintf("%s has no %s handler, so its permissions are unknown", sc.TypeName, action))
			continue
		}
		act := &manifest.Action{}
		for _, c := range controlCalls[action] {
			act.Operations = append(act.Operations, &manifest.Operation{Call: c.call, Purpose: c.purpose, Permissions: []string{c.call},
				PermissionSource: "documented"})
		}
		for _, h := range handlersOf[action] {
			perms, bad := normalise(sc.Handlers[h].Permissions, opts.KnownAction)
			for _, b := range bad {
				gap("a declared permission is not an IAM action", fmt.Sprintf("the %s handler of %s declares %q, which is not an IAM action", h, sc.TypeName, b))
			}
			if _, ok := sc.Handlers[h]; !ok {
				continue // named above as a missing handler when it is this action's own
			}
			if len(perms) == 0 {
				gap("a handler declares no permissions", fmt.Sprintf("the %s handler of %s declares no permissions", h, sc.TypeName))
				continue
			}
			act.Operations = append(act.Operations, &manifest.Operation{
				Call:             controlCalls[action][0].call,
				Purpose:          "The " + h + " handler's calls, as the type's schema declares them",
				Permissions:      perms,
				CrossService:     true,
				Destructive:      h == "delete",
				Evidence:         "handlers." + h,
				PermissionSource: "documented",
			})
		}
		m.Actions[action] = act
	}

	triggers := replaceTriggers(sc.CreateOnly, typ)
	switch {
	case !canUpdate:
		m.Lifecycle = &manifest.Lifecycle{UpdateStrategy: "replace", ReplaceTriggers: triggers, Notes: "The type has no update handler: every change replaces the resource."}
	case len(triggers) > 0:
		m.Lifecycle = &manifest.Lifecycle{UpdateStrategy: "conditional", ReplaceTriggers: triggers}
	default:
		m.Lifecycle = &manifest.Lifecycle{UpdateStrategy: "in-place"}
	}
	m.Risk = riskOf(m)
	sort.Strings(m.Gaps)
	m.Gaps = dedupe(m.Gaps)
	sort.Strings(gaps) // one type counts once per reason, whichever handlers it came from
	return m, dedupe(gaps)
}

// normalise returns the permissions of a handler as IAM writes them: the service prefix in lower
// case, the action in the spelling of AWS's reference where the reference lists it (schemas write
// s3:getObject and s3:GetObject for one action), no duplicates, sorted. What is not an IAM action
// is returned apart.
func normalise(in []string, known func(string) (string, bool)) (perms, bad []string) {
	seen := map[string]bool{}
	for _, p := range in {
		p = strings.TrimSpace(p)
		if !permissionPattern.MatchString(p) {
			bad = append(bad, p)
			continue
		}
		prefix, name, _ := strings.Cut(p, ":")
		p = strings.ToLower(prefix) + ":" + name
		if known != nil {
			if spelling, listed := known(p); listed {
				p = spelling
			}
		}
		if !seen[p] {
			seen[p] = true
			perms = append(perms, p)
		}
	}
	sort.Strings(perms)
	return perms, bad
}

// replaceTriggers turns create-only property paths (/properties/BucketName, /properties/A/B)
// into Terraform attribute paths (bucket_name, a.b). A path through list items (/*/) drops the
// item step, as attribute paths in a manifest do.
//
// Two top-level names would collide with Terraform's own, and the provider's generator renames
// them: a property Id becomes <type>_id, where type is the resource's name without provider and
// service (regex_pattern_set for awscc_wafv2_regex_pattern_set), and Provider becomes
// provider_name.
func replaceTriggers(paths []string, typ string) []string {
	var out []string
	for _, p := range paths {
		p = strings.TrimPrefix(p, "/properties/")
		var steps []string
		for _, step := range strings.Split(p, "/") {
			if step == "" || step == "*" {
				continue
			}
			name := AttributeName(step)
			if len(steps) == 0 {
				switch name {
				case "id":
					name = typ + "_id"
				case "provider":
					name = "provider_name"
				}
			}
			steps = append(steps, name)
		}
		if len(steps) > 0 {
			out = append(out, strings.Join(steps, "."))
		}
	}
	sort.Strings(out)
	return dedupe(out)
}

// Names the provider writes as one word before it splits a property name.
var oneWord = strings.NewReplacer("CloudFormation", "Cloudformation", "CloudFront", "Cloudfront", "CloudWatch", "Cloudwatch",
	"CNAMEs", "Cnames", "FSx", "Fsx", "OTel", "Otel")

// AttributeName gives the Terraform attribute name the awscc provider uses for a CloudFormation
// property: BucketName is bucket_name, KMSKeyId is kms_key_id, Ipv6Address is ipv_6_address.
// A word starts at a capital that follows a lower-case letter or a digit, at the last capital
// of a run of capitals that is followed by a lower-case letter, and at a digit or after one.
func AttributeName(property string) string {
	s := oneWord.Replace(strings.TrimSpace(property))
	isUpper := func(c byte) bool { return c >= 'A' && c <= 'Z' }
	isLower := func(c byte) bool { return c >= 'a' && c <= 'z' }
	isDigit := func(c byte) bool { return c >= '0' && c <= '9' }
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case isUpper(c):
			if i > 0 && isUpper(s[i-1]) && i+1 < len(s) && isLower(s[i+1]) {
				b.WriteByte('_') // the last capital of a run begins the next word: KMSKey is kms_key
			}
			b.WriteByte(c + 'a' - 'A')
		case isLower(c), isDigit(c):
			b.WriteByte(c)
		default:
			b.WriteByte('_')
			continue
		}
		if i+1 == len(s) {
			break
		}
		next := s[i+1]
		if (isLower(c) && (isUpper(next) || isDigit(next))) || (isDigit(c) && (isUpper(next) || isLower(next))) {
			b.WriteByte('_')
		}
	}
	return b.String()
}

func riskOf(m *manifest.Manifest) *manifest.Risk {
	var sensitive []string
	for _, p := range m.AllPermissions() {
		if risk.Classify("aws", p) != "" {
			sensitive = append(sensitive, p)
		}
	}
	var destructive []string
	if _, ok := m.Actions["delete"]; ok {
		destructive = []string{"delete"}
	}
	if len(sensitive) == 0 && len(destructive) == 0 {
		return nil
	}
	return &manifest.Risk{SensitivePermissions: sensitive, DestructiveActions: destructive}
}

func dedupe(in []string) []string {
	var out []string
	for i, s := range in {
		if i == 0 || s != in[i-1] {
			out = append(out, s)
		}
	}
	return out
}

func readMappings(file string) ([]mapping, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("awscc: %w", err)
	}
	var out []mapping
	for _, block := range blockPattern.FindAllStringSubmatch(string(b), -1) {
		cf := cfTypePattern.FindStringSubmatch(block[2])
		if cf == nil {
			return nil, fmt.Errorf("awscc: resource_schema %q has no cloudformation_type_name", block[1])
		}
		out = append(out, mapping{name: block[1], cfType: cf[1], suppressed: suppressedKey.MatchString(block[2]), nonProvisional: nonProvKey.MatchString(block[2])})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("awscc: %s names no resource schemas", file)
	}
	return out, nil
}

func readSchema(file string) (*schema, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var sc schema
	if err := json.Unmarshal(b, &sc); err != nil {
		return nil, fmt.Errorf("awscc: %s: %w", filepath.Base(file), err)
	}
	return &sc, nil
}

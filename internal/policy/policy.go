// Package policy renders a permission set as something a cloud accepts: a Google Cloud custom
// role or an AWS IAM policy.
package policy

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// GCPRole is a custom role definition in the shape `gcloud iam roles create --file` reads.
type GCPRole struct {
	Title               string   `json:"title" yaml:"title"`
	Description         string   `json:"description" yaml:"description"`
	Stage               string   `json:"stage" yaml:"stage"`
	IncludedPermissions []string `json:"includedPermissions" yaml:"includedPermissions"`
}

// gcpRoleLimit is the most permissions a Google Cloud custom role may hold.
const gcpRoleLimit = 3000

var roleIDPattern = regexp.MustCompile(`^[a-zA-Z0-9_.]{3,64}$`)

// NewGCPRole builds a custom role. Warnings name permissions a project-level role cannot hold.
func NewGCPRole(perms []string, title, description string) (*GCPRole, []string, error) {
	if len(perms) == 0 {
		return nil, nil, fmt.Errorf("no Google Cloud permissions to put in a role")
	}
	if len(perms) > gcpRoleLimit {
		return nil, nil, fmt.Errorf("%d permissions exceed the custom role limit of %d", len(perms), gcpRoleLimit)
	}
	var warnings []string
	for _, p := range perms {
		if AboveGCPProject(p) {
			warnings = append(warnings, p+" applies at organization or folder level: grant it with an organization-level custom role")
		}
	}
	sorted := append([]string{}, perms...)
	sort.Strings(sorted)
	return &GCPRole{Title: title, Description: description, Stage: "GA", IncludedPermissions: sorted}, warnings, nil
}

// AboveGCPProject reports whether a Google Cloud permission applies only above a project: at
// an organization, a folder or a billing account. A role bound in a project gives no access to
// such a thing. Workforce pools belong to an organization, like its folders and policies.
//
// It is the one list of these. The role a person makes by hand and the grant the approval
// service makes go by it alike.
func AboveGCPProject(permission string) bool {
	for _, prefix := range []string{"resourcemanager.organizations.", "resourcemanager.folders.", "billing.", "orgpolicy.",
		"iam.googleapis.com/workforcePool", "iam.workforcePool"} {
		if strings.HasPrefix(permission, prefix) {
			return true
		}
	}
	return false
}

// ValidRoleID reports whether an id is acceptable to Google Cloud as a custom role id.
func ValidRoleID(id string) bool { return roleIDPattern.MatchString(id) }

// YAML renders the role for `gcloud iam roles create <id> --project <p> --file role.yaml`.
func (r *GCPRole) YAML() string {
	var b strings.Builder
	fmt.Fprintf(&b, "title: %s\ndescription: %s\nstage: %s\nincludedPermissions:\n", quote(r.Title), quote(r.Description), r.Stage)
	for _, p := range r.IncludedPermissions {
		fmt.Fprintf(&b, "- %s\n", p)
	}
	return b.String()
}

// JSON renders the role as the IAM API's Role body.
func (r *GCPRole) JSON() (string, error) {
	b, err := json.MarshalIndent(r, "", "  ")
	return string(b) + "\n", err
}

// Terraform renders a google_project_iam_custom_role resource.
func (r *GCPRole) Terraform(resourceName, roleID string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "resource \"google_project_iam_custom_role\" %q {\n", resourceName)
	fmt.Fprintf(&b, "  role_id     = %q\n  title       = %q\n  description = %q\n  stage       = \"GA\"\n  permissions = [\n", roleID, r.Title, r.Description)
	for _, p := range r.IncludedPermissions {
		fmt.Fprintf(&b, "    %q,\n", p)
	}
	b.WriteString("  ]\n}\n")
	return b.String()
}

// AWS policy size limits, in characters without whitespace.
const (
	AWSManagedPolicyLimit = 6144
	AWSInlineRoleLimit    = 10240
	AWSSessionPolicyLimit = 2048
)

// AWSOptions shape an AWS policy.
type AWSOptions struct {
	// Expires adds a condition that makes the policy stop working at that time, so a grant
	// that is never revoked still ends.
	Expires time.Time
	// CompressReads replaces read-only actions with service wildcards (Get*, List*, Describe*)
	// to fit a size limit. Write actions are never widened, and neither are the reads of services
	// whose Get and List actions return data (dataServices).
	CompressReads bool
	// SidSuffix is appended to every statement id, e.g. to mark which grant wrote the policy.
	SidSuffix string
}

// dataServices are services whose read actions return stored data or secrets (s3:GetObject,
// secretsmanager:GetSecretValue, lambda:GetFunction's code URL): their reads stay exact.
var dataServices = map[string]bool{
	"s3": true, "s3-object-lambda": true, "secretsmanager": true, "ssm": true, "kms": true, "dynamodb": true,
	"kinesis": true, "firehose": true, "logs": true, "athena": true, "rds-data": true, "glacier": true,
	"codecommit": true, "ecr": true, "glue": true, "lambda": true, "sqs": true, "cognito-idp": true,
	"ses": true, "sso": true, "sts": true, "iam": true, "backup": true, "elasticfilesystem": true,
	"redshift-data": true, "timestream": true, "cloudtrail": true, "ec2": true,
}

// AWSPolicy is an IAM policy document.
type AWSPolicy struct {
	Version   string         `json:"Version"`
	Statement []AWSStatement `json:"Statement"`
}

// AWSStatement is one statement.
type AWSStatement struct {
	Sid       string         `json:"Sid"`
	Effect    string         `json:"Effect"`
	Action    []string       `json:"Action"`
	Resource  string         `json:"Resource"`
	Condition map[string]any `json:"Condition,omitempty"`
}

var readPrefixes = []string{"Get", "List", "Describe"}

// NewAWSPolicy groups actions by service, one statement each. It reports which actions a
// wildcard replaced.
func NewAWSPolicy(actions []string, opts AWSOptions) (*AWSPolicy, []string, error) {
	if len(actions) == 0 {
		return nil, nil, fmt.Errorf("no AWS actions to put in a policy")
	}
	byService := map[string][]string{}
	for _, a := range actions {
		svc, name, ok := strings.Cut(a, ":")
		if !ok || svc == "" || name == "" {
			return nil, nil, fmt.Errorf("not an AWS action: %q", a)
		}
		byService[svc] = append(byService[svc], a)
	}
	var widened []string
	p := &AWSPolicy{Version: "2012-10-17"}
	services := make([]string, 0, len(byService))
	for s := range byService {
		services = append(services, s)
	}
	sort.Strings(services)
	for _, svc := range services {
		acts := byService[svc]
		if opts.CompressReads && !dataServices[svc] {
			acts, widened = compressReads(svc, acts, widened)
		}
		sort.Strings(acts)
		st := AWSStatement{Sid: sid(svc) + opts.SidSuffix, Effect: "Allow", Action: acts, Resource: "*"}
		if !opts.Expires.IsZero() {
			st.Condition = map[string]any{"DateLessThan": map[string]string{"aws:CurrentTime": opts.Expires.UTC().Format(time.RFC3339)}}
		}
		p.Statement = append(p.Statement, st)
	}
	return p, widened, nil
}

func compressReads(svc string, acts []string, widened []string) ([]string, []string) {
	var out []string
	groups := map[string][]string{}
	for _, a := range acts {
		name := strings.TrimPrefix(a, svc+":")
		prefix := ""
		for _, rp := range readPrefixes {
			if strings.HasPrefix(name, rp) {
				prefix = rp
				break
			}
		}
		if prefix == "" {
			out = append(out, a)
			continue
		}
		groups[prefix] = append(groups[prefix], a)
	}
	for _, rp := range readPrefixes {
		g := groups[rp]
		switch {
		case len(g) >= 2:
			out = append(out, svc+":"+rp+"*")
			widened = append(widened, g...)
		default:
			out = append(out, g...)
		}
	}
	return out, widened
}

func sid(svc string) string {
	var b strings.Builder
	for _, r := range svc {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	s := b.String()
	if s == "" {
		return "Upds"
	}
	return "Upds" + strings.ToUpper(s[:1]) + s[1:]
}

// JSON renders the policy.
func (p *AWSPolicy) JSON() (string, error) {
	b, err := json.MarshalIndent(p, "", "  ")
	return string(b) + "\n", err
}

// Size is the policy's length as AWS counts it: characters, whitespace excluded.
func (p *AWSPolicy) Size() int {
	b, _ := json.Marshal(p)
	return len(b)
}

func quote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

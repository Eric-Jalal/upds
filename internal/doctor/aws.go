package doctor

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"

	"github.com/Eric-Jalal/upds/internal/grant"
)

// IAMReader is the part of the IAM client the doctor uses. Every call is a read.
type IAMReader interface {
	GetRole(ctx context.Context, in *iam.GetRoleInput, opts ...func(*iam.Options)) (*iam.GetRoleOutput, error)
	ListAttachedRolePolicies(ctx context.Context, in *iam.ListAttachedRolePoliciesInput, opts ...func(*iam.Options)) (*iam.ListAttachedRolePoliciesOutput, error)
	ListRolePolicies(ctx context.Context, in *iam.ListRolePoliciesInput, opts ...func(*iam.Options)) (*iam.ListRolePoliciesOutput, error)
	GetRolePolicy(ctx context.Context, in *iam.GetRolePolicyInput, opts ...func(*iam.Options)) (*iam.GetRolePolicyOutput, error)
	GetPolicy(ctx context.Context, in *iam.GetPolicyInput, opts ...func(*iam.Options)) (*iam.GetPolicyOutput, error)
	GetPolicyVersion(ctx context.Context, in *iam.GetPolicyVersionInput, opts ...func(*iam.Options)) (*iam.GetPolicyVersionOutput, error)
}

// AWSSetup names what to look at on AWS.
type AWSSetup struct {
	// Role is the name of the deploy role.
	Role string
	// PolicyName is the inline policy that carries a grant (the broker target's policy_name).
	// Slots add -1, -2 and so on. Empty: upds-<role>.
	PolicyName string
	// Grantor is the name of the role that writes grants. Empty: the grantor is not checked.
	Grantor string
	Now     time.Time
}

// AWSReads are the IAM actions a caller of AWS needs.
var AWSReads = []string{
	"iam:GetRole", "iam:ListAttachedRolePolicies", "iam:ListRolePolicies", "iam:GetRolePolicy",
	"iam:GetPolicy", "iam:GetPolicyVersion",
}

type awsRole struct {
	name, arn   string
	trust       *document
	boundaryARN string
	attached    []string // ARNs of managed policies
	inline      map[string]*document
}

// AWS reads the deploy role, its ceiling and, when named, the grantor, and reports which rules
// the setup keeps.
func AWS(ctx context.Context, api IAMReader, s AWSSetup) (*Report, error) {
	if s.Role == "" {
		return nil, fmt.Errorf("doctor: no deploy role named")
	}
	if s.PolicyName == "" {
		s.PolicyName = "upds-" + s.Role
	}
	if s.Now.IsZero() {
		s.Now = time.Now()
	}
	role, err := readRole(ctx, api, s.Role)
	if err != nil {
		return nil, err
	}
	r := &Report{Platform: "AWS", Subject: "deploy role " + role.arn}
	grants := regexp.MustCompile(`^` + regexp.QuoteMeta(s.PolicyName) + `(-\d+)?$`)

	awsEmpty(r, role, grants, s.Now)
	var grantor *awsRole
	if s.Grantor != "" {
		if grantor, err = readRole(ctx, api, s.Grantor); err != nil {
			return nil, err
		}
	}
	if err := awsTrust(r, role, grantor); err != nil {
		return nil, err
	}
	if err := awsCeiling(ctx, api, r, role); err != nil {
		return nil, err
	}
	if grantor != nil {
		if err := awsGrantor(ctx, api, r, role, grantor); err != nil {
			return nil, err
		}
	} else {
		r.unknown(PartGrantor, "no grantor was named, so what it can do was not read")
	}
	r.warn(PartOneRun, "Give the deploy job a concurrency group per target, so that one run at a time holds a grant.",
		"AWS cannot name a run in a trust policy: while a grant is live, every run that can become the role holds it")
	r.NotSeen = append(r.NotSeen,
		"Who else in the account can write a policy onto the deploy role (iam:PutRolePolicy, iam:AttachRolePolicy).",
		"Policies of resources such as buckets and keys that name the deploy role or a session of it.",
		"Service control policies of the organisation, which can only narrow what is reported here.",
	)
	return r, nil
}

func readRole(ctx context.Context, api IAMReader, name string) (*awsRole, error) {
	out, err := api.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(name)})
	if err != nil {
		return nil, fmt.Errorf("reading role %s: %w", name, err)
	}
	if out.Role == nil {
		return nil, fmt.Errorf("reading role %s: IAM returned no role", name)
	}
	role := &awsRole{name: name, arn: aws.ToString(out.Role.Arn), inline: map[string]*document{}}
	if role.trust, err = parsePolicy(aws.ToString(out.Role.AssumeRolePolicyDocument)); err != nil {
		return nil, fmt.Errorf("role %s has a trust policy that cannot be read: %w", name, err)
	}
	if b := out.Role.PermissionsBoundary; b != nil {
		role.boundaryARN = aws.ToString(b.PermissionsBoundaryArn)
	}
	var marker *string
	for {
		page, err := api.ListAttachedRolePolicies(ctx, &iam.ListAttachedRolePoliciesInput{RoleName: aws.String(name), Marker: marker})
		if err != nil {
			return nil, fmt.Errorf("listing the managed policies of role %s: %w", name, err)
		}
		for _, p := range page.AttachedPolicies {
			role.attached = append(role.attached, aws.ToString(p.PolicyArn))
		}
		if !page.IsTruncated || page.Marker == nil {
			break
		}
		marker = page.Marker
	}
	marker = nil
	for {
		page, err := api.ListRolePolicies(ctx, &iam.ListRolePoliciesInput{RoleName: aws.String(name), Marker: marker})
		if err != nil {
			return nil, fmt.Errorf("listing the inline policies of role %s: %w", name, err)
		}
		for _, policy := range page.PolicyNames {
			doc, err := api.GetRolePolicy(ctx, &iam.GetRolePolicyInput{RoleName: aws.String(name), PolicyName: aws.String(policy)})
			if err != nil {
				return nil, fmt.Errorf("reading the inline policy %s of role %s: %w", policy, name, err)
			}
			if role.inline[policy], err = parsePolicy(aws.ToString(doc.PolicyDocument)); err != nil {
				return nil, fmt.Errorf("inline policy %s of role %s: %w", policy, name, err)
			}
		}
		if !page.IsTruncated || page.Marker == nil {
			break
		}
		marker = page.Marker
	}
	sort.Strings(role.attached)
	return role, nil
}

func managedPolicy(ctx context.Context, api IAMReader, arn string) (*document, error) {
	p, err := api.GetPolicy(ctx, &iam.GetPolicyInput{PolicyArn: aws.String(arn)})
	if err != nil {
		return nil, fmt.Errorf("reading policy %s: %w", arn, err)
	}
	if p.Policy == nil || p.Policy.DefaultVersionId == nil {
		return nil, fmt.Errorf("reading policy %s: IAM named no default version", arn)
	}
	v, err := api.GetPolicyVersion(ctx, &iam.GetPolicyVersionInput{PolicyArn: aws.String(arn), VersionId: p.Policy.DefaultVersionId})
	if err != nil {
		return nil, fmt.Errorf("reading policy %s: %w", arn, err)
	}
	if v.PolicyVersion == nil {
		return nil, fmt.Errorf("reading policy %s: IAM returned no document", arn)
	}
	doc, err := parsePolicy(aws.ToString(v.PolicyVersion.Document))
	if err != nil {
		return nil, fmt.Errorf("policy %s: %w", arn, err)
	}
	return doc, nil
}

// awsEmpty: the role holds nothing of its own, and what a grant wrote ends by itself. A grant
// is known by its shape, whatever its name: everything it gives ends at a time.
func awsEmpty(r *Report, role *awsRole, grants *regexp.Regexp, now time.Time) {
	names := make([]string, 0, len(role.inline))
	for name := range role.inline {
		names = append(names, name)
	}
	sort.Strings(names)
	var own []string
	written := 0
	for _, name := range names {
		end, unending, gives := grantEnd(role.inline[name])
		switch {
		case !gives && !grants.MatchString(name):
			// A policy that only denies gives the role nothing.
		case gives && len(unending) == 0 && end.After(now.Add(grant.MaxTTL)):
			written++
			r.fail(PartEnds, "Remove the policy. What a run needs comes from its grant.",
				"the inline policy %s gives rights until %s. No grant upds writes lasts longer than %s, so this is a standing right with a date on it",
				name, end.UTC().Format(time.RFC3339), grant.MaxTTL)
		case gives && len(unending) == 0 && end.After(now):
			written++
			r.ok(PartEnds, "a grant is live until %s (inline policy %s), and AWS ends it then", end.UTC().Format(time.RFC3339), name)
		case gives && len(unending) == 0:
			written++
			r.ok(PartEnds, "the grant in inline policy %s ended at %s and allows nothing now", name, end.UTC().Format(time.RFC3339))
		case grants.MatchString(name):
			written++
			r.fail(PartEnds, "Remove the policy. A grant upds writes ends at a time in every statement.",
				"the inline policy %s has statements with no end (%s), so it is a standing right under a grant's name", name, list(unending))
		default:
			own = append(own, name)
		}
	}
	switch {
	case len(role.attached) == 0 && len(own) == 0:
		r.ok(PartEmpty, "the role has no managed policy and no inline policy of its own")
	default:
		var what []string
		if len(role.attached) > 0 {
			what = append(what, "managed: "+list(role.attached))
		}
		if len(own) > 0 {
			what = append(what, "inline: "+list(own))
		}
		r.fail(PartEmpty, "Remove them. What a run needs comes from its grant.",
			"the role holds standing policies (%s)", strings.Join(what, ". "))
	}
	if written == 0 {
		r.ok(PartEnds, "no grant is written on the role now")
	}
}

// grantEnd returns when the last statement of a policy ends, the statements that never end, and
// whether the policy gives anything at all.
func grantEnd(doc *document) (end time.Time, unending []string, gives bool) {
	for i, s := range doc.Statement {
		if !strings.EqualFold(s.Effect, "Allow") {
			continue // a deny gives nothing
		}
		gives = true
		var t time.Time
		err := fmt.Errorf("no end")
		// The end has to be the statement's only condition on time, as upds writes it.
		if v := s.condition("aws:CurrentTime", "DateLessThan", "DateLessThanEquals"); len(v) == 1 {
			t, err = time.Parse(time.RFC3339, v[0])
		}
		if err != nil {
			name := s.Sid
			if name == "" {
				name = fmt.Sprintf("statement %d", i+1)
			}
			unending = append(unending, name)
			continue
		}
		if t.After(end) {
			end = t
		}
	}
	return end, unending, gives
}

var oidcProvider = regexp.MustCompile(`:oidc-provider/(.+)$`)

// awsTrust: who can become the deploy role.
func awsTrust(r *Report, role, grantor *awsRole) error {
	allows := 0
	for _, s := range role.trust.Statement {
		if !strings.EqualFold(s.Effect, "Allow") {
			continue
		}
		allows++
		who, err := s.principals()
		if err != nil {
			return fmt.Errorf("trust policy of role %s: %w", role.name, err)
		}
		for _, p := range who["*"] {
			r.fail(PartBecome, "Name GitHub's identity provider and one repository in the trust policy.",
				"the trust policy names %q as principal: any AWS identity may try to become the role", p)
		}
		for _, p := range who["Service"] {
			r.fail(PartBecome, "Remove the service from the trust policy.",
				"the service %s can become the deploy role, so whoever can start that service with this role can use a grant", p)
		}
		for _, p := range who["AWS"] {
			if grantor != nil && (p == grantor.arn || isAccountOf(p, grantor.arn)) {
				r.fail(PartGrantor, "Take the grantor out of the deploy role's trust policy.",
					"the trust policy lets %s become the deploy role, and that covers the grantor: it could use what it grants", p)
				continue
			}
			r.fail(PartBecome, "Remove it from the trust policy. Only the pipeline's identity provider belongs there.",
				"%s can become the deploy role without the pipeline", p)
		}
		for _, p := range who["Federated"] {
			m := oidcProvider.FindStringSubmatch(p)
			if m == nil {
				r.fail(PartBecome, "Remove it from the trust policy. Only the pipeline's identity provider belongs there.",
					"people who sign in through %s can become the deploy role", p)
				continue
			}
			awsFederated(r, s, m[1])
		}
	}
	if allows == 0 {
		r.warn(PartBecome, "Add a trust statement for the pipeline's identity provider.", "the trust policy lets nobody become the role")
	}
	return nil
}

// isAccountOf reports whether the principal is the account (root) that the role lives in.
func isAccountOf(principal, roleARN string) bool {
	parts := strings.Split(roleARN, ":")
	if len(parts) < 5 {
		return false
	}
	account := parts[4]
	return principal == account || strings.HasSuffix(principal, ":iam::"+account+":root")
}

// githubNameOnly matches the subject of a token of GitHub that has the repository's name and not
// the ids of its owner and of the repository.
var githubNameOnly = regexp.MustCompile(`^repo:[^/@:]+/[^/@:]+:`)

// awsFederated judges one trust statement for a pipeline's identity provider.
func awsFederated(r *Report, s statement, host string) {
	exact := s.condition(host+":sub", "StringEquals", "ForAnyValue:StringEquals")
	loose := s.condition(host+":sub", "StringLike", "ForAnyValue:StringLike")
	workflow := s.condition(host+":job_workflow_ref", "StringEquals", "StringLike")
	const fix = "Name one repository with one branch or environment as the token's sub, with StringEquals."
	var wild []string
	for _, v := range append(append([]string{}, exact...), loose...) {
		if strings.ContainsAny(v, "*?") {
			wild = append(wild, v)
		}
	}
	// StringEquals does not read wildcards, so a star there is a literal that matches nothing.
	wildLoose := false
	for _, v := range loose {
		if strings.ContainsAny(v, "*?") {
			wildLoose = true
		}
	}
	switch {
	case len(exact) == 0 && len(loose) == 0:
		r.fail(PartBecome, fix, "the trust policy accepts any token of %s: it names no repository, so any workflow anywhere can become the role", host)
	case wildLoose:
		r.fail(PartBecome, fix, "the trust policy accepts every subject like %s: that can include pull requests and branches nobody reviewed", list(wild))
	default:
		who := append(append([]string{}, exact...), loose...)
		text := fmt.Sprintf("only %s can become the role, through %s", list(who), host)
		if len(workflow) > 0 {
			text += fmt.Sprintf(", and only in the workflow %s", list(workflow))
		}
		r.ok(PartBecome, "%s", text)
		if len(workflow) == 0 {
			r.warn(PartBecome, "Add a condition on the token's job_workflow_ref that names the deploy workflow file.",
				"any workflow file of the repository that runs there can become the role")
		}
		// GitHub Enterprise Server has no subjects with ids, so this is for github.com alone.
		var names []string
		for _, v := range who {
			if host == "token.actions.githubusercontent.com" && githubNameOnly.MatchString(v) {
				names = append(names, v)
			}
		}
		if len(names) > 0 {
			r.warn(PartBecome, "Opt the repository in to subjects with its ids, and name them in the trust: repo:OWNER@OWNER-ID/REPOSITORY@REPOSITORY-ID. deploy/aws-target writes that with github_repository_ids.",
				"the trust names the repository by its name alone (%s). GitHub writes the ids too for a repository created after 15 July 2026, and for an older one once it is renamed or transferred: its jobs could not become the role then. And a name can pass to another owner", list(names))
		}
	}
	if len(s.condition(host+":aud", "StringEquals", "ForAnyValue:StringEquals")) == 0 {
		r.warn(PartBecome, "Add a StringEquals condition on the token's aud.", "the trust policy does not check the audience of the token")
	}
}

// awsCeiling: the permissions boundary of the deploy role, and whether it can be lifted from
// inside.
func awsCeiling(ctx context.Context, api IAMReader, r *Report, role *awsRole) error {
	if role.boundaryARN == "" {
		r.fail(PartCeiling, "Give the role a permissions boundary. deploy/aws-target creates the role with one.",
			"the role has no permissions boundary: nothing on the platform limits what a grant can give it")
		return nil
	}
	doc, err := managedPolicy(ctx, api, role.boundaryARN)
	if err != nil {
		return err
	}
	docs := []*document{doc}
	sound := true

	if decide(docs, "upds-doctor:AnyAction", "*") != no {
		sound = false
		r.fail(PartCeiling, "Name the services and actions the stack may use in the boundary.",
			"the boundary %s allows every action, so it limits nothing", role.boundaryARN)
	}

	// The role must not be able to change itself or its ceiling, whatever a grant gives it.
	var self []string
	for _, action := range []string{"iam:PutRolePolicy", "iam:AttachRolePolicy", "iam:UpdateAssumeRolePolicy", "iam:PutRolePermissionsBoundary", "iam:DeleteRolePermissionsBoundary"} {
		if decide(docs, action, role.arn) != no {
			self = append(self, action)
		}
	}
	if !strings.Contains(role.boundaryARN, ":iam::aws:") {
		for _, action := range []string{"iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"} {
			if decide(docs, action, role.boundaryARN) != no {
				self = append(self, action+" on the boundary")
			}
		}
	}
	if len(self) > 0 {
		sound = false
		r.fail(PartCeiling, "Deny these on the role and on the boundary inside the boundary, as deploy/aws-target does.",
			"under the boundary a grant could let the role change itself or lift its own ceiling (%s)", list(self))
	}

	// What the role makes or changes must be under the ceiling too. AWS tells a policy which
	// boundary a role or user carries for these actions, so a denial can be tied to it. Each
	// place the boundary allows one of them has to be closed that way, or outright.
	var escapes []string
	for _, action := range []string{
		"iam:CreateRole", "iam:CreateUser", "iam:PutRolePermissionsBoundary", "iam:PutUserPermissionsBoundary",
		"iam:UpdateAssumeRolePolicy", "iam:PutRolePolicy", "iam:AttachRolePolicy", "iam:PutUserPolicy", "iam:AttachUserPolicy",
	} {
		if len(besides(open(docs, action, role.boundaryARN), role.arn)) > 0 {
			escapes = append(escapes, action)
		}
	}
	// Taking a boundary off is tied to nothing: a role under the ceiling is exactly the one
	// that must keep it.
	for _, action := range []string{"iam:DeleteRolePermissionsBoundary", "iam:DeleteUserPermissionsBoundary"} {
		if len(besides(open(docs, action, ""), role.arn)) > 0 {
			escapes = append(escapes, action)
		}
	}
	if len(escapes) > 0 {
		sound = false
		r.fail(PartCeiling, "Deny these unless iam:PermissionsBoundary is the boundary, and deny taking a boundary off, as deploy/aws-target does.",
			"under the boundary a grant could let the role make or change roles and users that carry no ceiling, or take the ceiling off one, and step into it (%s)", list(escapes))
	}

	// AWS cannot tie these to a boundary at all, so they have to be tied to names: on every
	// role, user, group or policy they are a way out, on a path the stack owns they are not.
	var anywhere, named []string
	for _, action := range []string{
		"iam:PassRole", "sts:AssumeRole", "iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:UpdateLoginProfile",
		"iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion", "iam:PutGroupPolicy", "iam:AttachGroupPolicy", "iam:AddUserToGroup",
	} {
		for _, pattern := range open(docs, action, "") {
			if wide(pattern) {
				anywhere = append(anywhere, action+" on "+pattern)
			} else {
				named = append(named, action+" on "+pattern)
			}
		}
	}
	if len(anywhere) > 0 {
		sound = false
		r.fail(PartCeiling, "Allow these only on what the stack owns, by path.",
			"under the boundary a grant could let the role act as, or rewrite, what the stack does not own: no ceiling can limit %s", list(anywhere))
	}
	if len(named) > 0 {
		r.warn(PartCeiling, "Check that these patterns cover only what the stack owns.",
			"under the boundary the role may use actions that no ceiling limits, on named resources: %s", list(named))
	}
	if sound {
		r.ok(PartCeiling, "the role is under the boundary %s: a grant cannot let it change itself, lift the ceiling, or make or change what is not under it", role.boundaryARN)
	}
	return nil
}

// besides returns the patterns other than the one that is exactly this resource.
func besides(patterns []string, self string) []string {
	var out []string
	for _, p := range patterns {
		if p != self {
			out = append(out, p)
		}
	}
	return out
}

// awsGrantor: what the grantor can do to the deploy role, to the ceiling and to itself.
func awsGrantor(ctx context.Context, api IAMReader, r *Report, role, grantor *awsRole) error {
	var docs []*document
	for _, d := range grantor.inline {
		docs = append(docs, d)
	}
	for _, arn := range grantor.attached {
		d, err := managedPolicy(ctx, api, arn)
		if err != nil {
			return err
		}
		docs = append(docs, d)
	}
	var lacks, unsure []string
	for _, action := range []string{"iam:GetRolePolicy", "iam:PutRolePolicy", "iam:DeleteRolePolicy"} {
		switch decide(docs, action, role.arn) {
		case no:
			lacks = append(lacks, action)
		case maybe:
			unsure = append(unsure, action)
		}
	}
	if len(lacks) > 0 {
		r.fail(PartGrantor, "Give the grantor iam:GetRolePolicy, iam:PutRolePolicy and iam:DeleteRolePolicy on the deploy role.",
			"the grantor %s cannot write a grant: it lacks %s on the deploy role", grantor.arn, list(lacks))
	}

	type probe struct{ action, resource, means string }
	probes := []probe{
		{"iam:UpdateAssumeRolePolicy", role.arn, "let itself into the deploy role"},
		{"iam:AttachRolePolicy", role.arn, "attach a standing policy to the deploy role"},
		{"iam:PutRolePermissionsBoundary", role.arn, "swap the deploy role's ceiling"},
		{"iam:DeleteRolePermissionsBoundary", role.arn, "take the deploy role's ceiling off"},
		{"iam:PutRolePolicy", grantor.arn, "grant to itself"},
		{"iam:AttachRolePolicy", grantor.arn, "attach a policy to itself"},
		{"iam:UpdateAssumeRolePolicy", grantor.arn, "change who can become the grantor"},
	}
	if role.boundaryARN != "" && !strings.Contains(role.boundaryARN, ":iam::aws:") {
		probes = append(probes,
			probe{"iam:CreatePolicyVersion", role.boundaryARN, "rewrite the ceiling"},
			probe{"iam:SetDefaultPolicyVersion", role.boundaryARN, "switch the ceiling to another version"})
	}
	var can []string
	for _, p := range probes {
		switch decide(docs, p.action, p.resource) {
		case yes:
			can = append(can, fmt.Sprintf("%s (%s)", p.means, p.action))
		case maybe:
			unsure = append(unsure, p.action)
		}
	}
	if len(can) > 0 {
		r.fail(PartGrantor, "Give the grantor the three actions on the deploy role and nothing else in IAM.",
			"the grantor %s can do more than write a grant: %s", grantor.arn, list(can))
	}
	// Every place the grantor's policies let a policy be written, other than the deploy role.
	if len(besides(open(docs, "iam:PutRolePolicy", ""), role.arn)) > 0 {
		r.warn(PartGrantor, "Name the deploy role as the only resource of the grantor's policy.",
			"the grantor can write policies onto roles other than the deploy role")
	}
	if len(unsure) > 0 {
		r.unknown(PartGrantor, "whether the grantor holds %s depends on a condition in its policies, which was not evaluated", list(unsure))
	}
	if len(lacks) == 0 && len(can) == 0 && len(unsure) == 0 {
		r.ok(PartGrantor, "the grantor %s can write a grant onto the deploy role, and cannot change the role's trust, its ceiling, or itself", grantor.arn)
	}
	if grantor.boundaryARN != "" {
		r.NotSeen = append(r.NotSeen, "The grantor's own permissions boundary, which can only narrow what is reported here.")
	}
	return nil
}

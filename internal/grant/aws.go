package grant

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/Eric-Jalal/upds/internal/policy"
)

// IAMAPI is the part of the IAM client grants use.
type IAMAPI interface {
	GetRolePolicy(ctx context.Context, in *iam.GetRolePolicyInput, opts ...func(*iam.Options)) (*iam.GetRolePolicyOutput, error)
	PutRolePolicy(ctx context.Context, in *iam.PutRolePolicyInput, opts ...func(*iam.Options)) (*iam.PutRolePolicyOutput, error)
	DeleteRolePolicy(ctx context.Context, in *iam.DeleteRolePolicyInput, opts ...func(*iam.Options)) (*iam.DeleteRolePolicyOutput, error)
}

// STSAPI is the part of the STS client scoped credentials use.
type STSAPI interface {
	AssumeRole(ctx context.Context, in *sts.AssumeRoleInput, opts ...func(*sts.Options)) (*sts.AssumeRoleOutput, error)
	GetScopedCredentials(ctx context.Context, in *sts.GetScopedCredentialsInput, opts ...func(*sts.Options)) (*sts.GetScopedCredentialsOutput, error)
}

// AWS grants on AWS.
type AWS struct {
	IAM IAMAPI
	STS STSAPI
	Now func() time.Time
}

var (
	roleNamePattern   = regexp.MustCompile(`^[\w+=,.@-]{1,64}$`)
	policyNamePattern = regexp.MustCompile(`^[\w+=,.@-]{1,128}$`)
	roleARNPattern    = regexp.MustCompile(`^arn:aws[a-z-]*:iam::\d{12}:role/[\w+=,.@/-]{1,512}$`)
	// A name may hold a hyphen: AWS lists vpc-lattice:AssociateViaAWSService-EventsAndStates.
	actionPattern = regexp.MustCompile(`^[a-z0-9-]+:[A-Za-z0-9*-]+$`)
	// A grant id ends in hex digits after a dash: they mark the statements a grant wrote.
	idPattern = regexp.MustCompile(`^[A-Za-z0-9]{1,32}-[0-9a-f]{8,40}$`)
)

// AWSRequest is what to grant to a role.
type AWSRequest struct {
	// ID names the grant. Empty: a new one is made. With an ID, granting twice is safe: a live
	// grant that bears the ID is taken as this grant, already written.
	ID         string
	Role       string // role name
	PolicyName string // inline policy name
	Actions    []string
	// TTL is how long the grant lasts from now. Expires, when set, takes its place: the moment
	// the grant ends, as someone else fixed it.
	TTL     time.Duration
	Expires time.Time
	Reason  string
}

func validateActions(actions []string) error {
	if len(actions) == 0 {
		return errors.New("no AWS actions to grant")
	}
	for _, a := range actions {
		if !actionPattern.MatchString(a) {
			return fmt.Errorf("%q is not an AWS action", a)
		}
	}
	return nil
}

// Validate checks the request without contacting AWS.
func (req AWSRequest) Validate() error {
	switch {
	case !roleNamePattern.MatchString(req.Role):
		return fmt.Errorf("role %q is not an IAM role name", req.Role)
	case !policyNamePattern.MatchString(req.PolicyName):
		return fmt.Errorf("policy name %q is not valid", req.PolicyName)
	case req.Expires.IsZero() && (req.TTL <= 0 || req.TTL > MaxTTL):
		return fmt.Errorf("ttl %s: between 1s and %s", req.TTL, MaxTTL)
	case len(req.Reason) > 200:
		return errors.New("reason longer than 200 characters")
	case req.ID != "" && !idPattern.MatchString(req.ID):
		return fmt.Errorf("grant id %q: letters and digits, a dash, then hex digits", req.ID)
	}
	return validateActions(req.Actions)
}

// Grant attaches the actions to the role as an inline policy that stops working when it expires.
func (a *AWS) Grant(ctx context.Context, req AWSRequest) (*Record, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	now := a.Now().UTC().Truncate(time.Second)
	end, err := endOf(now, req.TTL, req.Expires)
	if err != nil {
		return nil, err
	}
	id := req.ID
	if id == "" {
		id = newID()
	}
	rec := &Record{ID: id, Platform: "aws", Role: req.Role, PolicyName: req.PolicyName,
		Permissions: sorted(req.Actions), Created: now, Expires: end, Reason: req.Reason}
	existing, err := a.current(ctx, req.Role, req.PolicyName)
	if err != nil {
		return nil, err
	}
	if existing != nil && existing.expires.After(now) && req.ID != "" && existing.marks[grantMark(id)] {
		// The same grant, written before: a second try after a lost answer finds its work done.
		rec.Expires = existing.expires
		return rec, nil
	}
	if existing != nil && existing.expires.After(now) {
		return nil, fmt.Errorf("role %s already holds a live grant in %s until %s; revoke it or wait for it to expire",
			req.Role, req.PolicyName, existing.expires.Format(time.RFC3339))
	}
	doc, _, err := policyDocument(rec.Permissions, policy.AWSOptions{Expires: rec.Expires, SidSuffix: grantMark(rec.ID)}, policy.AWSInlineRoleLimit)
	if err != nil {
		return nil, err
	}
	_, err = a.IAM.PutRolePolicy(ctx, &iam.PutRolePolicyInput{RoleName: aws.String(req.Role),
		PolicyName: aws.String(req.PolicyName), PolicyDocument: aws.String(doc)})
	if err != nil {
		return nil, fmt.Errorf("attaching the grant to role %s: %w", req.Role, err)
	}
	return rec, nil
}

// Revoke deletes the inline policy if this grant wrote it, or if it has expired. A newer live
// grant under the same name is left alone; a policy that is already gone is not an error.
func (a *AWS) Revoke(ctx context.Context, rec *Record) error {
	if !roleNamePattern.MatchString(rec.Role) || !policyNamePattern.MatchString(rec.PolicyName) {
		return errors.New("grant record has no valid role or policy name")
	}
	existing, err := a.current(ctx, rec.Role, rec.PolicyName)
	if err != nil || existing == nil {
		return err
	}
	if !existing.marks[grantMark(rec.ID)] && existing.expires.After(a.Now()) {
		return fmt.Errorf("%s on %s belongs to another grant that is live until %s; not deleting it",
			rec.PolicyName, rec.Role, existing.expires.Format(time.RFC3339))
	}
	_, err = a.IAM.DeleteRolePolicy(ctx, &iam.DeleteRolePolicyInput{RoleName: aws.String(rec.Role), PolicyName: aws.String(rec.PolicyName)})
	var gone *iamtypes.NoSuchEntityException
	if errors.As(err, &gone) {
		return nil
	}
	return err
}

// grantMark is the suffix every statement id of a grant's policy carries.
func grantMark(id string) string {
	_, h, _ := strings.Cut(id, "-")
	return "G" + h
}

// inlineGrant is what an existing upds inline policy says about itself.
type inlineGrant struct {
	expires time.Time
	marks   map[string]bool
}

// current reads the role's inline policy of that name, or nil when there is none.
func (a *AWS) current(ctx context.Context, role, name string) (*inlineGrant, error) {
	out, err := a.IAM.GetRolePolicy(ctx, &iam.GetRolePolicyInput{RoleName: aws.String(role), PolicyName: aws.String(name)})
	var gone *iamtypes.NoSuchEntityException
	if errors.As(err, &gone) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading %s on role %s: %w", name, role, err)
	}
	raw := aws.ToString(out.PolicyDocument)
	if decoded, err := url.QueryUnescape(raw); err == nil {
		raw = decoded // IAM returns the document URL-encoded
	}
	var doc struct {
		Statement []struct {
			Sid       string                       `json:"Sid"`
			Condition map[string]map[string]string `json:"Condition"`
		} `json:"Statement"`
	}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		return nil, fmt.Errorf("%s on role %s is not a policy upds can read: %w", name, role, err)
	}
	g := &inlineGrant{marks: map[string]bool{}}
	for _, st := range doc.Statement {
		if i := strings.LastIndex(st.Sid, "G"); i > 0 {
			g.marks[st.Sid[i:]] = true
		}
		if t, err := time.Parse(time.RFC3339, st.Condition["DateLessThan"]["aws:CurrentTime"]); err == nil && t.After(g.expires) {
			g.expires = t
		}
	}
	if g.expires.IsZero() {
		g.expires = farFuture // a policy without expiry is treated as live: someone else's, not ours
	}
	return g, nil
}

var farFuture = time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)

// Scoped returns credentials limited to the actions: the current session scoped down
// (GetScopedCredentials), or, with a role ARN, that role assumed with a session policy. The
// session policy lists the actions exactly when it fits AWS's 2,048-character limit; otherwise the
// reads of services whose reads return no data are widened to Get*/List*/Describe*, and the
// widened actions are returned so the caller can say so.
func (a *AWS) Scoped(ctx context.Context, actions []string, ttl time.Duration, roleARN string) (aws.Credentials, []string, error) {
	if err := validateActions(actions); err != nil {
		return aws.Credentials{}, nil, err
	}
	if ttl < 15*time.Minute || ttl > MaxTTL {
		return aws.Credentials{}, nil, fmt.Errorf("ttl %s: between 15m and %s", ttl, MaxTTL)
	}
	doc, widened, err := policyDocument(sorted(actions), policy.AWSOptions{}, policy.AWSSessionPolicyLimit)
	if err != nil {
		doc, widened, err = policyDocument(sorted(actions), policy.AWSOptions{CompressReads: true}, policy.AWSSessionPolicyLimit)
	}
	if err != nil {
		return aws.Credentials{}, nil, fmt.Errorf("%w: the change is too large for a session policy, use upds grant", err)
	}
	creds, err := a.assume(ctx, doc, ttl, roleARN)
	return creds, widened, err
}

func (a *AWS) assume(ctx context.Context, doc string, ttl time.Duration, roleARN string) (aws.Credentials, error) {
	seconds := aws.Int32(int32(ttl / time.Second))
	if roleARN == "" {
		out, err := a.STS.GetScopedCredentials(ctx, &sts.GetScopedCredentialsInput{Policy: aws.String(doc), DurationSeconds: seconds,
			ScopedSessionDescription: aws.String("upds: scoped to the approved plan")})
		if err != nil {
			return aws.Credentials{}, fmt.Errorf("scoping the current session: %w", err)
		}
		return credsOf(out.Credentials.AccessKeyId, out.Credentials.SecretAccessKey, out.Credentials.SessionToken, out.Credentials.Expiration)
	}
	if !roleARNPattern.MatchString(roleARN) {
		return aws.Credentials{}, fmt.Errorf("%q is not an IAM role ARN", roleARN)
	}
	out, err := a.STS.AssumeRole(ctx, &sts.AssumeRoleInput{RoleArn: aws.String(roleARN), RoleSessionName: aws.String("upds-" + newID()[:15]),
		Policy: aws.String(doc), DurationSeconds: seconds})
	if err != nil {
		return aws.Credentials{}, fmt.Errorf("assuming %s with the plan's session policy: %w", roleARN, err)
	}
	return credsOf(out.Credentials.AccessKeyId, out.Credentials.SecretAccessKey, out.Credentials.SessionToken, out.Credentials.Expiration)
}

func credsOf(id, secret, token *string, exp *time.Time) (aws.Credentials, error) {
	if id == nil || secret == nil || token == nil {
		return aws.Credentials{}, errors.New("STS returned incomplete credentials")
	}
	c := aws.Credentials{AccessKeyID: *id, SecretAccessKey: *secret, SessionToken: *token, Source: "upds"}
	if exp != nil {
		c.CanExpire, c.Expires = true, *exp
	}
	return c, nil
}

// AWSPolicySize is the size, as AWS counts it, of the inline policy that a grant of these
// actions is written as: one statement per service, each with the grant's mark in its id and
// the grant's end as a condition. AWS takes at most policy.AWSInlineRoleLimit characters for all
// inline policies of a role together.
//
// The size is the same for every grant of the same actions but for the mark, which is longer
// when a grantor writes the grant than when the approval service does. The longer one is taken.
func AWSPolicySize(actions []string) (int, error) {
	longestMark := grantMark("o-" + strings.Repeat("0", 24))
	p, _, err := policy.NewAWSPolicy(sorted(actions), policy.AWSOptions{Expires: time.Unix(0, 0), SidSuffix: longestMark})
	if err != nil {
		return 0, err
	}
	return p.Size(), nil
}

func policyDocument(actions []string, opts policy.AWSOptions, limit int) (string, []string, error) {
	p, widened, err := policy.NewAWSPolicy(actions, opts)
	if err != nil {
		return "", nil, err
	}
	if size := p.Size(); size > limit {
		return "", nil, fmt.Errorf("the policy is %d characters, over AWS's limit of %d for this kind of policy", size, limit)
	}
	doc, err := p.JSON()
	return strings.TrimSpace(doc), widened, err
}

// credentialVars are environment variables through which a child process could reach broader
// credentials than the scoped ones upds hands it.
var credentialVars = []string{
	"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_SECURITY_TOKEN",
	"AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_SHARED_CREDENTIALS_FILE", "AWS_CONFIG_FILE",
	"AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ROLE_ARN", "AWS_ROLE_SESSION_NAME",
	"AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
	"AWS_CONTAINER_AUTHORIZATION_TOKEN", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
	// GitHub Actions: with these a step can request a fresh OIDC token and assume any role
	// that trusts the workflow.
	"ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
}

// ScopedEnv returns the environment for a child process: every route to other credentials
// removed, the scoped credentials set, and the instance metadata service turned off so the SDK
// cannot fall back to the machine's own role.
func ScopedEnv(base []string, c aws.Credentials) []string {
	drop := map[string]bool{}
	for _, v := range credentialVars {
		drop[v] = true
	}
	var out []string
	for _, kv := range base {
		name, _, _ := strings.Cut(kv, "=")
		if drop[name] || name == "AWS_EC2_METADATA_DISABLED" {
			continue
		}
		out = append(out, kv)
	}
	return append(out,
		"AWS_ACCESS_KEY_ID="+c.AccessKeyID,
		"AWS_SECRET_ACCESS_KEY="+c.SecretAccessKey,
		"AWS_SESSION_TOKEN="+c.SessionToken,
		"AWS_SHARED_CREDENTIALS_FILE="+os.DevNull,
		"AWS_CONFIG_FILE="+os.DevNull,
		"AWS_EC2_METADATA_DISABLED=true",
	)
}

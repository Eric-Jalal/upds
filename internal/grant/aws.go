package grant

import (
	"context"
	"errors"
	"fmt"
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
	actionPattern     = regexp.MustCompile(`^[a-z0-9-]+:[A-Za-z0-9*]+$`)
)

// AWSRequest is what to grant to a role.
type AWSRequest struct {
	Role       string // role name
	PolicyName string // inline policy name
	Actions    []string
	TTL        time.Duration
	Reason     string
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
	case req.TTL <= 0 || req.TTL > MaxTTL:
		return fmt.Errorf("ttl %s: between 1s and %s", req.TTL, MaxTTL)
	case len(req.Reason) > 200:
		return errors.New("reason longer than 200 characters")
	}
	return validateActions(req.Actions)
}

// Grant attaches the actions to the role as an inline policy that stops working when it expires.
func (a *AWS) Grant(ctx context.Context, req AWSRequest) (*Record, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	now := a.Now().UTC().Truncate(time.Second)
	rec := &Record{ID: newID(), Platform: "aws", Role: req.Role, PolicyName: req.PolicyName,
		Permissions: sorted(req.Actions), Created: now, Expires: now.Add(req.TTL), Reason: req.Reason}
	doc, err := policyDocument(rec.Permissions, rec.Expires, false, policy.AWSInlineRoleLimit)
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

// Revoke deletes the inline policy. A policy that is already gone is not an error.
func (a *AWS) Revoke(ctx context.Context, rec *Record) error {
	if !roleNamePattern.MatchString(rec.Role) || !policyNamePattern.MatchString(rec.PolicyName) {
		return errors.New("grant record has no valid role or policy name")
	}
	_, err := a.IAM.DeleteRolePolicy(ctx, &iam.DeleteRolePolicyInput{RoleName: aws.String(rec.Role), PolicyName: aws.String(rec.PolicyName)})
	var gone *iamtypes.NoSuchEntityException
	if errors.As(err, &gone) {
		return nil
	}
	return err
}

// Scoped returns credentials that can do no more than the actions: the current session scoped
// down (GetScopedCredentials), or, with a role ARN, that role assumed with a session policy.
func (a *AWS) Scoped(ctx context.Context, actions []string, ttl time.Duration, roleARN string) (aws.Credentials, error) {
	if err := validateActions(actions); err != nil {
		return aws.Credentials{}, err
	}
	if ttl < 15*time.Minute || ttl > MaxTTL {
		return aws.Credentials{}, fmt.Errorf("ttl %s: between 15m and %s", ttl, MaxTTL)
	}
	doc, err := policyDocument(sorted(actions), time.Time{}, true, policy.AWSSessionPolicyLimit)
	if err != nil {
		return aws.Credentials{}, err
	}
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

func policyDocument(actions []string, expires time.Time, compress bool, limit int) (string, error) {
	p, _, err := policy.NewAWSPolicy(actions, policy.AWSOptions{Expires: expires, CompressReads: compress})
	if err != nil {
		return "", err
	}
	if size := p.Size(); size > limit {
		return "", fmt.Errorf("the policy is %d characters, over AWS's limit of %d for this kind of policy", size, limit)
	}
	doc, err := p.JSON()
	return strings.TrimSpace(doc), err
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

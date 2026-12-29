// Package doctortest holds a made-up AWS account that answers the doctor's reads the way IAM does.
// The doctor's tests use it, and so does the site's generator, which prints a real report.
package doctortest

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"path/filepath"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
)

// The names in the documents that deploy/aws-target is tested to write
// (deploy/aws-target/tests/expected).
const (
	Account    = "arn:aws:iam::111122223333"
	DeployARN  = Account + ":role/upds/terraform-apply"
	GrantorARN = Account + ":role/service/upds-broker"
	CeilingARN = Account + ":policy/upds/terraform-apply-ceiling"
	AdminARN   = "arn:aws:iam::aws:policy/AdministratorAccess"
)

// Everything is a policy that allows every action, as AdministratorAccess does.
const Everything = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`

const brokerTrust = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}`

// ModuleAccount returns an account set up the way deploy/aws-target does it. Three documents are
// read from dir: the trust policy, the boundary and the grantor's policy, which the module's own
// tests compare with what the module writes. The rest is written here by hand and can drift from
// the module: the names of the roles, their path, the name of the grantor's policy, the
// grantor's own trust, and that the boundary is attached to the deploy role.
func ModuleAccount(dir string) (*IAM, error) {
	docs := map[string]string{}
	for _, name := range []string{"trust", "ceiling", "grantor"} {
		b, err := os.ReadFile(filepath.Join(dir, name+".json"))
		if err != nil {
			return nil, err
		}
		docs[name] = string(b)
	}
	return &IAM{
		Roles: map[string]*Role{
			"terraform-apply": {ARN: DeployARN, Trust: docs["trust"], Boundary: CeilingARN, Inline: map[string]string{}},
			"upds-broker":     {ARN: GrantorARN, Trust: brokerTrust, Inline: map[string]string{"upds-grantor-terraform-apply": docs["grantor"]}},
		},
		Policies: map[string]string{CeilingARN: docs["ceiling"], AdminARN: Everything},
	}, nil
}

// IAM answers the doctor's reads from a made-up account, the way IAM does: documents come back
// percent-encoded, and lists come in pages. Calls holds the name of every call made.
type IAM struct {
	Roles    map[string]*Role
	Policies map[string]string // managed policy ARN to document
	PageSize int
	Calls    []string
}

// Role is one role of the made-up account. Trust and the inline policies are JSON documents.
type Role struct {
	ARN, Trust, Boundary string
	Attached             []string
	Inline               map[string]string
	InlineOrder          []string
}

func (f *IAM) role(name *string) (*Role, error) {
	r, ok := f.Roles[aws.ToString(name)]
	if !ok {
		return nil, &iamtypes.NoSuchEntityException{Message: aws.String("no role " + aws.ToString(name))}
	}
	return r, nil
}

func (f *IAM) GetRole(_ context.Context, in *iam.GetRoleInput, _ ...func(*iam.Options)) (*iam.GetRoleOutput, error) {
	f.Calls = append(f.Calls, "GetRole")
	r, err := f.role(in.RoleName)
	if err != nil {
		return nil, err
	}
	role := &iamtypes.Role{Arn: aws.String(r.ARN), RoleName: in.RoleName, AssumeRolePolicyDocument: aws.String(url.PathEscape(r.Trust))}
	if r.Boundary != "" {
		role.PermissionsBoundary = &iamtypes.AttachedPermissionsBoundary{PermissionsBoundaryArn: aws.String(r.Boundary)}
	}
	return &iam.GetRoleOutput{Role: role}, nil
}

// page returns the slice from the marker on, and the next marker when more follow.
func (f *IAM) page(items []string, marker *string) ([]string, *string) {
	start := 0
	if marker != nil {
		fmt.Sscanf(*marker, "%d", &start)
	}
	size := f.PageSize
	if size == 0 {
		size = 100
	}
	end := min(start+size, len(items))
	if end < len(items) {
		return items[start:end], aws.String(fmt.Sprint(end))
	}
	return items[start:end], nil
}

func (f *IAM) ListAttachedRolePolicies(_ context.Context, in *iam.ListAttachedRolePoliciesInput, _ ...func(*iam.Options)) (*iam.ListAttachedRolePoliciesOutput, error) {
	f.Calls = append(f.Calls, "ListAttachedRolePolicies")
	r, err := f.role(in.RoleName)
	if err != nil {
		return nil, err
	}
	items, next := f.page(r.Attached, in.Marker)
	out := &iam.ListAttachedRolePoliciesOutput{IsTruncated: next != nil, Marker: next}
	for _, arn := range items {
		out.AttachedPolicies = append(out.AttachedPolicies, iamtypes.AttachedPolicy{PolicyArn: aws.String(arn)})
	}
	return out, nil
}

func (f *IAM) ListRolePolicies(_ context.Context, in *iam.ListRolePoliciesInput, _ ...func(*iam.Options)) (*iam.ListRolePoliciesOutput, error) {
	f.Calls = append(f.Calls, "ListRolePolicies")
	r, err := f.role(in.RoleName)
	if err != nil {
		return nil, err
	}
	names := r.InlineOrder
	if names == nil {
		for name := range r.Inline {
			names = append(names, name)
		}
	}
	items, next := f.page(names, in.Marker)
	return &iam.ListRolePoliciesOutput{PolicyNames: items, IsTruncated: next != nil, Marker: next}, nil
}

func (f *IAM) GetRolePolicy(_ context.Context, in *iam.GetRolePolicyInput, _ ...func(*iam.Options)) (*iam.GetRolePolicyOutput, error) {
	f.Calls = append(f.Calls, "GetRolePolicy")
	r, err := f.role(in.RoleName)
	if err != nil {
		return nil, err
	}
	doc, ok := r.Inline[aws.ToString(in.PolicyName)]
	if !ok {
		return nil, &iamtypes.NoSuchEntityException{Message: aws.String("no such policy")}
	}
	return &iam.GetRolePolicyOutput{PolicyDocument: aws.String(url.PathEscape(doc))}, nil
}

func (f *IAM) GetPolicy(_ context.Context, in *iam.GetPolicyInput, _ ...func(*iam.Options)) (*iam.GetPolicyOutput, error) {
	f.Calls = append(f.Calls, "GetPolicy")
	if _, ok := f.Policies[aws.ToString(in.PolicyArn)]; !ok {
		return nil, &iamtypes.NoSuchEntityException{Message: aws.String("no such policy")}
	}
	return &iam.GetPolicyOutput{Policy: &iamtypes.Policy{Arn: in.PolicyArn, DefaultVersionId: aws.String("v3")}}, nil
}

func (f *IAM) GetPolicyVersion(_ context.Context, in *iam.GetPolicyVersionInput, _ ...func(*iam.Options)) (*iam.GetPolicyVersionOutput, error) {
	f.Calls = append(f.Calls, "GetPolicyVersion")
	if aws.ToString(in.VersionId) != "v3" {
		return nil, &iamtypes.NoSuchEntityException{Message: aws.String("not the default version")}
	}
	return &iam.GetPolicyVersionOutput{PolicyVersion: &iamtypes.PolicyVersion{Document: aws.String(url.PathEscape(f.Policies[aws.ToString(in.PolicyArn)]))}}, nil
}

// Package risk classifies permissions that let a deployment identity widen its own access,
// act as another identity, or read secrets. Reports ask for a second look at these.
package risk

import (
	"strings"

	"github.com/Eric-Jalal/upds/internal/kube"
)

// Categories, most severe first.
const (
	// Wildcard is a permission that names a whole family of actions, such as s3:* or
	// lambda:*. It can cover any of the categories below, so it ranks above them.
	Wildcard             = "wildcard"
	PermissionManagement = "permission-management" // grants or edits access
	Impersonation        = "impersonation"         // acts as or mints credentials for another identity
	CodeAsIdentity       = "runs-code-as-identity" // starts code that runs with an attached identity
	SecretAccess         = "secret-access"         // reads secret material
)

// gcpExact lists Google Cloud permissions known to allow privilege escalation or secret access.
var gcpExact = map[string]string{
	"iam.serviceAccounts.actAs":                  Impersonation,
	"iam.serviceAccounts.getAccessToken":         Impersonation,
	"iam.serviceAccounts.getOpenIdToken":         Impersonation,
	"iam.serviceAccounts.implicitDelegation":     Impersonation,
	"iam.serviceAccounts.signBlob":               Impersonation,
	"iam.serviceAccounts.signJwt":                Impersonation,
	"iam.serviceAccountKeys.create":              Impersonation,
	"iam.roles.create":                           PermissionManagement,
	"iam.roles.update":                           PermissionManagement,
	"orgpolicy.policy.set":                       PermissionManagement,
	"iam.workloadIdentityPools.create":           Impersonation,
	"iam.workloadIdentityPoolProviders.create":   Impersonation,
	"iam.workloadIdentityPoolProviders.update":   Impersonation,
	"storage.hmacKeys.create":                    Impersonation,
	"apikeys.keys.create":                        Impersonation,
	"container.clusters.getCredentials":          Impersonation,
	"compute.instances.setMetadata":              CodeAsIdentity,
	"compute.projects.setCommonInstanceMetadata": CodeAsIdentity,
	"compute.instances.setServiceAccount":        CodeAsIdentity,
	"cloudbuild.builds.create":                   CodeAsIdentity,
	"deploymentmanager.deployments.create":       CodeAsIdentity,
	"cloudfunctions.functions.create":            CodeAsIdentity,
	"cloudfunctions.functions.update":            CodeAsIdentity,
	"run.services.create":                        CodeAsIdentity,
	"run.services.update":                        CodeAsIdentity,
	"run.jobs.create":                            CodeAsIdentity,
	"run.jobs.run":                               CodeAsIdentity,
	"composer.environments.create":               CodeAsIdentity,
	"dataflow.jobs.create":                       CodeAsIdentity,
	"dataproc.clusters.create":                   CodeAsIdentity,
	"secretmanager.versions.access":              SecretAccess,
	"cloudkms.cryptoKeyVersions.useToDecrypt":    SecretAccess,
}

// awsExact lists AWS actions known to allow privilege escalation or secret access. The AWS
// generator adds every action the service reference marks as permission management.
var awsExact = map[string]string{
	"iam:PassRole":                  Impersonation,
	"sts:AssumeRole":                Impersonation,
	"iam:CreateAccessKey":           Impersonation,
	"iam:CreateLoginProfile":        Impersonation,
	"iam:UpdateLoginProfile":        Impersonation,
	"iam:UpdateAssumeRolePolicy":    PermissionManagement,
	"lambda:CreateFunction":         CodeAsIdentity,
	"lambda:UpdateFunctionCode":     CodeAsIdentity,
	"ec2:RunInstances":              CodeAsIdentity,
	"ecs:RunTask":                   CodeAsIdentity,
	"ecs:RegisterTaskDefinition":    CodeAsIdentity,
	"glue:CreateDevEndpoint":        CodeAsIdentity,
	"cloudformation:CreateStack":    CodeAsIdentity,
	"codebuild:StartBuild":          CodeAsIdentity,
	"ssm:SendCommand":               CodeAsIdentity,
	"ssm:StartSession":              CodeAsIdentity,
	"secretsmanager:GetSecretValue": SecretAccess,
	"ssm:GetParameter":              SecretAccess,
	"ssm:GetParameters":             SecretAccess,
	"kms:Decrypt":                   SecretAccess,
}

// Classify returns the risk category of a permission, or "" when it is ordinary.
// GCPCommonName is a Google permission's name in the common shape, service.resource.verb.
// Google writes the permissions of a few services with the service's address before a slash:
// iam.googleapis.com/workloadIdentityPools.create. Rules that are written for the common shape,
// here and in a ceiling, hold for such a permission under the name
// iam.workloadIdentityPools.create. A name with another party's address stays as it is.
func GCPCommonName(permission string) string {
	service, rest, ok := strings.Cut(permission, ".googleapis.com/")
	if !ok || service == "" || rest == "" || strings.ContainsAny(service, "./") {
		return permission
	}
	return service + "." + rest
}

func Classify(platform, permission string) string {
	if strings.ContainsAny(permission, "*?") {
		return Wildcard
	}
	switch platform {
	case "gcp":
		// Google writes the permissions of a few services with the service's address before a
		// slash. Such a name is judged as the one it stands for.
		name := GCPCommonName(permission)
		if c, ok := gcpExact[name]; ok {
			return c
		}
		if strings.HasSuffix(name, ".setIamPolicy") {
			return PermissionManagement
		}
	case "aws":
		if c, ok := awsExact[permission]; ok {
			return c
		}
		if strings.HasPrefix(permission, "iam:") {
			action := strings.TrimPrefix(permission, "iam:")
			for _, prefix := range []string{"Put", "Attach", "Detach", "Delete", "Create", "Update", "Set", "Add", "Remove"} {
				if strings.HasPrefix(action, prefix) && (strings.Contains(action, "Policy") || strings.Contains(action, "UserToGroup")) {
					return PermissionManagement
				}
			}
		}
	case "azure":
		lower := strings.ToLower(permission)
		if strings.HasPrefix(lower, "microsoft.authorization/roleassignments/") || strings.HasPrefix(lower, "microsoft.authorization/roledefinitions/") {
			if !strings.HasSuffix(lower, "/read") {
				return PermissionManagement
			}
		}
	case "kubernetes":
		return kubernetes(permission)
	default:
		// Any other platform: the common names for editing who may do what.
		lower := strings.ToLower(permission)
		last := lower[strings.LastIndexAny(lower, ".:/")+1:]
		if strings.HasPrefix(last, "setiampolicy") || strings.Contains(lower, "rolebindings") && !strings.HasSuffix(lower, "get") && !strings.HasSuffix(lower, "list") {
			return PermissionManagement
		}
	}
	return ""
}

// kubernetes classifies a Kubernetes permission, with or without the place it is for.
func kubernetes(permission string) string {
	resource, verb, _ := strings.Cut(kube.Plain(permission), ":")
	reads := verb == "get" || verb == "list" || verb == "watch"
	switch {
	case strings.HasPrefix(resource, "rbac.authorization.k8s.io/") && !reads:
		// Writing roles and bindings, and the verbs bind and escalate, decide who may do what.
		return PermissionManagement
	case verb == "impersonate", resource == "core/serviceaccounts/token" && verb == "create":
		return Impersonation
	case resource == "core/secrets" && reads:
		return SecretAccess
	}
	return ""
}

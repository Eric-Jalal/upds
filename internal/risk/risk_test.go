package risk

import "testing"

func TestAWildcardIsTheMostSevereClass(t *testing.T) {
	for _, c := range []struct{ platform, permission string }{{"aws", "s3:*"}, {"aws", "lambda:*"}, {"aws", "ssm:Get*"}, {"gcp", "compute.*"}, {"azure", "Microsoft.Storage/*"}, {"other", "a.b?"}} {
		if got := Classify(c.platform, c.permission); got != Wildcard {
			t.Errorf("%s %s: %q, want %q", c.platform, c.permission, got, Wildcard)
		}
	}
	if got := Classify("aws", "s3:GetObject"); got != "" {
		t.Errorf("a named ordinary action is classed %q", got)
	}
}

func TestKubernetes(t *testing.T) {
	for permission, want := range map[string]string{
		// Who may do what: writing roles and bindings, and the verbs that let a role be widened.
		"rbac.authorization.k8s.io/roles:create@shop":              PermissionManagement,
		"rbac.authorization.k8s.io/rolebindings:patch@shop#deploy": PermissionManagement,
		"rbac.authorization.k8s.io/clusterroles:escalate":          PermissionManagement,
		"rbac.authorization.k8s.io/clusterroles:bind#admin":        PermissionManagement,
		"rbac.authorization.k8s.io/clusterrolebindings:delete#x":   PermissionManagement,
		"rbac.authorization.k8s.io/roles:get@shop#deploy":          "",
		"rbac.authorization.k8s.io/rolebindings:list@shop":         "",
		// Acting as someone else.
		"core/serviceaccounts:impersonate@shop#deployer":  Impersonation,
		"core/users:impersonate":                          Impersonation,
		"core/serviceaccounts/token:create@shop#deployer": Impersonation,
		// Reading secret material, with or without a place.
		"core/secrets:get@shop#token": SecretAccess,
		"core/secrets:list@shop":      SecretAccess,
		"core/secrets:watch":          SecretAccess,
		"core/secrets:get":            SecretAccess,
		"core/secrets:create@shop":    "",
		"core/secrets:delete@shop#x":  "",
		// Ordinary work.
		"apps/deployments:patch@shop#web": "",
		"core/configmaps:get@shop#app":    "",
	} {
		if got := Classify("kubernetes", permission); got != want {
			t.Errorf("Classify(kubernetes, %s) = %q, want %q", permission, got, want)
		}
	}
}

// Google writes the permissions of workload identity pools with the service's address before a
// slash. They are as risky under that name as under the common one.
func TestGoogleNamesWithAServiceAddressAreClassified(t *testing.T) {
	for permission, want := range map[string]string{
		"iam.workloadIdentityPools.create":                        Impersonation,
		"iam.googleapis.com/workloadIdentityPools.create":         Impersonation,
		"iam.googleapis.com/workloadIdentityPoolProviders.update": Impersonation,
		"iam.googleapis.com/workforcePools.setIamPolicy":          PermissionManagement,
		"iam.googleapis.com/workloadIdentityPools.get":            "",
		"cloudvolumesgcp-api.netapp.com/volumes.delete":           "",
	} {
		if got := Classify("gcp", permission); got != want {
			t.Errorf("%s: %q, want %q", permission, got, want)
		}
	}
	if GCPCommonName("iam.googleapis.com/workloadIdentityPools.create") != "iam.workloadIdentityPools.create" ||
		GCPCommonName("cloudvolumesgcp-api.netapp.com/volumes.delete") != "cloudvolumesgcp-api.netapp.com/volumes.delete" ||
		GCPCommonName("storage.buckets.get") != "storage.buckets.get" {
		t.Error("the common name of a permission")
	}
}

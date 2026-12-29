package policy

import (
	"strings"
	"testing"
)

// What lies above a project is one list, for the role a person makes by hand and for the grant
// the approval service makes. Workforce pools belong to an organization.
func TestAboveAGCPProject(t *testing.T) {
	for permission, above := range map[string]bool{
		"resourcemanager.organizations.get":               true,
		"resourcemanager.folders.create":                  true,
		"billing.budgets.create":                          true,
		"orgpolicy.policy.set":                            true,
		"iam.googleapis.com/workforcePools.create":        true,
		"iam.googleapis.com/workforcePoolProviders.get":   true,
		"iam.workforcePools.create":                       true,
		"iam.googleapis.com/workloadIdentityPools.create": false,
		"resourcemanager.projects.get":                    false,
		"storage.buckets.get":                             false,
	} {
		if AboveGCPProject(permission) != above {
			t.Errorf("%s: above the project %v, want %v", permission, !above, above)
		}
	}
	// The role made by hand warns of each of them.
	_, warnings, err := NewGCPRole([]string{"storage.buckets.get", "iam.googleapis.com/workforcePools.create", "orgpolicy.policy.set"}, "t", "d")
	if err != nil || len(warnings) != 2 || !strings.Contains(warnings[0], "iam.googleapis.com/workforcePools.create applies at organization or folder level") {
		t.Errorf("the warnings of a role with a workforce pool permission: %v, %v", warnings, err)
	}
}

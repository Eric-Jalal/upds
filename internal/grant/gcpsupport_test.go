package grant

import (
	"reflect"
	"testing"
	"time"
)

func TestGoogleTableOfCustomRoleSupport(t *testing.T) {
	if GCPListed() < 14000 || GCPSupportRead() == "" {
		t.Fatalf("the table has %d permissions, read %q", GCPListed(), GCPSupportRead())
	}
	for permission, want := range map[string]Support{
		"storage.buckets.create":                          Supported,
		"iam.googleapis.com/workloadIdentityPools.create": Supported, // a name with a service's address
		"gkehub.fleet.create":                             NotSupported,
		"domains.registrations.create":                    NotSupported,
		"iam.googleapis.com-workloadIdentityPools.create": Unlisted, // a dataset's spelling, not Google's
		"CALLBACK":            Unlisted,
		"storage.buckets.fly": Unlisted,
	} {
		if got := GCPCustomRoleSupport(permission); got != want {
			t.Errorf("%s: %v, want %v", permission, got, want)
		}
	}
	no, unlisted := GCPOutsideCustomRoles([]string{"storage.buckets.create", "gkehub.fleet.update", "run.domainmappings.create", "gkehub.fleet.create"})
	if !reflect.DeepEqual(no, []string{"gkehub.fleet.create", "gkehub.fleet.update"}) || !reflect.DeepEqual(unlisted, []string{"run.domainmappings.create"}) {
		t.Errorf("not supported %v, unlisted %v", no, unlisted)
	}
}

// A permission's name may carry a service's address before a slash. Google writes the
// permissions of workload identity pools that way, and a grant has to be able to name them.
func TestGooglePermissionNames(t *testing.T) {
	request := func(permission string) error {
		return GCPRequest{Project: "shop-prod", Member: "serviceAccount:apply@shop-prod.iam.gserviceaccount.com", RoleID: "upds_prod",
			Permissions: []string{permission}, TTL: 30 * time.Minute}.Validate()
	}
	for _, good := range []string{"storage.buckets.create", "iam.googleapis.com/workloadIdentityPools.create", "iam.googleapis.com/workforcePools.getIamPolicy",
		"cloudonefs.isiloncloud.com/clusters.get"} {
		if err := request(good); err != nil {
			t.Errorf("%s: %v", good, err)
		}
	}
	for _, bad := range []string{"iam.googleapis.com-workloadIdentityPools.create", "CALLBACK", "storage.buckets", "No permissions required.",
		"iam.googleapis.com/", "/workloadIdentityPools.create", "iam.googleapis.com/a/b.c", "storage.*", "https://iam.googleapis.com/x.y"} {
		if err := request(bad); err == nil {
			t.Errorf("%q was taken for a permission", bad)
		}
	}
}

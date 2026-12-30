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
	no, unlisted := GCPOutsideCustomRoles([]string{"storage.buckets.create", "gkehub.fleet.update", "storage.buckets.fly", "gkehub.fleet.create"})
	if !reflect.DeepEqual(no, []string{"gkehub.fleet.create", "gkehub.fleet.update"}) || !reflect.DeepEqual(unlisted, []string{"storage.buckets.fly"}) {
		t.Errorf("not supported %v, unlisted %v", no, unlisted)
	}
}

// Every name in Google's table is one the grant code takes: no supported permission is refused
// for the way it is written.
func TestEveryListedPermissionIsANameAGrantTakes(t *testing.T) {
	GCPCustomRoleSupport("x.y.z") // loads the table
	for name := range gcpSupport.level {
		if !IsGCPPermission(name) {
			t.Errorf("Google lists %s, and the grant code takes it for no permission", name)
		}
	}
}

// A checkout on Windows may turn the line ends of the table's file. The names are read the same:
// with a carriage return behind each name the whole table would know no permission, nothing
// would be refused when a request arrives, and every permission would be shown as not listed.
func TestTheTableIsReadWithTurnedLineEnds(t *testing.T) {
	text := "# Google's table\r\n# Read: 2026-12-29\r\nS storage.buckets.get\r\nN gkehub.fleet.create\r\nT a.b.c \r\n"
	level, day := parseGCPSupport(text)
	if day != "2026-12-29" || len(level) != 3 || level["storage.buckets.get"] != Supported || level["gkehub.fleet.create"] != NotSupported || level["a.b.c"] != Testing {
		t.Errorf("read %q, %v", day, level)
	}
}

// Workforce pools belong to an organization. Their permissions are left out of a project's grant
// and reported, like the organization's own.
func TestWorkforcePoolsAreAboveTheProject(t *testing.T) {
	project, other := SplitProjectLevel([]string{"iam.googleapis.com/workforcePools.create", "iam.googleapis.com/workforcePoolProviders.get",
		"iam.googleapis.com/workloadIdentityPools.create", "storage.buckets.get", "orgpolicy.policy.set"})
	if !reflect.DeepEqual(project, []string{"iam.googleapis.com/workloadIdentityPools.create", "storage.buckets.get"}) ||
		!reflect.DeepEqual(other, []string{"iam.googleapis.com/workforcePools.create", "iam.googleapis.com/workforcePoolProviders.get", "orgpolicy.policy.set"}) {
		t.Errorf("in the project %v, above it %v", project, other)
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
		"cloudonefs.isiloncloud.com/clusters.get", "networkservices.route_views.get"} {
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

// The other spellings of a permission. The address before a slash is not always the service's
// name: the list itself says which service an address belongs to, by having every one of the
// address's names a second time under that service, and under no other.
func TestTheOtherNamesOfAPermission(t *testing.T) {
	services := plainServices([]string{
		// every name of this address is there a second time under "big", and one of them under
		// "other" as well, which does not have them all
		"bigres.example.com/reservations.create", "bigres.example.com/reservations.get", "bigres.example.com/assignments.list",
		"big.reservations.create", "big.reservations.get", "big.assignments.list", "other.reservations.get",
		// two of three names recur: another product with a like name, as a partner's is
		"vol.example.com/volumes.create", "vol.example.com/volumes.get", "vol.example.com/odd.thing", "net.volumes.create", "net.volumes.get",
		// two services have every name: no telling which
		"tie.example.com/clusters.get", "one.clusters.get", "two.clusters.get",
		// nothing a second time
		"alone.example.com/things.get",
	})
	if !reflect.DeepEqual(services, map[string]string{"bigres.example.com": "big"}) {
		t.Errorf("the services of the addresses: %v", services)
	}
	// In Google's own table, as it was read: three addresses belong to a service, and the
	// partners' addresses to none. The NetApp partner's address has 15 of its 29 names a second
	// time under netapp, which is Google's own product of a like name and another one.
	GCPCustomRoleSupport("x.y.z")
	if !reflect.DeepEqual(gcpSupport.plain, map[string]string{"bigqueryreservation.googleapis.com": "bigquery", "iam.googleapis.com": "iam", "vmwareengine.googleapis.com": "vmwareengine"}) {
		t.Errorf("the services of the addresses in Google's table: %v", gcpSupport.plain)
	}
	for permission, want := range map[string][]string{
		"bigqueryreservation.googleapis.com/reservations.create": {"bigquery.reservations.create"},
		// A permission newer than the table belongs to the same service.
		"bigqueryreservation.googleapis.com/newthings.create": {"bigquery.newthings.create"},
		// A plain name has the spellings the table itself has for that very permission.
		"bigquery.reservations.create":                    {"bigqueryreservation.googleapis.com/reservations.create"},
		"bigquery.datasets.get":                           nil,
		"iam.workloadIdentityPools.create":                {"iam.googleapis.com/workloadIdentityPools.create"},
		"iam.googleapis.com/workloadIdentityPools.create": {"iam.workloadIdentityPools.create"},
		"iam.roles.get":                                   nil, // the table has it under no address
		// A partner's address belongs to no service, and Google's product of a like name is
		// not written with it.
		"cloudvolumesgcp-api.netapp.com/volumes.create": nil,
		"netapp.volumes.create":                         nil,
		"netapp.storagePools.create":                    nil,
		"cloudonefs.isiloncloud.com/clusters.get":       nil,
		"storage.buckets.get":                           nil,
		"nodots":                                        nil,
	} {
		if got := GCPOtherNames(permission); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v, want %v", permission, got, want)
		}
	}
}

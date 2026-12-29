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

// The names Google's list knows a permission's service under. The address before a slash is not
// always the service's name: the list itself says which service an address belongs to, by
// having most of the address's names a second time under that service.
func TestTheOtherNamesOfAPermission(t *testing.T) {
	services := plainServices([]string{
		// every name of this address is there a second time under "big"
		"bigres.example.com/reservations.create", "bigres.example.com/reservations.get", "bigres.example.com/assignments.list",
		"big.reservations.create", "big.reservations.get", "big.assignments.list", "other.reservations.get",
		// two of three: more than half
		"vol.example.com/volumes.create", "vol.example.com/volumes.get", "vol.example.com/odd.thing", "net.volumes.create", "net.volumes.get",
		// one of two is not more than half
		"half.example.com/a.get", "half.example.com/b.get", "h.a.get",
		// two services with as many: no telling which
		"tie.example.com/clusters.get", "one.clusters.get", "two.clusters.get",
		// nothing a second time
		"alone.example.com/things.get",
	})
	if !reflect.DeepEqual(services, map[string]string{"bigres.example.com": "big", "vol.example.com": "net"}) {
		t.Errorf("the services of the addresses: %v", services)
	}
	// In Google's own table, as it was read.
	for permission, want := range map[string][]string{
		"bigqueryreservation.googleapis.com/reservations.create": {"bigquery.reservations.create"},
		"bigquery.reservations.create":                           {"bigqueryreservation.googleapis.com/reservations.create"},
		"iam.googleapis.com/workloadIdentityPools.create":        {"iam.workloadIdentityPools.create"},
		"iam.roles.get": {"iam.googleapis.com/roles.get"},
		"cloudonefs.isiloncloud.com/clusters.get": nil, // a partner's address with no service in the list
		"storage.buckets.get":                     nil,
		"nodots":                                  nil,
	} {
		if got := GCPOtherNames(permission); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v, want %v", permission, got, want)
		}
	}
}

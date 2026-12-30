package ceiling

import (
	"errors"
	"reflect"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestCeilingOutside(t *testing.T) {
	perms := []string{"compute.instances.create", "compute.disks.create", "storage.buckets.setIamPolicy", "iam.serviceAccounts.actAs", "pubsub.topics.create"}
	for name, c := range map[string]struct {
		ceiling *Ceiling
		want    []string
	}{
		"no ceiling":        {nil, nil},
		"allow list":        {&Ceiling{Allow: []string{"compute.*", "pubsub.*"}}, []string{"iam.serviceAccounts.actAs", "storage.buckets.setIamPolicy"}},
		"deny list":         {&Ceiling{Deny: []string{"*.setIamPolicy", "iam.*"}}, []string{"iam.serviceAccounts.actAs", "storage.buckets.setIamPolicy"}},
		"deny wins":         {&Ceiling{Allow: []string{"compute.*", "storage.*", "pubsub.*", "iam.*"}, Deny: []string{"*.setIamPolicy"}}, []string{"storage.buckets.setIamPolicy"}},
		"one exact name":    {&Ceiling{Allow: []string{"compute.*", "storage.*", "pubsub.*", "iam.serviceAccounts.actAs"}}, nil},
		"nothing allowed":   {&Ceiling{Allow: []string{"run.*"}}, []string{"compute.disks.create", "compute.instances.create", "iam.serviceAccounts.actAs", "pubsub.topics.create", "storage.buckets.setIamPolicy"}},
		"a star is not all": {&Ceiling{Allow: []string{"compute.instances.*"}}, []string{"compute.disks.create", "iam.serviceAccounts.actAs", "pubsub.topics.create", "storage.buckets.setIamPolicy"}},
	} {
		if got := c.ceiling.Outside("gcp", perms); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: outside %v, want %v", name, got, c.want)
		}
	}
	// A permission that is itself a wildcard stands for actions nobody wrote down. Under a ceiling
	// it is always outside, also when an allow pattern would seem to cover it.
	wild := &Ceiling{Allow: []string{"s3:*"}, Deny: []string{"s3:DeleteBucket", "s3:PutBucketPolicy"}}
	if got := wild.Outside("aws", []string{"s3:*", "s3:Get*", "s3:GetObject"}); !reflect.DeepEqual(got, []string{"s3:*", "s3:Get*"}) {
		t.Errorf("wildcard permissions: outside %v", got)
	}
	// AWS ignores case in action names, so a pattern written in another case still holds.
	aws := &Ceiling{Allow: []string{"s3:*", "EC2:Describe*"}, Deny: []string{"s3:deletebucket"}}
	if got := aws.Outside("aws", []string{"s3:GetObject", "S3:DeleteBucket", "ec2:DescribeVpcs", "ec2:RunInstances", "iam:PassRole"}); !reflect.DeepEqual(got, []string{"S3:DeleteBucket", "ec2:RunInstances", "iam:PassRole"}) {
		t.Errorf("aws: outside %v", got)
	}
}

// A ceiling's patterns have to have the shape of the platform's permissions: a deny pattern
// that can match nothing would fail open.
func TestCheck(t *testing.T) {
	for name, c := range map[string]struct {
		platform string
		ceiling  *Ceiling
		ok       bool
	}{
		"no ceiling":                        {"aws", nil, true},
		"an empty ceiling":                  {"aws", &Ceiling{}, false},
		"aws":                               {"aws", &Ceiling{Allow: []string{"s3:*"}, Deny: []string{"iam:*"}}, true},
		"a Google pattern on AWS":           {"aws", &Ceiling{Deny: []string{"iam.*"}}, false},
		"gcp":                               {"gcp", &Ceiling{Allow: []string{"compute.*"}}, true},
		"an AWS pattern on Google":          {"gcp", &Ceiling{Deny: []string{"iam:*"}}, false},
		"a broken pattern":                  {"gcp", &Ceiling{Allow: []string{"compute.["}}, false},
		"a pattern with a space":            {"gcp", &Ceiling{Deny: []string{"iam .*"}}, false},
		"kubernetes":                        {"kubernetes", &Ceiling{Allow: []string{"*/*:*@shop"}, Deny: []string{"core/secrets:get"}}, true},
		"a Google pattern on Kubernetes":    {"kubernetes", &Ceiling{Allow: []string{"compute.*"}}, false},
		"a Kubernetes pattern with no verb": {"kubernetes", &Ceiling{Deny: []string{"core/secrets"}}, false},
	} {
		err := c.ceiling.Check(c.platform)
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := (&Ceiling{}).Check("gcp"); !errors.Is(err, ErrEmpty) {
		t.Errorf("an empty ceiling: %v", err)
	}
}

// On Kubernetes a permission has a place. An allow pattern has to hold all of it, and a deny
// pattern refuses what gives any of what it names.
func TestOutsideOnKubernetes(t *testing.T) {
	c := &Ceiling{Allow: []string{"*/*:*@shop"}, Deny: []string{"core/secrets:get@shop#token"}}
	got := c.Outside("kubernetes", []string{
		"apps/deployments:patch@shop#web", "core/secrets:create@shop", "core/secrets:get@shop#other",
		"core/secrets:get@shop#token", "core/secrets:get@shop", "apps/deployments:patch@shop-admin#web", "core/nodes:list", "not a permission",
	})
	want := []string{"apps/deployments:patch@shop-admin#web", "core/nodes:list", "core/secrets:get@shop", "core/secrets:get@shop#token", "not a permission"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("outside %v, want %v", got, want)
	}
}

// A pattern that matches no permission upds knows is most often misspelled.
func TestUnmatched(t *testing.T) {
	known := []string{"iam.serviceAccounts.actAs", "iam.serviceAccounts.create", "compute.instances.create"}
	c := &Ceiling{Allow: []string{"compute.*", "comput.*"}, Deny: []string{"iam.serviceaccounts.*", "iam.serviceAccounts.*"}}
	if got := c.Unmatched("gcp", known); !reflect.DeepEqual(got, []string{"comput.*", "iam.serviceaccounts.*"}) {
		t.Errorf("unmatched %v", got)
	}
	k := &Ceiling{Allow: []string{"apps/deployments:*@shop", "apps/deploymets:*@shop"}}
	if got := k.Unmatched("kubernetes", []string{"apps/deployments:get"}); !reflect.DeepEqual(got, []string{"apps/deploymets:*@shop"}) {
		t.Errorf("kubernetes unmatched %v", got)
	}
}

func TestListSome(t *testing.T) {
	if got := ListSome([]string{"a", "b"}, 3); got != "a, b" {
		t.Error(got)
	}
	if got := ListSome([]string{"a", "b", "c", "d"}, 2); got != "a, b and 2 more" {
		t.Error(got)
	}
}

// A ceiling is read strictly where a slip would open it.
func TestReadFromYAML(t *testing.T) {
	read := func(text string) (*Ceiling, error) {
		var doc struct {
			Ceiling *Ceiling `yaml:"ceiling"`
		}
		err := yaml.Unmarshal([]byte(text), &doc)
		return doc.Ceiling, err
	}
	c, err := read("ceiling:\n  allow: [\"s3:*\", \"ec2:Describe*\"]\n  deny:\n    - \"s3:DeleteBucket\"\n")
	if err != nil || len(c.Allow) != 2 || len(c.Deny) != 1 || c.Deny[0] != "s3:DeleteBucket" {
		t.Fatalf("a ceiling: %+v, %v", c, err)
	}
	if c, err := read("ceiling:\n  deny: [\"iam:*\"]\n"); err != nil || len(c.Allow) != 0 || len(c.Deny) != 1 {
		t.Errorf("a ceiling that only denies: %+v, %v", c, err)
	}
	for name, text := range map[string]string{
		// Someone commented the allow list's entries out. Read as no allow list, the ceiling
		// would let through everything that is not denied.
		"an allow key with its entries commented out": "ceiling:\n  allow:\n    # - \"s3:*\"\n  deny: [\"iam:*\"]\n",
		"an allow key with nothing under it":          "ceiling:\n  allow:\n  deny: [\"iam:*\"]\n",
		"an empty allow list":                         "ceiling:\n  allow: []\n  deny: [\"iam:*\"]\n",
		"an empty deny list":                          "ceiling:\n  allow: [\"s3:*\"]\n  deny: []\n",
		"a list that is one word":                     "ceiling:\n  allow: \"s3:*\"\n",
		"a key a ceiling has not":                     "ceiling:\n  allow: [\"s3:*\"]\n  except: [\"s3:DeleteBucket\"]\n",
		"a key written twice":                         "ceiling:\n  allow: [\"s3:*\"]\n  allow: [\"ec2:*\"]\n",
		"a ceiling that is a list":                    "ceiling: [\"s3:*\"]\n",
		"a ceiling that is a word":                    "ceiling: everything\n",
	} {
		if c, err := read(text); err == nil {
			t.Errorf("%s: read as %+v", name, c)
		}
	}
}

func TestExplain(t *testing.T) {
	if got := Explain([]string{"iam:PassRole", "s3:DeleteBucket"}, 5); got != "iam:PassRole, s3:DeleteBucket" {
		t.Error(got)
	}
	got := Explain([]string{"ec2:Describe*"}, 5)
	if got != "ec2:Describe*. A permission that is itself a wildcard is always outside a ceiling: under one, permissions have to be named" {
		t.Error(got)
	}
}

// Google writes the permissions of a few services with the service's address before a slash. A
// pattern for the service speaks of them too: a deny pattern refuses them, and an allow pattern
// lets them through. A * does not reach across the slash by itself.
func TestGoogleNamesWithAServiceAddress(t *testing.T) {
	pool := "iam.googleapis.com/workloadIdentityPools.create"
	for name, c := range map[string]struct {
		ceiling *Ceiling
		outside bool
	}{
		"denied by the service's pattern":   {&Ceiling{Deny: []string{"iam.*"}}, true},
		"denied by a narrower pattern":      {&Ceiling{Deny: []string{"iam.workloadIdentityPools.*"}}, true},
		"denied under its full name":        {&Ceiling{Deny: []string{"iam.googleapis.com/workloadIdentityPools.*"}}, true},
		"denied by a pattern for the verb":  {&Ceiling{Deny: []string{"*.create"}}, true},
		"not denied by another service's":   {&Ceiling{Deny: []string{"storage.*"}}, false},
		"allowed by the service's pattern":  {&Ceiling{Allow: []string{"iam.*"}}, false},
		"allowed under its full name":       {&Ceiling{Allow: []string{"iam.googleapis.com/*"}}, false},
		"not allowed by another service's":  {&Ceiling{Allow: []string{"storage.*"}}, true},
		"allowed, and denied more narrowly": {&Ceiling{Allow: []string{"iam.*"}, Deny: []string{"iam.workloadIdentityPools.create"}}, true},
	} {
		if got := len(c.ceiling.Outside("gcp", []string{pool})) == 1; got != c.outside {
			t.Errorf("%s: outside %v, want %v", name, got, c.outside)
		}
	}
	// A pattern for it is not reported as matching nothing.
	c := &Ceiling{Deny: []string{"iam.workloadIdentityPools.*", "iam.workloadIdentityPool.*"}}
	if got := c.Unmatched("gcp", []string{pool}); !reflect.DeepEqual(got, []string{"iam.workloadIdentityPool.*"}) {
		t.Errorf("unmatched %v", got)
	}
	// A partner's permission, with the partner's address before the slash. A pattern for a verb
	// speaks of it, and so does one for everything: a deny pattern must not miss it, and an
	// allow pattern for everything must not refuse it.
	partner := "cloudvolumesgcp-api.netapp.com/volumes.delete"
	for name, c := range map[string]struct {
		ceiling *Ceiling
		outside bool
	}{
		"denied by a pattern for the verb":   {&Ceiling{Deny: []string{"*.delete"}}, true},
		"denied under its full name":         {&Ceiling{Deny: []string{"cloudvolumesgcp-api.netapp.com/*"}}, true},
		"allowed by a pattern for all":       {&Ceiling{Allow: []string{"*"}}, false},
		"not allowed by Google's service's":  {&Ceiling{Allow: []string{"storage.*"}}, true},
		"not denied by a pattern for others": {&Ceiling{Deny: []string{"*.create"}}, false},
	} {
		if got := len(c.ceiling.Outside("gcp", []string{partner})) == 1; got != c.outside {
			t.Errorf("a partner's permission, %s: outside %v, want %v", name, got, c.outside)
		}
	}
	// Google's list has some permissions under both names. A deny pattern written with the
	// address speaks of the permission under its common name too. An allow pattern written with
	// the address is read narrowly: it allows the names written with the address and no others.
	common := "iam.workloadIdentityPools.create"
	if out := (&Ceiling{Deny: []string{"iam.googleapis.com/workloadIdentityPools.*"}}).Outside("gcp", []string{common, "iam.roles.get"}); !reflect.DeepEqual(out, []string{common}) {
		t.Errorf("a deny pattern written with the address, and the common name: outside %v", out)
	}
	if out := (&Ceiling{Allow: []string{"iam.googleapis.com/*"}}).Outside("gcp", []string{common, "iam.roles.create", "iam.googleapis.com/workloadIdentityPools.get"}); !reflect.DeepEqual(out, []string{"iam.roles.create", common}) {
		t.Errorf("an allow pattern written with the address: outside %v", out)
	}
	// Such a deny pattern is no slip where upds knows the permission under its common name only.
	if slips := (&Ceiling{Deny: []string{"iam.googleapis.com/roles.*"}, Allow: []string{"storage.googleapis.com/*"}}).Unmatched("gcp", []string{"iam.roles.create", "storage.buckets.get"}); !reflect.DeepEqual(slips, []string{"storage.googleapis.com/*"}) {
		t.Errorf("patterns that match nothing: %v", slips)
	}
	// Google's list has the BigQuery reservation permissions under an address that is not the
	// service's name, and under the service's name. A deny pattern for either spelling denies
	// the other: the very permissions the list has both ways, and no others of the service.
	reservation, plainReservation := "bigqueryreservation.googleapis.com/reservations.setIamPolicy", "bigquery.reservations.create"
	if out := (&Ceiling{Deny: []string{"bigquery.*"}}).Outside("gcp", []string{reservation, "storage.buckets.get"}); !reflect.DeepEqual(out, []string{reservation}) {
		t.Errorf("deny bigquery.*, and a reservation permission written with its address: outside %v", out)
	}
	if out := (&Ceiling{Deny: []string{"bigqueryreservation.googleapis.com/*"}}).Outside("gcp", []string{plainReservation, "bigquery.datasets.get"}); !reflect.DeepEqual(out, []string{plainReservation}) {
		t.Errorf("deny the reservation address, and the plain names: outside %v", out)
	}
	// A deny pattern written with the address that is named after the service speaks of the
	// service's permissions under every spelling: the plain names, and the names under another
	// address that Google's list says belongs to the service.
	if out := (&Ceiling{Deny: []string{"bigquery.googleapis.com/*"}}).Outside("gcp", []string{reservation, plainReservation, "bigquery.datasets.get", "storage.buckets.get"}); !reflect.DeepEqual(out, []string{"bigquery.datasets.get", plainReservation, reservation}) {
		t.Errorf("deny bigquery.googleapis.com/*: outside %v", out)
	}
	// A partner's address is another product than Google's of a like name. Denying the one
	// does not deny the other.
	if out := (&Ceiling{Deny: []string{"cloudvolumesgcp-api.netapp.com/*"}}).Outside("gcp", []string{"netapp.storagePools.create", "netapp.volumes.create", "cloudvolumesgcp-api.netapp.com/volumes.create"}); !reflect.DeepEqual(out, []string{"cloudvolumesgcp-api.netapp.com/volumes.create"}) {
		t.Errorf("deny the partner's address: outside %v", out)
	}
	// An allow pattern is read narrowly: for a service, it allows the names of that service's
	// own address, and not those of another address that the list pairs with it.
	if out := (&Ceiling{Allow: []string{"bigquery.*"}}).Outside("gcp", []string{reservation, plainReservation}); !reflect.DeepEqual(out, []string{reservation}) {
		t.Errorf("allow bigquery.*: outside %v", out)
	}
	// An allow pattern for a service does not allow what merely begins with the service's name:
	// an address is not a service. Only a pattern that begins with a wildcard speaks of names
	// with any address.
	stranger := "compute.evil.example/instances.delete"
	for pattern, allowed := range map[string]bool{"compute.*": false, "compute.evil.*": false, "*": true, "*.delete": true, "compute.evil.example/*": true} {
		if got := len((&Ceiling{Allow: []string{pattern}}).Outside("gcp", []string{stranger})) == 0; got != allowed {
			t.Errorf("allow %s, and %s: allowed %v, want %v", pattern, stranger, got, allowed)
		}
	}
	// A deny pattern is read the other way: denying compute.* denies that name too.
	if out := (&Ceiling{Deny: []string{"compute.*"}}).Outside("gcp", []string{stranger}); len(out) != 1 {
		t.Errorf("deny compute.*, and %s: outside %v", stranger, out)
	}
	// An allow pattern for iam still allows the names under the address named after iam.
	if out := (&Ceiling{Allow: []string{"iam.*"}}).Outside("gcp", []string{"iam.googleapis.com/workloadIdentityPools.get", "iam.roles.get"}); len(out) != 0 {
		t.Errorf("allow iam.*: outside %v", out)
	}
	// A deny pattern whose own address has a wildcard is about the names written with an
	// address. Of the plain names it speaks only of those the list also has with an address,
	// which are the same permissions. It does not deny everything.
	for pattern, want := range map[string][]string{
		"*.googleapis.com/*": {"iam.googleapis.com/workloadIdentityPools.get", "iam.workloadIdentityPools.create"},
		"*/*":                {"iam.googleapis.com/workloadIdentityPools.get", "iam.workloadIdentityPools.create"},
		"*.googleapis.com/workloadIdentityPools.*": {"iam.googleapis.com/workloadIdentityPools.get", "iam.workloadIdentityPools.create"},
	} {
		got := (&Ceiling{Deny: []string{pattern}}).Outside("gcp", []string{"storage.buckets.get", "iam.googleapis.com/workloadIdentityPools.get", "pubsub.topics.create", "iam.workloadIdentityPools.create", "iam.roles.get"})
		if !reflect.DeepEqual(got, want) {
			t.Errorf("deny %s: outside %v, want %v", pattern, got, want)
		}
	}
	// A pattern that names one address outright speaks of every plain name of the service of
	// that name, also of one that is newer than the list.
	if out := (&Ceiling{Deny: []string{"iam.googleapis.com/*"}}).Outside("gcp", []string{"iam.newthings.get", "storage.buckets.get"}); !reflect.DeepEqual(out, []string{"iam.newthings.get"}) {
		t.Errorf("deny iam.googleapis.com/*, and a plain name the list does not have: outside %v", out)
	}
	// On another platform a name is what it is.
	if got := otherNames("aws", "iam.googleapis.com/x.y", "iam.googleapis.com/*", true); !reflect.DeepEqual(got, []string{"iam.googleapis.com/x.y"}) {
		t.Errorf("on AWS: %v", got)
	}
	if got := otherNames("gcp", "storage.buckets.get", "storage.googleapis.com/*", false); !reflect.DeepEqual(got, []string{"storage.buckets.get"}) {
		t.Errorf("a name with no slash, for an allow pattern: %v", got)
	}
}

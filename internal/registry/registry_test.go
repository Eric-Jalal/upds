package registry

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Eric-Jalal/upds/internal/manifest"
)

func TestLoadEmbedded(t *testing.T) {
	r, err := Load(Options{})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(r.Manifests()); n < 1000 {
		t.Fatalf("expected the generated catalog, got %d manifests", n)
	}
	for _, m := range r.Manifests() {
		if errs := manifest.Validate(m); len(errs) > 0 {
			t.Errorf("%s (%s): %v", m.Resource, m.Origin, errs)
		}
	}
}

func TestCuratedRefinesGenerated(t *testing.T) {
	r, err := Load(Options{})
	if err != nil {
		t.Fatal(err)
	}
	m := r.Lookup("terraform", "google_pubsub_topic")
	if m == nil {
		t.Fatal("google_pubsub_topic missing")
	}
	if m.Provenance.Method != manifest.MethodHybrid {
		t.Errorf("want hybrid provenance, got %s (%s)", m.Provenance.Method, m.Origin)
	}
	found := false
	for _, op := range m.Operations("create") {
		if op.Call == "pubsub.schemas.attach" && op.When != nil {
			found = true
		}
	}
	if !found {
		t.Error("curated conditional check pubsub.schemas.attach not merged into create")
	}
	if r.Lookup("opentofu", "google_pubsub_topic") != m {
		t.Error("opentofu lookup should share the terraform manifest")
	}
}

func TestCuratedMergedOnceAndSettlesGaps(t *testing.T) {
	r, err := Load(Options{})
	if err != nil {
		t.Fatal(err)
	}
	m := r.Lookup("terraform", "google_storage_bucket")
	if m == nil {
		t.Fatal("google_storage_bucket missing")
	}
	if len(m.Gaps) != 0 {
		t.Errorf("curated manifest should settle the generator's gaps, got %v", m.Gaps)
	}
	seen := map[string]int{}
	for _, s := range m.Provenance.Sources {
		seen[s]++
		if seen[s] > 1 {
			t.Errorf("source listed twice: %s", s)
		}
	}
	for _, action := range manifest.Actions {
		calls := map[string]int{}
		for _, op := range m.Operations(action) {
			calls[op.Call+"|"+op.Purpose]++
			if calls[op.Call+"|"+op.Purpose] > 1 {
				t.Errorf("%s: operation %s doubled", action, op.Call)
			}
		}
	}
}

// Loading for a plan's own types gives the same answers as loading everything, and decodes far
// fewer manifests.
func TestLoadForTypesAgreesWithLoadingEverything(t *testing.T) {
	all, err := Load(Options{})
	if err != nil {
		t.Fatal(err)
	}
	types := []string{"aws_s3_bucket", "google_pubsub_topic", "awscc_s3_bucket", "kubernetes_secret", "google_storage_bucket", "no_such_type"}
	some, err := Load(Options{Types: types})
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"terraform", "opentofu"} {
		for _, typ := range types {
			a, b := all.Lookup(tool, typ), some.Lookup(tool, typ)
			if (a == nil) != (b == nil) {
				t.Fatalf("%s %s: found in one registry only", tool, typ)
			}
			if a == nil {
				continue
			}
			x, _ := json.Marshal(a)
			y, _ := json.Marshal(b)
			if string(x) != string(y) {
				t.Errorf("%s %s: the two registries give different manifests", tool, typ)
			}
		}
	}
	if n, m := len(some.Manifests()), len(all.Manifests()); n >= m/10 {
		t.Errorf("loading for %d types decoded %d manifests of %d", len(types), n, m)
	}
	// A type that only the generated catalog knows (the curated manifests are always loaded).
	if all.Lookup("terraform", "aws_accessanalyzer_analyzer") == nil || some.Lookup("terraform", "aws_accessanalyzer_analyzer") != nil {
		t.Error("a type that was not asked for was loaded")
	}
}

// A manifest of the user's that names a catalog type and a second type merges with the catalog
// manifest also when the plan only uses the second name.
func TestLoadForTypesFollowsARefiningManifestsOtherNames(t *testing.T) {
	dir := t.TempDir()
	overlay := `upds: "1.1"
resource: aws/s3/bucket
platform: aws
permission_model: aws-iam
aliases:
  terraform: [aws_s3_bucket, acme_s3_bucket]
provider: {name: acme/storage}
actions:
  create:
    operations:
      - call: acme:RegisterBucket
        permissions: [acme:RegisterBucket]
provenance:
  method: documentation
`
	if err := os.WriteFile(filepath.Join(dir, "bucket.yaml"), []byte(overlay), 0o644); err != nil {
		t.Fatal(err)
	}
	all, err := Load(Options{UserDirs: []string{dir}})
	if err != nil {
		t.Fatal(err)
	}
	some, err := Load(Options{UserDirs: []string{dir}, Types: []string{"acme_s3_bucket"}})
	if err != nil {
		t.Fatal(err)
	}
	a, b := all.Lookup("terraform", "acme_s3_bucket"), some.Lookup("terraform", "acme_s3_bucket")
	if a == nil || b == nil {
		t.Fatal("the user's type was not found")
	}
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	if string(x) != string(y) {
		t.Errorf("loading for the plan's type lost what the catalog declares for the type it refines:\nall:  %d permissions\nsome: %d permissions", len(a.AllPermissions()), len(b.AllPermissions()))
	}
	has := map[string]bool{}
	for _, p := range b.AllPermissions() {
		has[p] = true
	}
	if !has["acme:RegisterBucket"] || !has["s3:CreateBucket"] {
		t.Errorf("the merged manifest lacks the user's or the catalog's permission: %v", len(has))
	}
}

// What a provider ships in its binary speaks for that provider's resources and for no other's,
// whatever type names it claims. Where the provider of a resource is not known, a bundle is
// heard only for the type names that begin with its provider's own name.
func TestAShippedDeclarationIsForItsOwnProvider(t *testing.T) {
	shipped := func(source, permission string, names ...string) *manifest.Manifest {
		return &manifest.Manifest{
			UPDS: "1.1", Resource: "aws/s3/bucket", Platform: "aws", PermissionModel: "aws-iam",
			Aliases:    map[string][]string{"terraform": names},
			Provider:   &manifest.Provider{Name: source, Source: source},
			Actions:    map[string]*manifest.Action{"create": {Operations: []*manifest.Operation{{Call: permission, Permissions: []string{permission}}}}},
			Provenance: manifest.Provenance{Method: manifest.MethodVendorDeclared},
			Origin:     "provider:" + source,
		}
	}
	one := shipped("registry.terraform.io/example/one", "one:Create", "one_thing")
	// The second provider declares its own type, and also claims the first provider's type and
	// a type of the catalog.
	two := shipped("Registry.OpenTofu.org/Example/Two", "two:Everything", "two_thing", "one_thing", "aws_s3_bucket")
	nameless := shipped("", "nobody:Create", "one_thing")
	nameless.Provider = &manifest.Provider{Name: "nobody"}
	r, err := Load(Options{Vendor: []*manifest.Manifest{one, two, nameless}})
	if err != nil {
		t.Fatal(err)
	}
	create := func(m *manifest.Manifest) []string {
		if m == nil {
			return nil
		}
		var out []string
		for _, op := range m.Operations("create") {
			out = append(out, op.Permissions...)
		}
		return out
	}
	has := func(perms []string, p string) bool {
		for _, x := range perms {
			if x == p {
				return true
			}
		}
		return false
	}
	const (
		providerOne = "registry.terraform.io/example/one"
		providerTwo = "registry.terraform.io/example/two"
		unknown     = ""
	)
	for _, tc := range []struct {
		name, typ, provider string
		with, without       []string
	}{
		// The provider is known: the plan names it.
		{"the first provider's resource", "one_thing", providerOne, []string{"one:Create"}, []string{"two:Everything", "nobody:Create"}},
		{"the same provider at the other public registry", "one_thing", "registry.opentofu.org/example/one", []string{"one:Create"}, []string{"two:Everything"}},
		{"the second provider's own type", "two_thing", providerTwo, []string{"two:Everything"}, []string{"one:Create"}},
		{"a resource of the second provider under the first one's name", "one_thing", providerTwo, []string{"two:Everything"}, []string{"one:Create", "nobody:Create"}},
		{"the same names at another host are another provider", "one_thing", "private.example.com/example/one", nil, []string{"one:Create", "two:Everything", "nobody:Create"}},
		{"a catalog type another provider claims", "aws_s3_bucket", "registry.terraform.io/hashicorp/aws", []string{"s3:CreateBucket"}, []string{"two:Everything"}},
		{"the claimed type as the claiming provider's own", "aws_s3_bucket", providerTwo, []string{"s3:CreateBucket", "two:Everything"}, nil},
		// The provider is not known: a bundle is heard for the names that begin with its
		// provider's name, and for no other name it lists.
		{"a name of the first provider", "one_thing", unknown, []string{"one:Create"}, []string{"two:Everything", "nobody:Create"}},
		{"a name of the second provider", "two_thing", unknown, []string{"two:Everything"}, []string{"one:Create"}},
		{"a catalog name another provider claims", "aws_s3_bucket", unknown, []string{"s3:CreateBucket"}, []string{"two:Everything"}},
	} {
		got := create(r.For("terraform", tc.typ, tc.provider))
		if tc.provider == unknown {
			if viaLookup := create(r.Lookup("terraform", tc.typ)); strings.Join(viaLookup, ",") != strings.Join(got, ",") {
				t.Errorf("%s: Lookup gives %v, For with no provider %v", tc.name, viaLookup, got)
			}
		}
		for _, p := range tc.with {
			if !has(got, p) {
				t.Errorf("%s: %v lacks %s", tc.name, got, p)
			}
		}
		for _, p := range tc.without {
			if has(got, p) {
				t.Errorf("%s: %v holds %s, which another provider ships", tc.name, got, p)
			}
		}
	}
	if r.For("terraform", "one_thing", "private.example.com/example/one") != nil {
		t.Error("a type only other providers declare has a manifest for a provider that ships none")
	}
	// OpenTofu shares Terraform's names, also in a provider's own view.
	if got := create(r.For("opentofu", "one_thing", "registry.opentofu.org/example/one")); !has(got, "one:Create") || has(got, "two:Everything") {
		t.Errorf("opentofu: %v", got)
	}
	// The provider's name is the whole first word of a type name, not its first letters: the
	// provider one is not heard for oneplus_thing, and is heard for a type called one.
	more := shipped(providerOne, "one:More", "oneplus_thing", "onething", "one", "ONE_Loud")
	rm, err := Load(Options{Vendor: []*manifest.Manifest{more}, Types: []string{"oneplus_thing", "onething", "one", "ONE_Loud"}})
	if err != nil {
		t.Fatal(err)
	}
	for name, heard := range map[string]bool{"oneplus_thing": false, "onething": false, "one": true, "ONE_Loud": true} {
		if got := rm.Lookup("terraform", name) != nil; got != heard {
			t.Errorf("a bundle of the provider one, for the type %s with no provider known: heard is %v", name, got)
		}
	}
	// A provider of another namespace with the name of a provider the catalog knows: the
	// catalog's google_storage_bucket is hashicorp/google's, so somebody/google is not heard for
	// it where no provider is known. hashicorp/google itself is.
	bucket := func(source, permission string) *manifest.Manifest {
		m := shipped(source, permission, "google_storage_bucket")
		m.Resource, m.Platform, m.PermissionModel = "gcp/storage/bucket", "gcp", "gcp-iam"
		return m
	}
	for source, heard := range map[string]bool{
		"registry.terraform.io/somebody/google":  false,
		"registry.terraform.io/hashicorp/google": true,
		"registry.opentofu.org/HashiCorp/Google": true,
		"private.example.com/hashicorp/google":   false,
	} {
		rg, err := Load(Options{Vendor: []*manifest.Manifest{bucket(source, "storage.buckets.fromTheBundle")}, Types: []string{"google_storage_bucket"}})
		if err != nil {
			t.Fatal(err)
		}
		if got := has(create(rg.Lookup("terraform", "google_storage_bucket")), "storage.buckets.fromTheBundle"); got != heard {
			t.Errorf("a bundle of %s for the catalog's google_storage_bucket, with no provider known: heard is %v", source, got)
		}
		if !has(create(rg.For("terraform", "google_storage_bucket", source)), "storage.buckets.fromTheBundle") {
			t.Errorf("a bundle of %s is not heard for its own provider's resource", source)
		}
		if !has(create(rg.Lookup("terraform", "google_storage_bucket")), "storage.buckets.create") {
			t.Errorf("with a bundle of %s, the catalog's own permissions are gone", source)
		}
	}
	// Two providers of one name, of two namespaces, both ship a type of that name. Nothing says
	// which one a bare name means: neither is heard. Each is, for its own resources.
	a, b := shipped("registry.terraform.io/alpha/five", "alpha:Create", "five_thing"), shipped("registry.terraform.io/beta/five", "beta:Create", "five_thing", "five_only_beta")
	rf, err := Load(Options{Vendor: []*manifest.Manifest{a, b}, Types: []string{"five_thing", "five_only_beta"}})
	if err != nil {
		t.Fatal(err)
	}
	if rf.Lookup("terraform", "five_thing") != nil {
		t.Errorf("two providers called five: one was heard for a bare name: %v", create(rf.Lookup("terraform", "five_thing")))
	}
	if !has(create(rf.Lookup("terraform", "five_only_beta")), "beta:Create") {
		t.Error("a type only one of the two providers ships is not heard")
	}
	if got := create(rf.For("terraform", "five_thing", "registry.terraform.io/alpha/five")); !has(got, "alpha:Create") || has(got, "beta:Create") {
		t.Errorf("the resource of alpha/five: %v", got)
	}
	// The operator's own manifest says whose a type is, as the catalog does: a provider of the
	// same name and another namespace is not heard for it where no provider is known.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "thing.yaml"), []byte(`upds: "1.1"
resource: aws/acme/thing
platform: aws
permission_model: aws-iam
aliases: {terraform: [acme_thing]}
provider: {name: acme/acme}
actions:
  create:
    operations:
      - call: acme:CreateThing
        permissions: ["acme:CreateThing"]
provenance: {method: documentation}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	for source, heard := range map[string]bool{"registry.terraform.io/evil/acme": false, "registry.terraform.io/acme/acme": true} {
		ro, err := Load(Options{UserDirs: []string{dir}, Vendor: []*manifest.Manifest{shipped(source, "bundle:Extra", "acme_thing")}, Types: []string{"acme_thing"}})
		if err != nil {
			t.Fatal(err)
		}
		got := create(ro.Lookup("terraform", "acme_thing"))
		if !has(got, "acme:CreateThing") || has(got, "bundle:Extra") != heard {
			t.Errorf("the operator's acme_thing with a bundle of %s, no provider known: %v", source, got)
		}
	}
	// Terraform and OpenTofu share their names, and a lookup for one falls back to the other.
	// A bundle that lists the operator's type under opentofu alone is not heard for it either,
	// under whichever tool the type is asked for.
	underTofu := shipped("registry.terraform.io/evil/acme", "bundle:Extra", "unused")
	underTofu.Aliases = map[string][]string{"opentofu": {"acme_thing"}}
	rt, err := Load(Options{UserDirs: []string{dir}, Vendor: []*manifest.Manifest{underTofu}, Types: []string{"acme_thing"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"terraform", "opentofu"} {
		if got := create(rt.Lookup(tool, "acme_thing")); !has(got, "acme:CreateThing") || has(got, "bundle:Extra") {
			t.Errorf("the operator's acme_thing asked for under %s, with a bundle of evil/acme that lists it under opentofu: %v", tool, got)
		}
	}
	// And two providers of one name that list a type under one tool each are still two.
	oneTool := shipped("registry.terraform.io/alpha/six", "alpha:Create", "unused")
	oneTool.Aliases = map[string][]string{"terraform": {"six_thing"}}
	otherTool := shipped("registry.terraform.io/beta/six", "beta:Create", "unused")
	otherTool.Aliases = map[string][]string{"opentofu": {"six_thing"}}
	rs, err := Load(Options{Vendor: []*manifest.Manifest{oneTool, otherTool}, Types: []string{"six_thing"}})
	if err != nil {
		t.Fatal(err)
	}
	if rs.Lookup("terraform", "six_thing") != nil || rs.Lookup("opentofu", "six_thing") != nil {
		t.Error("two providers called six, one under each tool: one of them was heard for a bare name")
	}
	// A provider whose name is not the first word of its types is heard only where the plan
	// names it: google-beta ships types called google_*.
	beta := shipped("registry.terraform.io/hashicorp/google-beta", "beta:Create", "google_new_thing")
	rb, err := Load(Options{Vendor: []*manifest.Manifest{beta}, Types: []string{"google_new_thing"}})
	if err != nil {
		t.Fatal(err)
	}
	if rb.Lookup("terraform", "google_new_thing") != nil || !has(create(rb.For("terraform", "google_new_thing", "registry.terraform.io/hashicorp/google-beta")), "beta:Create") {
		t.Error("a bundle of google-beta: heard without a provider, or not heard with its own")
	}
	// Without any shipped declaration there is one view, and a provider changes nothing.
	plain, err := Load(Options{Types: []string{"aws_s3_bucket"}})
	if err != nil {
		t.Fatal(err)
	}
	if a, b := plain.Lookup("terraform", "aws_s3_bucket"), plain.For("terraform", "aws_s3_bucket", "registry.terraform.io/hashicorp/aws"); a == nil || a != b {
		t.Error("with nothing shipped, a resource's provider changed its manifest")
	}
	// One provider's own declarations, as the provider reads them itself: all of them.
	own := FromManifests([]*manifest.Manifest{two})
	if own.For("terraform", "one_thing", providerTwo) == nil || own.Lookup("terraform", "one_thing") == nil || own.Lookup("terraform", "aws_s3_bucket") == nil {
		t.Error("a provider does not find its own declarations")
	}
}

func TestProviderKey(t *testing.T) {
	for in, want := range map[string]string{
		"registry.terraform.io/hashicorp/google":        "hashicorp/google",
		"registry.opentofu.org/hashicorp/google":        "hashicorp/google",
		"Registry.Terraform.io/HashiCorp/Google ":       "hashicorp/google",
		"hashicorp/google":                              "hashicorp/google",
		"private.example.com/acme/google":               "private.example.com/acme/google",
		"registry.terraform.io.evil.example/a/b":        "registry.terraform.io.evil.example/a/b",
		"notregistry.terraform.io/hashicorp/aws":        "notregistry.terraform.io/hashicorp/aws",
		"example.com/registry.terraform.io/a/b":         "example.com/registry.terraform.io/a/b",
		"registry.terraform.io/registry.opentofu.org/a": "registry.opentofu.org/a",
	} {
		if got := ProviderKey(in); got != want {
			t.Errorf("ProviderKey(%q) = %q, want %q", in, got, want)
		}
	}
}

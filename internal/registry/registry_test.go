package registry

import (
	"encoding/json"
	"os"
	"path/filepath"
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
// whatever type names it claims. Two providers can both have a type of one name.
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
	one := shipped("registry.terraform.io/example/one", "one:Create", "example_thing")
	// The second provider claims its own type, the first provider's type and a type of the catalog.
	two := shipped("Registry.OpenTofu.org/Example/Two", "two:Everything", "example_thing", "aws_s3_bucket")
	nameless := shipped("", "nobody:Create", "example_thing")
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
	for _, tc := range []struct {
		name, typ, provider string
		with, without       []string
	}{
		{"the first provider's resource", "example_thing", "registry.terraform.io/example/one", []string{"one:Create"}, []string{"two:Everything", "nobody:Create"}},
		{"the same provider at the other public registry", "example_thing", "registry.opentofu.org/example/one", []string{"one:Create"}, []string{"two:Everything"}},
		{"the second provider's resource, in another case", "example_thing", "registry.terraform.io/example/two", []string{"two:Everything"}, []string{"one:Create", "nobody:Create"}},
		{"the same names at another host are another provider", "example_thing", "private.example.com/example/one", nil, []string{"one:Create", "two:Everything", "nobody:Create"}},
		{"a catalog type another provider claims", "aws_s3_bucket", "registry.terraform.io/hashicorp/aws", []string{"s3:CreateBucket"}, []string{"two:Everything"}},
		{"the claimed type as the claiming provider's own", "aws_s3_bucket", "registry.terraform.io/example/two", []string{"s3:CreateBucket", "two:Everything"}, nil},
	} {
		got := create(r.For("terraform", tc.typ, tc.provider))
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
	if r.For("terraform", "example_thing", "private.example.com/example/one") != nil {
		t.Error("a type only other providers declare has a manifest for a provider that ships none")
	}
	// A caller that knows no provider sees what every provider ships for the name.
	for _, m := range []*manifest.Manifest{r.Lookup("terraform", "example_thing"), r.For("terraform", "example_thing", "")} {
		if got := create(m); !has(got, "one:Create") || !has(got, "two:Everything") || !has(got, "nobody:Create") {
			t.Errorf("without a provider: %v", got)
		}
	}
	// OpenTofu shares Terraform's names, also in a provider's own view.
	if got := create(r.For("opentofu", "example_thing", "registry.opentofu.org/example/one")); !has(got, "one:Create") || has(got, "two:Everything") {
		t.Errorf("opentofu: %v", got)
	}
	// Without any shipped declaration there is one view, and a provider changes nothing.
	plain, err := Load(Options{Types: []string{"aws_s3_bucket"}})
	if err != nil {
		t.Fatal(err)
	}
	if a, b := plain.Lookup("terraform", "aws_s3_bucket"), plain.For("terraform", "aws_s3_bucket", "registry.terraform.io/hashicorp/aws"); a == nil || a != b {
		t.Error("with nothing shipped, a resource's provider changed its manifest")
	}
	// One provider's own declarations, as the provider reads them itself.
	own := FromManifests([]*manifest.Manifest{one})
	if own.For("terraform", "example_thing", "registry.terraform.io/example/one") == nil || own.Lookup("terraform", "example_thing") == nil {
		t.Error("a provider does not find its own declaration")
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

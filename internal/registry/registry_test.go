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

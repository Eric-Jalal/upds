package registry

import (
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

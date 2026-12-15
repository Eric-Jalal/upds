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

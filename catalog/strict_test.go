package catalog_test

import (
	"io/fs"
	"testing"

	"github.com/Eric-Jalal/upds/catalog"
	"github.com/Eric-Jalal/upds/internal/manifest"
)

// The catalogs are compiled in and read quickly when a program starts. Here every line of them
// is read as strictly as a manifest from anywhere else, and held to the rules of the format: no
// member the format does not have, none under another spelling, none twice, none null.
func TestEveryCatalogLineReadsStrictly(t *testing.T) {
	names, err := fs.Glob(catalog.Files, "*.jsonl")
	if err != nil || len(names) < 3 {
		t.Fatalf("the catalogs: %v, %v", names, err)
	}
	total := 0
	for _, name := range names {
		f, err := catalog.Files.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		ms, err := manifest.ParseJSONL(f, name)
		f.Close()
		if err != nil {
			t.Fatalf("%s does not read strictly: %v", name, err)
		}
		for _, m := range ms {
			if errs := manifest.Validate(m); len(errs) > 0 {
				t.Errorf("%s: %s: %v", name, m.Resource, errs)
			}
		}
		total += len(ms)
	}
	if total < 4000 {
		t.Errorf("%d manifests in the catalogs: some are gone", total)
	}
}

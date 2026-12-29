package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNumber(t *testing.T) {
	for in, want := range map[float64]string{0: "0", 7: "7", 53: "53", 1000: "1,000", 14329: "14,329", 10316880: "10,316,880", 0.07: "0.07", 1.02: "1.02", 2.6: "2.6", 0.5: "0.5", -1200: "-1,200"} {
		if got := number(in); got != want {
			t.Errorf("number(%v) = %q, want %q", in, got, want)
		}
	}
}

func TestPrettyCutsLongListsAndKeepsAngleBrackets(t *testing.T) {
	got := pretty([]byte(`{"expression":"request.time < timestamp(\"x\")","perms":["a","b","c","d","e","f","g"]}`))
	if !strings.Contains(got, `request.time < timestamp`) {
		t.Errorf("the comparison sign was escaped:\n%s", got)
	}
	if !strings.Contains(got, `"… and 3 more"`) || strings.Contains(got, `"e"`) {
		t.Errorf("a list of seven strings should keep four and say three more:\n%s", got)
	}
	if pretty(nil) != "" {
		t.Error("an empty body should print nothing")
	}
}

// The whole site builds from the repository, and the build checks its own numbers against the
// tool. This is the test that fails when a page quotes something the tool no longer produces.
func TestSiteBuilds(t *testing.T) {
	out := t.TempDir()
	if err := build(filepath.Join("..", ".."), filepath.Join("..", "..", "site"), out); err != nil {
		t.Fatal(err)
	}
	for _, p := range pages {
		b, err := os.ReadFile(filepath.Join(out, p.Slug+".html"))
		if err != nil {
			t.Fatal(err)
		}
		page := string(b)
		for _, bad := range []string{"<no value>", "%!", "style=\"", "ZgotmplZ"} {
			if strings.Contains(page, bad) {
				t.Errorf("%s.html contains %q", p.Slug, bad)
			}
		}
		if !strings.Contains(page, "<title>"+p.Title+"</title>") {
			t.Errorf("%s.html has no title", p.Slug)
		}
	}
	if _, err := os.Stat(filepath.Join(out, "static", "site.css")); err != nil {
		t.Error(err)
	}
}

func TestEveryFactHasASource(t *testing.T) {
	f, err := newFigures(filepath.Join("..", ".."), filepath.Join("..", "..", "site", "data"))
	if err != nil {
		t.Fatal(err)
	}
	for key, v := range f.facts {
		if strings.TrimSpace(v.Source) == "" {
			t.Errorf("fact %q has no source", key)
		}
	}
}

func TestCleanURLs(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{"index.html": "front", "run.html": "run", "a.css": "css"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	srv := httptest.NewServer(cleanURLs(dir))
	defer srv.Close()
	for path, want := range map[string]string{"/": "front", "/run": "run", "/a.css": "css"} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 16)
		n, _ := resp.Body.Read(buf)
		resp.Body.Close()
		if resp.StatusCode != 200 || string(buf[:n]) != want {
			t.Errorf("GET %s = %d %q, want 200 %q", path, resp.StatusCode, buf[:n], want)
		}
	}
	if resp, _ := http.Get(srv.URL + "/missing"); resp.StatusCode != 404 {
		t.Errorf("GET /missing = %d, want 404", resp.StatusCode)
	}
}

package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCollectNamesFilesAndSkipsLocalHelpers(t *testing.T) {
	dir := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(dir, "static"), 0o755))
	must(os.WriteFile(filepath.Join(dir, "index.html"), []byte("front"), 0o644))
	must(os.WriteFile(filepath.Join(dir, "static", "site.css"), []byte("css"), 0o644))
	must(os.WriteFile(filepath.Join(dir, "_phone.html"), []byte("a local helper"), 0o644))
	must(os.WriteFile(filepath.Join(dir, ".DS_Store"), []byte("x"), 0o644))
	files, bodies, err := collect(dir)
	must(err)
	if len(files) != 2 || files["/index.html"] == "" || files["/static/site.css"] == "" {
		t.Fatalf("collected %v", files)
	}
	for path, hash := range files {
		if len(hash) != 64 || len(bodies[hash]) == 0 {
			t.Errorf("%s: hash %q, %d bytes", path, hash, len(bodies[hash]))
		}
	}
}

func TestQuotaProjectHeader(t *testing.T) {
	for _, tc := range []struct{ quota, want string }{{"p", "p"}, {"", ""}} {
		var got string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got = r.Header.Get("X-Goog-User-Project")
			if r.Header.Get("Authorization") != "Bearer t" {
				t.Error("the token was not sent")
			}
		}))
		c := &client{token: "t", quotaProject: tc.quota, http: srv.Client()}
		if err := c.call(http.MethodPost, srv.URL+"/x", map[string]any{}, nil); err != nil {
			t.Fatal(err)
		}
		srv.Close()
		if got != tc.want {
			t.Errorf("quota project %q: header %q, want %q", tc.quota, got, tc.want)
		}
	}
}

func TestErrorsNeverHoldTheToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "denied for "+r.Header.Get("Authorization"), http.StatusForbidden)
	}))
	defer srv.Close()
	c := &client{token: "very-secret", http: srv.Client()}
	err := c.call(http.MethodPost, srv.URL+"/x", map[string]any{}, nil)
	if err == nil {
		t.Fatal("a refused request gave no error")
	}
	if strings.Contains(err.Error(), "very-secret") {
		t.Errorf("the error holds the token: %v", err)
	}
}

func TestHeaders(t *testing.T) {
	plain, hidden := headers(false), headers(true)
	if _, ok := plain[0].Headers["X-Robots-Tag"]; ok {
		t.Error("the site is hidden from search engines without -noindex")
	}
	if hidden[0].Headers["X-Robots-Tag"] != "noindex, nofollow" {
		t.Error("-noindex does not set the header")
	}
	policy := plain[0].Headers["Content-Security-Policy"]
	for _, want := range []string{"default-src 'none'", "script-src 'self'", "style-src 'self'", "frame-ancestors 'none'"} {
		if !strings.Contains(policy, want) {
			t.Errorf("the content policy lacks %q", want)
		}
	}
	if strings.Contains(policy, "unsafe") {
		t.Error("the content policy allows inline code")
	}
	last := plain[len(plain)-1]
	if last.Glob != "/static/fonts/**" || !strings.Contains(last.Headers["Cache-Control"], "immutable") {
		t.Errorf("fonts should come last and be cached for good: %+v", last)
	}
}

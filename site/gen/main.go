// Command gen builds the documentation site.
//
//	go run ./site/gen                 # writes site/dist
//	go run ./site/gen -serve 127.0.0.1:8787    # builds, then serves it the way the host does (clean URLs)
//
// Every page is a template in site/pages. Figures are drawn here from data, so a number in a
// picture is the number in the data file or in the tool's own output.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// page is one entry of the site map, in reading order.
type page struct {
	Slug  string // file name without extension; "index" is the front page
	Nav   string // label in the navigation, empty to leave it out
	Title string
	About string // one sentence for search results and link previews
}

var pages = []page{
	{"index", "", "UPDS: declare before you deploy", "An open specification for the permissions behind infrastructure changes: declared by providers, derived from the plan, granted to one run."},
	{"run", "One run", "One run, minute by minute", "What every party does and holds during one deployment with UPDS, with the tool's real output at each step."},
	{"manifest", "Manifests", "The permission manifest", "What a provider declares about each resource type, how a declaration reaches a runner, how complete the catalogs are, and how a declaration is checked against what the provider really does."},
	{"grant", "Grants", "The grant, on every platform", "The four parts that turn an approved permission list into a grant for one run, the platform API calls behind them, and what each platform still lacks."},
	{"scale", "At scale", "UPDS at scale", "Where each part of UPDS sits in an organisation with many teams, accounts, projects and clusters, and how approval is kept from becoming a queue."},
	{"security", "Security", "Security of UPDS", "What an attacker in a pipeline gets with UPDS and when, what each safeguard stops, what the design does not solve, and what an auditor can be shown."},
	{"spec", "Specification", "The specification of UPDS", "The three documents of UPDS as numbered rules, the conformance cases that hold an implementation in any language to them, and how the specification changes."},
	{"adopt", "Adoption", "Adopting UPDS", "What each party would have to do to adopt UPDS: provider authors, cloud vendors, Terraform and OpenTofu, CI systems and platform teams."},
	{"404", "", "Not found", "There is nothing at this address."},
}

type view struct {
	Page  page
	Pages []page
	Built string
}

func (v view) Path() string {
	if v.Page.Slug == "index" {
		return "/"
	}
	return "/" + v.Page.Slug
}

func main() {
	repo := flag.String("repo", ".", "the root of the repository: the examples are read from it")
	root := flag.String("root", "site", "the site's source directory")
	out := flag.String("out", "site/dist", "where to write the built site")
	serve := flag.String("serve", "", "after building, serve the site on this address")
	flag.Parse()

	if err := build(*repo, *root, *out); err != nil {
		log.Fatal(err)
	}
	if *serve == "" {
		return
	}
	log.Printf("serving %s on http://%s", *out, *serve)
	log.Fatal(http.ListenAndServe(*serve, cleanURLs(*out)))
}

// marker is a file every built site holds. A directory without it is never deleted.
const marker = ".upds-site"

// build writes the whole site next to out and puts it in place only when every page was built,
// so that out never holds half a site. It replaces out only if out is a previous build.
func build(repo, root, out string) error {
	if err := replaceable(out); err != nil {
		return err
	}
	figs, err := newFigures(repo, filepath.Join(root, "data"))
	if err != nil {
		return err
	}
	layout, err := os.ReadFile(filepath.Join(root, "layout.html"))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(filepath.Dir(out), ".site-build-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp) // a no-op once tmp has been moved into place
	for _, p := range pages {
		src, err := os.ReadFile(filepath.Join(root, "pages", p.Slug+".html"))
		if err != nil {
			return err
		}
		t, err := template.New("layout").Funcs(figs.funcs()).Parse(string(layout))
		if err != nil {
			return fmt.Errorf("layout: %w", err)
		}
		if _, err := t.New(p.Slug).Parse(string(src)); err != nil {
			return fmt.Errorf("%s: %w", p.Slug, err)
		}
		var buf bytes.Buffer
		if err := t.ExecuteTemplate(&buf, "layout", view{Page: p, Pages: pages}); err != nil {
			return fmt.Errorf("%s: %w", p.Slug, err)
		}
		if err := os.WriteFile(filepath.Join(tmp, p.Slug+".html"), buf.Bytes(), 0o644); err != nil {
			return err
		}
	}
	if err := copyTree(filepath.Join(root, "static"), filepath.Join(tmp, "static")); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(tmp, marker), []byte("built by site/gen\n"), 0o644); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o755); err != nil {
		return err
	}
	if err := os.RemoveAll(out); err != nil {
		return err
	}
	return os.Rename(tmp, out)
}

// replaceable reports whether out may be replaced: it does not exist, it is empty, or a
// previous build left its marker in it. Anything else, such as the repository or the site's own
// sources, is refused.
func replaceable(out string) error {
	entries, err := os.ReadDir(out)
	if os.IsNotExist(err) || (err == nil && len(entries) == 0) {
		return nil
	}
	if err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(out, marker)); err != nil {
		return fmt.Errorf("site: %s exists and is not a built site (it has no %s file): not replacing it", out, marker)
	}
	return nil
}

func copyTree(from, to string) error {
	return filepath.WalkDir(from, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(from, path)
		dst := filepath.Join(to, rel)
		if d.IsDir() {
			return os.MkdirAll(dst, 0o755)
		}
		if strings.HasPrefix(d.Name(), ".") {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(dst, b, 0o644)
	})
}

// cleanURLs serves a built site the way the host does: /how is how.html, / is index.html. It
// serves files of the site only: the path is cleaned first, and opened through http.Dir, which
// refuses to leave its directory.
func cleanURLs(dir string) http.Handler {
	site := http.Dir(dir)
	files := http.FileServer(site)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := path.Clean("/" + r.URL.Path)
		if p == "/" {
			p = "/index"
		}
		w.Header().Set("Cache-Control", "no-store")
		if path.Ext(p) == "" {
			// Served directly: the file server would redirect index.html back to the directory.
			if f, err := site.Open(p + ".html"); err == nil {
				defer f.Close()
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				_, _ = io.Copy(w, f)
				return
			}
		}
		r.URL.Path = p
		files.ServeHTTP(w, r)
	})
}

// sortedKeys returns a map's keys in order, so that output never depends on map iteration.
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

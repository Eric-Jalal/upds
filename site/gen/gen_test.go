package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"html/template"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func TestNumber(t *testing.T) {
	for in, want := range map[float64]string{0: "0", 7: "7", 53: "53", 1000: "1,000", 14329: "14,329", 10316880: "10,316,880", 0.07: "0.07", 1.02: "1.02", 2.6: "2.6", 0.5: "0.5", -1200: "-1,200",
		2.999: "3", 0.996: "1", 149.997: "150", 999.999: "1,000", 0.004: "0", -0.001: "0", 19465.8: "19,465.8"} {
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

// Two builds give the same bytes: nothing random or dated reaches a page.
func TestBuildIsTheSameEveryTime(t *testing.T) {
	repo, site := filepath.Join("..", ".."), filepath.Join("..", "..", "site")
	a, b := filepath.Join(t.TempDir(), "a"), filepath.Join(t.TempDir(), "b")
	for _, out := range []string{a, b} {
		if err := build(repo, site, out); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range pages {
		x, _ := os.ReadFile(filepath.Join(a, p.Slug+".html"))
		y, _ := os.ReadFile(filepath.Join(b, p.Slug+".html"))
		if len(x) == 0 || string(x) != string(y) {
			t.Errorf("%s.html differs between two builds", p.Slug)
		}
	}
}

func TestBuildReplacesOnlyABuiltSite(t *testing.T) {
	repo, site := filepath.Join("..", ".."), filepath.Join("..", "..", "site")
	precious := t.TempDir()
	keep := filepath.Join(precious, "keep.txt")
	if err := os.WriteFile(keep, []byte("mine"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := build(repo, site, precious); err == nil {
		t.Fatal("a directory that is not a built site was replaced")
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatal("the refused build deleted a file")
	}
	out := filepath.Join(t.TempDir(), "dist")
	for i := 0; i < 2; i++ { // the second build replaces the first
		if err := build(repo, site, out); err != nil {
			t.Fatal(err)
		}
	}
	left, _ := filepath.Glob(filepath.Join(filepath.Dir(out), ".site-build-*"))
	if len(left) != 0 {
		t.Errorf("the build left %v behind", left)
	}
}

// Every label of every figure lies inside its drawing.
func TestFigureLabelsAreInsideTheirDrawings(t *testing.T) {
	f, err := newFigures(filepath.Join("..", ".."), filepath.Join("..", "..", "site", "data"))
	if err != nil {
		t.Fatal(err)
	}
	box := regexp.MustCompile(`viewBox="0 0 (\d+) (\d+)"`)
	text := regexp.MustCompile(`<text x="([0-9.]+)" y="([0-9.]+)"`)
	for name, fig := range map[string]func() template.HTML{"month": f.month, "field": f.fieldFigure, "run": f.run, "coverage": f.coverage, "ceiling": f.ceiling, "raster": f.raster, "planes": f.planes} {
		svg := string(fig())
		m := box.FindStringSubmatch(svg)
		if m == nil {
			t.Fatalf("%s: no viewBox", name)
		}
		w, _ := strconv.ParseFloat(m[1], 64)
		h, _ := strconv.ParseFloat(m[2], 64)
		for _, tx := range text.FindAllStringSubmatch(svg, -1) {
			x, _ := strconv.ParseFloat(tx[1], 64)
			y, _ := strconv.ParseFloat(tx[2], 64)
			if x < 0 || x > w || y < 8 || y > h-2 {
				t.Errorf("%s: a label at %v,%v is outside the %vx%v drawing", name, x, y, w, h)
			}
		}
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

// The server gives out files of the site only, however the path is written.
func TestCleanURLsStaysInsideTheSite(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "dist")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "secret.html"), []byte("not part of the site"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("front"), 0o644); err != nil {
		t.Fatal(err)
	}
	h := cleanURLs(dir)
	for _, p := range []string{"/../secret", "/../../secret", "/a/../../secret", "/..%2fsecret", "/%2e%2e/secret"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "http://site.test/", nil)
		req.URL.Path = p // as a client that sends the path as it is would
		h.ServeHTTP(rec, req)
		if strings.Contains(rec.Body.String(), "not part of the site") {
			t.Errorf("GET %s returned a file outside the site", p)
		}
	}
}

// The Grants page shows the roles of the Kubernetes example as the tool writes them, and the Run
// page the figure of how an apply on a Terraform server ends. Both come from the tool and the
// facts when the site is built.
func TestTheKubernetesRolesAndTheServerFigureAreBuilt(t *testing.T) {
	roles, perms, err := kubeRoles(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"kind: Role", "namespace: shop", "namespace: billing", "verbs: [get, patch]", "resourceNames: [web]", "resourceNames: [old]", "verbs: [create, get]"} {
		if !strings.Contains(roles, want) {
			t.Errorf("the roles of the Kubernetes example lack %q:\n%s", want, roles)
		}
	}
	if perms != 8 || strings.Contains(roles, "*") || strings.Contains(roles, "ClusterRole") {
		t.Errorf("%d permissions, and the roles:\n%s", perms, roles)
	}
	out := t.TempDir()
	if err := build(filepath.Join("..", ".."), filepath.Join("..", "..", "site"), out); err != nil {
		t.Fatal(err)
	}
	grant, _ := os.ReadFile(filepath.Join(out, "grant.html"))
	if !strings.Contains(string(grant), "resourceNames: [web]") || !strings.Contains(string(grant), "8 permissions") {
		t.Error("the Grants page does not show the roles of the Kubernetes example")
	}
	run, _ := os.ReadFile(filepath.Join(out, "run.html"))
	for _, want := range []string{"Five strips on one time axis", "THE SERVER IS KILLED", "SIGTERM", "it ends by itself", "expiry after 30 minutes"} {
		if !strings.Contains(string(run), want) {
			t.Errorf("the Run page's figure of a server's applies lacks %q", want)
		}
	}
}

// The Specification page counts the rules and the cases from the repository when the site is
// built, and shows one request of the vectors with the digest an implementation has to reach.
func TestTheSpecificationPageCountsTheRepository(t *testing.T) {
	repo := filepath.Join("..", "..")
	s, err := loadSpec(repo)
	if err != nil {
		t.Fatal(err)
	}
	rules := s.Rules["M"] + s.Rules["R"] + s.Rules["O"]
	if s.Rules["M"] < 20 || s.Rules["R"] < 20 || s.Rules["O"] < 20 {
		t.Errorf("the rules of the three documents: %v", s.Rules)
	}
	cases := 0
	for _, name := range []string{"manifests", "bundles", "derivations", "requests", "orders", "scenarios", "receipts", "polls"} {
		if s.Cases[name] == 0 {
			t.Errorf("no cases counted for %s", name)
		}
		cases += s.Cases[name]
	}
	if len(s.Cases) != 8 || cases < 200 {
		t.Errorf("the cases: %v", s.Cases)
	}
	if s.NoVector == 0 || s.NoVector >= rules || s.TextOnly == 0 || s.TextOnly >= s.Cases["manifests"] {
		t.Errorf("%d rules without a case of %d, %d manifest cases about the text of %d", s.NoVector, rules, s.TextOnly, s.Cases["manifests"])
	}
	sum := sha256.Sum256([]byte(s.Request.Text))
	if hex.EncodeToString(sum[:]) != s.Request.Digest || !strings.HasPrefix(s.Request.Text, "upds-request/v1\n") {
		t.Errorf("the request shown on the page: its digest is not the SHA-256 of its text")
	}
	out := t.TempDir()
	if err := build(repo, filepath.Join(repo, "site"), out); err != nil {
		t.Fatal(err)
	}
	page, err := os.ReadFile(filepath.Join(out, "spec.html"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		s.Request.Digest, "upds-request/v1", "PERMISSION MANIFEST", "GRANT ORDER", "THREE READERS",
		fmt.Sprintf("in %s numbered rules", number(float64(rules))), fmt.Sprintf("<dd>%s</dd>", number(float64(cases))),
		fmt.Sprintf("rules M-1 to M-%d", s.Rules["M"]), fmt.Sprintf("rules O-1 to O-%d", s.Rules["O"]),
	} {
		if !strings.Contains(string(page), want) {
			t.Errorf("the Specification page lacks %q", want)
		}
	}
	front, _ := os.ReadFile(filepath.Join(out, "index.html"))
	if !strings.Contains(string(front), `href="/spec"`) {
		t.Error("the front page does not lead to the specification")
	}
}

// What the Specification page prints is checked where the site is built: rules that are not
// numbered in a row, a rule defined twice, and fault numbers that do not add up end the build.
func TestTheSpecificationPageIsCheckedWhenTheSiteIsBuilt(t *testing.T) {
	docs := func(manifest string) string {
		repo := t.TempDir()
		if err := os.MkdirAll(filepath.Join(repo, "spec"), 0o755); err != nil {
			t.Fatal(err)
		}
		for name, text := range map[string]string{"1-permission-manifest.md": manifest, "2-permission-request.md": "**R-1.** a rule\n", "3-grant-order.md": "**O-1.** a rule\n"} {
			if err := os.WriteFile(filepath.Join(repo, "spec", name), []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return repo
	}
	if _, err := loadSpec(docs("**M-1.** one\n**M-3.** three\n")); err == nil || !strings.Contains(err.Error(), "M-2 is missing") {
		t.Errorf("rules M-1 and M-3 with no M-2: %v", err)
	}
	if _, err := loadSpec(docs("**M-1.** one\n**M-2.** two\n**M-1.** one again\n")); err == nil || !strings.Contains(err.Error(), "M-1 is defined twice") {
		t.Errorf("the rule M-1 twice: %v", err)
	}
	facts := map[string]fact{"spec_faults": {Value: 10}, "spec_faults_by_cases": {Value: 6}, "spec_faults_by_tests": {Value: 3}, "spec_faults_unseen": {Value: 1}}
	if err := faultsAddUp(facts); err != nil {
		t.Errorf("ten faults that are six, three and one: %v", err)
	}
	facts["spec_faults_by_cases"] = fact{Value: 7}
	if err := faultsAddUp(facts); err == nil {
		t.Error("ten faults that are seven, three and one were taken")
	}
}

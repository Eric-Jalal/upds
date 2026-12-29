// Command deploy publishes the built site (site/dist) to Firebase Hosting through its REST API.
//
//	FIREBASE_TOKEN=<an access token> go run ./site/deploy -project upds-spec -site upds-spec
//
// The token is read from the environment only, never from a flag, and is never printed. Its
// identity needs the Firebase Hosting Admin role on the project. Requests name the project as the
// one to count them against, which a person's token requires and which needs the Service Usage
// Consumer role as well (an owner or editor has both). A service account's token can do without:
// pass -quota-project "" then. With -noindex every answer carries a header that keeps search
// engines from listing the site.
package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const api = "https://firebasehosting.googleapis.com/v1beta1/"

// contentPolicy lets the site load only its own files. Pages have no inline scripts or styles.
const contentPolicy = "default-src 'none'; style-src 'self'; script-src 'self'; font-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

type header struct {
	Glob    string            `json:"glob"`
	Headers map[string]string `json:"headers"`
}

func main() {
	project := flag.String("project", "", "the Google Cloud project that holds the Hosting site")
	site := flag.String("site", "", "the Hosting site id (default: the project)")
	dir := flag.String("dir", "site/dist", "the built site")
	quota := flag.String("quota-project", "\x00", "the project requests are counted against (default: the project, empty: none)")
	noindex := flag.Bool("noindex", false, "tell search engines not to list the site")
	dry := flag.Bool("n", false, "list what would be sent, send nothing")
	flag.Parse()
	if *project == "" {
		log.Fatal("deploy: -project is required")
	}
	if *site == "" {
		*site = *project
	}
	files, bodies, err := collect(*dir)
	if err != nil {
		log.Fatal(err)
	}
	if *quota == "\x00" {
		*quota = *project
	}
	for _, must := range []string{"/index.html", "/404.html", "/static/site.css"} {
		if _, ok := files[must]; !ok {
			log.Fatalf("deploy: %s has no %s: build the site first (go run ./site/gen)", *dir, must)
		}
	}
	config := map[string]any{"headers": headers(*noindex), "cleanUrls": true, "trailingSlashBehavior": "REMOVE"}
	if *dry {
		for _, p := range sortedPaths(files) {
			fmt.Println(p)
		}
		b, _ := json.MarshalIndent(config, "", "  ")
		fmt.Printf("%d files\n%s\n", len(files), b)
		return
	}
	token := os.Getenv("FIREBASE_TOKEN")
	if token == "" {
		log.Fatal("deploy: FIREBASE_TOKEN is not set")
	}
	c := &client{token: token, quotaProject: *quota, http: &http.Client{Timeout: 2 * time.Minute}}

	var version struct {
		Name string `json:"name"`
	}
	if err := c.call(http.MethodPost, api+"sites/"+*site+"/versions", map[string]any{"config": config}, &version); err != nil {
		log.Fatal(err)
	}
	var populated struct {
		Required []string `json:"uploadRequiredHashes"`
		URL      string   `json:"uploadUrl"`
	}
	if err := c.call(http.MethodPost, api+version.Name+":populateFiles", map[string]any{"files": files}, &populated); err != nil {
		log.Fatal(err)
	}
	for _, hash := range populated.Required {
		body, ok := bodies[hash]
		if !ok {
			log.Fatalf("deploy: Hosting asked for a file this build does not have (%s)", hash)
		}
		if err := c.upload(populated.URL+"/"+hash, body); err != nil {
			log.Fatal(err)
		}
	}
	if err := c.call(http.MethodPatch, api+version.Name+"?update_mask=status", map[string]any{"status": "FINALIZED"}, nil); err != nil {
		log.Fatal(err)
	}
	var release struct {
		Name string `json:"name"`
	}
	if err := c.call(http.MethodPost, api+"sites/"+*site+"/releases?versionName="+version.Name, map[string]any{}, &release); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%d files, %d uploaded\nreleased %s\nhttps://%s.web.app\n", len(files), len(populated.Required), release.Name, *site)
	if *noindex {
		fmt.Println("search engines are told not to list it (-noindex)")
	}
}

// headers are the response headers of the site, in the order Hosting applies them: a later
// entry that matches the same path sets the same header again.
func headers(noindex bool) []header {
	all := map[string]string{
		"Content-Security-Policy": contentPolicy,
		"X-Content-Type-Options":  "nosniff",
		"Referrer-Policy":         "no-referrer",
		"Permissions-Policy":      "camera=(), microphone=(), geolocation=(), interest-cohort=()",
		"Cache-Control":           "public, max-age=300",
	}
	if noindex {
		all["X-Robots-Tag"] = "noindex, nofollow"
	}
	return []header{
		{Glob: "**", Headers: all},
		{Glob: "/static/**", Headers: map[string]string{"Cache-Control": "public, max-age=900"}},
		// A font file never changes under its name.
		{Glob: "/static/fonts/**", Headers: map[string]string{"Cache-Control": "public, max-age=31536000, immutable"}},
	}
}

// collect reads every file of the built site. Hosting takes files gzipped and names each by the
// SHA-256 of its gzipped bytes.
func collect(dir string) (files map[string]string, bodies map[string][]byte, err error) {
	files, bodies = map[string]string{}, map[string][]byte{}
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if strings.HasPrefix(d.Name(), ".") || strings.HasPrefix(d.Name(), "_") {
			return nil // local helpers are not part of the site
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var buf bytes.Buffer
		zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
		if _, err := zw.Write(raw); err != nil {
			return err
		}
		if err := zw.Close(); err != nil {
			return err
		}
		sum := sha256.Sum256(buf.Bytes())
		hash := hex.EncodeToString(sum[:])
		rel, _ := filepath.Rel(dir, path)
		files["/"+filepath.ToSlash(rel)] = hash
		bodies[hash] = buf.Bytes()
		return nil
	})
	return files, bodies, err
}

func sortedPaths(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

type client struct {
	token, quotaProject string
	http                *http.Client
}

func (c *client) call(method, url string, body, into any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(method, url, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	return c.do(req, into)
}

func (c *client) upload(url string, gz []byte) error {
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(gz))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	return c.do(req, nil)
}

func (c *client) do(req *http.Request, into any) error {
	req.Header.Set("Authorization", "Bearer "+c.token)
	if c.quotaProject != "" {
		req.Header.Set("X-Goog-User-Project", c.quotaProject)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		// The error of the HTTP client holds the URL, never the token.
		return fmt.Errorf("deploy: %s %s: %w", req.Method, req.URL.Path, err)
	}
	defer resp.Body.Close()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		// An answer is printed, so the token is taken out of it should a server ever echo it.
		text := strings.ReplaceAll(strings.TrimSpace(string(answer)), c.token, "[token]")
		return fmt.Errorf("deploy: %s %s: HTTP %d: %s", req.Method, req.URL.Path, resp.StatusCode, text)
	}
	if into == nil || len(answer) == 0 {
		return nil
	}
	return json.Unmarshal(answer, into)
}

// Command fakecloud is a tiny cloud API for the UPDS provider demo. It enforces a permission for
// every call, per bearer token, like a real cloud's IAM, and answers permission tests the way
// Google's testIamPermissions does. Grants live in a JSON file ({"token": ["perm", ...]}) read on
// every request, so a grant or revoke takes effect at once.
package main

import (
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
)

type topic struct {
	Name       string            `json:"name"`
	Labels     map[string]string `json:"labels,omitempty"`
	Publishers []string          `json:"publishers,omitempty"`
}

type cloud struct {
	grants string
	mu     sync.Mutex
	topics map[string]*topic
}

func (c *cloud) held(r *http.Request) map[string]bool {
	raw, err := os.ReadFile(c.grants)
	out := map[string]bool{}
	if err != nil {
		return out
	}
	var grants map[string][]string
	json.Unmarshal(raw, &grants)
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	for _, p := range grants[tok] {
		out[p] = true
	}
	return out
}

func (c *cloud) need(w http.ResponseWriter, r *http.Request, perms ...string) bool {
	held := c.held(r)
	for _, p := range perms {
		if !held[p] {
			log.Printf("DENIED %s %s: missing %s", r.Method, r.URL.Path, p)
			w.WriteHeader(http.StatusForbidden)
			json.NewEncoder(w).Encode(map[string]string{"error": "permission " + p + " denied"})
			return false
		}
	}
	log.Printf("allowed %s %s (%s)", r.Method, r.URL.Path, strings.Join(perms, ", "))
	return true
}

func main() {
	listen := flag.String("listen", "127.0.0.1:8790", "address")
	grants := flag.String("grants", "grants.json", "grants file")
	flag.Parse()
	c := &cloud{grants: *grants, topics: map[string]*topic{}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/permissions:test", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Permissions []string `json:"permissions"`
		}
		json.NewDecoder(r.Body).Decode(&in)
		held := c.held(r)
		out := []string{}
		for _, p := range in.Permissions {
			if held[p] {
				out = append(out, p)
			}
		}
		json.NewEncoder(w).Encode(map[string][]string{"permissions": out})
	})
	mux.HandleFunc("POST /v1/topics", func(w http.ResponseWriter, r *http.Request) {
		var t topic
		json.NewDecoder(r.Body).Decode(&t)
		perms := []string{"demo.topics.create"}
		if len(t.Labels) > 0 {
			perms = append(perms, "demo.topics.update")
		}
		if !c.need(w, r, perms...) {
			return
		}
		c.mu.Lock()
		c.topics[t.Name] = &topic{Name: t.Name, Labels: t.Labels}
		c.mu.Unlock()
		json.NewEncoder(w).Encode(t)
	})
	mux.HandleFunc("GET /v1/topics/{name}", func(w http.ResponseWriter, r *http.Request) {
		if !c.need(w, r, "demo.topics.get") {
			return
		}
		c.mu.Lock()
		t := c.topics[r.PathValue("name")]
		c.mu.Unlock()
		if t == nil {
			http.NotFound(w, r)
			return
		}
		json.NewEncoder(w).Encode(t)
	})
	mux.HandleFunc("PATCH /v1/topics/{name}", func(w http.ResponseWriter, r *http.Request) {
		if !c.need(w, r, "demo.topics.update") {
			return
		}
		var in topic
		json.NewDecoder(r.Body).Decode(&in)
		c.mu.Lock()
		defer c.mu.Unlock()
		if t := c.topics[r.PathValue("name")]; t != nil {
			t.Labels = in.Labels
		}
	})
	mux.HandleFunc("PUT /v1/topics/{name}/iam", func(w http.ResponseWriter, r *http.Request) {
		if !c.need(w, r, "demo.topics.setIamPolicy") {
			return
		}
		var in topic
		json.NewDecoder(r.Body).Decode(&in)
		c.mu.Lock()
		defer c.mu.Unlock()
		if t := c.topics[r.PathValue("name")]; t != nil {
			t.Publishers = in.Publishers
		}
	})
	mux.HandleFunc("DELETE /v1/topics/{name}", func(w http.ResponseWriter, r *http.Request) {
		if !c.need(w, r, "demo.topics.delete") {
			return
		}
		c.mu.Lock()
		delete(c.topics, r.PathValue("name"))
		c.mu.Unlock()
	})
	log.Printf("fakecloud on %s, grants in %s", *listen, *grants)
	log.Fatal(http.ListenAndServe(*listen, mux))
}

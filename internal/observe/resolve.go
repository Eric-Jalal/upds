package observe

import (
	"bufio"
	"encoding/json"
	"io/fs"
	"sort"
	"strings"

	"github.com/Eric-Jalal/upds/catalog"
	"github.com/Eric-Jalal/upds/internal/urlmatch"
)

type methodPattern struct {
	ID       string   `json:"id"`
	Verb     string   `json:"verb"`
	Host     string   `json:"host"`
	Patterns []string `json:"patterns"`
	segs     [][]string
}

// Resolver maps observed Google API requests to discovery methods.
type Resolver struct {
	byVerb map[string][]*methodPattern
}

// NewResolver loads the method index embedded with the Google catalog.
func NewResolver() (*Resolver, error) {
	r := &Resolver{byVerb: map[string][]*methodPattern{}}
	f, err := catalog.Files.Open("gcp-methods.jsonl.idx")
	if err != nil {
		if _, ok := err.(*fs.PathError); ok {
			return r, nil // no Google catalog in this build
		}
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		var mp methodPattern
		if err := json.Unmarshal(sc.Bytes(), &mp); err != nil {
			return nil, err
		}
		for _, p := range mp.Patterns {
			mp.segs = append(mp.segs, urlmatch.Split(p))
		}
		r.byVerb[mp.Verb] = append(r.byVerb[mp.Verb], &mp)
	}
	return r, sc.Err()
}

// Resolve fills the candidate methods of Google observations, best matches only.
func (r *Resolver) Resolve(obs []Observation) {
	for i := range obs {
		o := &obs[i]
		if o.Platform != "gcp" {
			continue
		}
		o.Methods = r.match(o.Verb, apiHost(o.Host), urlmatch.Split(strings.Trim(o.Path, "/")))
		if len(o.Methods) == 1 {
			o.Call = o.Methods[0]
		}
	}
}

func (r *Resolver) match(verb, host string, segs []string) []string {
	best := -1
	var ids []string
	for _, mp := range r.byVerb[verb] {
		if host != "" && mp.Host != host {
			continue
		}
		for _, p := range mp.segs {
			score, ok := urlmatch.Match(segs, p)
			if !ok {
				continue
			}
			switch {
			case score > best:
				best, ids = score, []string{mp.ID}
			case score == best && !contains(ids, mp.ID):
				ids = append(ids, mp.ID)
			}
		}
	}
	sort.Strings(ids)
	return ids
}

// apiHost normalises a Google API host; any other host (an emulator, a custom endpoint) matches
// every API.
func apiHost(h string) string {
	if i := strings.IndexByte(h, ':'); i >= 0 {
		h = h[:i]
	}
	if !strings.HasSuffix(h, ".googleapis.com") {
		return ""
	}
	parts := strings.Split(h, ".")
	first := parts[0]
	if i := strings.LastIndex(first, "-"); i >= 0 && len(parts) == 3 {
		first = first[i+1:] // europe-north1-run.googleapis.com -> run.googleapis.com
	}
	return first + ".googleapis.com"
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

package broker

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// fakeGCS implements the parts of the Cloud Storage JSON API the store uses, with generations.
type fakeGCS struct {
	mu   sync.Mutex
	objs map[string][]byte
	gens map[string]int64
	next int64
}

func (f *fakeGCS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	path := r.URL.EscapedPath()
	switch {
	case r.Method == http.MethodPost && strings.HasPrefix(path, "/upload/storage/v1/b/bucket/o"):
		name := r.URL.Query().Get("name")
		want, _ := strconv.ParseInt(r.URL.Query().Get("ifGenerationMatch"), 10, 64)
		if f.gens[name] != want {
			w.WriteHeader(http.StatusPreconditionFailed)
			return
		}
		b, _ := io.ReadAll(r.Body)
		f.next++
		f.objs[name], f.gens[name] = b, f.next
		json.NewEncoder(w).Encode(map[string]string{"name": name, "generation": strconv.FormatInt(f.next, 10)})
	case r.Method == http.MethodGet && path == "/storage/v1/b/bucket/o":
		prefix := r.URL.Query().Get("prefix")
		var names []string
		for n := range f.objs {
			if strings.HasPrefix(n, prefix) {
				names = append(names, n)
			}
		}
		sort.Strings(names)
		// Pages of two, to exercise paging.
		start, _ := strconv.Atoi(r.URL.Query().Get("pageToken"))
		end := min(start+2, len(names))
		var items []map[string]string
		for _, n := range names[start:end] {
			items = append(items, map[string]string{"name": n})
		}
		page := map[string]any{"items": items}
		if end < len(names) {
			page["nextPageToken"] = strconv.Itoa(end)
		}
		json.NewEncoder(w).Encode(page)
	case strings.HasPrefix(path, "/storage/v1/b/bucket/o/"):
		name, _ := urlUnescape(strings.TrimPrefix(path, "/storage/v1/b/bucket/o/"))
		b, ok := f.objs[name]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Method == http.MethodDelete {
			delete(f.objs, name)
			delete(f.gens, name)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("X-Goog-Generation", strconv.FormatInt(f.gens[name], 10))
		w.Write(b)
	default:
		w.WriteHeader(http.StatusBadRequest)
	}
}

func urlUnescape(s string) (string, error) {
	return strings.NewReplacer("%2F", "/", "%2f", "/").Replace(s), nil
}

func stores(t *testing.T) map[string]Store {
	fake := &fakeGCS{objs: map[string][]byte{}, gens: map[string]int64{}}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	dir, err := NewDir(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return map[string]Store{
		"memory": NewMemory(),
		"dir":    dir,
		"gcs":    &GCS{Client: srv.Client(), Bucket: "bucket", Prefix: "upds", Base: srv.URL},
	}
}

func TestStores(t *testing.T) {
	ctx := context.Background()
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			if _, _, err := s.Get(ctx, "requests/a.json"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("get missing: %v", err)
			}
			v1, err := s.Put(ctx, "requests/a.json", []byte(`{"n":1}`), "")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.Put(ctx, "requests/a.json", []byte(`{"n":9}`), ""); !errors.Is(err, ErrConflict) {
				t.Fatalf("create over an existing key: %v", err)
			}
			b, ver, err := s.Get(ctx, "requests/a.json")
			if err != nil || string(b) != `{"n":1}` || ver != v1 {
				t.Fatalf("get: %s %q %v", b, ver, err)
			}
			v2, err := s.Put(ctx, "requests/a.json", []byte(`{"n":2}`), v1)
			if err != nil || v2 == v1 {
				t.Fatalf("update: %q %v", v2, err)
			}
			if _, err := s.Put(ctx, "requests/a.json", []byte(`{"n":3}`), v1); !errors.Is(err, ErrConflict) {
				t.Fatalf("stale update: %v", err)
			}
			for _, k := range []string{"open/x", "open/y", "open/z", "sessions/1-a.json"} {
				if _, err := s.Put(ctx, k, []byte(`{}`), ""); err != nil {
					t.Fatal(err)
				}
			}
			keys, err := s.List(ctx, "open/")
			if err != nil || strings.Join(keys, ",") != "open/x,open/y,open/z" {
				t.Fatalf("list: %v %v", keys, err)
			}
			if err := s.Delete(ctx, "open/y"); err != nil {
				t.Fatal(err)
			}
			if err := s.Delete(ctx, "open/never"); err != nil {
				t.Fatalf("delete missing: %v", err)
			}
			if keys, _ := s.List(ctx, "open/"); len(keys) != 2 {
				t.Fatalf("after delete: %v", keys)
			}
			if _, err := s.Put(ctx, "../escape", []byte(`{}`), ""); err == nil {
				t.Fatal("key with .. accepted")
			}
		})
	}
}

// Two writers racing on one request: every update lands exactly once.
func TestUpdateUnderContention(t *testing.T) {
	ctx := context.Background()
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			putJSON(ctx, s, "n.json", map[string]int{"n": 0}, "")
			var wg sync.WaitGroup
			for i := 0; i < 6; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					update(ctx, s, "n.json", func(v *map[string]int) error { (*v)["n"]++; return nil })
				}()
			}
			wg.Wait()
			var v map[string]int
			getJSON(ctx, s, "n.json", &v)
			if v["n"] != 6 {
				t.Fatalf("lost updates: n=%d", v["n"])
			}
		})
	}
}

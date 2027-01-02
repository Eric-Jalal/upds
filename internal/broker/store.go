package broker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Store keeps the broker's state: requests, approvers and short-lived ceremony sessions. Every
// write is conditional on the version read, so two broker instances never overwrite each other.
type Store interface {
	// Get returns the value and its version, or ErrNotFound.
	Get(ctx context.Context, key string) ([]byte, string, error)
	// Put writes a value if the stored version is still ifVersion ("" means: must not exist),
	// returning the new version, or ErrConflict.
	Put(ctx context.Context, key string, value []byte, ifVersion string) (string, error)
	// Delete removes a key; a missing key is not an error.
	Delete(ctx context.Context, key string) error
	// List returns the keys under a prefix.
	List(ctx context.Context, prefix string) ([]string, error)
}

// Store errors.
var (
	ErrNotFound = errors.New("not found")
	ErrConflict = errors.New("changed concurrently")
)

// OpenStore opens the store a configuration names. GCS needs an authorised client.
func OpenStore(spec string, client *http.Client) (Store, error) {
	switch {
	case spec == "memory":
		return NewMemory(), nil
	case strings.HasPrefix(spec, "dir:"):
		return NewDir(strings.TrimPrefix(spec, "dir:"))
	case strings.HasPrefix(spec, "gs://"):
		bucket, prefix, _ := strings.Cut(strings.TrimPrefix(spec, "gs://"), "/")
		if bucket == "" {
			return nil, fmt.Errorf("store %q: no bucket", spec)
		}
		if client == nil {
			return nil, fmt.Errorf("store %q needs Google credentials", spec)
		}
		return &GCS{Client: client, Bucket: bucket, Prefix: strings.Trim(prefix, "/")}, nil
	}
	return nil, fmt.Errorf("store %q: want memory, dir:/path or gs://bucket/prefix", spec)
}

func checkKey(key string) error {
	if key == "" || strings.Contains(key, "..") || strings.HasPrefix(key, "/") || strings.ContainsAny(key, "\\\x00") {
		return fmt.Errorf("bad store key %q", key)
	}
	return nil
}

// Memory is an in-process store, for tests and single-instance trials. State is lost on restart.
type Memory struct {
	mu   sync.Mutex
	data map[string][]byte
	ver  map[string]int
}

// NewMemory returns an empty memory store.
func NewMemory() *Memory { return &Memory{data: map[string][]byte{}, ver: map[string]int{}} }

// Get implements Store.
func (m *Memory) Get(_ context.Context, key string) ([]byte, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.data[key]
	if !ok {
		return nil, "", ErrNotFound
	}
	return append([]byte(nil), v...), strconv.Itoa(m.ver[key]), nil
}

// Put implements Store.
func (m *Memory) Put(_ context.Context, key string, value []byte, ifVersion string) (string, error) {
	if err := checkKey(key); err != nil {
		return "", err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	_, exists := m.data[key]
	current := ""
	if exists {
		current = strconv.Itoa(m.ver[key])
	}
	if current != ifVersion {
		return "", ErrConflict
	}
	m.ver[key]++
	m.data[key] = append([]byte(nil), value...)
	return strconv.Itoa(m.ver[key]), nil
}

// Delete implements Store.
func (m *Memory) Delete(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.data, key)
	return nil
}

// List implements Store.
func (m *Memory) List(_ context.Context, prefix string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for k := range m.data {
		if strings.HasPrefix(k, prefix) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out, nil
}

// Dir keeps state in a directory, for one broker instance on one machine.
type Dir struct {
	root string
	mu   sync.Mutex
}

// NewDir opens (and creates) a directory store, readable by the owner only.
func NewDir(root string) (*Dir, error) {
	if root == "" {
		return nil, fmt.Errorf("dir store: no path")
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, err
	}
	return &Dir{root: root}, nil
}

func (d *Dir) file(key string) (string, error) {
	if err := checkKey(key); err != nil {
		return "", err
	}
	return filepath.Join(d.root, filepath.FromSlash(key)), nil
}

func version(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// Get implements Store.
func (d *Dir) Get(_ context.Context, key string) ([]byte, string, error) {
	f, err := d.file(key)
	if err != nil {
		return nil, "", err
	}
	b, err := os.ReadFile(f)
	if errors.Is(err, os.ErrNotExist) {
		return nil, "", ErrNotFound
	}
	if err != nil {
		return nil, "", err
	}
	return b, version(b), nil
}

// Put implements Store.
func (d *Dir) Put(ctx context.Context, key string, value []byte, ifVersion string) (string, error) {
	f, err := d.file(key)
	if err != nil {
		return "", err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	current := ""
	if b, err := os.ReadFile(f); err == nil {
		current = version(b)
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if current != ifVersion {
		return "", ErrConflict
	}
	if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
		return "", err
	}
	tmp := f + ".tmp"
	if err := os.WriteFile(tmp, value, 0o600); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, f); err != nil {
		return "", err
	}
	return version(value), nil
}

// Delete implements Store.
func (d *Dir) Delete(_ context.Context, key string) error {
	f, err := d.file(key)
	if err != nil {
		return err
	}
	if err := os.Remove(f); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// List implements Store.
func (d *Dir) List(_ context.Context, prefix string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(d.root, func(p string, e os.DirEntry, err error) error {
		if err != nil || e.IsDir() || strings.HasSuffix(p, ".tmp") {
			return err
		}
		rel, _ := filepath.Rel(d.root, p)
		key := filepath.ToSlash(rel)
		if strings.HasPrefix(key, prefix) {
			out = append(out, key)
		}
		return nil
	})
	sort.Strings(out)
	return out, err
}

// GCS keeps state in a Cloud Storage bucket, with object generations as versions, so several
// broker instances (Cloud Run) share it safely.
type GCS struct {
	Client *http.Client
	Bucket string
	Prefix string
	// Base is the JSON API root; empty means https://storage.googleapis.com.
	Base string
}

func (g *GCS) base() string {
	if g.Base != "" {
		return strings.TrimSuffix(g.Base, "/")
	}
	return "https://storage.googleapis.com"
}

func (g *GCS) object(key string) string {
	if g.Prefix == "" {
		return key
	}
	return g.Prefix + "/" + key
}

func (g *GCS) do(ctx context.Context, method, u string, body []byte, contentType string) (*http.Response, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(body))
	if err != nil {
		cancel()
		return nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := g.Client.Do(req)
	if err != nil {
		cancel()
		return nil, err
	}
	resp.Body = cancelOnClose{resp.Body, cancel}
	return resp, nil
}

type cancelOnClose struct {
	io.ReadCloser
	cancel func()
}

func (c cancelOnClose) Close() error { err := c.ReadCloser.Close(); c.cancel(); return err }

// Get implements Store.
func (g *GCS) Get(ctx context.Context, key string) ([]byte, string, error) {
	if err := checkKey(key); err != nil {
		return nil, "", err
	}
	u := g.base() + "/storage/v1/b/" + url.PathEscape(g.Bucket) + "/o/" + url.PathEscape(g.object(key)) + "?alt=media"
	resp, err := g.do(ctx, http.MethodGet, u, nil, "")
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, "", ErrNotFound
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, "", err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("gcs get %s: HTTP %d: %s", key, resp.StatusCode, firstLine(b))
	}
	gen := resp.Header.Get("X-Goog-Generation")
	if gen == "" {
		return nil, "", fmt.Errorf("gcs get %s: no generation in response", key)
	}
	return b, gen, nil
}

// Put implements Store.
func (g *GCS) Put(ctx context.Context, key string, value []byte, ifVersion string) (string, error) {
	if err := checkKey(key); err != nil {
		return "", err
	}
	gen := ifVersion
	if gen == "" {
		gen = "0" // the object must not exist
	}
	u := g.base() + "/upload/storage/v1/b/" + url.PathEscape(g.Bucket) + "/o?uploadType=media&ifGenerationMatch=" + url.QueryEscape(gen) + "&name=" + url.QueryEscape(g.object(key))
	resp, err := g.do(ctx, http.MethodPost, u, value, "application/json")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusPreconditionFailed {
		return "", ErrConflict
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("gcs put %s: HTTP %d: %s", key, resp.StatusCode, firstLine(b))
	}
	var meta struct {
		Generation string `json:"generation"`
	}
	if err := json.Unmarshal(b, &meta); err != nil || meta.Generation == "" {
		return "", fmt.Errorf("gcs put %s: no generation in response", key)
	}
	return meta.Generation, nil
}

// Delete implements Store.
func (g *GCS) Delete(ctx context.Context, key string) error {
	if err := checkKey(key); err != nil {
		return err
	}
	u := g.base() + "/storage/v1/b/" + url.PathEscape(g.Bucket) + "/o/" + url.PathEscape(g.object(key))
	resp, err := g.do(ctx, http.MethodDelete, u, nil, "")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNotFound {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("gcs delete %s: HTTP %d: %s", key, resp.StatusCode, firstLine(b))
	}
	return nil
}

// List implements Store.
func (g *GCS) List(ctx context.Context, prefix string) ([]string, error) {
	var out []string
	token := ""
	for {
		u := g.base() + "/storage/v1/b/" + url.PathEscape(g.Bucket) + "/o?fields=items(name),nextPageToken&prefix=" + url.QueryEscape(g.object(prefix))
		if token != "" {
			u += "&pageToken=" + url.QueryEscape(token)
		}
		resp, err := g.do(ctx, http.MethodGet, u, nil, "")
		if err != nil {
			return nil, err
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("gcs list: HTTP %d: %s", resp.StatusCode, firstLine(b))
		}
		var page struct {
			Items []struct {
				Name string `json:"name"`
			} `json:"items"`
			NextPageToken string `json:"nextPageToken"`
		}
		if err := json.Unmarshal(b, &page); err != nil {
			return nil, err
		}
		for _, it := range page.Items {
			key := it.Name
			if g.Prefix != "" {
				key = strings.TrimPrefix(key, g.Prefix+"/")
			}
			out = append(out, key)
		}
		if page.NextPageToken == "" {
			break
		}
		token = page.NextPageToken
	}
	sort.Strings(out)
	return out, nil
}

func firstLine(b []byte) string {
	s := strings.TrimSpace(string(b))
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// getJSON reads a JSON value and its version.
func getJSON(ctx context.Context, s Store, key string, into any) (string, error) {
	b, ver, err := s.Get(ctx, key)
	if err != nil {
		return "", err
	}
	if err := json.Unmarshal(b, into); err != nil {
		return "", fmt.Errorf("%s: %w", key, err)
	}
	return ver, nil
}

// putJSON writes a JSON value conditionally.
func putJSON(ctx context.Context, s Store, key string, v any, ifVersion string) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return s.Put(ctx, key, b, ifVersion)
}

// updatePause is the longest pause before the second try of an update that met another writer.
var updatePause = 15 * time.Millisecond

// update applies fn to the stored value and writes it back, retrying on concurrent changes.
func update[T any](ctx context.Context, s Store, key string, fn func(*T) error) (*T, error) {
	for attempt := 0; attempt < 20; attempt++ {
		var v T
		ver, err := getJSON(ctx, s, key, &v)
		if err != nil {
			return nil, err
		}
		if err := fn(&v); err != nil {
			return nil, err
		}
		if _, err := putJSON(ctx, s, key, &v, ver); err == nil {
			return &v, nil
		} else if !errors.Is(err, ErrConflict) {
			return nil, err
		}
		// Back off by a random amount that grows with each attempt, so writers spread out.
		time.Sleep(time.Duration(rand.Int64N(int64(attempt+1)*int64(updatePause)+1)) + updatePause/15)
	}
	return nil, ErrConflict
}

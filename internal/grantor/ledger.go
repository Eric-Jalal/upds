package grantor

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"time"

	"github.com/Eric-Jalal/upds/internal/grant"
	"github.com/Eric-Jalal/upds/internal/order"
)

// What the ledger knows about an order.
const (
	started = "started" // the grantor began to carry it out, and may have been stopped midway
	done    = "done"    // carried out, and the receipt is kept
)

// Entry is what the grantor remembers about one order it carried out.
type Entry struct {
	// Key is the order's id and action.
	Key string `json:"key"`
	// Digest is the SHA-256 of the order's payload.
	Digest string `json:"digest"`
	State  string `json:"state"`
	// Record is the grant that was written, for an order to grant.
	Record *grant.Record `json:"record,omitempty"`
	// Removed is set once the grant was taken away or cleaned up after its end.
	Removed bool `json:"removed,omitempty"`
	// RemoveNow marks a grant that is to be removed without waiting for its end: its end was
	// ordered, or it was written in part, and the removal has not worked yet.
	RemoveNow bool `json:"remove_now,omitempty"`
	// Cancelled marks an order to grant that must not be carried out any more: an order to end
	// the same id came first.
	Cancelled bool `json:"cancelled,omitempty"`
	// Receipt is the signed answer, kept so that it can be sent again.
	Receipt *order.Envelope `json:"receipt,omitempty"`
	// Forget is when the entry is no longer needed.
	Forget time.Time `json:"forget"`
}

// Ledger is the grantor's memory of what it carried out. It has to outlive a restart: without
// it, a second copy of an order to grant could be carried out after the grant was ended.
type Ledger interface {
	Get(key string) (*Entry, error) // nil when there is none
	Put(e *Entry) error
	All() ([]*Entry, error)
	Delete(key string) error
}

// Memory is a ledger that lives as long as the process. It is for tests.
type Memory struct {
	mu      sync.Mutex
	entries map[string]*Entry
}

// NewMemory returns an empty ledger in memory.
func NewMemory() *Memory { return &Memory{entries: map[string]*Entry{}} }

// Get implements Ledger.
func (m *Memory) Get(key string) (*Entry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.entries[key]
	if !ok {
		return nil, nil
	}
	c := *e
	return &c, nil
}

// Put implements Ledger.
func (m *Memory) Put(e *Entry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := *e
	m.entries[e.Key] = &c
	return nil
}

// All implements Ledger.
func (m *Memory) All() ([]*Entry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*Entry
	for _, e := range m.entries {
		c := *e
		out = append(out, &c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

// Delete implements Ledger.
func (m *Memory) Delete(key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.entries, key)
	return nil
}

// Dir is a ledger in a directory: one file per order, written whole or not at all.
type Dir struct {
	path string
	mu   sync.Mutex
}

// OpenDir opens a ledger directory and makes it if it is missing. Only its owner may read it.
func OpenDir(path string) (*Dir, error) {
	if path == "" {
		return nil, errors.New("the grantor needs a state directory to remember what it carried out")
	}
	if err := os.MkdirAll(path, 0o700); err != nil {
		return nil, fmt.Errorf("state directory: %w", err)
	}
	// A directory that was there already keeps its mode. It is closed to everyone but its owner
	// here: it says which grants were written, for whom and when.
	if st, err := os.Stat(path); err == nil && runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(path, 0o700); err != nil {
			return nil, fmt.Errorf("state directory %s can be read by others than its owner, and its mode could not be changed: %w", path, err)
		}
	}
	return &Dir{path: path}, nil
}

func (d *Dir) file(key string) string {
	sum := sha256.Sum256([]byte(key))
	return filepath.Join(d.path, hex.EncodeToString(sum[:16])+".json")
}

// Get implements Ledger.
func (d *Dir) Get(key string) (*Entry, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.read(d.file(key))
}

func (d *Dir) read(file string) (*Entry, error) {
	raw, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var e Entry
	if err := json.Unmarshal(raw, &e); err != nil {
		return nil, fmt.Errorf("the ledger file %s cannot be read: %w", filepath.Base(file), err)
	}
	return &e, nil
}

// Put implements Ledger. The entry is written to a file beside its place and moved there, so a
// reader never sees half of it.
func (d *Dir) Put(e *Entry) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	raw, err := json.Marshal(e)
	if err != nil {
		return err
	}
	file := d.file(e.Key)
	tmp, err := os.CreateTemp(d.path, ".entry-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), file); err != nil {
		return err
	}
	// The new name has to reach the disk too, or a power failure could bring back a directory
	// that does not know the entry.
	return syncDir(d.path)
}

// All implements Ledger.
func (d *Dir) All() ([]*Entry, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	files, err := filepath.Glob(filepath.Join(d.path, "*.json"))
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	var out []*Entry
	for _, f := range files {
		e, err := d.read(f)
		if err != nil {
			return nil, err
		}
		if e != nil {
			out = append(out, e)
		}
	}
	return out, nil
}

// Delete implements Ledger.
func (d *Dir) Delete(key string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	err := os.Remove(d.file(key))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// syncDir flushes a directory's entries to disk. Windows has no such call for directories and
// keeps its own journal.
func syncDir(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

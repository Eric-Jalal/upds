package sdk

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Eric-Jalal/upds/internal/manifest"
	"github.com/Eric-Jalal/upds/internal/registry"
	"github.com/Eric-Jalal/upds/internal/strict"
)

// A bundle is how a provider ships its declarations inside its own binary, the way an app ships
// its manifest inside its package: the magic below, the length of the payload (4 bytes, big
// endian), the payload (gzip of JSON lines, one manifest per line) and the payload's SHA-256.
// upds finds it by reading the provider binary, without running it.
var magic = []byte("UPDS-BUNDLE/1\n")

const maxPayload = 64 << 20

// Pack validates every manifest (*.yaml, *.yml, *.json) under root and returns the bundle. Each
// manifest must name the provider it belongs to.
func Pack(fsys fs.FS, root string) ([]byte, error) {
	ms, err := manifest.LoadDir(fsys, root)
	if err != nil {
		return nil, err
	}
	if len(ms) == 0 {
		return nil, errors.New("no manifests found")
	}
	sort.Slice(ms, func(i, j int) bool { return ms[i].Resource < ms[j].Resource })
	var problems []string
	var lines bytes.Buffer
	for _, m := range ms {
		for _, e := range manifest.Validate(m) {
			problems = append(problems, m.Origin+": "+e)
		}
		if m.Provider == nil || m.Provider.Source == "" {
			problems = append(problems, m.Origin+": provider.source is required in a provider's own manifest (registry.terraform.io/<namespace>/<name>)")
		}
		b, err := json.Marshal(noNulls(m))
		if err != nil {
			return nil, err
		}
		lines.Write(b)
		lines.WriteByte('\n')
	}
	if len(problems) > 0 {
		return nil, errors.New(strings.Join(problems, "\n"))
	}
	var z bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&z, gzip.BestCompression)
	zw.Write(lines.Bytes())
	if err := zw.Close(); err != nil {
		return nil, err
	}
	payload := z.Bytes()
	out := append([]byte{}, magic...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(payload)))
	out = append(out, payload...)
	sum := sha256.Sum256(payload)
	out = append(out, sum[:]...)
	// What is written is read back the way every reader reads it. A bundle its own reader
	// refuses must not leave here: a provider would find out when it starts.
	if _, _, err := parseAt(out); err != nil {
		return nil, fmt.Errorf("the bundle that was written is not one a reader takes: %w", err)
	}
	return out, nil
}

// noNulls returns the manifest as it is written into a bundle: a list that is empty is written
// as an empty list. Go writes a list that was never set as null, and null is not a value any
// member takes: a reader refuses it.
func noNulls(m *manifest.Manifest) *manifest.Manifest {
	out := *m
	out.Actions = make(map[string]*manifest.Action, len(m.Actions))
	for name, a := range m.Actions {
		if a == nil {
			continue
		}
		action := *a
		action.Operations = make([]*manifest.Operation, 0, len(a.Operations))
		for _, op := range a.Operations {
			o := *op
			if o.Permissions == nil {
				o.Permissions = []string{}
			}
			action.Operations = append(action.Operations, &o)
		}
		out.Actions[name] = &action
	}
	return &out
}

// Refused is the error of a bundle that is whole by its length and its digest, and is not used
// because of what is in it: a manifest that is not valid, or that names no provider. It is not
// the same as no bundle. Whoever put it there meant it to be read, and is told why it is not.
type Refused struct{ Err error }

func (r *Refused) Error() string { return "it carries a bundle that is not used: " + r.Err.Error() }

func (r *Refused) Unwrap() error { return r.Err }

// parseAt reads a bundle that starts at data[0].
func parseAt(data []byte) ([]*manifest.Manifest, int, error) {
	if !bytes.HasPrefix(data, magic) || len(data) < len(magic)+4 {
		return nil, 0, errors.New("not an UPDS bundle")
	}
	n := int(binary.BigEndian.Uint32(data[len(magic):]))
	start := len(magic) + 4
	if n <= 0 || n > maxPayload || len(data) < start+n+32 {
		return nil, 0, errors.New("truncated UPDS bundle")
	}
	payload := data[start : start+n]
	sum := sha256.Sum256(payload)
	if !bytes.Equal(sum[:], data[start+n:start+n+32]) {
		return nil, 0, errors.New("UPDS bundle checksum mismatch")
	}
	// From here on the frame is right: this is a bundle, and what is wrong with it is said.
	ms, err := manifestsOf(payload)
	if err != nil {
		if errors.Is(err, strict.ErrNull) {
			// upds 1.0 wrote a list that was never set as null: a call with no known
			// permissions, in a bundle packed then. Said, so that the remedy is at hand.
			err = fmt.Errorf("%w. A bundle packed by an earlier upds can hold null for a call with no known permissions: pack it again", err)
		}
		return nil, 0, &Refused{err}
	}
	return ms, start + n + 32, nil
}

// manifestsOf reads the manifests of a bundle's payload and holds them to what a bundle is.
func manifestsOf(payload []byte) ([]*manifest.Manifest, error) {
	zr, err := gzip.NewReader(bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(zr, 8*maxPayload))
	if err != nil {
		return nil, err
	}
	ms, err := manifest.ParseJSONL(bytes.NewReader(raw), "bundle")
	if err != nil {
		return nil, err
	}
	if len(ms) == 0 {
		return nil, errors.New("it holds no manifest")
	}
	for _, m := range ms {
		if errs := manifest.Validate(m); len(errs) > 0 {
			return nil, fmt.Errorf("%s: %s", m.Resource, strings.Join(errs, "; "))
		}
		// A declaration inside a provider speaks for that provider's resources, so it has to
		// say which provider that is. One bundle is one provider's.
		if m.Provider.Source == "" {
			return nil, fmt.Errorf("%s: a manifest that ships in a provider names the provider (provider.source)", m.Resource)
		}
		if first := ms[0].Provider.Source; registry.ProviderKey(m.Provider.Source) != registry.ProviderKey(first) {
			return nil, fmt.Errorf("its manifests name more than one provider: %s and %s. A bundle is one provider's", first, m.Provider.Source)
		}
	}
	return ms, nil
}

// Provider is the provider a bundle's manifests say they ship in. It is the bundle's own word:
// whoever knows where the bundle was found holds it against that (InstalledAs).
func Provider(ms []*manifest.Manifest) string {
	if len(ms) == 0 || ms[0].Provider == nil {
		return ""
	}
	return ms[0].Provider.Source
}

// InstalledUnder reads the provider a file belongs to from its place under a plugin directory.
// Terraform and OpenTofu install a provider under
//
//	<root>/<host>/<namespace>/<name>/<version>/<os>_<arch>/
//
// and everything below that directory is that provider's package: its binary, and whatever
// else the package brought. It returns the address <host>/<namespace>/<name>, or nothing where
// the file is not inside a directory of that shape, counted from root.
//
// The address is where the tool put the file, so it is not the file's own word. It is read from
// the directories right below root and never from further down: a package can name its own
// subdirectories as it likes, also after another provider.
func InstalledUnder(root, path string) string {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return ""
	}
	parts := strings.Split(filepath.ToSlash(rel), "/")
	if len(parts) < 6 || parts[0] == ".." {
		return ""
	}
	return packageOf(parts)
}

// InstalledAs is InstalledUnder for a path whose plugin directory is not known. It finds the
// first place in the path, from the left, where the directories have that shape and the host is
// one of the two public registries. Any other name with a dot in it could be a directory that
// only looks like a host, and a guess here would refuse a file its operator listed. It returns
// nothing where there is no such place: the caller is then told which provider the file is, or
// takes the file's own word and says so.
func InstalledAs(path string) string {
	parts := strings.Split(filepath.ToSlash(filepath.Clean(path)), "/")
	for i := 0; i+6 <= len(parts); i++ {
		if host := strings.ToLower(parts[i]); host != "registry.terraform.io" && host != "registry.opentofu.org" {
			continue
		}
		if address := packageOf(parts[i:]); address != "" {
			return address
		}
	}
	return ""
}

// packageOf returns host/namespace/name where parts begin with host, namespace, name, version
// and platform, as a plugin directory has them.
func packageOf(parts []string) string {
	if !PlaceInPackage(parts[:5]) {
		return ""
	}
	return parts[0] + "/" + parts[1] + "/" + parts[2]
}

// PlaceInPackage reports whether names, the directories from a plugin directory down, are the
// place of a provider's package as far as they go: a host, a namespace, a name, a version and a
// platform, at most these five. The host has a dot in it, the version begins with a digit, and
// the platform is an operating system and an architecture with one underscore between them.
func PlaceInPackage(names []string) bool {
	for i, name := range names {
		switch {
		case name == "":
			return false
		case i == 0 && !strings.Contains(name, "."):
			return false
		case i == 3 && (name[0] < '0' || name[0] > '9'):
			return false
		case i == 4 && strings.Count(name, "_") != 1:
			return false
		}
	}
	return len(names) <= 5
}

// SpeaksFor holds the provider a bundle names against the provider it is known to belong to: the
// address it is installed under, or one its operator gave. It returns an error when the bundle
// names another provider. A bundle that claims to be another provider's would otherwise change
// what is asked for that provider's resources.
func SpeaksFor(ms []*manifest.Manifest, known string) error {
	claimed := Provider(ms)
	if known == "" || registry.ProviderKey(claimed) == registry.ProviderKey(known) {
		return nil
	}
	return fmt.Errorf("it is the provider %s, and its manifests say they ship in %s", known, claimed)
}

// Find returns the declarations a provider binary carries, or nil if it carries none. The magic
// also appears in the SDK's own code inside the binary; only a complete bundle with a matching
// checksum counts.
func Find(binary []byte) []*manifest.Manifest {
	ms, _ := FindIn(binary)
	return ms
}

// FindIn is Find, and says why when the binary carries a bundle that is not used (*Refused).
func FindIn(binary []byte) ([]*manifest.Manifest, error) {
	var refused error
	for i := 0; ; {
		j := bytes.Index(binary[i:], magic)
		if j < 0 {
			return nil, refused
		}
		ms, _, err := parseAt(binary[i+j:])
		if err == nil {
			return ms, nil
		}
		if r := (*Refused)(nil); errors.As(err, &r) && refused == nil {
			refused = err
		}
		i += j + len(magic)
	}
}

// FindFile looks for a bundle in a file (a provider binary) without reading it all into memory.
// A file with no bundle gives nothing and no error. A file with a bundle that is not used gives
// a *Refused, which says why.
func FindFile(path string) ([]*manifest.Manifest, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	const chunk = 4 << 20
	buf := make([]byte, chunk+len(magic))
	var off int64
	var refused error
	for {
		n, err := f.ReadAt(buf, off)
		if n == 0 {
			if err == io.EOF {
				return nil, refused
			}
			return nil, err
		}
		window := buf[:n]
		for i := 0; ; {
			j := bytes.Index(window[i:], magic)
			if j < 0 {
				break
			}
			ms, err := readBundleAt(f, off+int64(i+j))
			if ms != nil {
				return ms, nil
			}
			if r := (*Refused)(nil); errors.As(err, &r) && refused == nil {
				refused = err
			}
			i += j + 1
		}
		if err == io.EOF || n < len(buf) {
			return nil, refused
		}
		off += chunk // windows overlap by len(magic) bytes, so no magic is cut in two
	}
}

func readBundleAt(f *os.File, at int64) ([]*manifest.Manifest, error) {
	head := make([]byte, len(magic)+4)
	if _, err := f.ReadAt(head, at); err != nil {
		return nil, nil
	}
	n := int(binary.BigEndian.Uint32(head[len(magic):]))
	if n <= 0 || n > maxPayload {
		return nil, nil
	}
	whole := make([]byte, len(head)+n+32)
	if _, err := f.ReadAt(whole, at); err != nil {
		return nil, nil
	}
	ms, _, err := parseAt(whole)
	return ms, err
}

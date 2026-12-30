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

// InstalledAs reads the address a provider binary is installed under from its path, where the
// path has the shape Terraform and OpenTofu give their plugin directories:
//
//	<host>/<namespace>/<name>/<version>/<os>_<arch>/terraform-provider-<name>...
//
// It returns the address <host>/<namespace>/<name>, or nothing where the path is not of that
// shape. The address is where the tool installed the binary, so it is not the binary's own word.
func InstalledAs(path string) string {
	parts := strings.Split(filepath.ToSlash(filepath.Clean(path)), "/")
	if len(parts) < 6 {
		return ""
	}
	p := parts[len(parts)-6:]
	host, namespace, name, version, platform, file := p[0], p[1], p[2], p[3], p[4], p[5]
	switch {
	case !strings.Contains(host, ".") || namespace == "" || name == "":
		return ""
	case version == "" || version[0] < '0' || version[0] > '9':
		return ""
	case strings.Count(platform, "_") != 1:
		return ""
	case !strings.HasPrefix(file, "terraform-provider-"+name):
		return ""
	}
	return host + "/" + namespace + "/" + name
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

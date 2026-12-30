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
	"sort"
	"strings"

	"github.com/Eric-Jalal/upds/internal/manifest"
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
		b, err := json.Marshal(m)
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
	return append(out, sum[:]...), nil
}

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
	zr, err := gzip.NewReader(bytes.NewReader(payload))
	if err != nil {
		return nil, 0, err
	}
	raw, err := io.ReadAll(io.LimitReader(zr, 8*maxPayload))
	if err != nil {
		return nil, 0, err
	}
	ms, err := manifest.ParseJSONL(bytes.NewReader(raw), "bundle")
	if err != nil {
		return nil, 0, err
	}
	for _, m := range ms {
		if errs := manifest.Validate(m); len(errs) > 0 {
			return nil, 0, fmt.Errorf("bundle: %s: %s", m.Resource, strings.Join(errs, "; "))
		}
		// A declaration inside a provider speaks for that provider's resources, so it has to
		// say which provider that is.
		if m.Provider.Source == "" {
			return nil, 0, fmt.Errorf("bundle: %s: a manifest that ships in a provider names the provider (provider.source)", m.Resource)
		}
	}
	return ms, start + n + 32, nil
}

// Find returns the declarations a provider binary carries, or nil if it carries none. The magic
// also appears in the SDK's own code inside the binary; only a complete bundle with a matching
// checksum counts.
func Find(binary []byte) []*manifest.Manifest {
	for i := 0; ; {
		j := bytes.Index(binary[i:], magic)
		if j < 0 {
			return nil
		}
		if ms, _, err := parseAt(binary[i+j:]); err == nil {
			return ms
		}
		i += j + len(magic)
	}
}

// FindFile looks for a bundle in a file (a provider binary) without reading it all into memory.
func FindFile(path string) ([]*manifest.Manifest, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	const chunk = 4 << 20
	buf := make([]byte, chunk+len(magic))
	var off int64
	for {
		n, err := f.ReadAt(buf, off)
		if n == 0 {
			if err == io.EOF {
				return nil, nil
			}
			return nil, err
		}
		window := buf[:n]
		for i := 0; ; {
			j := bytes.Index(window[i:], magic)
			if j < 0 {
				break
			}
			if ms := readBundleAt(f, off+int64(i+j)); ms != nil {
				return ms, nil
			}
			i += j + 1
		}
		if err == io.EOF || n < len(buf) {
			return nil, nil
		}
		off += chunk // windows overlap by len(magic) bytes, so no magic is cut in two
	}
}

func readBundleAt(f *os.File, at int64) []*manifest.Manifest {
	head := make([]byte, len(magic)+4)
	if _, err := f.ReadAt(head, at); err != nil {
		return nil
	}
	n := int(binary.BigEndian.Uint32(head[len(magic):]))
	if n <= 0 || n > maxPayload {
		return nil
	}
	whole := make([]byte, len(head)+n+32)
	if _, err := f.ReadAt(whole, at); err != nil {
		return nil
	}
	ms, _, err := parseAt(whole)
	if err != nil {
		return nil
	}
	return ms
}

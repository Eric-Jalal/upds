package manifest

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// maxManifestBytes bounds one manifest file.
const maxManifestBytes = 4 << 20

// ParseYAML reads one manifest, refusing unknown fields so a typo cannot silently drop a condition.
func ParseYAML(data []byte, origin string) (*Manifest, error) {
	if len(data) > maxManifestBytes {
		return nil, fmt.Errorf("%s: larger than %d MiB", origin, maxManifestBytes>>20)
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var m Manifest
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("%s: %w", origin, err)
	}
	m.Origin = origin
	return &m, nil
}

// ParseJSONL reads one manifest per line.
func ParseJSONL(r io.Reader, origin string) ([]*Manifest, error) {
	return ParseJSONLFor(r, origin, nil)
}

// ParseJSONLFor reads only the manifests that declare one of the wanted type names, for any
// tool. A catalog holds thousands of manifests and a plan needs a few of them, so a line is
// decoded in full only when the type names at its head say it is wanted. A nil set wants all.
func ParseJSONLFor(r io.Reader, origin string, wanted map[string]bool) ([]*Manifest, error) {
	var out []*Manifest
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 1<<20), maxManifestBytes)
	line := 0
	for sc.Scan() {
		line++
		b := bytes.TrimSpace(sc.Bytes())
		if len(b) == 0 {
			continue
		}
		if wanted != nil && !declaresAny(b, wanted) {
			continue
		}
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		var m Manifest
		if err := dec.Decode(&m); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", origin, line, err)
		}
		m.Origin = origin
		out = append(out, &m)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%s: %w", origin, err)
	}
	return out, nil
}

// aliasesKey is where a manifest line names its types. The generators write it among the first
// fields of a line.
var aliasesKey = []byte(`"aliases":`)

// declaresAny reports whether a manifest line declares one of the wanted type names. It decodes
// only the aliases at the head of the line. A line whose aliases are not found there is taken as
// wanted, so that it is decoded in full and nothing is lost.
func declaresAny(line []byte, wanted map[string]bool) bool {
	const head = 1024
	at := bytes.Index(line, aliasesKey)
	if at < 0 || at > head {
		return true
	}
	var aliases map[string][]string
	if err := json.NewDecoder(bytes.NewReader(line[at+len(aliasesKey):])).Decode(&aliases); err != nil {
		return true
	}
	for _, names := range aliases {
		for _, n := range names {
			if wanted[n] {
				return true
			}
		}
	}
	return false
}

// LoadDir reads every *.yaml manifest below root in a file system.
func LoadDir(fsys fs.FS, root string) ([]*Manifest, error) {
	var out []*Manifest
	err := fs.WalkDir(fsys, root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !(strings.HasSuffix(p, ".yaml") || strings.HasSuffix(p, ".yml")) {
			return nil
		}
		data, err := fs.ReadFile(fsys, p)
		if err != nil {
			return err
		}
		m, err := ParseYAML(data, p)
		if err != nil {
			return err
		}
		out = append(out, m)
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Resource < out[j].Resource })
	return out, err
}

var resourcePattern = regexp.MustCompile(`^[a-z0-9]+(/[a-z0-9_.-]+)+$`)

var platforms = map[string]string{"aws": "aws-iam", "gcp": "gcp-iam", "azure": "azure-rbac", "kubernetes": "kubernetes-rbac", "other": "other"}

var methods = map[string]bool{MethodDocumentation: true, MethodObserved: true, MethodHybrid: true, MethodVendorDeclared: true, MethodGenerated: true}

// Validate checks a manifest against the UPDS rules and returns every problem found.
func Validate(m *Manifest) []string {
	var errs []string
	bad := func(format string, args ...any) { errs = append(errs, fmt.Sprintf(format, args...)) }
	if !accepted(m.UPDS) {
		bad("upds: version %q not supported (want one of %v)", m.UPDS, Accepted)
	}
	if !resourcePattern.MatchString(m.Resource) {
		bad("resource: %q is not <platform>/<service>/<type>", m.Resource)
	}
	model, ok := platforms[m.Platform]
	if !ok {
		bad("platform: %q unknown", m.Platform)
	} else if m.PermissionModel != model && m.PermissionModel != "other" {
		bad("permission_model: %q does not fit platform %s (want %s)", m.PermissionModel, m.Platform, model)
	}
	if !strings.HasPrefix(m.Resource, m.Platform+"/") {
		bad("resource: %q does not start with the platform %q", m.Resource, m.Platform)
	}
	if len(m.Actions) == 0 && len(m.Gaps) == 0 {
		bad("actions: none declared")
	}
	for name, act := range m.Actions {
		if !isAction(name) {
			bad("actions.%s: unknown action", name)
			continue
		}
		if act == nil {
			continue
		}
		for i, op := range act.Operations {
			where := fmt.Sprintf("actions.%s.operations[%d]", name, i)
			if strings.TrimSpace(op.Call) == "" {
				bad("%s: call is empty", where)
			}
			if len(op.Permissions) == 0 && op.PermissionSource != "none" {
				bad("%s (%s): no permissions", where, op.Call)
			}
			for _, p := range op.Permissions {
				if strings.TrimSpace(p) == "" || strings.ContainsAny(p, " \t\n") {
					bad("%s (%s): malformed permission %q", where, op.Call, p)
				}
			}
			for _, e := range ValidateCondition(op.When) {
				bad("%s (%s).when: %s", where, op.Call, e)
			}
		}
	}
	if !methods[m.Provenance.Method] {
		bad("provenance.method: %q unknown", m.Provenance.Method)
	}
	return errs
}

// ValidateCondition checks the structure of a condition.
func ValidateCondition(c *Condition) []string {
	if c == nil {
		return nil
	}
	forms := 0
	if c.Attr != "" || c.Op != "" {
		forms++
	}
	if len(c.All) > 0 {
		forms++
	}
	if len(c.Any) > 0 {
		forms++
	}
	if c.Not != nil {
		forms++
	}
	if forms != 1 {
		return []string{"exactly one of attr/op, all, any, not must be set"}
	}
	var errs []string
	switch {
	case c.Attr != "" || c.Op != "":
		if c.Attr == "" {
			errs = append(errs, "op without attr")
		}
		if !isConditionOp(c.Op) {
			errs = append(errs, fmt.Sprintf("unknown op %q", c.Op))
		}
		if (c.Op == OpEq || c.Op == OpNe || c.Op == OpIn) && c.Value == nil {
			errs = append(errs, fmt.Sprintf("op %s needs a value", c.Op))
		}
	case len(c.All) > 0:
		for _, s := range c.All {
			errs = append(errs, ValidateCondition(s)...)
		}
	case len(c.Any) > 0:
		for _, s := range c.Any {
			errs = append(errs, ValidateCondition(s)...)
		}
	default:
		errs = append(errs, ValidateCondition(c.Not)...)
	}
	return errs
}

func accepted(v string) bool {
	for _, a := range Accepted {
		if a == v {
			return true
		}
	}
	return false
}

func isAction(a string) bool {
	for _, x := range Actions {
		if x == a {
			return true
		}
	}
	return false
}

func isConditionOp(op string) bool {
	for _, x := range ConditionOps {
		if x == op {
			return true
		}
	}
	return false
}

// Base returns the file name of an origin path, for messages.
func Base(origin string) string {
	return path.Base(origin)
}

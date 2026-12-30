package manifest

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"

	"gopkg.in/yaml.v3"

	"github.com/Eric-Jalal/upds/internal/strict"
)

// maxManifestBytes bounds one manifest file.
const maxManifestBytes = 4 << 20

// ParseYAML reads one manifest. It refuses a member the format does not have, so that a typo
// cannot silently drop a condition, a member that stands twice, and a second document.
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
	// A manifest is one document. A second one in the same file would be passed over without a
	// word, with whatever it says.
	var more yaml.Node
	switch err := dec.Decode(&more); {
	case err == io.EOF:
	case err != nil:
		return nil, fmt.Errorf("%s: %w", origin, err)
	default:
		return nil, fmt.Errorf("%s: a manifest is one YAML document, and this file holds more. A line of --- after the manifest starts a second one, also when nothing follows it", origin)
	}
	// Read once more as it is written, to find what the decoder passes over in silence.
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", origin, err)
	}
	if tooDeep(&doc, 0, 0) {
		return nil, fmt.Errorf("%s: nested deeper than %d levels", origin, strict.MaxDepth)
	}
	if at, why := misfit(&doc, reflect.TypeOf(m), false); at != nil {
		return nil, fmt.Errorf("%s: line %d: %s", origin, at.Line, why)
	}
	if at := twoSpellings(&doc, 0); at != nil {
		return nil, fmt.Errorf("%s: line %d: the name %s stands twice in one mapping, in two spellings. Readers differ on what that means", origin, at.Line, at.Value)
	}
	var choices choices
	if err := yaml.Unmarshal(data, &choices); err == nil {
		if err := choices.check(); err != nil {
			return nil, fmt.Errorf("%s: %w", origin, err)
		}
	}
	m.Origin = origin
	return &m, nil
}

// tooDeep reports whether the document is nested deeper than a reader follows. The document's
// own mapping is the first level, as in the strict reader of JSON. What an alias stands for is
// as deep as if it were written out there: the alias itself adds no level. hops counts the
// aliases followed on the way down, so that one that leads back to itself ends the walk.
func tooDeep(n *yaml.Node, depth, hops int) bool {
	for n.Kind == yaml.AliasNode && n.Alias != nil {
		n = n.Alias
		if hops++; hops > 4*strict.MaxDepth {
			return true
		}
	}
	switch n.Kind {
	case yaml.DocumentNode:
		for _, c := range n.Content {
			if tooDeep(c, depth, hops) {
				return true
			}
		}
	case yaml.MappingNode, yaml.SequenceNode:
		if depth >= strict.MaxDepth {
			return true
		}
		for i, c := range n.Content {
			if n.Kind == yaml.MappingNode && i%2 == 0 {
				continue // a name
			}
			if tooDeep(c, depth+1, hops) {
				return true
			}
		}
	}
	return false
}

// choices are the members that take one of a few words, or a day, and that the format lets a
// manifest leave out. Written as an empty text they are not left out and they are none of the
// words, and Go cannot tell the two apart once the manifest is decoded. So they are read once
// more, as pointers.
type choices struct {
	Lifecycle *struct {
		UpdateStrategy *string `json:"update_strategy" yaml:"update_strategy"`
	} `json:"lifecycle" yaml:"lifecycle"`
	Provenance *struct {
		LastReviewed *string `json:"last_reviewed" yaml:"last_reviewed"`
	} `json:"provenance" yaml:"provenance"`
	Actions map[string]*struct {
		Operations []*struct {
			Call             string  `json:"call" yaml:"call"`
			PermissionSource *string `json:"permission_source" yaml:"permission_source"`
		} `json:"operations" yaml:"operations"`
	} `json:"actions" yaml:"actions"`
}

func (c *choices) check() error {
	empty := func(s *string) bool { return s != nil && *s == "" }
	if c.Lifecycle != nil && empty(c.Lifecycle.UpdateStrategy) {
		return errors.New("lifecycle.update_strategy is written and empty. Leave it out, or give it one of its values")
	}
	if c.Provenance != nil && empty(c.Provenance.LastReviewed) {
		return errors.New("provenance.last_reviewed is written and empty. Leave it out, or give it a day")
	}
	for name, a := range c.Actions {
		if a == nil {
			continue
		}
		for _, op := range a.Operations {
			if op != nil && empty(op.PermissionSource) {
				return fmt.Errorf("actions.%s (%s): permission_source is written and empty. Leave it out, or give it one of its values", name, op.Call)
			}
		}
	}
	return nil
}

// misfit finds the first place where a manifest's text is not what the format has there, in the
// ways the decoder passes over in silence:
//
//   - null where a value belongs: a member written with nothing after it, or as ~ or null. Go
//     reads it as if it were not there, and a `when:` with nothing after it would make a
//     conditional call an unconditional one without a word,
//   - a number, a truth value or a date where the format has a text. The decoder takes its
//     letters, and another reader does not: the version 1.10 is the number 1.1 to most of them.
//
// It follows the type. So it knows the value a condition compares with, which is data of any
// kind and may hold null inside, from a member of a map that happens to be called value. day
// says that this text is a day: a day without quotes is a text in YAML 1.2, which this format
// is written in, and the reader here tags it as a time, as YAML 1.1 did.
func misfit(n *yaml.Node, t reflect.Type, day bool) (*yaml.Node, string) {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	for n.Kind == yaml.AliasNode && n.Alias != nil {
		n = n.Alias
	}
	if n.Kind == yaml.DocumentNode {
		for _, c := range n.Content {
			if at, why := misfit(c, t, day); at != nil {
				return at, why
			}
		}
		return nil, ""
	}
	if isNull(n) {
		return n, "a member is written with no value. Leave the member out, or give it one"
	}
	switch {
	case t.Kind() == reflect.Interface:
		// What a condition compares with: anything may stand inside it.
	case n.Kind == yaml.ScalarNode && t.Kind() == reflect.String:
		if tag := n.ShortTag(); tag != "!!str" && !(day && tag == "!!timestamp") {
			return n, n.Value + " is " + kindOf(tag) + " where a text is expected. Write it in quotes"
		}
	case n.Kind == yaml.SequenceNode && (t.Kind() == reflect.Slice || t.Kind() == reflect.Array):
		for _, c := range n.Content {
			if at, why := misfit(c, t.Elem(), false); at != nil {
				return at, why
			}
		}
	case n.Kind == yaml.MappingNode && t.Kind() == reflect.Map:
		for i := 0; i+1 < len(n.Content); i += 2 {
			key, value := n.Content[i], n.Content[i+1]
			if key.ShortTag() == "!!merge" {
				// What a merge key brings into a map is held to the map's type.
				for _, source := range mergedFrom(value) {
					if at, why := misfit(source, t, false); at != nil {
						return at, why
					}
				}
				continue
			}
			if key.Kind == yaml.ScalarNode && key.ShortTag() != "!!str" {
				return key, "the name " + key.Value + " is " + kindOf(key.ShortTag()) + " where a text is expected. Write it in quotes"
			}
			if at, why := misfit(value, t.Elem(), false); at != nil {
				return at, why
			}
		}
	case n.Kind == yaml.MappingNode && t.Kind() == reflect.Struct:
		members := map[string]reflect.Type{}
		for i := 0; i < t.NumField(); i++ {
			name, _, _ := strings.Cut(t.Field(i).Tag.Get("yaml"), ",")
			if name != "" && name != "-" {
				members[name] = t.Field(i).Type
			}
		}
		for i := 0; i+1 < len(n.Content); i += 2 {
			key, value := n.Content[i], n.Content[i+1]
			if key.ShortTag() == "!!merge" {
				// What a merge key brings in is held to this type, like what is written out.
				for _, source := range mergedFrom(value) {
					if at, why := misfit(source, t, false); at != nil {
						return at, why
					}
				}
				continue
			}
			// A member the format does not have is the decoder's to refuse.
			if mt, ok := members[key.Value]; ok {
				if at, why := misfit(value, mt, key.Value == "last_reviewed"); at != nil {
					return at, why
				}
			}
		}
	}
	return nil, ""
}

// twoSpellings finds a mapping that holds one name twice in spellings that differ only in the
// case of their letters, anywhere in the document, also in a map whose names are free and in
// what a condition compares with. The strict reader of JSON refuses the same, so that a
// manifest is valid in both forms or in neither. The same spelling twice is the decoder's to
// refuse.
func twoSpellings(n *yaml.Node, depth int) *yaml.Node {
	if depth > 2*strict.MaxDepth {
		return nil // an alias that leads to itself: the depth check has refused the document
	}
	if n.Kind == yaml.AliasNode && n.Alias != nil {
		return twoSpellings(n.Alias, depth+1)
	}
	if n.Kind == yaml.MappingNode {
		seen := map[string]string{}
		for i := 0; i+1 < len(n.Content); i += 2 {
			key := n.Content[i]
			lower := strings.ToLower(key.Value)
			if other, twice := seen[lower]; twice && other != key.Value {
				return key
			}
			seen[lower] = key.Value
		}
	}
	for _, c := range n.Content {
		if at := twoSpellings(c, depth+1); at != nil {
			return at
		}
	}
	return nil
}

// mergedFrom returns the mappings a merge key (<<) brings in: its value is a mapping, or a list
// of mappings, and either may be written as an alias.
func mergedFrom(value *yaml.Node) []*yaml.Node {
	for value.Kind == yaml.AliasNode && value.Alias != nil {
		value = value.Alias
	}
	if value.Kind == yaml.SequenceNode {
		return value.Content
	}
	return []*yaml.Node{value}
}

// kindOf says in words what YAML takes a scalar for.
func kindOf(tag string) string {
	switch tag {
	case "!!int", "!!float":
		return "a number"
	case "!!bool":
		return "a truth value"
	case "!!timestamp":
		return "a date"
	}
	return "no text (" + tag + ")"
}

func isNull(n *yaml.Node) bool {
	for n.Kind == yaml.AliasNode && n.Alias != nil {
		n = n.Alias
	}
	return n.Kind == yaml.ScalarNode && n.ShortTag() == "!!null"
}

// ParseJSONL reads one manifest per line, each line strictly: no member the format does not
// have, none under another spelling, none twice, none null, and nothing after the manifest. It
// is for manifests that come from somewhere else, as in a provider's bundle.
func ParseJSONL(r io.Reader, origin string) ([]*Manifest, error) {
	return parseJSONL(r, origin, nil, true)
}

// ParseJSONLFor reads only the manifests that declare one of the wanted type names, for any
// tool. A catalog holds thousands of manifests and a plan needs a few of them, so a line is
// decoded in full only when the type names at its head say it is wanted. A nil set wants all.
//
// It is for the catalogs this program is built with. They are not read as strictly as
// ParseJSONL reads: they are written by this repository's own generators and compiled in, the
// catalog's tests read every line of them strictly, and the strict walk over all of them is
// most of the time a start would take.
func ParseJSONLFor(r io.Reader, origin string, wanted map[string]bool) ([]*Manifest, error) {
	return parseJSONL(r, origin, wanted, false)
}

func parseJSONL(r io.Reader, origin string, wanted map[string]bool, strictly bool) ([]*Manifest, error) {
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
		var m Manifest
		var err error
		if strictly {
			if err = strict.JSON(b, &m); err == nil {
				var choices choices
				if json.Unmarshal(b, &choices) == nil {
					err = choices.check()
				}
			}
		} else {
			dec := json.NewDecoder(bytes.NewReader(b))
			dec.DisallowUnknownFields()
			err = dec.Decode(&m)
		}
		if err != nil {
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

var updateStrategies = map[string]bool{"in-place": true, "replace": true, "conditional": true}

var permissionSources = map[string]bool{"documented": true, "convention": true, "rule": true, "curated": true, "observed": true, "none": true}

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
	if m.Provider == nil || strings.TrimSpace(m.Provider.Name) == "" {
		bad("provider: a manifest names the provider it is about (provider.name)")
	}
	if m.Lifecycle != nil && m.Lifecycle.UpdateStrategy != "" && !updateStrategies[m.Lifecycle.UpdateStrategy] {
		bad("lifecycle.update_strategy: %q unknown", m.Lifecycle.UpdateStrategy)
	}
	if m.Risk != nil {
		for _, a := range m.Risk.DestructiveActions {
			if !isAction(a) {
				bad("risk.destructive_actions: unknown action %q", a)
			}
		}
	}
	if m.Actions == nil {
		bad("actions: the member is required. Where gaps say why there is no action, it is empty")
	} else if len(m.Actions) == 0 && len(m.Gaps) == 0 {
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
		if act.Operations == nil {
			bad("actions.%s: an action lists its operations", name)
		}
		for i, op := range act.Operations {
			where := fmt.Sprintf("actions.%s.operations[%d]", name, i)
			if strings.TrimSpace(op.Call) == "" {
				bad("%s: call is empty", where)
			}
			if len(op.Permissions) == 0 && op.PermissionSource != "none" {
				bad("%s (%s): no permissions", where, op.Call)
			}
			if len(op.Permissions) > 0 && op.PermissionSource == "none" {
				bad("%s (%s): permission_source none says the permissions are not known, and the call lists some", where, op.Call)
			}
			if op.PermissionSource != "" && !permissionSources[op.PermissionSource] {
				bad("%s (%s): permission_source %q unknown", where, op.Call, op.PermissionSource)
			}
			for _, p := range op.Permissions {
				if p == "" || strings.IndexFunc(p, unicode.IsSpace) >= 0 {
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
	if day := m.Provenance.LastReviewed; day != "" {
		if _, err := time.Parse("2006-01-02", day); err != nil {
			bad("provenance.last_reviewed: %q is not a day written as 2026-12-30", day)
		}
	}
	return errs
}

// ValidateCondition checks the structure of a condition.
func ValidateCondition(c *Condition) []string {
	if c == nil {
		return nil
	}
	// A list that is written and empty is written: `any: []` beside `not` is two forms.
	forms := 0
	if c.Attr != "" || c.Op != "" {
		forms++
	}
	if c.All != nil {
		forms++
	}
	if c.Any != nil {
		forms++
	}
	if c.Not != nil {
		forms++
	}
	if forms != 1 {
		return []string{"exactly one of attr/op, all, any, not must be set"}
	}
	if c.Attr == "" && c.Op == "" {
		if c.Value != nil {
			return []string{"a value stands beside attr and op only"}
		}
		if (c.All != nil && len(c.All) == 0) || (c.Any != nil && len(c.Any) == 0) {
			return []string{"all and any take a list that is not empty"}
		}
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
		takesValue := c.Op == OpEq || c.Op == OpNe || c.Op == OpIn
		if takesValue && c.Value == nil {
			errs = append(errs, fmt.Sprintf("op %s needs a value", c.Op))
		}
		if _, list := c.Value.([]any); c.Op == OpIn && c.Value != nil && !list {
			errs = append(errs, "op in needs a list of values")
		}
		if !takesValue && c.Value != nil && isConditionOp(c.Op) {
			errs = append(errs, fmt.Sprintf("op %s takes no value", c.Op))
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

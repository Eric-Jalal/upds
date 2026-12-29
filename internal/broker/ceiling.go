package broker

import (
	"fmt"
	"path"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Eric-Jalal/upds/internal/kube"
)

// Ceiling is the most a target may ever be granted. People set it in the policy. A request that
// needs a permission outside it is refused before any approver is asked, so an approver cannot be
// talked into granting it and code in the pipeline cannot ask for it.
//
// A permission is under the ceiling when it matches one of the allow patterns (or there are
// none) and matches no deny pattern. In a pattern, * stands for any run of characters except a
// slash: "compute.*" covers every Compute Engine permission, "s3:Get*" every S3 read that starts
// with Get, "*.setIamPolicy" every permission that edits an allow policy.
//
// This ceiling is the approval service's own. It does not replace a limit the platform enforces,
// such as a permissions boundary on the AWS role: that one holds even if the service is taken over.
type Ceiling struct {
	Allow []string `yaml:"allow" json:"allow,omitempty"`
	Deny  []string `yaml:"deny" json:"deny,omitempty"`
}

// errEmptyCeiling is what a ceiling with nothing in it gets, whether it is written {} or left
// without a value.
var errEmptyCeiling = fmt.Errorf("ceiling: give allow or deny patterns, or leave the ceiling out")

// check validates the patterns for a platform. A pattern whose shape no permission of the
// platform can have is refused: a deny pattern that can never match would fail open.
func (c *Ceiling) check(platform string) error {
	if c == nil {
		return nil
	}
	if len(c.Allow) == 0 && len(c.Deny) == 0 {
		return errEmptyCeiling
	}
	for _, list := range [][]string{c.Allow, c.Deny} {
		for _, p := range list {
			if strings.TrimSpace(p) == "" || strings.ContainsAny(p, " \t\n") {
				return fmt.Errorf("ceiling: %q is not a pattern", p)
			}
			if _, err := path.Match(p, ""); err != nil {
				return fmt.Errorf("ceiling: pattern %q: %w", p, err)
			}
			switch {
			case platform == "aws" && !strings.Contains(p, ":"):
				return fmt.Errorf("ceiling: pattern %q can match no AWS action: they are written service:Action, as in s3:Get*", p)
			case platform == "kubernetes" && (!strings.Contains(p, ":") || !strings.Contains(p, "/")):
				return fmt.Errorf("ceiling: pattern %q can match no Kubernetes permission: they are written group/resource:verb, then @namespace and #name, as in apps/deployments:*@shop*", p)
			case platform == "gcp" && strings.Contains(p, ":"):
				return fmt.Errorf("ceiling: pattern %q can match no Google Cloud permission: they are written service.resource.verb, as in compute.instances.*", p)
			}
		}
	}
	return nil
}

// Unmatched returns the patterns that match none of the permissions upds knows for the platform.
// Such a pattern is most often a slip: a wrong case on Google Cloud, where names are matched
// exactly, or a misspelled service. It is reported, not refused, because the catalogs do not
// know every permission.
func (c *Ceiling) Unmatched(platform string, known []string) []string {
	if c == nil {
		return nil
	}
	var out []string
	for _, list := range [][]string{c.Allow, c.Deny} {
	patterns:
		for _, p := range list {
			pattern := c.fold(platform, p)
			if platform == "kubernetes" {
				// What upds knows are permissions without a place. A pattern is held against
				// them by its part before the place.
				pattern = kube.Plain(pattern)
			}
			for _, k := range known {
				if ok, _ := path.Match(pattern, c.fold(platform, k)); ok {
					continue patterns
				}
			}
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

// fold makes names comparable: AWS ignores case in the names of actions.
func (c *Ceiling) fold(platform, s string) string {
	if platform == "aws" {
		return strings.ToLower(s)
	}
	return s
}

// Outside returns the permissions that are not under the ceiling, sorted. AWS ignores case in
// the names of actions, so on AWS the comparison does too.
//
// A permission that is itself a wildcard, such as s3:*, is always outside: it stands for actions
// that are not written down, and some of them may be denied. Under a ceiling, permissions have
// to be named.
func (c *Ceiling) Outside(platform string, perms []string) []string {
	if c == nil {
		return nil
	}
	matches := func(patterns []string, perm string) bool {
		for _, p := range patterns {
			if ok, _ := path.Match(c.fold(platform, p), perm); ok {
				return true
			}
		}
		return false
	}
	var out []string
	for _, perm := range perms {
		f := c.fold(platform, perm)
		if strings.ContainsAny(perm, "*?[") || (len(c.Allow) > 0 && !matches(c.Allow, f)) || matches(c.Deny, f) {
			out = append(out, perm)
		}
	}
	sort.Strings(out)
	return out
}

// nullCeiling reports whether a policy or configuration document has a target whose ceiling key
// has no value. YAML reads that as no ceiling at all, which is the opposite of what someone who
// wrote the key meant, so it is refused like an empty one.
func nullCeiling(raw []byte) (target string, found bool) { return nullKey(raw, "ceiling") }

// nullKey reports whether a document has a target with the key written and no value under it.
func nullKey(raw []byte, key string) (target string, found bool) {
	var doc yaml.Node
	if yaml.Unmarshal(raw, &doc) != nil || len(doc.Content) == 0 {
		return "", false
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return "", false
	}
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value != "targets" || root.Content[i+1].Kind != yaml.SequenceNode {
			continue
		}
		for _, t := range root.Content[i+1].Content {
			if t.Kind != yaml.MappingNode {
				continue
			}
			name, null := "", false
			for j := 0; j+1 < len(t.Content); j += 2 {
				switch t.Content[j].Value {
				case "name":
					name = t.Content[j+1].Value
				case key:
					null = t.Content[j+1].Tag == "!!null"
				}
			}
			if null {
				return name, true
			}
		}
	}
	return "", false
}

// sorted returns the ceiling with its patterns in order. The order they are written in has no
// meaning, so it must not change a target's digest.
func (c *Ceiling) sorted() *Ceiling {
	if c == nil {
		return nil
	}
	out := &Ceiling{Allow: append([]string{}, c.Allow...), Deny: append([]string{}, c.Deny...)}
	sort.Strings(out.Allow)
	sort.Strings(out.Deny)
	return out
}

// listSome names up to n items and says how many more there are.
func listSome(items []string, n int) string {
	if len(items) <= n {
		return strings.Join(items, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(items[:n], ", "), len(items)-n)
}

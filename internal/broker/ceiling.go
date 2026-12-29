package broker

import (
	"fmt"
	"path"
	"sort"
	"strings"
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

// check validates the patterns.
func (c *Ceiling) check() error {
	if c == nil {
		return nil
	}
	if len(c.Allow) == 0 && len(c.Deny) == 0 {
		return fmt.Errorf("ceiling: give allow or deny patterns, or leave the ceiling out")
	}
	for _, list := range [][]string{c.Allow, c.Deny} {
		for _, p := range list {
			if strings.TrimSpace(p) == "" || strings.ContainsAny(p, " \t\n") {
				return fmt.Errorf("ceiling: %q is not a pattern", p)
			}
			if _, err := path.Match(p, ""); err != nil {
				return fmt.Errorf("ceiling: pattern %q: %w", p, err)
			}
		}
	}
	return nil
}

// Outside returns the permissions that are not under the ceiling, sorted. AWS ignores case in
// the names of actions, so on AWS the comparison does too.
func (c *Ceiling) Outside(platform string, perms []string) []string {
	if c == nil {
		return nil
	}
	fold := func(s string) string {
		if platform == "aws" {
			return strings.ToLower(s)
		}
		return s
	}
	matches := func(patterns []string, perm string) bool {
		for _, p := range patterns {
			if ok, _ := path.Match(fold(p), perm); ok {
				return true
			}
		}
		return false
	}
	var out []string
	for _, perm := range perms {
		f := fold(perm)
		if (len(c.Allow) > 0 && !matches(c.Allow, f)) || matches(c.Deny, f) {
			out = append(out, perm)
		}
	}
	sort.Strings(out)
	return out
}

// listSome names up to n items and says how many more there are.
func listSome(items []string, n int) string {
	if len(items) <= n {
		return strings.Join(items, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(items[:n], ", "), len(items)-n)
}

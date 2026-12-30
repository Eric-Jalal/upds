// Package ceiling holds the most that may be granted in one place, as patterns over permissions
// that allow and patterns that deny.
package ceiling

import (
	"errors"
	"fmt"
	"path"
	"slices"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Eric-Jalal/upds/internal/grant"
	"github.com/Eric-Jalal/upds/internal/kube"
	"github.com/Eric-Jalal/upds/internal/risk"
)

// Ceiling is the most that may ever be granted in one place. People set it. It is used twice:
// in the approval service's policy, where a request that needs a permission outside it is refused
// before any approver is asked, and in a grantor's own configuration, where an order that holds
// a permission outside it is not carried out, whoever signed it.
//
// A permission is under the ceiling when it matches one of the allow patterns (or there are
// none) and matches no deny pattern. In a pattern, * stands for any run of characters except a
// slash: "compute.*" covers every Compute Engine permission, "s3:Get*" every S3 read that starts
// with Get, "*.setIamPolicy" every permission that edits an allow policy.
//
// On Kubernetes a permission has a place, and a pattern is held against it part by part
// (kube.Pattern): "*/*:*@shop" is everything in the namespace shop and nothing in shop-admin.
// There an allow pattern has to hold all the permission gives, and a deny pattern refuses a
// permission that gives any of what it names: a permission for every Secret of a namespace is
// refused by a deny pattern that names one of them.
//
// Neither use replaces a limit the platform enforces, such as a permissions boundary on the AWS
// role: that one holds even if the service and the grantor are both taken over.
type Ceiling struct {
	Allow []string `yaml:"allow" json:"allow,omitempty"`
	Deny  []string `yaml:"deny" json:"deny,omitempty"`
}

// UnmarshalYAML reads a ceiling from a policy or a configuration. It is strict where a slip
// would open the ceiling. A key with nothing under it is refused: an allow list that someone
// emptied or commented out would otherwise read as no allow list, and everything that is not
// denied would be let through. A key that is neither allow nor deny is refused too.
func (c *Ceiling) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.MappingNode {
		return errors.New("ceiling: write it as allow and deny lists of patterns")
	}
	seen := map[string]bool{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		key, value := n.Content[i].Value, n.Content[i+1]
		var into *[]string
		switch key {
		case "allow":
			into = &c.Allow
		case "deny":
			into = &c.Deny
		default:
			return fmt.Errorf("ceiling: unknown key %q: a ceiling has allow and deny", key)
		}
		if seen[key] {
			return fmt.Errorf("ceiling: %s is written twice", key)
		}
		seen[key] = true
		if value.Kind != yaml.SequenceNode || len(value.Content) == 0 {
			return fmt.Errorf("ceiling: %s has no patterns under it. Give some or leave the key out: an empty list must not pass for no list", key)
		}
		if err := value.Decode(into); err != nil {
			return fmt.Errorf("ceiling: %s: %w", key, err)
		}
	}
	return nil
}

// Explain names the permissions that lie outside a ceiling, the first n of them, for a refusal.
// Where one of them is itself a wildcard it says why that one is outside whatever the ceiling
// allows.
func Explain(outside []string, n int) string {
	text := ListSome(outside, n)
	if slices.ContainsFunc(outside, func(p string) bool { return strings.ContainsAny(p, "*?[") }) {
		text += ". A permission that is itself a wildcard is always outside a ceiling: under one, permissions have to be named"
	}
	return text
}

// ErrEmpty is what a ceiling with nothing in it gets, whether it is written {} or left
// without a value.
var ErrEmpty = errors.New("ceiling: give allow or deny patterns, or leave the ceiling out")

// Check validates the patterns for a platform. A pattern whose shape no permission of the
// platform can have is refused: a deny pattern that can never match would fail open.
func (c *Ceiling) Check(platform string) error {
	if c == nil {
		return nil
	}
	if len(c.Allow) == 0 && len(c.Deny) == 0 {
		return ErrEmpty
	}
	for _, list := range [][]string{c.Allow, c.Deny} {
		for _, p := range list {
			if strings.TrimSpace(p) == "" || strings.ContainsAny(p, " \t\n") {
				return fmt.Errorf("ceiling: %q is not a pattern", p)
			}
			if platform == "kubernetes" {
				if _, err := kube.ParsePattern(p); err != nil {
					return fmt.Errorf("ceiling: %w", err)
				}
				continue
			}
			if _, err := path.Match(p, ""); err != nil {
				return fmt.Errorf("ceiling: pattern %q: %w", p, err)
			}
			switch {
			case platform == "aws" && !strings.Contains(p, ":"):
				return fmt.Errorf("ceiling: pattern %q can match no AWS action: they are written service:Action, as in s3:Get*", p)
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
	if platform == "kubernetes" {
		// What upds knows are permissions without a place. A pattern is held against them by
		// its resource and verb.
		var perms []kube.Permission
		for _, k := range known {
			if perm, err := kube.Parse(k); err == nil {
				perms = append(perms, perm)
			}
		}
		for _, list := range [][]string{c.Allow, c.Deny} {
			for _, p := range list {
				pattern, err := kube.ParsePattern(p)
				if err != nil || !slices.ContainsFunc(perms, pattern.Names) {
					out = append(out, p)
				}
			}
		}
		sort.Strings(out)
		return out
	}
	for i, list := range [][]string{c.Allow, c.Deny} {
	patterns:
		for _, p := range list {
			pattern := c.fold(platform, p)
			for _, k := range known {
				for _, name := range otherNames(platform, c.fold(platform, k), pattern, i == 1) {
					if ok, _ := path.Match(pattern, name); ok {
						continue patterns
					}
				}
			}
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

// otherNames returns the names a permission is held against a pattern under: its own, and on
// Google Cloud a few more.
//
// Google writes the permissions of a few services, and of some partners, with an address before
// a slash: iam.googleapis.com/workloadIdentityPools.create,
// cloudvolumesgcp-api.netapp.com/volumes.delete. In a pattern * does not reach across a slash,
// so "*.delete" or "iam.*" would not speak of them, and a deny pattern that does not speak of a
// permission lets it through.
//
// A deny pattern speaks of a permission under every spelling of it:
//
//   - a name with an address, with a dot in place of the slash;
//   - a name with a Google address, as the plain name of the service the address is named after
//     (iam.googleapis.com/x.y: iam.x.y), and as the plain name of the service Google's list
//     says the address belongs to (bigqueryreservation.googleapis.com/reservations.create:
//     bigquery.reservations.create), and each of those plain names again under the address
//     named after its service (bigquery.googleapis.com/reservations.create);
//   - a plain name, against a pattern written with an address, under the spellings with an
//     address that Google's list has for that very permission, and, where the pattern names
//     one address outright, under the address named after its service, listed or not. A
//     pattern whose address has a wildcard (*.googleapis.com/*) does not get the last: it
//     would deny everything.
//
// An allow pattern is read narrowly. Written with an address, it allows the names written with
// that address and no others. Written for a service, it allows the plain names of the service
// and the names under the address named after it, and no name under another address: not one
// that Google's list pairs with the service, and not one that merely begins with the service's
// name (compute.evil.example/x.y is nothing of compute). Only a pattern that begins with a
// wildcard, such as * or *.get, speaks of names with any address.
func otherNames(platform, perm, pattern string, deny bool) []string {
	if platform != "gcp" {
		return []string{perm}
	}
	names := []string{perm}
	if strings.Contains(perm, "/") {
		var plain []string
		if common := risk.GCPCommonName(perm); common != perm {
			plain = append(plain, common)
		}
		if deny {
			plain = append(plain, grant.GCPOtherNames(perm)...)
		}
		names = append(names, plain...)
		if deny || strings.HasPrefix(pattern, "*") {
			names = append(names, strings.ReplaceAll(perm, "/", "."))
		}
		if deny {
			for _, name := range plain {
				if service, rest, ok := strings.Cut(name, "."); ok && service != "" && rest != "" {
					names = append(names, service+".googleapis.com/"+rest)
				}
			}
		}
		return names
	}
	address, _, withAddress := strings.Cut(pattern, "/")
	if !deny || !withAddress {
		return names
	}
	names = append(names, grant.GCPOtherNames(perm)...)
	if !strings.ContainsAny(address, "*?[") {
		if service, rest, ok := strings.Cut(perm, "."); ok && service != "" && rest != "" {
			names = append(names, service+".googleapis.com/"+rest)
		}
	}
	return names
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
	if platform == "kubernetes" {
		return c.outsideKubernetes(perms)
	}
	matches := func(patterns []string, perm string, deny bool) bool {
		for _, p := range patterns {
			pattern := c.fold(platform, p)
			for _, name := range otherNames(platform, perm, pattern, deny) {
				if ok, _ := path.Match(pattern, name); ok {
					return true
				}
			}
		}
		return false
	}
	var out []string
	for _, perm := range perms {
		f := c.fold(platform, perm)
		if strings.ContainsAny(perm, "*?[") || (len(c.Allow) > 0 && !matches(c.Allow, f, false)) || matches(c.Deny, f, true) {
			out = append(out, perm)
		}
	}
	sort.Strings(out)
	return out
}

// outsideKubernetes is Outside for Kubernetes, where a permission has a place and is held
// against a pattern part by part. What cannot be read as a permission is outside, and with a
// pattern that cannot be read everything is: a ceiling that is not understood allows nothing.
func (c *Ceiling) outsideKubernetes(perms []string) []string {
	parse := func(list []string) ([]kube.Pattern, bool) {
		var out []kube.Pattern
		for _, text := range list {
			p, err := kube.ParsePattern(text)
			if err != nil {
				return nil, false
			}
			out = append(out, p)
		}
		return out, true
	}
	allow, okAllow := parse(c.Allow)
	deny, okDeny := parse(c.Deny)
	var out []string
	for _, text := range perms {
		perm, err := kube.Parse(text)
		inside := err == nil && okAllow && okDeny
		if inside && len(allow) > 0 {
			inside = slices.ContainsFunc(allow, func(p kube.Pattern) bool { return p.Covers(perm) })
		}
		if inside && slices.ContainsFunc(deny, func(p kube.Pattern) bool { return p.Touches(perm) }) {
			inside = false
		}
		if !inside {
			out = append(out, text)
		}
	}
	sort.Strings(out)
	return out
}

// Sorted returns the ceiling with its patterns in order. The order they are written in has no
// meaning, so it must not change a target's digest.
func (c *Ceiling) Sorted() *Ceiling {
	if c == nil {
		return nil
	}
	out := &Ceiling{Allow: append([]string{}, c.Allow...), Deny: append([]string{}, c.Deny...)}
	sort.Strings(out.Allow)
	sort.Strings(out.Deny)
	return out
}

// ListSome names up to n items and says how many more there are.
func ListSome(items []string, n int) string {
	if len(items) <= n {
		return strings.Join(items, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(items[:n], ", "), len(items)-n)
}

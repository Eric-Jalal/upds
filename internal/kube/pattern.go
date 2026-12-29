package kube

import (
	"fmt"
	"regexp"
	"strings"
)

// Pattern is a ceiling's pattern over permissions. It has the parts of a permission, and in each
// part * stands for any run of characters:
//
//	apps/deployments:*@shop        every verb on Deployments in the namespace shop
//	*/*:*@shop                     everything in the namespace shop, and in no other
//	*/*:*@shop-*                   everything in the namespaces whose names start with shop-
//	core/secrets:get               reading a Secret, wherever it is
//	core/secrets:get@shop#token    reading the Secret token in the namespace shop
//	core/pods/*:*                  every subresource of Pods, such as pods/exec
//
// The parts are matched one by one, so a * in one part never reaches into the next: "@shop" is
// the namespace shop and not shop-admin. A pattern with no namespace speaks of every namespace
// and of what is in none. A pattern with no name speaks of every name.
//
// The resource follows the rules of RBAC itself: "pods" is not "pods/exec", "pods/*" is every
// subresource of pods, "*/scale" is that subresource of every resource, and "*" alone is every
// resource with every subresource.
type Pattern struct {
	text                  string
	group, resource, verb string
	namespace, name       string
	placed, named         bool
}

var (
	patternGroup     = regexp.MustCompile(`^[a-z0-9.*-]+$`)
	patternResource  = regexp.MustCompile(`^[a-z0-9*]+(/[a-z0-9*]+)?$`)
	patternVerb      = regexp.MustCompile(`^[a-z*]+$`)
	patternNamespace = regexp.MustCompile(`^[a-z0-9*-]{1,63}$`)
)

// ParsePattern reads a pattern. It has the shape of a permission: group/resource:verb, then
// @namespace and #name.
func ParsePattern(s string) (Pattern, error) {
	p := Pattern{text: s}
	rest := s
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		p.name, p.named, rest = rest[i+1:], true, rest[:i]
		if !validName(strings.ReplaceAll(p.name, "*", "x")) {
			return p, fmt.Errorf("pattern %q: the name after # cannot be an object's name", s)
		}
	}
	if i := strings.IndexByte(rest, '@'); i >= 0 {
		p.namespace, p.placed, rest = rest[i+1:], true, rest[:i]
		if !patternNamespace.MatchString(p.namespace) {
			return p, fmt.Errorf("pattern %q: the namespace after @ cannot be a namespace's name", s)
		}
	}
	group, after, ok := strings.Cut(rest, "/")
	resource, verb, hasVerb := strings.Cut(after, ":")
	if !ok || !hasVerb || !patternGroup.MatchString(group) || !patternResource.MatchString(resource) || !patternVerb.MatchString(verb) {
		return p, fmt.Errorf("pattern %q can match no Kubernetes permission: they are written group/resource:verb, then @namespace and #name, as in apps/deployments:*@shop", s)
	}
	p.group, p.resource, p.verb = group, resource, verb
	return p, nil
}

// String returns the pattern as it was written.
func (p Pattern) String() string { return p.text }

// InPlaces reports whether the pattern can speak of a permission in one of these namespaces, or
// across the cluster when cluster is set. A pattern that names a namespace outside them can
// match nothing there, which for a deny pattern means it denies nothing.
func (p Pattern) InPlaces(namespaces []string, cluster bool) bool {
	if !p.placed {
		return true
	}
	for _, ns := range namespaces {
		if glob(p.namespace, ns) {
			return true
		}
	}
	// A permission across the cluster touches a deny pattern for any namespace.
	return cluster
}

// Names reports whether the pattern speaks of the permission's resource and verb, whatever the
// place.
func (p Pattern) Names(perm Permission) bool {
	return glob(p.group, perm.Group) && resourceMatches(p.resource, perm.Resource) && glob(p.verb, perm.Verb)
}

// Covers reports whether everything the permission gives lies inside the pattern. It is the
// test of an allow pattern. A permission for every object of a namespace is not inside a pattern
// that names one object, and a permission across the cluster is not inside one that names a
// namespace.
func (p Pattern) Covers(perm Permission) bool {
	if !p.Names(perm) {
		return false
	}
	if p.placed && (perm.Namespace == "" || !glob(p.namespace, perm.Namespace)) {
		return false
	}
	if p.named && (perm.Name == "" || !glob(p.name, perm.Name)) {
		return false
	}
	return true
}

// Touches reports whether the permission gives anything the pattern speaks of. It is the test of
// a deny pattern, and it is wider than Covers on purpose: a permission to read every Secret of a
// namespace touches a pattern that names one of them, and a permission across the cluster touches
// a pattern for one namespace.
func (p Pattern) Touches(perm Permission) bool {
	if !p.Names(perm) {
		return false
	}
	if p.placed && perm.Namespace != "" && !glob(p.namespace, perm.Namespace) {
		return false
	}
	if p.named && perm.Name != "" && !glob(p.name, perm.Name) {
		return false
	}
	return true
}

// resourceMatches holds a resource against a pattern's resource, by RBAC's own rules.
func resourceMatches(pattern, resource string) bool {
	if pattern == "*" {
		return true
	}
	wantTop, wantSub, wantsSub := strings.Cut(pattern, "/")
	top, sub, hasSub := strings.Cut(resource, "/")
	if wantsSub != hasSub || !glob(wantTop, top) {
		return false
	}
	return !hasSub || glob(wantSub, sub)
}

// glob reports whether s matches the pattern, in which * stands for any run of characters,
// also none. No other character stands for anything.
func glob(pattern, s string) bool {
	// The last * seen, and how far into s it has been stretched.
	star, mark := -1, 0
	i, j := 0, 0
	for j < len(s) {
		switch {
		case i < len(pattern) && pattern[i] == '*':
			star, mark = i, j
			i++
		case i < len(pattern) && pattern[i] == s[j]:
			i++
			j++
		case star >= 0:
			mark++
			i, j = star+1, mark
		default:
			return false
		}
	}
	for i < len(pattern) && pattern[i] == '*' {
		i++
	}
	return i == len(pattern)
}

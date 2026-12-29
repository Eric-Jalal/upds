// Package kube holds what is particular to Kubernetes: how a permission names the objects it is
// for, and how a set of such permissions becomes RBAC roles and bindings.
//
// On Kubernetes a permission is a verb on a resource. A manifest declares it without a place:
// "apps/deployments:patch". A plan names every object it touches, so the permission a change
// needs can be exact down to the object:
//
//	apps/deployments:patch@shop#web     patch the Deployment web in the namespace shop
//	core/secrets:create@shop            create Secrets in the namespace shop
//	core/namespaces:delete#shop         delete the Namespace shop (not in a namespace)
//	core/nodes:list                     list Nodes (not in a namespace, any name)
//
// "@namespace" is absent for what is cluster-wide. "#name" is absent where a rule with a name
// would not work (create and deletecollection cannot be limited to a name, and list and watch
// only for a client that asks for that one name), and where the name is not known before the
// apply.
package kube

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Core is how the core API group is written. Its name in the API is the empty string.
const Core = "core"

// Permission is one verb on one resource, with the place it is for.
type Permission struct {
	Group    string // "core" for the core group
	Resource string // plural, with a subresource after a slash: "deployments/scale"
	Verb     string
	// Namespace is empty for a permission across the cluster.
	Namespace string
	// Name is empty for a permission on every object of the resource in that place.
	Name string
}

var (
	// group/resource[/subresource]:verb, as manifests write it.
	plain = regexp.MustCompile(`^([a-z0-9.-]+)/([a-z0-9]+(?:/[a-z0-9]+)?):([a-z]+)$`)
	// A namespace is a DNS label: lower-case letters, digits and dashes, at most 63.
	namespaceChars = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	// A name upds itself gives an object: lower-case letters, digits, dashes and dots.
	nameChars = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
)

// validNamespace reports whether the text is a namespace's name.
func validNamespace(s string) bool { return namespaceChars.MatchString(s) }

// validName reports whether the text can be an object's name in a permission. Kubernetes takes
// names that are no DNS names for some kinds: a role is called "system:auth-delegator". Its own
// rule for those is that a name is one path segment: no slash, no percent sign, not "." or "..".
// A permission also has no space in it, and no * or ?, which stand for patterns elsewhere.
func validName(s string) bool {
	if s == "" || s == "." || s == ".." || len(s) > 253 {
		return false
	}
	return !strings.ContainsAny(s, "/% \t\r\n*?")
}

// Parse reads a permission, with or without a place.
func Parse(s string) (Permission, error) {
	var p Permission
	rest := s
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		p.Name, rest = rest[i+1:], rest[:i]
		if !validName(p.Name) {
			return p, fmt.Errorf("%q: the name after # is not a Kubernetes object name", s)
		}
	}
	if i := strings.IndexByte(rest, '@'); i >= 0 {
		p.Namespace, rest = rest[i+1:], rest[:i]
		if !validNamespace(p.Namespace) {
			return p, fmt.Errorf("%q: the namespace after @ is not a Kubernetes namespace name", s)
		}
	}
	m := plain.FindStringSubmatch(rest)
	if m == nil {
		return p, fmt.Errorf("%q is not a Kubernetes permission: group/resource:verb, then @namespace and #name", s)
	}
	p.Group, p.Resource, p.Verb = m[1], m[2], m[3]
	if p.Name != "" && !Named(p.Resource, p.Verb) {
		return p, fmt.Errorf("%q: RBAC cannot limit %s to one name", s, p.Verb)
	}
	return p, nil
}

// String writes the permission in its one form.
func (p Permission) String() string {
	s := p.Group + "/" + p.Resource + ":" + p.Verb
	if p.Namespace != "" {
		s += "@" + p.Namespace
	}
	if p.Name != "" {
		s += "#" + p.Name
	}
	return s
}

// Plain is the permission without its place, as a manifest declares it.
func (p Permission) Plain() string { return p.Group + "/" + p.Resource + ":" + p.Verb }

// Plain strips the place from a permission. Text that is no permission comes back as it is.
func Plain(s string) string {
	if i := strings.IndexAny(s, "@#"); i >= 0 {
		return s[:i]
	}
	return s
}

// Verb returns the verb of a permission, with or without a place.
func Verb(s string) string {
	_, verb, _ := strings.Cut(Plain(s), ":")
	return verb
}

// Named reports whether a rule for the verb on the resource can carry an object's name. RBAC
// cannot limit deletecollection to a name, nor create on a top-level resource, because the new
// object's name is not known when the request is authorized. Create on a subresource (pods/exec)
// names an object that exists, so it can. List and watch can be limited only when the client
// asks with a selector for that one name, which a provider that lists does not do, so a named
// rule would refuse it.
func Named(resource, verb string) bool {
	switch verb {
	case "list", "watch", "deletecollection":
		return false
	case "create":
		return strings.Contains(resource, "/")
	}
	return true
}

// Place gives a manifest's permission the place a plan names. Namespaced says whether the
// permission is for something that lives in a namespace. A name is added only where a rule can
// carry it.
//
// A name that cannot be written in a permission is left out, and the permission then reaches
// every object of the resource in the namespace. A namespace that is no namespace is an error:
// the caller must not fall back to the whole cluster without knowing it.
func Place(plain string, namespaced bool, namespace, name string) (string, error) {
	p, err := Parse(plain)
	if err != nil {
		return "", err
	}
	if p.Namespace != "" || p.Name != "" {
		return "", errors.New("the permission has a place already")
	}
	if namespaced {
		if namespace == "" {
			namespace = "default"
		}
		if !validNamespace(namespace) {
			return "", fmt.Errorf("%q is not a namespace name", namespace)
		}
		p.Namespace = namespace
	}
	if validName(name) && Named(p.Resource, p.Verb) {
		p.Name = name
	}
	return p.String(), nil
}

// namespacedResources are the resources of Kubernetes' own API groups that live in a namespace.
// A resource that is not listed is taken as not namespaced unless the plan's object says so.
var namespacedResources = map[string]bool{
	"core/bindings": true, "core/configmaps": true, "core/endpoints": true, "core/events": true,
	"core/limitranges": true, "core/persistentvolumeclaims": true, "core/pods": true, "core/podtemplates": true,
	"core/replicationcontrollers": true, "core/resourcequotas": true, "core/secrets": true,
	"core/serviceaccounts": true, "core/services": true,
	"apps/controllerrevisions": true, "apps/daemonsets": true, "apps/deployments": true, "apps/replicasets": true,
	"apps/statefulsets": true,
	"batch/cronjobs":    true, "batch/jobs": true,
	"networking.k8s.io/ingresses": true, "networking.k8s.io/networkpolicies": true,
	"rbac.authorization.k8s.io/roles": true, "rbac.authorization.k8s.io/rolebindings": true,
	"policy/poddisruptionbudgets":          true,
	"autoscaling/horizontalpodautoscalers": true,
	"coordination.k8s.io/leases":           true,
	"discovery.k8s.io/endpointslices":      true,
	"events.k8s.io/events":                 true,
}

// Namespaced reports whether a resource of Kubernetes' own API groups is known to live in a
// namespace. A subresource lives where its resource does.
func Namespaced(groupResource string) bool {
	if i := strings.Index(groupResource, "/"); i >= 0 {
		if j := strings.Index(groupResource[i+1:], "/"); j >= 0 {
			groupResource = groupResource[:i+1+j]
		}
	}
	return namespacedResources[groupResource]
}

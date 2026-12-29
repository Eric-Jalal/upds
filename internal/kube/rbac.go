package kube

import (
	"fmt"
	"sort"
	"strings"
)

// Rule is one RBAC policy rule, as a Role or ClusterRole holds it.
type Rule struct {
	APIGroups     []string `json:"apiGroups" yaml:"apiGroups,flow"`
	Resources     []string `json:"resources" yaml:"resources,flow"`
	Verbs         []string `json:"verbs" yaml:"verbs,flow"`
	ResourceNames []string `json:"resourceNames,omitempty" yaml:"resourceNames,omitempty,flow"`
}

// Role is the rules for one namespace, or for the whole cluster when the namespace is empty.
type Role struct {
	Namespace string
	Rules     []Rule
}

// Roles turns permissions into the roles that grant exactly them: one role per namespace, and
// one for the cluster. Nothing is widened to make the rules shorter: a rule names one resource
// of one group, with the verbs that share the same set of object names. Roles and rules come
// in a fixed order, so the same permissions always give the same roles.
func Roles(permissions []string) ([]Role, error) {
	type key struct{ namespace, group, resource string }
	// For each resource in each place: per object name ("" for every name), the verbs.
	byPlace := map[key]map[string]map[string]bool{}
	for _, text := range permissions {
		p, err := Parse(text)
		if err != nil {
			return nil, err
		}
		k := key{p.Namespace, p.Group, p.Resource}
		if byPlace[k] == nil {
			byPlace[k] = map[string]map[string]bool{}
		}
		if byPlace[k][p.Name] == nil {
			byPlace[k][p.Name] = map[string]bool{}
		}
		byPlace[k][p.Name][p.Verb] = true
	}
	rulesOf := map[string][]Rule{}
	for k, names := range byPlace {
		group := k.group
		if group == Core {
			group = ""
		}
		rule := func(verbs map[string]bool, objects []string) {
			if len(verbs) == 0 {
				return
			}
			r := Rule{APIGroups: []string{group}, Resources: []string{k.resource}, ResourceNames: objects}
			for v := range verbs {
				r.Verbs = append(r.Verbs, v)
			}
			sort.Strings(r.Verbs)
			rulesOf[k.namespace] = append(rulesOf[k.namespace], r)
		}
		// The verbs allowed on every object of the resource in this place.
		everywhere := names[""]
		rule(everywhere, nil)
		// The verbs allowed on single objects. A verb that is allowed on every object already is
		// not listed again, and objects that share one set of verbs share one rule.
		sharing := map[string][]string{}
		verbsOf := map[string]map[string]bool{}
		for name, verbs := range names {
			if name == "" {
				continue
			}
			left := map[string]bool{}
			var list []string
			for v := range verbs {
				if !everywhere[v] {
					left[v] = true
					list = append(list, v)
				}
			}
			sort.Strings(list)
			sig := strings.Join(list, ",")
			sharing[sig] = append(sharing[sig], name)
			verbsOf[sig] = left
		}
		for sig, objects := range sharing {
			sort.Strings(objects)
			rule(verbsOf[sig], objects)
		}
	}
	var out []Role
	for namespace, rules := range rulesOf {
		sort.Slice(rules, func(i, j int) bool { return ruleKey(rules[i]) < ruleKey(rules[j]) })
		out = append(out, Role{Namespace: namespace, Rules: rules})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Namespace < out[j].Namespace })
	return out, nil
}

func ruleKey(r Rule) string {
	return r.APIGroups[0] + "/" + r.Resources[0] + "#" + strings.Join(r.ResourceNames, ",") + ":" + strings.Join(r.Verbs, ",")
}

// Granted lists the permissions a set of roles gives, each written out: the way back from
// Roles. It is how a reader, or a test, checks that roles give what was approved and no more.
func Granted(roles []Role) []string {
	seen := map[string]bool{}
	for _, role := range roles {
		for _, rule := range role.Rules {
			for _, group := range rule.APIGroups {
				if group == "" {
					group = Core
				}
				for _, resource := range rule.Resources {
					for _, verb := range rule.Verbs {
						names := rule.ResourceNames
						if len(names) == 0 {
							names = []string{""}
						}
						for _, name := range names {
							seen[Permission{Group: group, Resource: resource, Verb: verb, Namespace: role.Namespace, Name: name}.String()] = true
						}
					}
				}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// Object is a Role or a ClusterRole as the Kubernetes API takes it.
type Object struct {
	APIVersion string   `json:"apiVersion" yaml:"apiVersion"`
	Kind       string   `json:"kind" yaml:"kind"`
	Metadata   Metadata `json:"metadata" yaml:"metadata"`
	Rules      []Rule   `json:"rules" yaml:"rules"`
}

// Metadata is the part of an object's metadata upds sets.
type Metadata struct {
	Name        string            `json:"name" yaml:"name"`
	Namespace   string            `json:"namespace,omitempty" yaml:"namespace,omitempty"`
	Labels      map[string]string `json:"labels,omitempty" yaml:"labels,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty" yaml:"annotations,omitempty"`
}

// RoleObjects are the roles as objects of one name: a Role in each namespace, and a ClusterRole
// for what is not in a namespace.
func RoleObjects(name string, roles []Role) ([]Object, error) {
	if !nameChars.MatchString(name) {
		return nil, fmt.Errorf("%q is not a name Kubernetes takes: lower-case letters, digits, dashes and dots", name)
	}
	var out []Object
	for _, r := range roles {
		o := Object{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "Role", Metadata: Metadata{Name: name, Namespace: r.Namespace}, Rules: r.Rules}
		if r.Namespace == "" {
			o.Kind = "ClusterRole"
		}
		out = append(out, o)
	}
	return out, nil
}

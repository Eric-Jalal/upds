package main

import (
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Eric-Jalal/upds/internal/kube"
)

// kubeRoles derives the Kubernetes example plan and returns the roles the tool writes for it, as
// `upds role` prints them: a Role per namespace, with the exact verbs on the exact objects of
// the plan. The page shows the tool's own output, made when the site is built.
func kubeRoles(repo string) (string, int, error) {
	doc, err := deriveExample(repo + "/examples/kubernetes/plan.json")
	if err != nil {
		return "", 0, err
	}
	perms := doc.Permissions["kubernetes"]
	if len(perms) == 0 {
		return "", 0, fmt.Errorf("the Kubernetes example needs no Kubernetes permissions")
	}
	roles, err := kube.Roles(perms)
	if err != nil {
		return "", 0, err
	}
	objects, err := kube.RoleObjects("upds-deployer", roles)
	if err != nil {
		return "", 0, err
	}
	var b strings.Builder
	for i, o := range objects {
		if i > 0 {
			b.WriteString("---\n")
		}
		raw, err := yaml.Marshal(o)
		if err != nil {
			return "", 0, err
		}
		b.Write(raw)
	}
	return strings.TrimRight(b.String(), "\n"), len(perms), nil
}

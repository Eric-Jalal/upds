// Package verify compares the permissions a plan was declared to need with the API calls a
// provider was observed to make while applying it.
package verify

import (
	"sort"
	"strings"

	"github.com/Eric-Jalal/upds/internal/derive"
	"github.com/Eric-Jalal/upds/internal/manifest"
	"github.com/Eric-Jalal/upds/internal/observe"
	"github.com/Eric-Jalal/upds/internal/registry"
)

// Result is the comparison per platform.
type Result struct {
	Platforms map[string]*Platform `json:"platforms"`
}

// Platform compares one platform.
type Platform struct {
	ObservedCalls int `json:"observed_calls"`
	DeclaredCalls int `json:"declared_calls"`
	// CallsNotDeclared were made but no manifest of the plan declares them.
	CallsNotDeclared []string `json:"calls_not_declared,omitempty"`
	// CallsNotObserved were declared but not made: conditional on remote state, or never needed.
	// Checks a service makes inside another call cannot be observed and are left out.
	CallsNotObserved []string `json:"calls_not_observed,omitempty"`
	// PermissionsMissing are needed by an observed call but absent from the derived set: with
	// exactly the derived set, the apply would have failed here.
	PermissionsMissing []string `json:"permissions_missing,omitempty"`
	// PermissionsUnused were derived but no observed call needs them.
	PermissionsUnused []string `json:"permissions_unused,omitempty"`
	// Unresolved are requests that match no known API method.
	Unresolved []string `json:"unresolved,omitempty"`
	Precision  float64  `json:"permission_precision"`
	Recall     float64  `json:"permission_recall"`
}

// Compare checks the derived report against observations. The registry maps calls to permissions.
func Compare(rep *derive.Report, obs []observe.Observation, reg *registry.Registry) *Result {
	idx := callIndex(reg)
	res := &Result{Platforms: map[string]*Platform{}}
	declaredCalls := map[string]map[string]bool{}
	declaredPerms := map[string]map[string]bool{}
	for _, r := range rep.Records {
		ensure(declaredCalls, r.Platform)[r.Call] = true
		for _, p := range r.Permissions {
			ensure(declaredPerms, r.Platform)[p] = true
		}
	}
	observedCalls := map[string]map[string]bool{}
	unresolved := map[string]map[string]bool{}
	for _, o := range obs {
		switch {
		case o.Call != "":
			ensure(observedCalls, o.Platform)[o.Call] = true
		case len(o.Methods) > 1:
			// Several methods share the URL: count the observation as declared if any is.
			call := o.Methods[0]
			for _, m := range o.Methods {
				if declaredCalls[o.Platform][m] {
					call = m
					break
				}
			}
			ensure(observedCalls, o.Platform)[call] = true
		default:
			ensure(unresolved, o.Platform)[o.Verb+" "+o.Path] = true
		}
	}
	platforms := map[string]bool{}
	for p := range declaredCalls {
		platforms[p] = true
	}
	for p := range observedCalls {
		platforms[p] = true
	}
	for p := range platforms {
		pr := &Platform{ObservedCalls: len(observedCalls[p]), DeclaredCalls: len(declaredCalls[p])}
		observedPerms := map[string]bool{}
		for c := range observedCalls[p] {
			if !declaredCalls[p][c] {
				pr.CallsNotDeclared = append(pr.CallsNotDeclared, c)
			}
			for _, perm := range primary(c, idx.perms[c]) {
				observedPerms[perm] = true
			}
		}
		for c := range declaredCalls[p] {
			if !observedCalls[p][c] && idx.apiCalls[c] {
				pr.CallsNotObserved = append(pr.CallsNotObserved, c)
			}
		}
		hit := 0
		for perm := range observedPerms {
			if declaredPerms[p][perm] {
				hit++
			} else {
				pr.PermissionsMissing = append(pr.PermissionsMissing, perm)
			}
		}
		for perm := range declaredPerms[p] {
			if !observedPerms[perm] {
				pr.PermissionsUnused = append(pr.PermissionsUnused, perm)
			}
		}
		if n := len(declaredPerms[p]); n > 0 {
			pr.Precision = float64(hit) / float64(n)
		}
		if n := len(observedPerms); n > 0 {
			pr.Recall = float64(hit) / float64(n)
		}
		pr.Unresolved = manifest.SortedKeys(unresolved[p])
		for _, l := range [][]string{pr.CallsNotDeclared, pr.CallsNotObserved, pr.PermissionsMissing, pr.PermissionsUnused} {
			sort.Strings(l)
		}
		res.Platforms[p] = pr
	}
	return res
}

type index struct {
	perms    map[string][]string // call -> permissions it needs
	apiCalls map[string]bool     // calls that are real API requests (seen in generated manifests)
}

// callIndex maps every call any manifest declares to its permissions. Calls from generated
// manifests are real API requests; other calls may be checks made inside a request.
func callIndex(reg *registry.Registry) index {
	idx := index{perms: map[string][]string{}, apiCalls: map[string]bool{}}
	sets := map[string]map[string]bool{}
	for _, m := range reg.Manifests() {
		for _, a := range m.Actions {
			if a == nil {
				continue
			}
			for _, op := range a.Operations {
				for _, p := range op.Permissions {
					ensure(sets, op.Call)[p] = true
				}
				if op.PermissionSource != "" && op.PermissionSource != "rule" && op.PermissionSource != "curated" {
					idx.apiCalls[op.Call] = true
				}
			}
		}
	}
	for c, s := range sets {
		idx.perms[c] = manifest.SortedKeys(s)
	}
	return idx
}

// primary narrows a call's permissions to its own: the platform references list every permission
// a call may check, including ones that depend on the request (s3:CreateBucket may also check
// s3:PutBucketObjectLockConfiguration). An observed call proves only its own permission.
func primary(call string, perms []string) []string {
	var own []string
	if i := strings.IndexByte(call, ':'); i > 0 { // aws: s3:CreateBucket
		for _, p := range perms {
			if p == call {
				own = append(own, p)
			}
		}
	} else if parts := strings.Split(call, "."); len(parts) >= 3 { // gcp: pubsub.projects.topics.create
		collection := "." + parts[len(parts)-2] + "."
		for _, p := range perms {
			if strings.Contains(p, collection) {
				own = append(own, p)
			}
		}
	}
	if len(own) == 0 {
		return perms
	}
	return own
}

func ensure(m map[string]map[string]bool, k string) map[string]bool {
	if m[k] == nil {
		m[k] = map[string]bool{}
	}
	return m[k]
}

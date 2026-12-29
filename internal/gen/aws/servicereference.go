package aws

import (
	"fmt"
	"path/filepath"
	"strings"
	"sync"
)

const serviceReferenceIndex = "https://servicereference.us-east-1.amazonaws.com/"

// serviceRef is the AWS Service Reference: which IAM actions each SDK operation authorizes.
type serviceRef struct {
	byOperation          map[string][]string // "<sdk client>|<operation>" (normalised) -> actions
	actions              map[string]bool     // every known "prefix:Action"
	permissionManagement map[string]bool     // actions annotated IsPermissionManagement
}

type refService struct {
	Name    string `json:"Name"`
	Actions []struct {
		Name        string `json:"Name"`
		Annotations struct {
			Properties struct {
				IsPermissionManagement bool `json:"IsPermissionManagement"`
			} `json:"Properties"`
		} `json:"Annotations"`
	} `json:"Actions"`
	Operations []struct {
		Name              string `json:"Name"`
		AuthorizedActions []struct {
			Name    string `json:"Name"`
			Service string `json:"Service"`
		} `json:"AuthorizedActions"`
		SDK []struct {
			Name    string `json:"Name"`
			Method  string `json:"Method"`
			Package string `json:"Package"`
		} `json:"SDK"`
	} `json:"Operations"`
}

// KnownActions returns a lookup of AWS's published Service Reference, for generators that take
// permissions from another source and want to check them: is this an IAM action, and how does
// AWS spell it. IAM ignores case in the names of actions, so the lookup does too. The reference
// is fetched once per date and kept in cacheDir.
func KnownActions(cacheDir, date string) (func(action string) (spelling string, listed bool), error) {
	ref, err := loadServiceReference(Options{CacheDir: cacheDir, Generated: date})
	if err != nil {
		return nil, err
	}
	byLower := make(map[string]string, len(ref.actions))
	for a := range ref.actions {
		byLower[strings.ToLower(a)] = a
	}
	return func(action string) (string, bool) {
		spelling, listed := byLower[strings.ToLower(action)]
		return spelling, listed
	}, nil
}

// loadServiceReference fetches every service document once per generation date.
func loadServiceReference(opts Options) (*serviceRef, error) {
	var index []struct {
		Service string `json:"service"`
		URL     string `json:"url"`
	}
	dir := filepath.Join("servicereference", opts.Generated)
	if err := fetchJSON(opts, serviceReferenceIndex, filepath.Join(dir, "_index.json"), &index); err != nil {
		return nil, err
	}
	if len(index) < 300 {
		return nil, fmt.Errorf("service reference index lists only %d services", len(index))
	}
	ref := &serviceRef{byOperation: map[string][]string{}, actions: map[string]bool{}, permissionManagement: map[string]bool{}}
	urls := map[string]string{}
	var names []string
	for _, it := range index {
		urls[it.Service] = it.URL
		names = append(names, it.Service)
	}
	var mu sync.Mutex
	err := parallel(names, 8, func(name string) error {
		var svc refService
		if err := fetchJSON(opts, urls[name], filepath.Join(dir, name+".json"), &svc); err != nil {
			return err
		}
		mu.Lock()
		defer mu.Unlock()
		ref.add(svc)
		return nil
	})
	return ref, err
}

func (r *serviceRef) add(svc refService) {
	prefix := strings.ToLower(svc.Name)
	for _, a := range svc.Actions {
		full := prefix + ":" + a.Name
		r.actions[full] = true
		if a.Annotations.Properties.IsPermissionManagement {
			r.permissionManagement[full] = true
		}
	}
	for _, op := range svc.Operations {
		var acts []string
		for _, a := range op.AuthorizedActions {
			acts = append(acts, strings.ToLower(a.Service)+":"+a.Name)
		}
		if len(acts) == 0 {
			continue
		}
		for _, sdk := range op.SDK {
			if sdk.Package != "Boto3" {
				continue
			}
			key := norm(sdk.Name) + "|" + norm(sdk.Method)
			r.byOperation[key] = union(r.byOperation[key], acts)
		}
		// Also index by the service prefix itself, for SDK clients the reference names differently.
		key := norm(prefix) + "|" + norm(op.Name)
		if _, ok := r.byOperation[key]; !ok {
			r.byOperation[key] = acts
		}
	}
}

// actionsFor returns the IAM actions an SDK operation authorizes and how they were found.
func (r *serviceRef) actionsFor(botocore, prefix, operation string) ([]string, string) {
	for _, client := range []string{botocore, prefix} {
		if acts, ok := r.byOperation[norm(client)+"|"+norm(operation)]; ok {
			return acts, "documented"
		}
	}
	if candidate := prefix + ":" + operation; r.actions[candidate] {
		return []string{candidate}, "convention"
	}
	return nil, "none"
}

// norm makes SDK names comparable: create_bucket, CreateBucket and createbucket agree.
func norm(s string) string {
	return strings.ToLower(strings.NewReplacer("_", "", "-", "").Replace(s))
}

func union(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, list := range [][]string{a, b} {
		for _, s := range list {
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return out
}

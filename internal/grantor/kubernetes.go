package grantor

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Eric-Jalal/upds/internal/grant"
	"github.com/Eric-Jalal/upds/internal/kube"
	"github.com/Eric-Jalal/upds/internal/order"
	"github.com/Eric-Jalal/upds/internal/risk"
)

// Kube is where this grantor grants on Kubernetes: who the roles are bound to, and in which
// namespaces. It is the grantor's own configuration, on its own machine. No order can widen it.
type Kube struct {
	// Subject is who a grant goes to: "User:<name>", "Group:<name>" or
	// "ServiceAccount:<namespace>:<name>". A placeholder such as {run_id} stands for one name, as
	// in the approval service's policy: the grant then goes to one run.
	Subject string `yaml:"subject"`
	// Namespaces are the namespaces this grantor may grant in. There is no default and no "all".
	Namespaces []string `yaml:"namespaces"`
	// Cluster lets it grant what is in no namespace, in a ClusterRole.
	Cluster bool `yaml:"cluster"`
	// Allow names the kinds of permission that are refused unless listed: permission-management
	// (writing roles and bindings, bind, escalate) and impersonation.
	Allow []string `yaml:"allow"`
}

var (
	kubeSubject = regexp.MustCompile(`^(User|Group):\S+$|^ServiceAccount:[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?:\S+$`)
	// A namespace's name is a DNS label.
	kubeNamespace = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

func (k *Kube) check() error {
	if k == nil || k.Subject == "" {
		return errors.New("platform kubernetes needs kubernetes.subject: User:<name>, Group:<name> or ServiceAccount:<namespace>:<name>")
	}
	if !kubeSubject.MatchString(placeholder.ReplaceAllString(k.Subject, "x")) {
		return fmt.Errorf("kubernetes.subject %q: User:<name>, Group:<name> or ServiceAccount:<namespace>:<name>", k.Subject)
	}
	if len(k.Namespaces) == 0 && !k.Cluster {
		return errors.New("kubernetes.namespaces: name the namespaces this grantor may grant in")
	}
	for _, ns := range k.Namespaces {
		// Held against the rule itself. An empty name is none, and must not pass for "default".
		if !kubeNamespace.MatchString(ns) {
			return fmt.Errorf("kubernetes.namespaces: %q is not a namespace's name", ns)
		}
	}
	for _, a := range k.Allow {
		if a != risk.PermissionManagement && a != risk.Impersonation {
			return fmt.Errorf("kubernetes.allow: %q: %s or %s", a, risk.PermissionManagement, risk.Impersonation)
		}
	}
	return nil
}

// refuses says why an order's permissions lie outside what this grantor grants, or "".
func (k *Kube) refuses(permissions []string) string {
	allowed := map[string]bool{}
	for _, ns := range k.Namespaces {
		allowed[ns] = true
	}
	kinds := map[string]bool{}
	for _, a := range k.Allow {
		kinds[a] = true
	}
	for _, text := range permissions {
		p, err := kube.Parse(text)
		switch {
		case err != nil:
			return fmt.Sprintf("%q is not a Kubernetes permission", text)
		case p.Namespace == "" && !k.Cluster:
			return fmt.Sprintf("this grantor grants inside namespaces only, and %s is for the whole cluster", text)
		case p.Namespace != "" && !allowed[p.Namespace]:
			return fmt.Sprintf("this grantor grants in %s only, and %s is for another namespace", strings.Join(k.Namespaces, ", "), text)
		}
		if class := risk.Classify("kubernetes", text); (class == risk.PermissionManagement || class == risk.Impersonation) && !kinds[class] {
			return fmt.Sprintf("this grantor does not grant %s (%s)", text, class)
		}
	}
	return ""
}

// kubeAPI is how the grantor reaches the cluster's API server: as the service account of the
// pod it runs in. It reads no kubeconfig.
type kubeAPI struct {
	Base   string
	Client *http.Client
	// Token returns the bearer token. The pod's token is replaced from time to time, so it is
	// read for every call.
	Token func() (string, error)
}

// Where a pod finds its service account.
const (
	kubeTokenFile = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	kubeCAFile    = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
)

// InCluster reaches the API server of the cluster the grantor runs in.
func InCluster() (*OnKubernetes, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, errors.New("not in a pod: KUBERNETES_SERVICE_HOST is not set. On Kubernetes the grantor runs inside the cluster it grants in")
	}
	ca, err := os.ReadFile(kubeCAFile)
	if err != nil {
		return nil, fmt.Errorf("the cluster's certificate authority: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("the cluster's certificate authority cannot be read")
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return &OnKubernetes{API: &kubeAPI{
		Base:   "https://" + host + ":" + port,
		Client: &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}},
		Token: func() (string, error) {
			b, err := os.ReadFile(kubeTokenFile)
			return strings.TrimSpace(string(b)), err
		},
	}}, nil
}

// KubernetesAt reaches an API server at an address, with a fixed token. It is for tests.
func KubernetesAt(base string, client *http.Client, token string) *OnKubernetes {
	return &OnKubernetes{API: &kubeAPI{Base: strings.TrimRight(base, "/"), Client: client, Token: func() (string, error) { return token, nil }}}
}

// OnKubernetes grants through roles and bindings of their own: a Role and a RoleBinding in each
// namespace the order names, and a ClusterRole and ClusterRoleBinding for what is in none. A
// binding has no end on Kubernetes, so the grantor removes them when the grant ends.
type OnKubernetes struct {
	API *kubeAPI
	// Now is the clock. Empty: the machine's.
	Now func() time.Time
}

func (p *OnKubernetes) now() time.Time {
	if p.Now != nil {
		return p.Now().UTC()
	}
	return time.Now().UTC()
}

// Labels and annotations on everything the grantor writes.
const (
	labelManagedBy = "app.kubernetes.io/managed-by"
	labelGrant     = "upds.dev/grant"
	noteExpires    = "upds.dev/expires"
	noteOrder      = "upds.dev/order"
	managedBy      = "upds-grantor"
)

// grantPrefix starts the name of every object of a grant, and of nothing else the grantor has:
// its own service account, role and binding are called upds-grantor.
const grantPrefix = "upds-o-"

// objectName is the name of every object of one grant. The grantor's grant ids start with "o-".
func objectName(id string) string { return "upds-" + id }

// isGrantObject reports whether an object in the cluster is one the grantor wrote for a grant:
// it carries the grantor's label, and it is named after the grant its own label says.
func isGrantObject(name string, labels map[string]string) bool {
	return labels[labelManagedBy] == managedBy && strings.HasPrefix(name, grantPrefix) && name == objectName(labels[labelGrant])
}

// Intend implements Platform.
func (p *OnKubernetes) Intend(c *Config, o *order.Order, id string) *grant.Record {
	return &grant.Record{ID: id, Platform: "kubernetes", Member: o.Grantee, Role: objectName(id),
		Permissions: o.Permissions, Expires: o.Expires.UTC().Truncate(time.Second)}
}

// subjectOf turns "User:alice" or "ServiceAccount:shop:deployer" into a binding's subject.
func subjectOf(text string) (map[string]any, error) {
	kind, rest, _ := strings.Cut(text, ":")
	switch kind {
	case "User", "Group":
		if rest == "" {
			break
		}
		return map[string]any{"kind": kind, "apiGroup": "rbac.authorization.k8s.io", "name": rest}, nil
	case "ServiceAccount":
		namespace, name, ok := strings.Cut(rest, ":")
		if !ok || namespace == "" || name == "" {
			break
		}
		return map[string]any{"kind": kind, "namespace": namespace, "name": name}, nil
	}
	return nil, fmt.Errorf("%q is not a subject: User:<name>, Group:<name> or ServiceAccount:<namespace>:<name>", text)
}

// Write implements Platform.
func (p *OnKubernetes) Write(ctx context.Context, c *Config, o *order.Order, id, reason string) (*grant.Record, string, error) {
	if why := c.Kubernetes.refuses(o.Permissions); why != "" {
		return nil, "", errors.New(why)
	}
	end := o.Expires.UTC().Truncate(time.Second)
	if !end.After(p.now()) {
		return nil, "", errors.New("the grant has ended already")
	}
	subject, err := subjectOf(o.Grantee)
	if err != nil {
		return nil, "", err
	}
	roles, err := kube.Roles(o.Permissions)
	if err != nil {
		return nil, "", err
	}
	objects, err := kube.RoleObjects(objectName(id), roles)
	if err != nil {
		return nil, "", err
	}
	meta := func(namespace string) map[string]any {
		m := map[string]any{
			"name":        objectName(id),
			"labels":      map[string]string{labelManagedBy: managedBy, labelGrant: id},
			"annotations": map[string]string{noteExpires: end.Format(time.RFC3339), noteOrder: o.ID, "upds.dev/reason": reason},
		}
		if namespace != "" {
			m["namespace"] = namespace
		}
		return m
	}
	var where []string
	// What this call wrote, or found there as this grant's own from a try before, in order.
	var written []string
	for _, obj := range objects {
		ns := obj.Metadata.Namespace
		role := map[string]any{"apiVersion": obj.APIVersion, "kind": obj.Kind, "metadata": meta(ns), "rules": obj.Rules}
		binding := map[string]any{
			"apiVersion": obj.APIVersion, "kind": obj.Kind + "Binding", "metadata": meta(ns),
			"subjects": []any{subject},
			"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": obj.Kind, "name": objectName(id)},
		}
		// The role first: a binding to a role that is not there yet gives nothing, a role with no
		// binding gives nothing either, and nothing is half given in between.
		for _, w := range []struct {
			kind string
			body map[string]any
		}{{obj.Kind, role}, {obj.Kind + "Binding", binding}} {
			collection := kindPath(w.kind, ns)
			if err := p.create(ctx, collection, objectName(id), id, w.body); err != nil {
				err = fmt.Errorf("writing the %s in %s: %w", w.kind, placeName(ns), err)
				if unfinished(ctx, err) {
					// Whether it was written is not known. The grantor does the order again.
					return nil, "", err
				}
				// The cluster refused this object. A grant is whole or not there: what was
				// written before is taken back, the last first, so a binding goes before its role.
				if rmErr := p.takeBack(ctx, objectName(id), written); rmErr != nil {
					return nil, "", &Left{Err: err, Cleanup: rmErr}
				}
				return nil, "", err
			}
			written = append(written, collection)
		}
		where = append(where, placeName(ns))
	}
	rec := p.Intend(c, o, id)
	rec.Created, rec.Reason = p.now().Truncate(time.Second), reason
	return rec, fmt.Sprintf("roles and bindings %s for %s in %s", objectName(id), o.Grantee, strings.Join(where, ", ")), nil
}

// takeBack removes the objects of one name from the collections they were written to, the last
// first. What is gone already is no error.
func (p *OnKubernetes) takeBack(ctx context.Context, name string, collections []string) error {
	var errs []error
	for i := len(collections) - 1; i >= 0; i-- {
		if err := p.delete(ctx, collections[i], name); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// delete removes one object. One that is gone already is no error.
func (p *OnKubernetes) delete(ctx context.Context, collection, name string) error {
	status, raw, err := p.call(ctx, http.MethodDelete, collection+"/"+url.PathEscape(name), nil)
	switch {
	case err != nil:
		return err
	case status != http.StatusOK && status != http.StatusAccepted && status != http.StatusNotFound:
		return fmt.Errorf("removing %s from %s: %w", name, collection, apiFailure(status, raw))
	}
	return nil
}

// EndsByItself implements Platform. A binding has no end on Kubernetes: a grant gives what it
// gives until its objects are removed.
func (p *OnKubernetes) EndsByItself() bool { return false }

// Reconcile implements Reconciler. Every object the grantor writes carries its label and the
// grant's end, so the cluster itself says which grants are on it. The ones whose time is up are
// removed here, bindings first. This is what ends a grant when the grantor's own record of it
// is gone: after its state was lost, or after a removal that failed for a long time.
//
// An object under the grantor's label and name with no end that can be read is removed too. A
// grant is for a time, and one that says no time must not stay.
func (p *OnKubernetes) Reconcile(ctx context.Context, c *Config) error {
	now := p.now()
	var errs []error
	for _, suffix := range []string{"Binding", ""} {
		for _, ns := range c.Kubernetes.places() {
			kind := "Role" + suffix
			if ns == "" {
				kind = "ClusterRole" + suffix
			}
			collection := kindPath(kind, ns)
			names, err := p.ended(ctx, collection, now)
			if err != nil {
				errs = append(errs, fmt.Errorf("looking for ended grants among the %ss of %s: %w", kind, placeName(ns), err))
				continue
			}
			for _, name := range names {
				if err := p.delete(ctx, collection, name); err != nil {
					errs = append(errs, err)
				}
			}
		}
	}
	return errors.Join(errs...)
}

// ended lists the grantor's objects of a collection whose time is up.
func (p *OnKubernetes) ended(ctx context.Context, collection string, now time.Time) ([]string, error) {
	var names []string
	query := url.Values{"labelSelector": {labelManagedBy + "=" + managedBy}, "limit": {"500"}}
	for {
		status, raw, err := p.call(ctx, http.MethodGet, collection+"?"+query.Encode(), nil)
		if err != nil {
			return nil, err
		}
		if status != http.StatusOK {
			return nil, apiFailure(status, raw)
		}
		var list struct {
			Metadata struct {
				Continue string `json:"continue"`
			} `json:"metadata"`
			Items []struct {
				Metadata struct {
					Name        string            `json:"name"`
					Labels      map[string]string `json:"labels"`
					Annotations map[string]string `json:"annotations"`
				} `json:"metadata"`
			} `json:"items"`
		}
		if err := json.Unmarshal(raw, &list); err != nil {
			return nil, fmt.Errorf("the API server's list cannot be read: %w", err)
		}
		for _, item := range list.Items {
			m := item.Metadata
			// Only an object of a grant is the grantor's to remove, whatever the server sent
			// back: under its label, and named after the grant its own label says. The
			// grantor's own binding, upds-grantor, is not one, whatever labels it was given.
			if !isGrantObject(m.Name, m.Labels) {
				continue
			}
			if end, err := time.Parse(time.RFC3339, m.Annotations[noteExpires]); err != nil || !end.After(now) {
				names = append(names, m.Name)
			}
		}
		if list.Metadata.Continue == "" {
			return names, nil
		}
		query.Set("continue", list.Metadata.Continue)
	}
}

func placeName(namespace string) string {
	if namespace == "" {
		return "the cluster"
	}
	return "namespace " + namespace
}

// kindPath is the collection an RBAC kind is written to.
func kindPath(kind, namespace string) string {
	const base = "/apis/rbac.authorization.k8s.io/v1"
	plural := strings.ToLower(kind) + "s"
	if namespace == "" {
		return base + "/" + plural
	}
	return base + "/namespaces/" + url.PathEscape(namespace) + "/" + plural
}

// create writes an object. One that is there already under this grant's label is this grant's
// own, from a try before: that is done. One under the same name that is not this grant's is an
// error, and is left alone.
func (p *OnKubernetes) create(ctx context.Context, collection, name, id string, body map[string]any) error {
	status, raw, err := p.call(ctx, http.MethodPost, collection, body)
	if err != nil {
		return err
	}
	switch {
	case status == http.StatusCreated || status == http.StatusOK:
		return nil
	case status != http.StatusConflict:
		return apiFailure(status, raw)
	}
	labels, there, err := p.labelsOf(ctx, collection, name)
	if err != nil {
		return err
	}
	if !there || labels[labelGrant] != id || !isGrantObject(name, labels) {
		return fmt.Errorf("an object named %s is there already and is not this grant's", name)
	}
	return nil
}

// labelsOf reads the labels of one object, and says whether the object is there.
func (p *OnKubernetes) labelsOf(ctx context.Context, collection, name string) (labels map[string]string, there bool, err error) {
	status, raw, err := p.call(ctx, http.MethodGet, collection+"/"+url.PathEscape(name), nil)
	switch {
	case err != nil:
		return nil, false, err
	case status == http.StatusNotFound:
		return nil, false, nil
	case status != http.StatusOK:
		return nil, false, apiFailure(status, raw)
	}
	var existing struct {
		Metadata struct {
			Labels map[string]string `json:"labels"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(raw, &existing); err != nil {
		return nil, false, fmt.Errorf("the object %s cannot be read: %w", name, err)
	}
	return existing.Metadata.Labels, true, nil
}

// places are where this grantor grants: its namespaces in order, and "" for the cluster.
func (k *Kube) places() []string {
	out := append([]string{}, k.Namespaces...)
	sort.Strings(out)
	if k.Cluster {
		out = append(out, "")
	}
	return out
}

// RemoveByID implements Finder. A grant's objects are named after the grant, so they can be
// found without a record: in every place this grantor grants in, the binding and the role of
// that name are removed if they are the grantor's own. An object of that name that someone else
// wrote is left alone.
func (p *OnKubernetes) RemoveByID(ctx context.Context, c *Config, id string) (bool, error) {
	name := objectName(id)
	if !strings.HasPrefix(name, grantPrefix) {
		return false, fmt.Errorf("%q is no grant's id", id)
	}
	found := false
	var errs []error
	for _, suffix := range []string{"Binding", ""} {
		for _, ns := range c.Kubernetes.places() {
			kind := "Role" + suffix
			if ns == "" {
				kind = "ClusterRole" + suffix
			}
			collection := kindPath(kind, ns)
			labels, there, err := p.labelsOf(ctx, collection, name)
			if err != nil {
				errs = append(errs, fmt.Errorf("looking for the %s in %s: %w", kind, placeName(ns), err))
				continue
			}
			if !there || labels[labelGrant] != id || !isGrantObject(name, labels) {
				continue
			}
			found = true
			if err := p.delete(ctx, collection, name); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return found, errors.Join(errs...)
}

// Remove implements Platform. Bindings go first, so access ends before the roles do. What is
// gone already is no error.
func (p *OnKubernetes) Remove(ctx context.Context, rec *grant.Record) error {
	if !strings.HasPrefix(rec.Role, grantPrefix) {
		return errors.New("the record names no objects of a grant")
	}
	roles, err := kube.Roles(rec.Permissions)
	if err != nil {
		return err
	}
	var namespaces []string
	for _, r := range roles {
		namespaces = append(namespaces, r.Namespace)
	}
	sort.Strings(namespaces)
	var errs []error
	for _, suffix := range []string{"Binding", ""} {
		for _, ns := range namespaces {
			kind := "Role" + suffix
			if ns == "" {
				kind = "ClusterRole" + suffix
			}
			if err := p.delete(ctx, kindPath(kind, ns), rec.Role); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

func (p *OnKubernetes) call(ctx context.Context, method, path string, body any) (int, []byte, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, p.API.Base+path, rd)
	if err != nil {
		return 0, nil, err
	}
	token, err := p.API.Token()
	if err != nil {
		return 0, nil, fmt.Errorf("the service account's token: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := p.API.Client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return resp.StatusCode, raw, err
}

// apiFailure is the API server's refusal, in its own words.
func apiFailure(status int, raw []byte) error {
	var s struct {
		Message string `json:"message"`
	}
	_ = json.Unmarshal(raw, &s)
	if s.Message == "" {
		s.Message = http.StatusText(status)
	}
	return fmt.Errorf("the API server answered %d: %s", status, s.Message)
}

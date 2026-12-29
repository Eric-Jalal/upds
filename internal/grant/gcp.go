// Package grant gives a deployment identity exactly the permissions of an approved plan, for a
// limited time, and takes them away again.
//
// Every grant ends on its own: on Google Cloud the role binding carries an IAM condition on
// request.time, on AWS every policy statement carries an aws:CurrentTime condition. Revoking is
// still done right after the apply, but a pipeline that dies before revoking leaves no standing
// access behind.
package grant

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// MaxTTL is the longest grant upds makes.
const MaxTTL = 12 * time.Hour

// titlePrefix marks the bindings upds creates, so revoke never touches anything else.
const titlePrefix = "upds-grant "

// Record describes one grant; it is written to a file so revoke and audits can find it.
type Record struct {
	ID          string    `json:"id"`
	Platform    string    `json:"platform"`
	Project     string    `json:"project,omitempty"`     // gcp
	Member      string    `json:"member,omitempty"`      // gcp
	Role        string    `json:"role,omitempty"`        // gcp custom role name, aws role name
	PolicyName  string    `json:"policy_name,omitempty"` // aws inline policy
	Permissions []string  `json:"permissions"`
	NotGranted  []string  `json:"not_granted,omitempty"` // gcp: permissions a project role cannot hold
	Created     time.Time `json:"created"`
	Expires     time.Time `json:"expires"`
	Reason      string    `json:"reason,omitempty"`
	// Grantor is the target whose own grantor wrote the grant on a grant order. Empty: whoever
	// holds this record wrote the grant itself.
	Grantor string `json:"grantor,omitempty"`
}

var (
	projectPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
	roleIDPattern  = regexp.MustCompile(`^[a-zA-Z0-9_.]{3,64}$`)
	// Only machine identities: a person never receives a pipeline grant.
	memberPattern = regexp.MustCompile(`^(serviceAccount:[a-z0-9-]+@[a-z0-9.-]+\.iam\.gserviceaccount\.com|principal://[^\s]+|principalSet://[^\s]+)$`)
	// service.resource.verb, or for some services the service's address and a slash before the
	// resource: iam.googleapis.com/workloadIdentityPools.create is such a permission's name.
	// Google's own list has names with an underscore in a part (networkservices.route_views.get).
	permPattern = regexp.MustCompile(`^([a-z][a-zA-Z0-9]*(\.[a-zA-Z0-9_]+){2,}|[a-z][a-z0-9-]*(\.[a-z0-9-]+)+/[a-zA-Z][a-zA-Z0-9]*(\.[a-zA-Z0-9_]+)+)$`)
)

// GCP talks to the IAM and Resource Manager APIs.
type GCP struct {
	Client  *http.Client // authorised with the cloud-platform scope
	IAMBase string       // https://iam.googleapis.com/v1/
	CRMBase string       // https://cloudresourcemanager.googleapis.com/v1/
	Now     func() time.Time
}

// NewGCP returns a client for the public endpoints.
func NewGCP(client *http.Client) *GCP {
	return &GCP{Client: client, IAMBase: "https://iam.googleapis.com/v1/",
		CRMBase: "https://cloudresourcemanager.googleapis.com/v1/", Now: time.Now}
}

// GCPRequest is what to grant.
type GCPRequest struct {
	// ID names the grant. Empty: a new one is made. With an ID, granting twice is safe: a live
	// binding that bears the ID is taken as this grant, already written.
	ID          string
	Project     string
	Member      string
	RoleID      string
	Permissions []string
	// TTL is how long the grant lasts from now. Expires, when set, takes its place: the moment
	// the grant ends, as someone else fixed it.
	TTL     time.Duration
	Expires time.Time
	Reason  string
}

// EndSkew is how far the clock of whoever fixed a grant's end may differ from this one.
const EndSkew = 2 * time.Minute

// endOf returns when a grant ends: now plus its length, or the moment that was fixed for it,
// which is never moved later. A fixed end has to lie ahead, and no further than the longest
// grant plus the difference two clocks may have.
func endOf(now time.Time, ttl time.Duration, expires time.Time) (time.Time, error) {
	if expires.IsZero() {
		return now.Add(ttl), nil
	}
	end := expires.UTC().Truncate(time.Second)
	switch {
	case !end.After(now):
		return time.Time{}, fmt.Errorf("the grant would end at %s, which has passed", end.Format(time.RFC3339))
	case end.Sub(now) > MaxTTL+EndSkew:
		return time.Time{}, fmt.Errorf("the grant would end at %s, more than %s from now", end.Format(time.RFC3339), MaxTTL)
	}
	return end, nil
}

// Validate checks the request without contacting Google.
func (r GCPRequest) Validate() error {
	switch {
	case !projectPattern.MatchString(r.Project):
		return fmt.Errorf("project %q is not a Google Cloud project id", r.Project)
	case !memberPattern.MatchString(r.Member):
		return fmt.Errorf("member %q: grants go to a service account or a workload identity principal only", r.Member)
	case !roleIDPattern.MatchString(r.RoleID):
		return fmt.Errorf("role id %q: 3-64 letters, digits, _ or .", r.RoleID)
	case r.Expires.IsZero() && (r.TTL <= 0 || r.TTL > MaxTTL):
		return fmt.Errorf("ttl %s: between 1s and %s", r.TTL, MaxTTL)
	case len(r.Permissions) == 0:
		return errors.New("no permissions to grant")
	case len(r.Permissions) > 3000:
		return fmt.Errorf("%d permissions exceed the custom role limit of 3000", len(r.Permissions))
	case len(r.Reason) > 200:
		return errors.New("reason longer than 200 characters")
	case r.ID != "" && !idPattern.MatchString(r.ID):
		return fmt.Errorf("grant id %q: letters and digits, a dash, then hex digits", r.ID)
	}
	for _, p := range r.Permissions {
		if !permPattern.MatchString(p) {
			return fmt.Errorf("%q is not a Google Cloud permission", p)
		}
	}
	return nil
}

// Grant puts exactly the permissions into the custom role and binds it to the member until the
// grant expires.
func (g *GCP) Grant(ctx context.Context, req GCPRequest) (*Record, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	now := g.Now().UTC().Truncate(time.Second)
	end, err := endOf(now, req.TTL, req.Expires)
	if err != nil {
		return nil, err
	}
	projectLevel, notGranted := SplitProjectLevel(req.Permissions)
	if len(projectLevel) == 0 {
		return nil, errors.New("every permission applies at organization, folder or billing level: a project grant cannot hold them")
	}
	id := req.ID
	if id == "" {
		id = newID()
	}
	rec := &Record{ID: id, Platform: "gcp", Project: req.Project, Member: req.Member,
		Role: "projects/" + req.Project + "/roles/" + req.RoleID, Permissions: sorted(projectLevel), NotGranted: sorted(notGranted),
		Created: now, Expires: end, Reason: req.Reason}
	// The role holds one grant's permissions at a time: refuse while another grant is live.
	live, until, err := g.liveGrant(ctx, req.Project, rec.Role, now)
	switch {
	case err != nil:
		return nil, err
	case live != "" && req.ID != "" && live == id:
		// The same grant, written before: a second try after a lost answer finds its work done.
		rec.Expires = until
		return rec, nil
	case live != "":
		return nil, fmt.Errorf("role %s is in use by a live grant (%s until %s); revoke it or wait for it to expire", rec.Role, live, until.Format(time.RFC3339))
	}
	if err := g.putRole(ctx, req.Project, req.RoleID, rec.Permissions); err != nil {
		return nil, err
	}
	err = g.editPolicy(ctx, req.Project, func(p map[string]any) bool {
		bindings := dropExpired(p["bindings"], rec.Role, now)
		p["bindings"] = append(bindings, map[string]any{
			"role":    rec.Role,
			"members": []any{rec.Member},
			"condition": map[string]any{
				"title":       titlePrefix + rec.ID,
				"description": describe(rec),
				"expression":  fmt.Sprintf("request.time < timestamp(%q)", rec.Expires.Format(time.RFC3339)),
			},
		})
		return true
	})
	if err != nil {
		return nil, err
	}
	return rec, nil
}

// liveGrant returns the id and the end of an unexpired upds binding of the role, or "".
func (g *GCP) liveGrant(ctx context.Context, project, role string, now time.Time) (string, time.Time, error) {
	var policy map[string]any
	if _, err := g.call(ctx, http.MethodPost, g.CRMBase+"projects/"+project+":getIamPolicy",
		map[string]any{"options": map[string]any{"requestedPolicyVersion": 3}}, &policy); err != nil {
		return "", time.Time{}, err
	}
	bindings, _ := policy["bindings"].([]any)
	for _, b := range bindings {
		bm, _ := b.(map[string]any)
		if bm == nil || bm["role"] != role {
			continue
		}
		cond, _ := bm["condition"].(map[string]any)
		title, _ := cond["title"].(string)
		expr, _ := cond["expression"].(string)
		if expires, ok := expiryOf(expr); ok && strings.HasPrefix(title, titlePrefix) && expires.After(now) {
			return strings.TrimPrefix(title, titlePrefix), expires, nil
		}
	}
	return "", time.Time{}, nil
}

// dropExpired removes upds bindings of the role whose expiry has passed, so grants from runs
// that died before revoking do not pile up.
func dropExpired(v any, role string, now time.Time) []any {
	bindings, _ := v.([]any)
	var kept []any
	for _, b := range bindings {
		bm, _ := b.(map[string]any)
		if bm != nil && bm["role"] == role {
			cond, _ := bm["condition"].(map[string]any)
			title, _ := cond["title"].(string)
			expr, _ := cond["expression"].(string)
			if expires, ok := expiryOf(expr); ok && strings.HasPrefix(title, titlePrefix) && !expires.After(now) {
				continue
			}
		}
		kept = append(kept, b)
	}
	return kept
}

// IsGCPPermission reports whether text has the shape of a Google Cloud permission's name, as a
// grant takes it.
func IsGCPPermission(text string) bool { return permPattern.MatchString(text) }

// SplitProjectLevel separates permissions a project custom role can hold from those that only
// apply at organization, folder or billing-account level.
func SplitProjectLevel(perms []string) (project, other []string) {
	for _, p := range perms {
		// Workforce pools belong to an organization, like its folders and policies: a role bound
		// in a project gives no access to one.
		if strings.HasPrefix(p, "resourcemanager.organizations.") || strings.HasPrefix(p, "resourcemanager.folders.") ||
			strings.HasPrefix(p, "billing.") || strings.HasPrefix(p, "orgpolicy.") ||
			strings.HasPrefix(p, "iam.googleapis.com/workforcePool") || strings.HasPrefix(p, "iam.workforcePool") {
			other = append(other, p)
			continue
		}
		project = append(project, p)
	}
	return project, other
}

// DefaultRoleID derives a custom role id per apply identity, so two identities never share one.
func DefaultRoleID(member string) string {
	if account, ok := strings.CutPrefix(member, "serviceAccount:"); ok {
		name, _, _ := strings.Cut(account, "@")
		var b strings.Builder
		for _, r := range name {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
				b.WriteRune(r)
			} else {
				b.WriteRune('_')
			}
		}
		id := "upds_" + b.String()
		if len(id) > 64 {
			id = id[:64]
		}
		return id
	}
	sum := sha256.Sum256([]byte(member))
	return "upds_" + hex.EncodeToString(sum[:8])
}

// Revoke removes the grant's binding and every expired upds binding of the same member and role.
func (g *GCP) Revoke(ctx context.Context, rec *Record) (removed int, err error) {
	if !projectPattern.MatchString(rec.Project) || !memberPattern.MatchString(rec.Member) {
		return 0, errors.New("grant record has no valid project or member")
	}
	now := g.Now()
	err = g.editPolicy(ctx, rec.Project, func(p map[string]any) bool {
		bindings, _ := p["bindings"].([]any)
		var kept []any
		removed = 0
		for _, b := range bindings {
			bm, ok := b.(map[string]any)
			if !ok || !g.ownedBy(bm, rec, now) {
				kept = append(kept, b)
				continue
			}
			members := without(bm["members"], rec.Member)
			removed++
			if len(members) > 0 {
				bm["members"] = members
				kept = append(kept, bm)
			}
		}
		p["bindings"] = kept
		return removed > 0
	})
	return removed, err
}

// ownedBy: the binding is one upds made for this member and role, and is this grant or expired.
func (g *GCP) ownedBy(b map[string]any, rec *Record, now time.Time) bool {
	if b["role"] != rec.Role || !hasMember(b["members"], rec.Member) {
		return false
	}
	cond, _ := b["condition"].(map[string]any)
	title, _ := cond["title"].(string)
	if !strings.HasPrefix(title, titlePrefix) {
		return false
	}
	if title == titlePrefix+rec.ID {
		return true
	}
	expr, _ := cond["expression"].(string)
	expires, ok := expiryOf(expr)
	return ok && expires.Before(now)
}

var expiryExpr = regexp.MustCompile(`^request\.time < timestamp\("([^"]+)"\)$`)

func expiryOf(expr string) (time.Time, bool) {
	m := expiryExpr.FindStringSubmatch(expr)
	if m == nil {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, m[1])
	return t, err == nil
}

// putRole creates the custom role or replaces its permissions, guarded by the role's etag.
func (g *GCP) putRole(ctx context.Context, project, roleID string, perms []string) error {
	name := "projects/" + project + "/roles/" + roleID
	var role struct {
		Etag    string `json:"etag"`
		Deleted bool   `json:"deleted"`
	}
	status, err := g.call(ctx, http.MethodGet, g.IAMBase+name, nil, &role)
	switch {
	case status == http.StatusNotFound:
		body := map[string]any{"roleId": roleID, "role": map[string]any{
			"title": "upds deployment grant", "description": "Managed by upds: holds the permissions of the approved change during its apply.",
			"stage": "GA", "includedPermissions": perms}}
		_, err = g.call(ctx, http.MethodPost, g.IAMBase+"projects/"+project+"/roles", body, nil)
		return err
	case err != nil:
		return err
	case role.Deleted:
		if _, err := g.call(ctx, http.MethodPost, g.IAMBase+name+":undelete", map[string]any{"etag": role.Etag}, &role); err != nil {
			return err
		}
	}
	body := map[string]any{"includedPermissions": perms, "etag": role.Etag, "stage": "GA"}
	_, err = g.call(ctx, http.MethodPatch, g.IAMBase+name+"?updateMask=includedPermissions,stage", body, nil)
	return err
}

// editPolicy is a read-modify-write of the project IAM policy, retried when someone else wrote
// in between. Fields upds does not know are kept as they were.
func (g *GCP) editPolicy(ctx context.Context, project string, edit func(map[string]any) bool) error {
	base := g.CRMBase + "projects/" + project
	for attempt := 0; attempt < 5; attempt++ {
		var policy map[string]any
		if _, err := g.call(ctx, http.MethodPost, base+":getIamPolicy", map[string]any{"options": map[string]any{"requestedPolicyVersion": 3}}, &policy); err != nil {
			return err
		}
		if policy == nil {
			policy = map[string]any{}
		}
		if !edit(policy) {
			return nil
		}
		policy["version"] = 3 // conditions need policy version 3
		status, err := g.call(ctx, http.MethodPost, base+":setIamPolicy", map[string]any{"policy": policy, "updateMask": "bindings,etag,version"}, nil)
		if status == http.StatusConflict || status == http.StatusPreconditionFailed {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(attempt+1) * 500 * time.Millisecond):
			}
			continue
		}
		return err
	}
	return errors.New("the project IAM policy kept changing while upds tried to edit it")
}

// Wait polls, as the calling identity, until it holds the project-level permissions or the
// timeout passes. IAM changes usually take effect within a minute, sometimes several.
func (g *GCP) Wait(ctx context.Context, project string, perms []string, timeout time.Duration) ([]string, error) {
	if !projectPattern.MatchString(project) {
		return nil, fmt.Errorf("project %q is not a Google Cloud project id", project)
	}
	deadline := g.Now().Add(timeout)
	for {
		missing, err := g.missing(ctx, project, perms)
		if err != nil {
			return nil, err
		}
		if len(missing) == 0 || !g.Now().Before(deadline) {
			return missing, nil
		}
		select {
		case <-ctx.Done():
			return missing, ctx.Err()
		case <-time.After(5 * time.Second):
		}
	}
}

// Missing returns the project-level permissions the calling identity does not hold. Permissions
// that cannot be tested on a project are left out.
func (g *GCP) Missing(ctx context.Context, project string, perms []string) ([]string, error) {
	if !projectPattern.MatchString(project) {
		return nil, fmt.Errorf("project %q is not a Google Cloud project id", project)
	}
	return g.missing(ctx, project, perms)
}

func (g *GCP) missing(ctx context.Context, project string, perms []string) ([]string, error) {
	var missing []string
	for start := 0; start < len(perms); start += 100 { // the API tests at most 100 per call
		end := min(start+100, len(perms))
		batch, err := g.untested(ctx, project, perms[start:end])
		if err != nil {
			return nil, err
		}
		missing = append(missing, batch...)
	}
	return missing, nil
}

// untested returns the permissions of a batch the caller does not hold. A permission that cannot
// be tested on a project (it applies to another resource type) fails the whole batch with 400;
// then each is tested alone and the untestable ones are skipped.
func (g *GCP) untested(ctx context.Context, project string, perms []string) ([]string, error) {
	var resp struct {
		Permissions []string `json:"permissions"`
	}
	status, err := g.call(ctx, http.MethodPost, g.CRMBase+"projects/"+project+":testIamPermissions",
		map[string]any{"permissions": perms}, &resp)
	if status == http.StatusBadRequest && len(perms) > 1 {
		var missing []string
		for _, p := range perms {
			m, err := g.untested(ctx, project, []string{p})
			if err != nil {
				return nil, err
			}
			missing = append(missing, m...)
		}
		return missing, nil
	}
	if status == http.StatusBadRequest {
		return nil, nil // not testable on a project
	}
	if err != nil {
		return nil, err
	}
	have := map[string]bool{}
	for _, p := range resp.Permissions {
		have[p] = true
	}
	var missing []string
	for _, p := range perms {
		if !have[p] {
			missing = append(missing, p)
		}
	}
	return missing, nil
}

// apiError is a non-2xx answer.
type apiError struct {
	Status  int
	Message string
}

func (e *apiError) Error() string { return fmt.Sprintf("HTTP %d: %s", e.Status, e.Message) }

// call sends one JSON request and decodes the answer. It returns the HTTP status.
func (g *GCP) call(ctx context.Context, method, url string, body, into any) (int, error) {
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, reader)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := g.Client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return resp.StatusCode, err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var e struct {
			Error struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		_ = json.Unmarshal(raw, &e)
		msg := e.Error.Message
		if msg == "" {
			msg = http.StatusText(resp.StatusCode)
		}
		return resp.StatusCode, &apiError{Status: resp.StatusCode, Message: method + " " + strings.SplitN(url, "?", 2)[0] + ": " + msg}
	}
	if into != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, into); err != nil {
			return resp.StatusCode, fmt.Errorf("decoding %s: %w", url, err)
		}
	}
	return resp.StatusCode, nil
}

func describe(r *Record) string {
	d := "Granted by upds"
	if r.Reason != "" {
		d += ": " + r.Reason
	}
	if len(d) > 250 {
		d = d[:250]
	}
	return d
}

func newID() string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		panic(err) // the system's randomness source failing is not recoverable
	}
	return time.Now().UTC().Format("20060102T150405Z") + "-" + hex.EncodeToString(b)
}

func sorted(in []string) []string {
	out := append([]string{}, in...)
	sort.Strings(out)
	return out
}

func hasMember(v any, member string) bool {
	list, _ := v.([]any)
	for _, m := range list {
		if m == member {
			return true
		}
	}
	return false
}

func without(v any, member string) []any {
	list, _ := v.([]any)
	var out []any
	for _, m := range list {
		if m != member {
			out = append(out, m)
		}
	}
	return out
}

// CustomRoles lists the names of the project's custom roles (not deleted ones).
func (g *GCP) CustomRoles(ctx context.Context, project string) ([]string, error) {
	if !projectPattern.MatchString(project) {
		return nil, fmt.Errorf("project %q is not a Google Cloud project id", project)
	}
	var names []string
	token := ""
	for {
		var page struct {
			Roles []struct {
				Name string `json:"name"`
			} `json:"roles"`
			NextPageToken string `json:"nextPageToken"`
		}
		u := g.IAMBase + "projects/" + project + "/roles?pageSize=1000"
		if token != "" {
			u += "&pageToken=" + url.QueryEscape(token)
		}
		if _, err := g.call(ctx, http.MethodGet, u, nil, &page); err != nil {
			return nil, err
		}
		for _, r := range page.Roles {
			names = append(names, r.Name)
		}
		if page.NextPageToken == "" {
			return names, nil
		}
		token = page.NextPageToken
	}
}

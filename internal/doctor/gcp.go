package doctor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Eric-Jalal/upds/internal/grant"
)

// GCPReader reads from the IAM and Resource Manager APIs. Every call is a read.
type GCPReader struct {
	Client  *http.Client // authorised with the cloud-platform scope
	IAMBase string       // https://iam.googleapis.com/v1/
	CRMBase string       // https://cloudresourcemanager.googleapis.com/v1/
}

// NewGCPReader returns a reader for the public endpoints.
func NewGCPReader(client *http.Client) *GCPReader {
	return &GCPReader{Client: client, IAMBase: "https://iam.googleapis.com/v1/", CRMBase: "https://cloudresourcemanager.googleapis.com/v1/"}
}

// GCPSetup names what to look at on Google Cloud.
type GCPSetup struct {
	Project string
	// Member is the deploy identity as the broker's target names it: serviceAccount:<email>, or
	// a workload identity principal, where a placeholder such as {run_id} may stand for a claim.
	Member string
	// Grantor is the member that binds grants (serviceAccount:<email> of the broker). Empty: the
	// grantor is not checked.
	Grantor string
	// RolePrefix is how the grant roles of the project are named. Empty: upds_.
	RolePrefix string
	Now        time.Time
}

// GCPReads are the permissions a caller of GCP needs.
var GCPReads = []string{
	"resourcemanager.projects.getIamPolicy", "iam.serviceAccounts.getIamPolicy", "iam.serviceAccountKeys.list",
	"iam.workloadIdentityPoolProviders.list",
}

type gcpBinding struct {
	Role      string   `json:"role"`
	Members   []string `json:"members"`
	Condition *struct {
		Title      string `json:"title"`
		Expression string `json:"expression"`
	} `json:"condition"`
}

func (b gcpBinding) expression() string {
	if b.Condition == nil {
		return ""
	}
	return strings.TrimSpace(b.Condition.Expression)
}

type gcpPolicy struct {
	Bindings []gcpBinding `json:"bindings"`
}

// Roles on a service account, or on its project, that let their holder act as the account.
var actsAs = map[string]string{
	"roles/iam.serviceAccountTokenCreator":       "can mint tokens for it",
	"roles/iam.serviceAccountUser":               "can attach it to resources and run as it",
	"roles/iam.serviceAccountOpenIdTokenCreator": "can mint identity tokens for it",
	"roles/iam.serviceAccountAdmin":              "can change who may become it",
	"roles/iam.serviceAccountKeyAdmin":           "can make long-lived keys for it",
	"roles/owner":                                "owns it",
	"roles/editor":                               "can edit it",
}

// Roles that let a grantor do more than bind the grant roles.
var grantorMust = map[string]string{
	"roles/owner":                             "it owns the project",
	"roles/editor":                            "it can edit almost everything in the project",
	"roles/iam.securityAdmin":                 "it can bind any role to anyone",
	"roles/iam.serviceAccountTokenCreator":    "it can mint tokens for every service account of the project",
	"roles/iam.serviceAccountUser":            "it can run as every service account of the project",
	"roles/iam.serviceAccountAdmin":           "it can change who may become every service account of the project",
	"roles/iam.serviceAccountKeyAdmin":        "it can make keys for every service account of the project",
	"roles/iam.workloadIdentityPoolAdmin":     "it can change which pipelines the project trusts",
	"roles/iam.workloadIdentityUser":          "it can become every service account of the project",
	"roles/resourcemanager.organizationAdmin": "it administers the organisation",
}

var (
	// The end of a grant, as upds writes it. It has to be the whole expression: joined with
	// another by || it would end nothing.
	gcpExpiry     = regexp.MustCompile(`^request\.time < timestamp\("([^"]+)"\)$`)
	gcpGrantsOnly = regexp.MustCompile(`^api\.getAttribute\(\s*['"]iam\.googleapis\.com/modifiedGrantsByRole['"]\s*,\s*\[\s*\]\s*\)\s*\.hasOnly\(\s*(\[[^\]]*\])\s*\)$`)
	gcpPool       = regexp.MustCompile(`^principal(Set)?://iam\.googleapis\.com/(projects/[^/]+/locations/global/workloadIdentityPools/([^/]+))/(.+)$`)
	gcpOneRepo    = regexp.MustCompile(`^attribute\.repository/[^/*]+/[^/*]+$`)
)

// GCP reads the project's allow policy and the deploy service account, and reports which rules
// the setup keeps.
func GCP(ctx context.Context, api *GCPReader, s GCPSetup) (*Report, error) {
	if s.Project == "" || s.Member == "" {
		return nil, fmt.Errorf("doctor: a project and the deploy identity are needed")
	}
	if s.RolePrefix == "" {
		s.RolePrefix = "upds_"
	}
	if s.Now.IsZero() {
		s.Now = time.Now()
	}
	var policy gcpPolicy
	if err := api.call(ctx, http.MethodPost, api.CRMBase+"projects/"+url.PathEscape(s.Project)+":getIamPolicy",
		map[string]any{"options": map[string]any{"requestedPolicyVersion": 3}}, &policy); err != nil {
		return nil, fmt.Errorf("reading the IAM policy of project %s: %w", s.Project, err)
	}
	r := &Report{Platform: "Google Cloud", Subject: fmt.Sprintf("%s in project %s", s.Member, s.Project)}
	isGrantRole := func(role string) bool {
		return strings.HasPrefix(role, "projects/"+s.Project+"/roles/"+s.RolePrefix)
	}
	isDeploy := memberMatcher(s.Member)

	gcpEmpty(r, policy, s, isGrantRole, isDeploy)
	if err := gcpBecome(ctx, api, r, policy, s); err != nil {
		return nil, err
	}
	if s.Grantor != "" {
		gcpGrantor(r, policy, s, isGrantRole)
	} else {
		r.unknown(PartGrantor, "no grantor was named, so what it can do was not read")
	}
	r.unknown(PartCeiling, "organisation policies were not read. The ceiling on Google Cloud is a constraint that lets the grant roles be bound to the deploy identity only. Without it the grantor could bind a grant role to itself")
	r.NotSeen = append(r.NotSeen,
		"Roles inherited from a folder or the organisation.",
		"Roles held through a group the identity is a member of.",
		"Deny policies and principal access boundaries, which can only narrow what is reported here.",
	)
	return r, nil
}

// memberMatcher compares policy members with the deploy identity. A placeholder in the
// configured member ({run_id}) stands for any value.
func memberMatcher(member string) func(string) bool {
	i := strings.Index(member, "{")
	if i < 0 {
		return func(m string) bool { return m == member }
	}
	prefix := member[:i]
	return func(m string) bool { return strings.HasPrefix(m, prefix) }
}

// gcpEmpty: the deploy identity holds no role outside a grant, and grants end by themselves.
func gcpEmpty(r *Report, policy gcpPolicy, s GCPSetup, isGrantRole, isDeploy func(string) bool) {
	var standing, strangers []string
	grants := 0
	for _, b := range policy.Bindings {
		for _, m := range b.Members {
			switch {
			case isDeploy(m) && !isGrantRole(b.Role):
				standing = append(standing, b.Role)
			case isDeploy(m):
				grants++
				end, ok := expiry(b.expression())
				switch {
				case !ok && b.expression() == "":
					r.fail(PartEnds, "Remove the binding. A grant upds binds carries a time condition.",
						"the grant role %s is bound to the deploy identity with no end, so it is a standing right under a grant's name", b.Role)
				case !ok:
					r.fail(PartEnds, "Remove the binding. A grant upds binds carries one condition, its end time.",
						"the grant role %s is bound to the deploy identity under a condition that is not an end time alone, so it may never end: %s", b.Role, b.expression())
				case end.After(s.Now.Add(grant.MaxTTL)):
					r.fail(PartEnds, "Remove the binding. What a run needs comes from its grant.",
						"the grant role %s is bound to the deploy identity until %s. No grant upds writes lasts longer than %s, so this is a standing right with a date on it",
						b.Role, end.UTC().Format(time.RFC3339), grant.MaxTTL)
				case end.After(s.Now):
					r.ok(PartEnds, "a grant is live until %s (role %s), and Google Cloud ends it then", end.UTC().Format(time.RFC3339), b.Role)
				default:
					r.ok(PartEnds, "the binding of %s ended at %s and gives nothing now", b.Role, end.UTC().Format(time.RFC3339))
				}
			case isGrantRole(b.Role) && m != s.Grantor:
				strangers = append(strangers, fmt.Sprintf("%s to %s", b.Role, m))
			}
		}
	}
	sort.Strings(standing)
	if len(standing) == 0 {
		r.ok(PartEmpty, "the deploy identity holds no role on the project outside a grant")
	} else {
		r.fail(PartEmpty, "Remove these bindings. What a run needs comes from its grant.",
			"the deploy identity holds standing roles on the project: %s", list(standing))
	}
	if grants == 0 {
		r.ok(PartEnds, "no grant is bound to the deploy identity now")
	}
	if len(strangers) > 0 {
		r.fail(PartCeiling, "Remove these bindings. A grant role belongs to the deploy identity only.",
			"grant roles are bound to members other than the deploy identity: %s", list(strangers))
	}
}

func expiry(expression string) (time.Time, bool) {
	m := gcpExpiry.FindStringSubmatch(expression)
	if m == nil {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, m[1])
	return t, err == nil
}

// gcpBecome: who can become the deploy identity.
func gcpBecome(ctx context.Context, api *GCPReader, r *Report, policy gcpPolicy, s GCPSetup) error {
	if m := gcpPool.FindStringSubmatch(s.Member); m != nil {
		// Direct federation: the deploy identity is the pipeline's own identity in a pool.
		switch tail := m[4]; {
		case tail == "*":
			r.fail(PartBecome, "Name the run or one repository in the member.",
				"a grant goes to every identity of the pool %s", m[3])
			r.warn(PartOneRun, "Name the run in the member (attribute.run_id/{run_id}).", "a grant goes to the whole pool, not to a run")
		case strings.HasPrefix(tail, "attribute.run_id/"):
			r.ok(PartOneRun, "a grant names the run: another run of the same repository holds nothing, even while the grant is live")
		default:
			r.warn(PartOneRun, "Name the run in the member (attribute.run_id/{run_id}).",
				"a grant goes to %s, which more than one run can be", tail)
		}
		gcpProviders(ctx, api, r, m[2], m[3])
		return nil
	}
	email, isAccount := strings.CutPrefix(s.Member, "serviceAccount:")
	if !isAccount {
		r.unknown(PartBecome, "the deploy identity %s is neither a service account nor a workload identity principal, so who can become it was not read", s.Member)
		return nil
	}
	name := "projects/-/serviceAccounts/" + url.PathEscape(email)
	var own gcpPolicy
	if err := api.call(ctx, http.MethodPost, api.IAMBase+name+":getIamPolicy?options.requestedPolicyVersion=3", nil, &own); err != nil {
		return fmt.Errorf("reading who may become %s: %w", email, err)
	}
	var keys struct {
		Keys []struct {
			Name     string `json:"name"`
			Disabled bool   `json:"disabled"`
		} `json:"keys"`
	}
	if err := api.call(ctx, http.MethodGet, api.IAMBase+name+"/keys?keyTypes=USER_MANAGED", nil, &keys); err != nil {
		return fmt.Errorf("listing the keys of %s: %w", email, err)
	}

	pipelines := 0
	pools := map[string]string{} // pool resource name to its id
	for _, b := range own.Bindings {
		for _, m := range b.Members {
			pool := gcpPool.FindStringSubmatch(m)
			switch {
			case b.Role == "roles/iam.workloadIdentityUser" && pool != nil && pool[4] == "*":
				r.fail(PartBecome, "Name one repository in the member (attribute.repository/<owner>/<name>).",
					"every identity of the pool %s can become the deploy identity", pool[3])
			case b.Role == "roles/iam.workloadIdentityUser" && pool != nil && (gcpOneRepo.MatchString(pool[4]) || strings.HasPrefix(pool[4], "subject/")):
				pipelines++
				pools[pool[2]] = pool[3]
				r.ok(PartBecome, "pipelines of the pool %s with %s can become the deploy identity", pool[3], pool[4])
			case b.Role == "roles/iam.workloadIdentityUser" && pool != nil:
				pipelines++
				pools[pool[2]] = pool[3]
				r.warn(PartBecome, "Name one repository in the member (attribute.repository/<owner>/<name>).",
					"pipelines of the pool %s with %s can become the deploy identity, which is wider than one repository", pool[3], pool[4])
			case m == s.Grantor && s.Grantor != "":
				r.fail(PartGrantor, "Remove the binding from the service account.",
					"the grantor holds %s on the deploy identity: it could use what it grants", b.Role)
			case actsAs[b.Role] != "" || b.Role == "roles/iam.workloadIdentityUser":
				r.fail(PartBecome, "Remove the binding from the service account. Only the pipeline's pool belongs there.",
					"%s holds %s on the deploy identity and can become it without the pipeline", m, b.Role)
			default:
				r.unknown(PartBecome, "%s holds %s on the deploy identity, a role that was not judged", m, b.Role)
			}
		}
	}
	if pipelines == 0 {
		r.warn(PartBecome, "Bind roles/iam.workloadIdentityUser on the service account to the pipeline's pool.",
			"no pipeline can become the deploy identity")
	}
	live := 0
	for _, k := range keys.Keys {
		if !k.Disabled {
			live++
		}
	}
	if live > 0 {
		r.fail(PartBecome, "Delete the keys. A pipeline gets its identity from the pool, with no key.",
			"the deploy identity has %d long-lived key(s): whoever holds one is the deploy identity, at any time", live)
	}

	// Roles on the project reach every service account in it.
	if strings.HasSuffix(email, "@"+s.Project+".iam.gserviceaccount.com") {
		var acts, edits []string
		for _, b := range policy.Bindings {
			if actsAs[b.Role] == "" || b.Role == "roles/owner" {
				continue // owners are the people who set the ceiling
			}
			for _, m := range b.Members {
				switch {
				case m == s.Grantor:
					// reported with the grantor
				case m == s.Member:
					// the deploy identity's own roles are reported as standing roles
				case b.Role == "roles/editor":
					edits = append(edits, m)
				default:
					acts = append(acts, fmt.Sprintf("%s (%s)", m, b.Role))
				}
			}
		}
		if len(acts) > 0 {
			r.fail(PartBecome, "Bind these roles on single service accounts, never on the project.",
				"these members can act as every service account of the project, the deploy identity included, without the pipeline: %s", list(acts))
		}
		if len(edits) > 0 {
			r.warn(PartBecome, "Give people narrower roles than Editor in a project that holds a deploy identity.",
				"Editors of the project can run workloads as its service accounts, the deploy identity included: %s", list(edits))
		}
	} else {
		r.NotSeen = append(r.NotSeen, "The IAM policy of the project the deploy identity lives in: members with service account roles there can become it.")
	}
	ids := make([]string, 0, len(pools))
	for pool := range pools {
		ids = append(ids, pool)
	}
	sort.Strings(ids)
	for _, pool := range ids {
		gcpProviders(ctx, api, r, pool, pools[pool])
	}
	r.warn(PartOneRun, "Use direct workload identity federation with the run id in the member where the services allow it.",
		"a grant to a service account is held by every run that can become the account while the grant is live")
	return nil
}

// gcpProviders: which tokens a workload identity pool admits. A member names an attribute, and
// the pool's providers decide where that attribute comes from and which tokens get in at all.
// A failed read is reported as not judged. It is not a reason to drop the rest of the report.
func gcpProviders(ctx context.Context, api *GCPReader, r *Report, pool, id string) {
	var list struct {
		Providers []struct {
			Name      string            `json:"name"`
			State     string            `json:"state"`
			Disabled  bool              `json:"disabled"`
			Mapping   map[string]string `json:"attributeMapping"`
			Condition string            `json:"attributeCondition"`
			OIDC      *struct {
				Issuer string `json:"issuerUri"`
			} `json:"oidc"`
		} `json:"workloadIdentityPoolProviders"`
	}
	if err := api.call(ctx, http.MethodGet, api.IAMBase+pool+"/providers?pageSize=100", nil, &list); err != nil {
		r.unknown(PartBecome, "the providers of the pool %s could not be read (%v), so which tokens the pool admits was not judged", id, err)
		return
	}
	active := 0
	for _, p := range list.Providers {
		if p.Disabled || (p.State != "" && p.State != "ACTIVE") {
			continue
		}
		active++
		name := p.Name[strings.LastIndex(p.Name, "/")+1:]
		issuer := "an issuer that is not OpenID Connect"
		if p.OIDC != nil {
			issuer = p.OIDC.Issuer
		}
		if strings.TrimSpace(p.Condition) == "" {
			r.fail(PartBecome, "Give the provider an attribute condition that names the repository, as deploy/gcp-cloud-run does.",
				"the provider %s of the pool %s admits every token of %s: it has no attribute condition, so the issuer's other customers get an identity in the pool", name, id, issuer)
		} else {
			r.ok(PartBecome, "the provider %s of the pool %s admits tokens of %s under the condition: %s", name, id, issuer, p.Condition)
		}
		if from, mapped := p.Mapping["attribute.repository"]; mapped && from != "assertion.repository" {
			r.unknown(PartBecome, "the provider %s takes attribute.repository from %s, not from the token's repository claim, which was not judged", name, from)
		}
	}
	if active == 0 {
		r.warn(PartBecome, "Add a provider for the pipeline's issuer.", "the pool %s has no active provider, so no pipeline gets an identity in it", id)
	}
}

// gcpGrantor: what the grantor can do in the project.
func gcpGrantor(r *Report, policy gcpPolicy, s GCPSetup, isGrantRole func(string) bool) {
	var binds, others []string
	sound := true
	for _, b := range policy.Bindings {
		holds := false
		for _, m := range b.Members {
			if m == s.Grantor {
				holds = true
			}
		}
		if !holds {
			continue
		}
		switch {
		case b.Role == "roles/resourcemanager.projectIamAdmin":
			roles, state := grantsOnly(b.expression())
			var beyond []string
			for _, role := range roles {
				if !isGrantRole(role) {
					beyond = append(beyond, role)
				}
			}
			switch {
			case state == "none":
				sound = false
				r.fail(PartGrantor, "Add the condition of deploy/gcp-cloud-run: api.getAttribute('iam.googleapis.com/modifiedGrantsByRole', []).hasOnly([...]).",
					"the grantor may bind any role of the project to anyone, itself included: its Project IAM Admin role has no condition that names the grant roles")
			case state == "other":
				sound = false
				r.unknown(PartGrantor, "the condition on the grantor's Project IAM Admin role is not the one upds sets, so which roles it may bind was not judged: %s", b.expression())
			case len(roles) == 0:
				sound = false
				r.fail(PartGrantor, "Name the grant roles in the condition.", "the grantor's condition names no role, so it cannot bind a grant")
			case len(beyond) > 0:
				sound = false
				r.fail(PartGrantor, "Name only the grant roles in the condition.",
					"the grantor may also bind roles that are not grant roles: %s", list(beyond))
			default:
				binds = append(binds, roles...)
			}
		case b.Role == "roles/iam.roleAdmin":
			r.warn(PartGrantor, "Keep custom roles that other identities use at the organisation or in another project.",
				"the grantor can write every custom role of the project, not only the grant roles. Google Cloud cannot narrow this")
		case isGrantRole(b.Role):
			sound = false
			r.fail(PartGrantor, "Remove the binding.", "the grantor holds the grant role %s itself", b.Role)
		case grantorMust[b.Role] != "":
			sound = false
			r.fail(PartGrantor, "Remove the role from the grantor.", "the grantor holds %s: %s", b.Role, grantorMust[b.Role])
		default:
			others = append(others, b.Role)
		}
	}
	switch {
	case !sound:
	case len(binds) == 0:
		r.fail(PartGrantor, "Give the grantor Project IAM Admin with the condition of deploy/gcp-cloud-run.",
			"the grantor %s cannot bind a grant role in this project", s.Grantor)
	default:
		r.ok(PartGrantor, "the grantor may bind %d grant role(s) and no other role of the project", len(binds))
	}
	if len(others) > 0 {
		sort.Strings(others)
		r.unknown(PartGrantor, "the grantor also holds roles that were not judged: %s", list(others))
	}
}

// grantsOnly reads the roles a Project IAM Admin condition limits the holder to. The condition
// has to be the whole expression: joined with another by || it would limit nothing, so anything
// else that mentions the attribute is reported as not understood.
func grantsOnly(expression string) (roles []string, state string) {
	m := gcpGrantsOnly.FindStringSubmatch(expression)
	if m == nil {
		if strings.Contains(expression, "modifiedGrantsByRole") {
			return nil, "other"
		}
		return nil, "none"
	}
	if err := json.Unmarshal([]byte(strings.ReplaceAll(m[1], "'", `"`)), &roles); err != nil {
		return nil, "other"
	}
	return roles, "exact"
}

func (g *GCPReader) call(ctx context.Context, method, target string, body, into any) error {
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, reader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := g.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		var e struct {
			Error struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		_ = json.Unmarshal(raw, &e)
		if e.Error.Message == "" {
			e.Error.Message = http.StatusText(resp.StatusCode)
		}
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, e.Error.Message)
	}
	if into != nil && len(raw) > 0 {
		return json.Unmarshal(raw, into)
	}
	return nil
}

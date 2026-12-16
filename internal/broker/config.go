// Package broker is the upds approval broker: the only holder of the right to grant. A pipeline
// that holds no cloud permissions sends its plan; the broker derives the permissions the plan
// needs, shows them with their reasons to an approver, and after the approver confirms on their
// phone (passkey or one-time code) grants exactly that set to the run's identity, with an expiry
// built in, and takes it away when the run reports it is done.
package broker

import (
	"fmt"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Duration is a time.Duration written as "30m" in YAML.
type Duration time.Duration

// UnmarshalYAML parses a Go duration string.
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	v, err := time.ParseDuration(n.Value)
	if err != nil {
		return fmt.Errorf("line %d: %w", n.Line, err)
	}
	*d = Duration(v)
	return nil
}

// Config is the broker's configuration file.
type Config struct {
	// PublicURL is where approvers and pipelines reach the broker. Its host is the passkey
	// relying party: passkeys enrolled for one URL do not work on another.
	PublicURL string `yaml:"public_url"`
	// Store: "memory", "dir:/path" (one instance) or "gs://bucket/prefix".
	Store string `yaml:"store"`
	// ApprovalWindow is how long a request waits for approval.
	ApprovalWindow Duration         `yaml:"approval_window"`
	Issuers        []IssuerConfig   `yaml:"issuers"`
	Approvers      []ApproverConfig `yaml:"approvers"`
	Targets        []*Target        `yaml:"targets"`
	Notify         NotifyConfig     `yaml:"notify"`
	// Declarations beyond the built-in catalog: directories of UPDS manifests, provider bundles
	// or provider binaries that carry their own declarations. The broker derives permissions
	// itself and never takes them from the pipeline.
	Declarations []string `yaml:"declarations"`
}

// IssuerConfig trusts one OIDC issuer for pipeline identities.
type IssuerConfig struct {
	Issuer string `yaml:"issuer"`
	// Audience the tokens must carry; defaults to the public URL.
	Audience string `yaml:"audience"`
}

// ApproverConfig names a person who may approve. Their passkeys and one-time code secret are
// enrolled through a link from `upds-broker enroll-link`.
type ApproverConfig struct {
	Name string `yaml:"name"`
	// Login is the person's user name at the CI system (the token's actor claim), used to keep
	// people from approving their own runs where a target asks for that.
	Login string `yaml:"login"`
}

// NotifyConfig says where new requests are announced, with the approval link.
type NotifyConfig struct {
	// Webhooks receive {"text": "..."}: Slack, Google Chat and Mattermost accept it.
	Webhooks []string `yaml:"webhooks"`
	// Ntfy topic URLs get a push notification with the link (ntfy.sh or self-hosted).
	Ntfy []string `yaml:"ntfy"`
}

// Target is one deployment destination: who may ask for it, what may be granted and to whom.
type Target struct {
	Name     string     `yaml:"name"`
	Platform string     `yaml:"platform"` // gcp or aws
	GCP      *GCPTarget `yaml:"gcp"`
	AWS      *AWSTarget `yaml:"aws"`
	// Claims the pipeline's token must carry, all of them. Values are path.Match patterns:
	// "refs/heads/*" matches every branch, "*" does not cross a slash.
	Claims map[string]string `yaml:"claims"`
	// TTL is the default grant length, MaxTTL the longest a request may ask for.
	TTL    Duration `yaml:"ttl"`
	MaxTTL Duration `yaml:"max_ttl"`
	// Extra permissions every grant of this target carries, such as state backend access.
	Extra []string `yaml:"extra"`
	// Approvers who may approve this target; empty means everyone configured.
	Approvers []string `yaml:"approvers"`
	// Approvals needed, and needed when the plan asks for a permission that can widen access or
	// act as another identity.
	Approvals      int `yaml:"approvals"`
	ApprovalsRisky int `yaml:"approvals_risky"`
	// DistinctApprover refuses an approval by the person who started the run.
	DistinctApprover bool `yaml:"distinct_approver"`
	// DenyRisky refuses plans that need a risky permission outright.
	DenyRisky bool `yaml:"deny_risky"`
	// FailClosed refuses plans with resources upds has no declaration for.
	FailClosed bool `yaml:"fail_closed"`
	// Tool is terraform or opentofu.
	Tool string `yaml:"tool"`
	// Slots is how many runs of this target may hold a grant at the same time (default 3). Each
	// slot has its own role (role_id, role_id_1, ...) or inline policy (policy_name-1, ...).
	Slots int `yaml:"slots"`
	// PlanReads is "approve" (default): a plan-phase request waits for a person like any other,
	// or "auto": it is granted at once when every permission only reads and none is risky
	// (reading secrets is risky), so a deploy needs one approval, for the apply.
	PlanReads string `yaml:"plan_reads"`
}

// GCPTarget grants through a project-level custom role bound with an expiry condition.
type GCPTarget struct {
	Project string `yaml:"project"`
	// Member receives the grant, e.g. serviceAccount:apply@p.iam.gserviceaccount.com, or a
	// workload identity principal set with claim placeholders, which binds the grant to one run:
	// principalSet://iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/ci/attribute.run_id/{run_id}
	Member string `yaml:"member"`
	// RoleID of the custom role; defaults to one derived from the target name.
	RoleID string `yaml:"role_id"`
}

// AWSTarget grants through an inline policy on a role, every statement with an expiry.
type AWSTarget struct {
	Role       string `yaml:"role"`
	PolicyName string `yaml:"policy_name"`
}

var (
	namePattern        = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	placeholderPattern = regexp.MustCompile(`\{([a-z_]+)\}`)
	// identityClaims are claims that name who the pipeline is. A target must restrict at least
	// one: issuers such as GitHub sign tokens for every repository on the platform.
	identityClaims = []string{"sub", "repository", "repository_id", "repository_owner", "repository_owner_id", "project_path", "project_id", "namespace_path", "namespace_id", "organization_slug", "pipeline_slug"}
)

// LoadConfig reads and checks a configuration file.
func LoadConfig(file string) (*Config, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	return ParseConfig(raw)
}

// ParseConfig parses and checks a configuration.
func ParseConfig(raw []byte) (*Config, error) {
	var c Config
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if err := c.check(); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	return &c, nil
}

func (c *Config) check() error {
	u, err := url.Parse(c.PublicURL)
	if err != nil || u.Host == "" || u.Path != "" && u.Path != "/" {
		return fmt.Errorf("public_url %q: want https://host", c.PublicURL)
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && isLoopback(u.Hostname())) {
		return fmt.Errorf("public_url must be https (plain http only on localhost)")
	}
	c.PublicURL = strings.TrimSuffix(c.PublicURL, "/")
	if c.Store == "" {
		return fmt.Errorf("store is required")
	}
	if c.ApprovalWindow == 0 {
		c.ApprovalWindow = Duration(30 * time.Minute)
	}
	if time.Duration(c.ApprovalWindow) < time.Minute || time.Duration(c.ApprovalWindow) > 24*time.Hour {
		return fmt.Errorf("approval_window must be between 1m and 24h")
	}
	if len(c.Issuers) == 0 {
		return fmt.Errorf("at least one issuer is required")
	}
	for i := range c.Issuers {
		is := &c.Issuers[i]
		iu, err := url.Parse(is.Issuer)
		if err != nil || iu.Scheme != "https" && !(iu.Scheme == "http" && isLoopback(iu.Hostname())) {
			return fmt.Errorf("issuer %q must be an https URL", is.Issuer)
		}
		if is.Audience == "" {
			is.Audience = c.PublicURL
		}
	}
	if len(c.Approvers) == 0 {
		return fmt.Errorf("at least one approver is required")
	}
	approvers := map[string]string{} // name -> login
	for _, a := range c.Approvers {
		if !namePattern.MatchString(a.Name) {
			return fmt.Errorf("approver name %q: lower-case letters, digits and dashes", a.Name)
		}
		if _, dup := approvers[a.Name]; dup {
			return fmt.Errorf("approver %q listed twice", a.Name)
		}
		if a.Name == "policy" {
			return fmt.Errorf("approver name %q is reserved for automatic plan_reads grants", a.Name)
		}
		approvers[a.Name] = a.Login
	}
	if len(c.Targets) == 0 {
		return fmt.Errorf("at least one target is required")
	}
	names := map[string]bool{}
	for _, t := range c.Targets {
		if err := t.check(approvers); err != nil {
			return fmt.Errorf("target %q: %w", t.Name, err)
		}
		if names[t.Name] {
			return fmt.Errorf("target %q listed twice", t.Name)
		}
		names[t.Name] = true
	}
	for _, list := range [][]string{c.Notify.Webhooks, c.Notify.Ntfy} {
		for _, w := range list {
			if wu, err := url.Parse(w); err != nil || wu.Scheme != "https" {
				return fmt.Errorf("notify URL %q must be https", w)
			}
		}
	}
	return nil
}

// probes are identities no real configuration means. A claim pattern that matches one of them
// matches everyone on the issuer's platform.
var probes = []string{"upds-probe", "upds-probe/upds-probe", "123456789",
	"repo:upds-probe/upds-probe:ref:refs/heads/main", "repo:upds-probe/upds-probe:environment:production",
	"repo:upds-probe/upds-probe:pull_request", "project_path:upds-probe/upds-probe:ref_type:branch:ref:main"}

func restricts(pattern string) bool {
	for _, p := range probes {
		if ok, _ := path.Match(pattern, p); ok {
			return false
		}
	}
	return pattern != ""
}

func (t *Target) check(approvers map[string]string) error {
	if !namePattern.MatchString(t.Name) {
		return fmt.Errorf("name: lower-case letters, digits and dashes")
	}
	switch t.Platform {
	case "gcp":
		if t.GCP == nil || t.GCP.Project == "" || t.GCP.Member == "" {
			return fmt.Errorf("gcp.project and gcp.member are required")
		}
		for _, m := range placeholderPattern.FindAllStringSubmatch(t.GCP.Member, -1) {
			if _, ok := t.Claims[m[1]]; !ok {
				return fmt.Errorf("gcp.member uses {%s}: restrict that claim under claims too", m[1])
			}
		}
		if t.GCP.RoleID == "" {
			t.GCP.RoleID = "upds_" + strings.ReplaceAll(t.Name, "-", "_")
		}
	case "aws":
		if t.AWS == nil || t.AWS.Role == "" {
			return fmt.Errorf("aws.role is required")
		}
		if t.AWS.PolicyName == "" {
			t.AWS.PolicyName = "upds-" + t.Name
		}
	default:
		return fmt.Errorf("platform %q: want gcp or aws", t.Platform)
	}
	restricted := false
	for claim, pattern := range t.Claims {
		if _, err := path.Match(pattern, ""); err != nil {
			return fmt.Errorf("claims.%s: %w", claim, err)
		}
		for _, id := range identityClaims {
			if claim == id && restricts(pattern) {
				restricted = true
			}
		}
	}
	if !restricted {
		return fmt.Errorf("claims must restrict who the pipeline is (one of %s, with a pattern that does not match any repository): the issuer signs tokens for everyone on its platform", strings.Join(identityClaims, ", "))
	}
	if t.TTL == 0 {
		t.TTL = Duration(30 * time.Minute)
	}
	if t.MaxTTL == 0 {
		t.MaxTTL = Duration(time.Hour)
	}
	if t.TTL < Duration(5*time.Minute) || t.TTL > t.MaxTTL || t.MaxTTL > Duration(12*time.Hour) {
		return fmt.Errorf("want 5m <= ttl <= max_ttl <= 12h")
	}
	for _, a := range t.Approvers {
		if _, ok := approvers[a]; !ok {
			return fmt.Errorf("approver %q is not configured", a)
		}
	}
	if t.DistinctApprover {
		for name, login := range approvers {
			if t.MayApprove(name) && login == "" {
				return fmt.Errorf("distinct_approver needs the CI login of every approver of this target; %s has none", name)
			}
		}
	}
	pool := len(t.Approvers)
	if pool == 0 {
		pool = len(approvers)
	}
	if t.Approvals == 0 {
		t.Approvals = 1
	}
	if t.ApprovalsRisky == 0 {
		t.ApprovalsRisky = t.Approvals
	}
	if t.Approvals < 1 || t.ApprovalsRisky < t.Approvals || t.ApprovalsRisky > pool {
		return fmt.Errorf("want 1 <= approvals <= approvals_risky <= number of approvers (%d)", pool)
	}
	if t.Tool == "" {
		t.Tool = "terraform"
	}
	if t.Slots == 0 {
		t.Slots = 3
	}
	if t.Slots < 1 || t.Slots > 20 {
		return fmt.Errorf("slots: between 1 and 20")
	}
	switch t.PlanReads {
	case "":
		t.PlanReads = "approve"
	case "approve", "auto":
	default:
		return fmt.Errorf("plan_reads %q: approve or auto", t.PlanReads)
	}
	if t.Tool != "terraform" && t.Tool != "opentofu" {
		return fmt.Errorf("tool %q: want terraform or opentofu", t.Tool)
	}
	return nil
}

func isLoopback(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// Target returns the target with this name.
func (c *Config) Target(name string) *Target {
	for _, t := range c.Targets {
		if t.Name == name {
			return t
		}
	}
	return nil
}

// MayApprove reports whether an approver may approve this target.
func (t *Target) MayApprove(name string) bool {
	if len(t.Approvers) == 0 {
		return true
	}
	for _, a := range t.Approvers {
		if a == name {
			return true
		}
	}
	return false
}

// claimValue is what may be put into a member template: no separators, no spaces.
var claimValue = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

// MemberFor returns the grant member for a run, with claim placeholders filled.
func (t *GCPTarget) MemberFor(claims map[string]string) (string, error) {
	var bad error
	m := placeholderPattern.ReplaceAllStringFunc(t.Member, func(ph string) string {
		v := claims[ph[1:len(ph)-1]]
		if !claimValue.MatchString(v) {
			bad = fmt.Errorf("claim %s has no value usable in a member: %q", ph, v)
		}
		return v
	})
	return m, bad
}

// Matches reports whether a token's claims satisfy the target, and names the first mismatch.
func (t *Target) Matches(claims map[string]string) (bool, string) {
	for claim, pattern := range t.Claims {
		v, ok := claims[claim]
		if !ok {
			return false, claim + " missing"
		}
		if ok, _ := path.Match(pattern, v); !ok {
			return false, fmt.Sprintf("%s %q does not match %q", claim, v, pattern)
		}
	}
	return true, ""
}

// SlotRole is the custom role id of a grant slot on Google Cloud.
func (t *GCPTarget) SlotRole(slot int) string {
	if slot == 0 {
		return t.RoleID
	}
	return fmt.Sprintf("%s_%d", t.RoleID, slot)
}

// SlotPolicy is the inline policy name of a grant slot on AWS.
func (t *AWSTarget) SlotPolicy(slot int) string {
	if slot == 0 {
		return t.PolicyName
	}
	return fmt.Sprintf("%s-%d", t.PolicyName, slot)
}

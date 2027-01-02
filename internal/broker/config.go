// Package broker is the upds approval broker: the only holder of the right to grant. A pipeline
// that holds no cloud permissions sends its plan; the broker derives the permissions the plan
// needs, shows them with their reasons to an approver, and after the approver confirms on their
// phone (passkey or one-time code) grants exactly that set to the run's identity, with an expiry
// built in, and takes it away when the run reports it is done.
package broker

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Eric-Jalal/upds/internal/github"
	"github.com/Eric-Jalal/upds/internal/grant"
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

// Declaration is one source of declarations beyond the built-in catalog. In the configuration
// it is a path, or a path with the provider it belongs to:
//
//	declarations:
//	  - /etc/upds/manifests
//	  - {path: /opt/providers/terraform-provider-google, provider: registry.terraform.io/hashicorp/google}
type Declaration struct {
	// Path is a directory of manifests, a bundle, or a provider binary that carries one.
	Path string `yaml:"path"`
	// Provider is the address of the provider a bundle or a binary belongs to. A bundle says
	// itself which provider it ships in, and that is its own word. With Provider set, a bundle
	// that names another provider is refused. Without it, the address is read from the path
	// where the path has the shape of a plugin directory, and otherwise the bundle's word is
	// taken, which the broker says in its log.
	Provider string `yaml:"provider"`
}

// emptyDeclaration returns the line of an entry of declarations that is written as nothing
// (a dash with nothing after it, ~ or null), or 0. The decoder drops such an entry.
func emptyDeclaration(raw []byte) int {
	var doc yaml.Node
	if yaml.Unmarshal(raw, &doc) != nil || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return 0
	}
	root := doc.Content[0]
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value != "declarations" {
			continue
		}
		list := root.Content[i+1]
		if list.Kind == yaml.ScalarNode && list.Tag == "!!null" {
			return 0 // declarations with nothing under it: no declarations
		}
		for _, item := range list.Content {
			if item.Kind == yaml.ScalarNode && item.Tag == "!!null" {
				return item.Line
			}
		}
	}
	return 0
}

// UnmarshalYAML reads a declaration: a path, or a mapping of path and provider.
func (d *Declaration) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		if err := n.Decode(&d.Path); err != nil {
			return err
		}
		if d.Path == "" {
			return fmt.Errorf("declarations: line %d: no path", n.Line)
		}
		return nil
	}
	var p Declaration
	if n.Kind != yaml.MappingNode {
		return fmt.Errorf("declarations: line %d: a path, or path and provider", n.Line)
	}
	seen := map[string]bool{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		key, value := n.Content[i].Value, n.Content[i+1]
		if seen[key] {
			return fmt.Errorf("declarations: line %d: %s stands twice", n.Line, key)
		}
		seen[key] = true
		switch key {
		case "path":
			if err := value.Decode(&p.Path); err != nil {
				return err
			}
		case "provider":
			if err := value.Decode(&p.Provider); err != nil {
				return err
			}
		default:
			return fmt.Errorf("declarations: line %d: %q is neither path nor provider", n.Line, key)
		}
	}
	if p.Path == "" {
		return fmt.Errorf("declarations: line %d: no path", n.Line)
	}
	*d = p
	return nil
}

// Config is the broker's configuration file: what is set once at deployment. Who may approve
// and what may be granted is the Policy, written here as well (policy: file, the default; a
// change needs a restart) or kept in the store (policy: store), where it changes while the broker
// runs: a pipeline proposes a new version and the policy's admins approve it on their phones.
type Config struct {
	// PublicURL is where approvers and pipelines reach the broker. Its host is the passkey
	// relying party: passkeys enrolled for one URL do not work on another.
	PublicURL string `yaml:"public_url"`
	// Store: "memory", "dir:/path" (one instance) or "gs://bucket/prefix".
	Store string `yaml:"store"`
	// ApprovalWindow is how long a request waits for approval.
	ApprovalWindow Duration       `yaml:"approval_window"`
	Issuers        []IssuerConfig `yaml:"issuers"`
	Notify         NotifyConfig   `yaml:"notify"`
	// Declarations beyond the built-in catalog: directories of UPDS manifests, provider bundles
	// or provider binaries that carry their own declarations. The broker derives permissions
	// itself and never takes them from the pipeline.
	Declarations []Declaration `yaml:"declarations"`
	// GitHub is a GitHub App for approvers from GitHub teams and the sign-in with GitHub.
	GitHub *GitHubConfig `yaml:"github"`
	// PolicyIn is "file" (default: approvers and targets below) or "store".
	PolicyIn string `yaml:"policy"`
	Policy   `yaml:",inline"`
}

// GitHubConfig names a GitHub App installed on the organisation of the approver teams, with the
// organisation permission "Members: read". Its private key comes from UPDS_GITHUB_APP_KEY (PEM)
// and its client secret from UPDS_GITHUB_CLIENT_SECRET.
type GitHubConfig struct {
	AppID          string `yaml:"app_id"`
	InstallationID int64  `yaml:"installation_id"`
	// ClientID is the app's client ID, for the sign-in.
	ClientID string `yaml:"client_id"`
	// API and Web for GitHub Enterprise; default https://api.github.com and https://github.com.
	API string `yaml:"api"`
	Web string `yaml:"web"`
	// ActionsIssuer is the OIDC issuer of this GitHub's Actions, whose actor_id claims are the
	// same users' IDs: default https://token.actions.githubusercontent.com on github.com, and
	// https://HOST/_services/token on GitHub Enterprise Server.
	ActionsIssuer string `yaml:"actions_issuer"`
	// Webhook says that the app sends its events to this service, at
	// PUBLIC_URL/api/v1/github/webhook, signed with the secret in UPDS_GITHUB_WEBHOOK_SECRET.
	// A target with a gate needs it: the event is how GitHub asks about a job it holds.
	Webhook bool `yaml:"webhook"`
}

func (g *GitHubConfig) check() error {
	if g.AppID == "" || g.InstallationID <= 0 || g.ClientID == "" {
		return fmt.Errorf("github: app_id, installation_id and client_id are required")
	}
	for _, u := range []string{g.API, g.Web} {
		if pu, err := url.Parse(u); u != "" && (err != nil || pu.Scheme != "https") {
			return fmt.Errorf("github: %q must be an https URL", u)
		}
	}
	return nil
}

// Accepts checks that the broker can serve a policy: approver teams need the GitHub App, and a
// target with a gate needs the app's events as well.
func (c *Config) Accepts(p *Policy) error {
	if len(p.Teams) > 0 && c.GitHub == nil {
		return fmt.Errorf("the policy names GitHub teams (%s): configure the broker's github app first", strings.Join(p.Teams, ", "))
	}
	for _, t := range p.Targets {
		if t.Gate != nil && (c.GitHub == nil || !c.GitHub.Webhook) {
			return fmt.Errorf("target %q has a gate: configure the broker's github app with webhook: true first, so that GitHub can ask about the jobs it holds", t.Name)
		}
	}
	return nil
}

// InStore reports whether the policy lives in the store.
func (c *Config) InStore() bool { return c.PolicyIn == "store" }

// Policy is who may approve and what may be granted.
type Policy struct {
	Approvers []ApproverConfig `yaml:"approvers,omitempty"`
	// Teams are GitHub teams ("org/slug") whose members are approvers while they are in them,
	// named by their GitHub login. Targets and admins name a team as "team:org/slug".
	Teams   []string  `yaml:"teams,omitempty"`
	Targets []*Target `yaml:"targets,omitempty"`
	// Admins approve changes to a policy kept in the store.
	Admins *Admins `yaml:"admins,omitempty"`
	// Version counts the approved changes of a policy in the store; 0 for one in the file.
	Version int `yaml:"-"`
}

// Admins decide on changes to a policy kept in the store.
type Admins struct {
	// Approvers who may approve a change (names, or team:org/slug); empty means every approver.
	// Each named one needs a login, so nobody approves a change their own push or merge proposed.
	Approvers []string `yaml:"approvers"`
	// Approvals a change needs: default 2, or 1 when there is a single admin.
	Approvals int `yaml:"approvals"`
	// Proposers are the claims a pipeline's token must carry to propose a change, all of them,
	// as path.Match patterns: for example the infrastructure repository's main branch.
	Proposers map[string]string `yaml:"proposers"`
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
	// GitHubID pins the approver's GitHub user ID (a login can be renamed and claimed by someone
	// else). With it, the approver may enroll by signing in with GitHub; without it, only with an
	// operator's enrollment link.
	GitHubID int64 `yaml:"github_id,omitempty"`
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
	// Kubernetes is who a grant goes to in a cluster. The broker writes nothing there itself:
	// such a target needs the cluster's own grantor.
	Kubernetes *KubeTarget `yaml:"kubernetes"`
	// Claims the pipeline's token must carry, all of them. Values are path.Match patterns:
	// "refs/heads/*" matches every branch, "*" does not cross a slash.
	Claims map[string]string `yaml:"claims"`
	// TTL is the default grant length, MaxTTL the longest a request may ask for.
	TTL    Duration `yaml:"ttl"`
	MaxTTL Duration `yaml:"max_ttl"`
	// Extra permissions every grant of this target carries, such as state backend access.
	Extra []string `yaml:"extra"`
	// Ceiling is the most this target may ever be granted. A request that reaches beyond it is
	// refused before anyone is asked. Without one, anything a plan needs can be asked for.
	Ceiling *Ceiling `yaml:"ceiling"`
	// Grantor names the target's own grantor. With it, the broker writes nothing on the platform
	// for this target and needs no credentials for it: it signs a grant order and waits for the
	// grantor's receipt.
	Grantor *GrantorRef `yaml:"grantor"`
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
	// RepeatWithin lets a request be granted without a person when everything it asks for was
	// approved by people for this target within that time (see repeat.go for the conditions).
	// Zero, the default, turns the rule off.
	RepeatWithin Duration `yaml:"repeat_within"`
	// RequireLock takes requests only from the comment flow on a pull request: the pull request
	// must hold the target's lock (/upds plan), and an apply must be of the plan it recorded.
	RequireLock bool `yaml:"require_lock"`
	// Gate lets GitHub hold the job that applies, with no runner, until the run's request is
	// granted (see gate.go).
	Gate *TargetGate `yaml:"gate"`
}

// TargetGate names the GitHub environment whose deployment protection rule the broker's GitHub
// App is. A job that names this environment is held by GitHub. The broker tells GitHub to start
// it when the request of its run is granted, and to reject it when the request ends otherwise.
type TargetGate struct {
	Environment string `yaml:"environment"`
}

// repositoryName is a repository as GitHub writes it, with nothing a pattern could be made of.
var repositoryName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}/[A-Za-z0-9._-]{1,100}$`)

// check holds a gate to what it needs of its target.
//
// GitHub asks about a repository and an environment, and the target is found by the two. So the
// target names one repository, exactly. The job that asks runs outside the environment and the
// job that applies runs inside it, and the claims sub and environment differ between the two: a
// target that pinned one of them would turn one of the two jobs away.
func (g *TargetGate) check(t *Target) error {
	if g.Environment == "" || len(g.Environment) > 255 || strings.TrimSpace(g.Environment) != g.Environment ||
		strings.ContainsFunc(g.Environment, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return fmt.Errorf("environment: the name of a GitHub environment is required")
	}
	if !repositoryName.MatchString(t.Claims["repository"]) {
		return fmt.Errorf("the target has to name one repository under claims (repository: owner/name, no pattern): GitHub asks about a repository and an environment")
	}
	for _, claim := range []string{"sub", "environment"} {
		if _, ok := t.Claims[claim]; ok {
			return fmt.Errorf("the target cannot pin the claim %s: the job that asks runs outside the environment and the job that applies inside it, so the two differ in it", claim)
		}
	}
	if t.RequireLock {
		return fmt.Errorf("a target with require_lock takes its requests from pull request comments and cannot have a gate")
	}
	return nil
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

// KubeTarget grants through roles and bindings in a cluster, written by the cluster's grantor.
type KubeTarget struct {
	// Subject receives the grant: "User:<name>", "Group:<name>" or
	// "ServiceAccount:<namespace>:<name>". A claim placeholder binds the grant to one run:
	// "User:ci:{repository_id}:{run_id}", for a cluster that knows a pipeline run by its own token.
	Subject string `yaml:"subject" json:"subject"`
}

var kubeSubjectPattern = regexp.MustCompile(`^(User|Group):\S+$|^ServiceAccount:[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?:\S+$`)

// SubjectFor fills the subject's placeholders from a run's claims.
func (t *KubeTarget) SubjectFor(claims map[string]string) (string, error) {
	var bad error
	s := placeholderPattern.ReplaceAllStringFunc(t.Subject, func(ph string) string {
		v := claims[ph[1:len(ph)-1]]
		if !claimValue.MatchString(v) {
			bad = fmt.Errorf("claim %s has no value usable in a subject: %q", ph, v)
		}
		return v
	})
	return s, bad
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

// DefaultTTL is how long a grant lasts when the target does not say.
const DefaultTTL = 30 * time.Minute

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
	if name, found := nullCeiling(raw); found {
		return nil, fmt.Errorf("config: target %s: %w", name, errEmptyCeiling)
	}
	if name, found := nullKey(raw, "grantor"); found {
		return nil, fmt.Errorf("config: target %s: %w", name, errEmptyGrantor)
	}
	if line := emptyDeclaration(raw); line > 0 {
		return nil, fmt.Errorf("config: declarations: line %d: an entry with nothing in it. The decoder would pass it over, and a source of declarations someone meant to list would be missing without a word", line)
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
	for i, d := range c.Declarations {
		if d.Path == "" {
			return fmt.Errorf("declarations: entry %d has no path", i+1)
		}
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
	if c.GitHub != nil {
		if err := c.GitHub.check(); err != nil {
			return err
		}
	}
	switch c.PolicyIn {
	case "", "file":
		c.PolicyIn = "file"
		if err := c.Policy.check(false); err != nil {
			return err
		}
		if err := c.Accepts(&c.Policy); err != nil {
			return err
		}
	case "store":
		if len(c.Approvers)+len(c.Targets)+len(c.Teams) > 0 || c.Admins != nil {
			return fmt.Errorf("policy: store keeps approvers, targets and admins in the store; put them in a policy file and run upds-broker policy init")
		}
	default:
		return fmt.Errorf("policy %q: file or store", c.PolicyIn)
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

// ParsePolicy parses and checks a policy document kept in the store.
func ParsePolicy(raw []byte) (*Policy, error) {
	var p Policy
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	if name, found := nullCeiling(raw); found {
		return nil, fmt.Errorf("policy: target %s: %w", name, errEmptyCeiling)
	}
	if name, found := nullKey(raw, "grantor"); found {
		return nil, fmt.Errorf("policy: target %s: %w", name, errEmptyGrantor)
	}
	if err := p.check(true); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	return &p, nil
}

// check validates a policy and fills in defaults. A policy kept in the store needs admins.
func (p *Policy) check(inStore bool) error {
	if len(p.Approvers)+len(p.Teams) == 0 {
		return fmt.Errorf("at least one approver or approver team is required")
	}
	teams := map[string]bool{}
	for i, team := range p.Teams {
		team = strings.ToLower(team)
		if _, _, ok := github.SplitTeam(team); !ok {
			return fmt.Errorf("team %q: want org/team-slug", team)
		}
		if teams[team] {
			return fmt.Errorf("team %q listed twice", team)
		}
		teams[team] = true
		p.Teams[i] = team
	}
	approvers := map[string]string{} // name -> login
	ids := map[int64]string{}        // github_id -> name
	for _, a := range p.Approvers {
		if !namePattern.MatchString(a.Name) {
			return fmt.Errorf("approver name %q: lower-case letters, digits and dashes", a.Name)
		}
		if _, dup := approvers[a.Name]; dup {
			return fmt.Errorf("approver %q listed twice", a.Name)
		}
		if a.Name == "policy" || a.Name == "operator" {
			return fmt.Errorf("approver name %q is reserved (automatic plan_reads grants, policy set by the operator)", a.Name)
		}
		if a.GitHubID < 0 || a.GitHubID > 0 && ids[a.GitHubID] != "" {
			return fmt.Errorf("approver %s: github_id %d is %s's already", a.Name, a.GitHubID, ids[a.GitHubID])
		}
		if a.GitHubID > 0 {
			ids[a.GitHubID] = a.Name
		}
		approvers[a.Name] = a.Login
	}
	if len(p.Targets) == 0 {
		return fmt.Errorf("at least one target is required")
	}
	names := map[string]bool{}
	gates := map[string]string{} // repository and environment -> target
	for _, t := range p.Targets {
		if err := t.check(approvers, teams); err != nil {
			return fmt.Errorf("target %q: %w", t.Name, err)
		}
		if names[t.Name] {
			return fmt.Errorf("target %q listed twice", t.Name)
		}
		names[t.Name] = true
		if t.Gate == nil {
			continue
		}
		// GitHub takes names of repositories and environments without regard to case.
		at := strings.ToLower(t.Claims["repository"] + "\n" + t.Gate.Environment)
		if other, taken := gates[at]; taken {
			return fmt.Errorf("target %q: the environment %s of %s is the gate of target %q already", t.Name, t.Gate.Environment, t.Claims["repository"], other)
		}
		gates[at] = t.Name
	}
	if inStore || p.Admins != nil {
		if err := p.checkAdmins(approvers, teams); err != nil {
			return fmt.Errorf("admins: %w", err)
		}
	}
	return nil
}

func (p *Policy) checkAdmins(approvers map[string]string, teams map[string]bool) error {
	if p.Admins == nil {
		p.Admins = &Admins{}
	}
	a := p.Admins
	pool := a.Approvers
	if len(pool) == 0 {
		for _, ap := range p.Approvers {
			pool = append(pool, ap.Name)
		}
		for _, team := range p.Teams {
			pool = append(pool, "team:"+team)
		}
	}
	seen := map[string]bool{}
	people, open := 0, false
	for i, name := range pool {
		if seen[name] {
			return fmt.Errorf("%s listed twice", name)
		}
		seen[name] = true
		if ref, ok := teamRef(name, teams); ok {
			if len(a.Approvers) > 0 {
				a.Approvers[i] = ref
			}
			open = true
			continue
		} else if strings.HasPrefix(name, "team:") {
			return fmt.Errorf("%s is not one of the policy's teams", name)
		}
		login, ok := approvers[name]
		switch {
		case !ok:
			return fmt.Errorf("%q is not an approver", name)
		case login == "":
			return fmt.Errorf("%s needs a login, so nobody approves a change their own push or merge proposed", name)
		}
		people++
	}
	if a.Approvals == 0 {
		a.Approvals = 2
		if !open && people < 2 {
			a.Approvals = 1
		}
	}
	// A team's size is known only when it is read: the bound is checked for named admins only.
	if a.Approvals < 1 || !open && a.Approvals > people {
		return fmt.Errorf("approvals: between 1 and the number of admins (%d)", people)
	}
	if len(a.Proposers) > 0 {
		if err := checkClaims(a.Proposers); err != nil {
			return fmt.Errorf("proposers: %w", err)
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

// checkClaims validates claim patterns, which must restrict who the pipeline is.
func checkClaims(claims map[string]string) error {
	restricted := false
	for claim, pattern := range claims {
		if _, err := path.Match(pattern, ""); err != nil {
			return fmt.Errorf("%s: %w", claim, err)
		}
		for _, id := range identityClaims {
			if claim == id && restricts(pattern) {
				restricted = true
			}
		}
	}
	if !restricted {
		return fmt.Errorf("must restrict who the pipeline is (one of %s, with a pattern that does not match any repository): the issuer signs tokens for everyone on its platform", strings.Join(identityClaims, ", "))
	}
	return nil
}

// teamRef returns a "team:org/slug" entry in lower case, if it names one of the policy's teams.
func teamRef(entry string, teams map[string]bool) (string, bool) {
	team, ok := strings.CutPrefix(entry, "team:")
	if !ok {
		return "", false
	}
	team = strings.ToLower(team)
	return "team:" + team, teams[team]
}

func (t *Target) check(approvers map[string]string, teams map[string]bool) error {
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
	case "kubernetes":
		if t.GCP != nil || t.AWS != nil {
			// A block left over from another platform says where grants go a second time.
			return fmt.Errorf("a kubernetes target takes no gcp or aws block")
		}
		if t.Kubernetes == nil || !kubeSubjectPattern.MatchString(placeholderPattern.ReplaceAllString(t.Kubernetes.Subject, "x")) {
			return fmt.Errorf("kubernetes.subject is required: User:<name>, Group:<name> or ServiceAccount:<namespace>:<name>")
		}
		for _, m := range placeholderPattern.FindAllStringSubmatch(t.Kubernetes.Subject, -1) {
			if _, ok := t.Claims[m[1]]; !ok {
				return fmt.Errorf("kubernetes.subject uses {%s}: restrict that claim under claims too", m[1])
			}
		}
		if t.Grantor == nil {
			return fmt.Errorf("a kubernetes target needs a grantor: the broker writes nothing into a cluster itself")
		}
	default:
		return fmt.Errorf("platform %q: want gcp, aws or kubernetes", t.Platform)
	}
	if err := checkClaims(t.Claims); err != nil {
		return fmt.Errorf("claims: %w", err)
	}
	if err := t.Grantor.check(); err != nil {
		return err
	}
	if err := t.Ceiling.Check(t.Platform); err != nil {
		return err
	}
	if out := t.Ceiling.Outside(t.Platform, t.Extra); len(out) > 0 {
		return fmt.Errorf("extra: %s is outside the target's own ceiling", listSome(out, 3))
	}
	if t.TTL == 0 {
		t.TTL = Duration(DefaultTTL)
	}
	if t.MaxTTL == 0 {
		t.MaxTTL = Duration(time.Hour)
	}
	if t.TTL < Duration(5*time.Minute) || t.TTL > t.MaxTTL || t.MaxTTL > Duration(12*time.Hour) {
		return fmt.Errorf("want 5m <= ttl <= max_ttl <= 12h")
	}
	open := len(t.Approvers) == 0 && len(teams) > 0
	named := 0
	for i, a := range t.Approvers {
		if ref, ok := teamRef(a, teams); ok {
			t.Approvers[i] = ref
			open = true
			continue
		}
		if _, ok := approvers[a]; !ok {
			return fmt.Errorf("approver %q is not configured (a team is written team:org/slug and must be in teams)", a)
		}
		named++
	}
	if t.DistinctApprover {
		for name, login := range approvers {
			if t.MayApprove(name) && login == "" {
				return fmt.Errorf("distinct_approver needs the CI login of every approver of this target; %s has none", name)
			}
		}
	}
	pool := named
	if len(t.Approvers) == 0 {
		pool = len(approvers)
	}
	if t.Approvals == 0 {
		t.Approvals = 1
	}
	if t.ApprovalsRisky == 0 {
		t.ApprovalsRisky = t.Approvals
	}
	// A team's size is known only when it is read: the bound is checked for named approvers only.
	if t.Approvals < 1 || t.ApprovalsRisky < t.Approvals || !open && t.ApprovalsRisky > pool {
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
	if t.Gate != nil {
		if err := t.Gate.check(t); err != nil {
			return fmt.Errorf("gate: %w", err)
		}
	}
	if d := time.Duration(t.RepeatWithin); d != 0 && (d < time.Hour || d > MaxRepeat) {
		return fmt.Errorf("repeat_within %s: between 1h and %s, or leave it out", d, MaxRepeat)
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
func (p *Policy) Target(name string) *Target {
	for _, t := range p.Targets {
		if t.Name == name {
			return t
		}
	}
	return nil
}

// Approver returns the approver with this name.
func (p *Policy) Approver(name string) *ApproverConfig {
	for i := range p.Approvers {
		if p.Approvers[i].Name == name {
			return &p.Approvers[i]
		}
	}
	return nil
}

// ExtraNotes says what is wrong with the permissions every grant of a Google Cloud target
// carries, by Google's table of what a custom role can hold. A permission the table marks as
// not supported makes every request of the target fail, and one the table does not have may
// make every grant fail. Neither stops the policy from being read: a policy in force must go on
// working for its other targets when the service is given a newer table. They are said by
// upds-broker check and when the service starts.
func (t *Target) ExtraNotes() []string {
	if t.Platform != "gcp" {
		return nil
	}
	project, above := grant.SplitProjectLevel(t.Extra)
	no, unlisted := grant.GCPOutsideCustomRoles(project)
	var notes []string
	if len(above) > 0 {
		notes = append(notes, fmt.Sprintf("extra: %s applies above the project, at an organization, a folder or a billing account. No grant of target %s holds it",
			strings.Join(above, ", "), t.Name))
	}
	if len(no) > 0 {
		notes = append(notes, fmt.Sprintf("extra: %s cannot be held by a custom role (Google's table, read %s). Every request of target %s is refused for it",
			strings.Join(no, ", "), grant.GCPSupportRead(), t.Name))
	}
	if len(unlisted) > 0 {
		notes = append(notes, fmt.Sprintf("extra: %s is not in Google's list of permissions (read %s). If it is no permission, Google refuses every grant of target %s",
			strings.Join(unlisted, ", "), grant.GCPSupportRead(), t.Name))
	}
	return notes
}

// Digest covers what decides a request of this target: where and to whom grants go, who may
// ask, how long grants last, what every grant carries and the safety switches. Approvers and
// approval counts are not in it: they apply live at every decision.
func (t *Target) Digest() string {
	b, _ := json.Marshal(struct {
		Platform              string
		GCP                   *GCPTarget
		AWS                   *AWSTarget
		Claims                map[string]string
		TTL, MaxTTL           Duration
		Extra                 []string
		DenyRisky, FailClosed bool
		Tool                  string
		RequireLock           bool
		Ceiling               *Ceiling    `json:",omitempty"`
		Grantor               []string    `json:",omitempty"`
		Kubernetes            *KubeTarget `json:",omitempty"`
		Gate                  *TargetGate `json:",omitempty"`
	}{t.Platform, t.GCP, t.AWS, t.Claims, t.TTL, t.MaxTTL, t.Extra, t.DenyRisky, t.FailClosed, t.Tool, t.RequireLock, t.Ceiling.Sorted(), t.Grantor.sorted(), t.Kubernetes, t.Gate})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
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
	return matchClaims(t.Claims, claims)
}

// matchClaims reports whether claims satisfy every pattern, and names the first mismatch.
func matchClaims(patterns, claims map[string]string) (bool, string) {
	for claim, pattern := range patterns {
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

package broker

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Eric-Jalal/upds/internal/ceiling"
	"github.com/Eric-Jalal/upds/internal/derive"
	"github.com/Eric-Jalal/upds/internal/grant"
	"github.com/Eric-Jalal/upds/internal/kube"
	"github.com/Eric-Jalal/upds/internal/manifest"
	"github.com/Eric-Jalal/upds/internal/oidc"
	"github.com/Eric-Jalal/upds/internal/plan"
	"github.com/Eric-Jalal/upds/internal/policy"
	"github.com/Eric-Jalal/upds/internal/redact"
	"github.com/Eric-Jalal/upds/internal/registry"
	"github.com/Eric-Jalal/upds/internal/risk"
)

// Granter makes and takes away grants. Revoke needs only the grant's record, so a grant is taken
// away even after its target was removed from the policy.
type Granter interface {
	Grant(ctx context.Context, t *Target, r *Request) (*grant.Record, error)
	Revoke(ctx context.Context, rec *grant.Record) error
}

// Service holds the broker's logic, independent of HTTP.
type Service struct {
	Config    *Config
	Store     Store
	Registry  *registry.Registry
	Granter   Granter
	Verifiers oidc.Set
	Notify    func(ctx context.Context, r *Request, text string)
	Now       func() time.Time
	Log       *slog.Logger
	// Teams reads GitHub teams, for a policy with approver teams.
	Teams TeamDirectory
	// Changes looks up who changed the policy file for a proposal, so they cannot approve it.
	Changes ChangeLookup
	// Deployments answers GitHub about the jobs it holds, for targets with a gate (gate.go).
	Deployments Deployments

	// The parsed policy of the store version policyVer (policy: store).
	policyMu  sync.Mutex
	policy    *Policy
	policyVer string

	// Every permission the registry knows, per platform, for checking ceiling patterns.
	knownOnce sync.Once
	known     map[string][]string

	// The keys that may fetch and answer each target's orders, as read a moment ago.
	orderMu   sync.Mutex
	orderKeys map[string]cachedKeys

	// When the approvals kept for the repeat rule were last cleared of old ones.
	forgetMu  sync.Mutex
	forgotten time.Time

	// The slots by which one caller at a time answers a gate (gate.go).
	gateOnce  sync.Once
	gateSlots [32]chan struct{}

	// One sweep at a time: sweeping is the turn, held for the length of a sweep. What follows is
	// read and written by whoever holds the turn. swept is when the last sweep began. sweepFrom
	// and gatesFrom are where it had no time left, among the requests and among the gates.
	sweepOnce sync.Once
	sweeping  chan struct{}
	swept     time.Time
	sweepFrom string
	gatesFrom string
}

// knownPermissions returns every permission the registry's declarations name for a platform.
func (s *Service) knownPermissions(platform string) []string {
	s.knownOnce.Do(func() {
		s.known = map[string][]string{}
		if s.Registry == nil {
			return
		}
		sets := map[string]map[string]bool{}
		for _, m := range s.Registry.Manifests() {
			if sets[m.Platform] == nil {
				sets[m.Platform] = map[string]bool{}
			}
			for _, p := range m.AllPermissions() {
				sets[m.Platform][p] = true
			}
		}
		for platform, set := range sets {
			s.known[platform] = manifest.SortedKeys(set)
		}
	})
	return s.known[platform]
}

// CeilingSlips names, per target, the ceiling patterns that match no permission upds knows. A
// pattern like that is most often misspelled, and a misspelled deny pattern denies nothing.
func (s *Service) CeilingSlips(p *Policy) []string {
	var out []string
	for _, t := range p.Targets {
		known := s.knownPermissions(t.Platform)
		if len(known) == 0 {
			continue
		}
		for _, pattern := range t.Ceiling.Unmatched(t.Platform, known) {
			out = append(out, fmt.Sprintf("target %s: the ceiling pattern %s matches no permission upds knows. Check its spelling: a pattern that matches nothing allows nothing and denies nothing", t.Name, pattern))
		}
	}
	return out
}

// Error is a refusal with an HTTP status.
type Error struct {
	Status int
	Msg    string
}

func (e *Error) Error() string { return e.Msg }

func refuse(status int, format string, a ...any) error {
	return &Error{Status: status, Msg: fmt.Sprintf(format, a...)}
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// CreateInput is what a pipeline sends.
type CreateInput struct {
	Target string `json:"target"`
	Phase  string `json:"phase"`
	// Plan is the plan document, reduced by `upds request` (the broker reduces it again).
	Plan       json.RawMessage `json:"plan,omitempty"`
	PlanSHA256 string          `json:"plan_sha256,omitempty"`
	// Types and DataTypes are the managed resource and data source types to read, for the plan
	// phase.
	Types     []string `json:"types,omitempty"`
	DataTypes []string `json:"data_types,omitempty"`
	TTL       string   `json:"ttl,omitempty"`
	// Previous is the job's earlier request (the plan phase), proved by its poll token. Only a
	// request proved this way is replaced; parallel jobs of one run never touch each other.
	Previous *PreviousRequest `json:"previous,omitempty"`
	// PR is the pull request of the comment flow (/upds plan, /upds apply), for a target with
	// require_lock.
	PR int `json:"pr,omitempty"`
	// Reported is what the runner says about the run that its token does not prove: the pull
	// request, the commit, who commented. A runner such as Atlantis has one identity for every
	// run, so these come from the runner's own word. They are shown to the approver as such.
	Reported map[string]string `json:"reported,omitempty"`
	// Gate asks for the request to go through the target's gate: the job that asks does not
	// wait, GitHub holds the job that applies, and that job takes the request over (gate.go).
	Gate bool `json:"gate,omitempty"`
}

// The details a runner may report, in the order they are shown, each with the shape its value
// has to have.
//
// The shapes are narrow on purpose. These values come from the runner, and a runner runs code
// from pull requests. They are shown to approvers, on the page and in messages. So a value must
// not be able to carry a sentence or an address of its own: no spaces, no colon outside the one
// address, and a pull request is a number.
var reportable = []struct {
	name  string
	shape *regexp.Regexp
}{
	{"pull_request", regexp.MustCompile(`^[0-9]{1,12}$`)},
	// An https address with a host and a path, and no query or fragment.
	{"pull_request_url", regexp.MustCompile(`^https://[A-Za-z0-9.-]{1,100}(:[0-9]{1,5})?/[A-Za-z0-9._~/+@%-]{1,180}$`)},
	{"commit", regexp.MustCompile(`^[0-9a-f]{7,64}$`)},
	{"branch", regexp.MustCompile(`^[A-Za-z0-9._/+@=~#-]{1,150}$`)},
	{"commenter", regexp.MustCompile(`^[A-Za-z0-9._-]{1,80}(\[bot\])?$`)},
	{"author", regexp.MustCompile(`^[A-Za-z0-9._-]{1,80}(\[bot\])?$`)},
	{"repository", regexp.MustCompile(`^[A-Za-z0-9._/-]{1,150}$`)},
	{"project", regexp.MustCompile(`^[A-Za-z0-9._/-]{1,100}$`)},
	{"workspace", regexp.MustCompile(`^[A-Za-z0-9._-]{1,90}$`)},
	{"runner", regexp.MustCompile(`^[a-z0-9-]{1,40}$`)},
}

// reportableNames lists the details a runner may report, for a message.
func reportableNames() string {
	names := make([]string, len(reportable))
	for i, r := range reportable {
		names[i] = r.name
	}
	return strings.Join(names, ", ")
}

// reported sorts what a runner reports about its run. A name the service does not know is
// refused: that is a mistake of whoever wrote the pipeline. A value that does not have its
// detail's shape is left out and named in dropped, so that an unusual branch name costs the
// approver one detail and the run nothing.
func reported(in map[string]string) (kept map[string]string, dropped []string, err error) {
	for k := range in {
		if !slices.ContainsFunc(reportable, func(r struct {
			name  string
			shape *regexp.Regexp
		}) bool {
			return r.name == k
		}) {
			return nil, nil, refuse(400, "reported detail %q: a runner may report %s", k, reportableNames())
		}
	}
	for _, r := range reportable {
		v, ok := in[r.name]
		if !ok || v == "" {
			continue
		}
		if !r.shape.MatchString(v) {
			dropped = append(dropped, r.name)
			continue
		}
		if kept == nil {
			kept = map[string]string{}
		}
		kept[r.name] = v
	}
	return kept, dropped, nil
}

// PreviousRequest names an earlier request of the same job.
type PreviousRequest struct {
	ID        string `json:"id"`
	PollToken string `json:"poll_token"`
}

const maxTypes = 2000

// Create verifies the pipeline's token, derives the permissions of its plan and stores a pending
// request. It returns the request and the poll token, which only the pipeline learns.
func (s *Service) Create(ctx context.Context, token string, in CreateInput) (*Request, string, error) {
	r, poll, err := s.create(ctx, token, in)
	// GitHub may hold the job that applies already, and a rule of the policy may have decided
	// the request at once.
	s.settleRequest(ctx, r)
	return r, poll, err
}

func (s *Service) create(ctx context.Context, token string, in CreateInput) (*Request, string, error) {
	claims, err := s.Verifiers.Verify(ctx, token)
	if err != nil {
		return nil, "", refuse(401, "%v", err)
	}
	run := flatten(claims)
	p, err := s.Policy(ctx)
	if err != nil {
		return nil, "", err
	}
	t := p.Target(in.Target)
	if t == nil {
		return nil, "", refuse(404, "no target %q", in.Target)
	}
	if ok, why := t.Matches(run); !ok {
		s.Log.Warn("request refused", "event", "request.refused", "target", t.Name, "reason", why, "sub", run["sub"])
		return nil, "", refuse(403, "this pipeline may not ask for target %q: %s", t.Name, why)
	}
	held, err := s.checkLock(ctx, t, run, in)
	if err != nil {
		return nil, "", err
	}
	ttl := time.Duration(t.TTL)
	if in.TTL != "" {
		if ttl, err = time.ParseDuration(in.TTL); err != nil || ttl < time.Minute || ttl > time.Duration(t.MaxTTL) {
			return nil, "", refuse(400, "ttl %q: between 1m and %s", in.TTL, time.Duration(t.MaxTTL))
		}
	}
	said, notShown, err := reported(in.Reported)
	if err != nil {
		return nil, "", err
	}
	now := s.now()
	r := &Request{
		ID: newToken(16), Target: t.Name, Platform: t.Platform, Status: StatusPending,
		Created: now, Deadline: now.Add(time.Duration(s.Config.ApprovalWindow)), TTL: int64(ttl / time.Second),
		Run: run, RunDigest: claimsDigest(claims), Tool: t.Tool, PlanSHA256: in.PlanSHA256, TargetDigest: t.Digest(), Reported: said, ReportedDropped: notShown,
	}
	if t.RequireLock {
		r.PR = in.PR // checked against the lock above; otherwise a number nobody checked is not shown
	}
	rep, err := s.derive(t, in, r)
	if err != nil {
		return nil, "", err
	}
	if err := s.fill(t, r, rep); err != nil {
		// A refusal by the target's rules is told to the caller and to the operator: a pipeline
		// that keeps asking for what lies outside its ceiling is worth knowing about.
		s.Log.Warn("request refused", "event", "request.refused", "target", t.Name, "reason", err.Error(), "sub", run["sub"])
		return nil, "", err
	}
	if err := samePermissions(held, r); err != nil {
		return nil, "", err
	}
	if t.RepeatWithin > 0 && repeatable(r) {
		// Written down now, so that the page says the same to every approver whenever they
		// open it, and an approval stands for what its page said and no more.
		r.StandsFor = int64(time.Duration(t.RepeatWithin) / time.Second)
	}
	// The digest people approve is taken over a text with one member on a line.
	hash, err := ApprovalDigest(r)
	if err != nil {
		return nil, "", refuse(422, "%s", err.Error())
	}
	poll := newToken(32)
	r.PollHash = digest(poll)
	r.Hash = hash
	r.event(now, fmt.Sprintf("asked for %d permissions on %s", len(r.Permissions), r.Grantee))
	// A request for the gate is looked at before anything is written, also before the job's
	// earlier request is touched: one that is refused has changed nothing.
	if err := s.gateCheck(ctx, t, in, r); err != nil {
		return nil, "", err
	}
	if err := s.link(ctx, in.Previous, r); err != nil {
		return nil, "", err
	}
	if _, err := putJSON(ctx, s.Store, "requests/"+r.ID+".json", r, ""); err != nil {
		return nil, "", err
	}
	if _, err := s.Store.Put(ctx, "open/"+r.ID, []byte("{}"), ""); err != nil {
		return nil, "", err
	}
	if r.Gate != nil {
		// Now that the request is stored it becomes the request of its run. If it cannot, it
		// is taken back, so that nobody is asked to approve a request no job can take over.
		// Taken back, and no more: the grant of the job's earlier request, which this one
		// would have replaced once it was granted, stays as it is.
		if err := s.gateJoin(ctx, t, r); err != nil {
			s.takeBack(context.WithoutCancel(ctx), r.ID, "withdrawn: it could not be made the request of its run")
			return nil, "", err
		}
	}
	s.Log.Info("request created", "event", "request.created", "request", r.ID, "target", t.Name, "phase", r.Phase,
		"repository", r.Repository(), "run", r.Run["run_id"], "actor", r.Actor(), "permissions", len(r.Permissions), "risky", r.Risky,
		"reported", reportedLine(r))
	// Two rules of the policy can decide a request without a person: a plan's reads on a
	// target with plan_reads: auto, and the repeat rule, by which everything an apply asks for
	// was approved by people for this target a short while ago. Either decision is taken again
	// inside decide, on the request as it is stored. (decide, not Decide: whoever called Create
	// tells GitHub once, at the end.)
	rule, lapsed := "", ""
	switch {
	case s.autoGrantable(t, r):
		rule, lapsed = "plan_reads: auto", "request.plan_reads_lapsed"
	case s.repeatOf(ctx, p, t, r) != nil:
		rule, lapsed = "repeat_within", "request.repeat_lapsed"
	}
	if rule != "" {
		granted, err := s.decide(ctx, r.ID, Decision{Approver: "policy", Method: rule, At: now}, true, r.Hash)
		if err == nil {
			return granted, poll, nil
		}
		// The rule did not hold at the second look, or the look could not be taken: the store
		// was away, something changed in between. That is no fault of the pipeline's. The
		// request is stored, and its run holds no poll token yet. If it is still waiting, it
		// waits for a person like any other: the approvers are told below, and the run gets
		// its token. Returning the error instead would leave a request that nobody knows of.
		if cur, gerr := s.Get(ctx, r.ID); gerr != nil || cur.Status != StatusPending {
			// No request goes back to whoever called. A job GitHub holds for this one is
			// told by the sweep.
			return nil, "", err
		}
		s.Log.Info("a request that a rule of the policy could not decide waits for a person", "event", lapsed, "request", r.ID, "rule", rule, "error", err.Error())
	}
	if s.Notify != nil {
		s.Notify(ctx, r, s.announce(r))
	}
	return r, poll, nil
}

// autoGrantable: a plan-phase request of a target with plan_reads: auto, that only reads and
// asks for nothing risky.
func (s *Service) autoGrantable(t *Target, r *Request) bool {
	if r.Phase != PhasePlan || t.PlanReads != "auto" {
		return false
	}
	// The target's extra permissions (state backend) are configured by the broker's owner and
	// count as approved; everything derived from the configuration must be a plain read.
	extra := map[string]bool{}
	for _, p := range t.Extra {
		extra[p] = true
	}
	risky := riskyOf(r)
	for _, p := range r.Permissions {
		if extra[p] {
			continue
		}
		// Risky by what the request was derived with, or by upds' own rules as they are now:
		// the second does not rest on what is stored with the request.
		if !derive.IsReadPermission(t.Platform, p) || risky[p] || risk.Classify(t.Platform, p) != "" {
			return false
		}
	}
	return true
}

// riskyOf are the permissions of a request that need a second look: the ones a rule of upds
// knows as risky, and the ones their manifest marks as sensitive.
func riskyOf(r *Request) map[string]bool {
	out := map[string]bool{}
	for _, u := range r.Usages {
		if u.Risk != "" {
			out[u.Permission] = true
		}
	}
	return out
}

// derive computes the report for the request's phase.
func (s *Service) derive(t *Target, in CreateInput, r *Request) (*derive.Report, error) {
	switch in.Phase {
	case PhaseApply, "":
		r.Phase = PhaseApply
		if len(in.Plan) == 0 {
			return nil, refuse(400, "no plan")
		}
		if !hexPattern(in.PlanSHA256) {
			return nil, refuse(400, "plan_sha256: the hex SHA-256 of the saved plan file")
		}
		reduced, err := redact.Plan(in.Plan)
		if err != nil {
			return nil, refuse(400, "%v", err)
		}
		p, err := plan.Parse(bytes.NewReader(reduced), t.Tool, true)
		if err != nil {
			return nil, refuse(400, "%v", err)
		}
		return derive.Derive(p, s.Registry), nil
	case PhasePlan:
		r.Phase = PhasePlan
		if len(in.Types)+len(in.DataTypes) == 0 || len(in.Types)+len(in.DataTypes) > maxTypes {
			return nil, refuse(400, "types: between 1 and %d resource and data source types", maxTypes)
		}
		clean := func(in []string) ([]string, error) {
			set := map[string]bool{}
			for _, typ := range in {
				if !typePattern(typ) {
					return nil, refuse(400, "%q is not a resource type name", typ)
				}
				set[typ] = true
			}
			out := make([]string, 0, len(set))
			for typ := range set {
				out = append(out, typ)
			}
			sort.Strings(out)
			return out, nil
		}
		types, err := clean(in.Types)
		if err != nil {
			return nil, err
		}
		data, err := clean(in.DataTypes)
		if err != nil {
			return nil, err
		}
		return derive.Reads(t.Tool, types, data, s.Registry), nil
	}
	return nil, refuse(400, "phase %q: want plan or apply", in.Phase)
}

func hexPattern(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func typePattern(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}

// fill puts the derivation into the request and applies the target's rules.
func (s *Service) fill(t *Target, r *Request, rep *derive.Report) error {
	set := rep.Permissions(false)
	perms := append([]string{}, set[t.Platform]...)
	r.Elsewhere = map[string]int{}
	for platform, list := range set {
		if platform != t.Platform {
			r.Elsewhere[platform] = len(list)
		}
	}
	r.Extra = append([]string{}, t.Extra...)
	perms = append(perms, t.Extra...)
	r.Permissions = uniqueSorted(perms)
	for _, u := range rep.Usages() {
		if u.Platform == t.Platform {
			r.Usages = append(r.Usages, u)
		}
	}
	for _, p := range r.Extra {
		r.Usages = append(r.Usages, derive.Usage{Permission: p, Platform: t.Platform, Write: !derive.IsReadPermission(t.Platform, p),
			Risk: risk.Classify(t.Platform, p), NeededBy: []string{"target " + t.Name + ": extra permission every grant carries"}})
	}
	risky := riskyOf(r)
	for _, p := range r.Permissions {
		if risky[p] || risk.Classify(t.Platform, p) != "" {
			r.Risky++
		}
	}
	r.Changes, r.Missing, r.Gaps, r.Counts = rep.Changes, rep.Missing, rep.Gaps, rep.Counts()
	r.UndeclaredData = rep.UndeclaredData
	for _, c := range rep.Changes {
		if strings.Contains(strings.Join(c.Actions, ","), "delete") {
			r.Destructive = append(r.Destructive, c.Address)
		}
	}
	// The ceiling comes first: what lies outside it is never shown to an approver.
	if out := t.Ceiling.Outside(t.Platform, r.Permissions); len(out) > 0 {
		return refuse(422, "%d permission(s) are outside the ceiling of target %s and can never be granted to it: %s", len(out), t.Name, ceiling.Explain(out, 5))
	}
	if t.Platform == "gcp" {
		// A grant on Google Cloud is a custom role. What Google's own table says a custom role
		// cannot hold can never be granted, and Google refuses a role that names it. That is
		// said now, when the request arrives, and not after people approved. What applies
		// above the project is left out of the grant anyway and is not looked at here.
		project, above := grant.SplitProjectLevel(r.Permissions)
		r.AboveProject = above
		if len(project) == 0 && len(r.Permissions) > 0 {
			// Everything this change needs applies above the project. A grant in the project
			// would hold nothing, and the grant code refuses to make one. Said now.
			return refuse(422, "every permission this change needs applies above the project (organization, folder or billing account): nothing of it can be granted in project %s", t.GCP.Project)
		}
		notSupported, unlisted := grant.GCPOutsideCustomRoles(project)
		if len(notSupported) > 0 {
			return refuse(422, "%d permission(s) cannot be held by a custom role, so this change cannot be granted on Google Cloud: %s (Google's table, read %s)",
				len(notSupported), listSome(notSupported, 5), grant.GCPSupportRead())
		}
		// A name the table does not have may be a new permission, or no permission at all.
		// It is shown to the approver, with what follows if it is none.
		if r.Unlisted = unlisted; len(unlisted) > 0 {
			r.UnlistedRead = grant.GCPSupportRead()
		}
	}
	switch {
	case len(r.Permissions) == 0:
		return refuse(422, "the plan needs no %s permissions: nothing to grant", t.Platform)
	case t.FailClosed && len(r.Missing) > 0:
		return refuse(422, "%d resource(s) have no permission declaration (fail_closed): %s", len(r.Missing), r.Missing[0].Type)
	case t.DenyRisky && r.Risky > 0:
		return refuse(422, "the plan needs %d risky permission(s): they can widen access, act as another identity or read secrets, or their manifest marks them as sensitive (deny_risky)", r.Risky)
	}
	r.Needed = t.Approvals
	if r.Risky > 0 {
		r.Needed = t.ApprovalsRisky
	}
	switch t.Platform {
	case "gcp":
		m, err := t.GCP.MemberFor(r.Run)
		if err != nil {
			return refuse(422, "%v", err)
		}
		r.Grantee = m
		if err := (grant.GCPRequest{Project: t.GCP.Project, Member: m, RoleID: t.GCP.RoleID, Permissions: r.Permissions,
			TTL: time.Duration(r.TTL) * time.Second}).Validate(); err != nil {
			return refuse(422, "%v", err)
		}
	case "aws":
		r.Grantee = "role/" + t.AWS.Role
		if err := (grant.AWSRequest{Role: t.AWS.Role, PolicyName: t.AWS.PolicyName, Actions: r.Permissions,
			TTL: time.Duration(r.TTL) * time.Second}).Validate(); err != nil {
			return refuse(422, "%v", err)
		}
		// A grant on AWS is an inline policy of the role, and AWS takes at most 10,240
		// characters for all inline policies of a role together. A grant that is larger than
		// that by itself can never be made. That is said now, when the request arrives, and
		// not after people approved.
		size, err := grant.AWSPolicySize(r.Permissions)
		if err != nil {
			return refuse(422, "%v", err)
		}
		if size > policy.AWSInlineRoleLimit {
			return refuse(422, "the grant for this change would be a policy of %d characters, and AWS takes at most %d for all inline policies of a role: it can never be granted to role %s in one piece. Split the change into smaller ones",
				size, policy.AWSInlineRoleLimit, t.AWS.Role)
		}
		r.PolicyChars = size
	case "kubernetes":
		subject, err := t.Kubernetes.SubjectFor(r.Run)
		if err != nil {
			return refuse(422, "%v", err)
		}
		r.Grantee = subject
		// Every permission has to be one that roles can be written for.
		if _, err := kube.Roles(r.Permissions); err != nil {
			return refuse(422, "%v", err)
		}
	}
	return nil
}

func uniqueSorted(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// link chains the request to the same job's earlier one, which the pipeline proves with that
// request's poll token. An undecided earlier request is superseded; a granted one is revoked
// when this one is granted. A record left from another run or target is ignored.
func (s *Service) link(ctx context.Context, prev *PreviousRequest, r *Request) error {
	if prev == nil || prev.ID == "" {
		return nil
	}
	p, err := s.ForPipeline(ctx, prev.ID, prev.PollToken)
	if err != nil {
		return nil // not this job's: nothing to link
	}
	// A request that was taken over at a gate is the job's that took it. That job's token has
	// another subject than the token of the job that asked: it names the environment.
	sub := p.Run["sub"]
	if p.Gate != nil && !p.Gate.Claimed.IsZero() {
		sub = p.Gate.ClaimedBy["sub"]
	}
	if p.Target != r.Target || p.Run["iss"] != r.Run["iss"] || sub != r.Run["sub"] || p.Run["run_id"]+p.Run["pipeline_id"] != r.Run["run_id"]+r.Run["pipeline_id"] {
		return nil
	}
	p, err = update(ctx, s.Store, "requests/"+p.ID+".json", func(x *Request) error {
		if x.Status == StatusPending {
			x.end(s.now(), StatusSuperseded, "superseded by "+r.ID)
		}
		return nil
	})
	if err != nil {
		return err
	}
	// Point at the job's request that may hold a grant: this one if granted, otherwise whatever
	// it pointed at, so a chain of retries still reaches it.
	if p.Status == StatusGranted || p.Status == StatusGranting {
		r.Previous = p.ID
	} else {
		r.Previous = p.Previous
	}
	return nil
}

// Get returns a request.
func (s *Service) Get(ctx context.Context, id string) (*Request, error) {
	if !idPattern(id) {
		return nil, refuse(404, "no such request")
	}
	var r Request
	if _, err := getJSON(ctx, s.Store, "requests/"+id+".json", &r); errors.Is(err, ErrNotFound) {
		return nil, refuse(404, "no such request")
	} else if err != nil {
		return nil, err
	}
	return &r, nil
}

func idPattern(id string) bool {
	if len(id) < 20 || len(id) > 64 {
		return false
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= '2' && c <= '7') {
			return false
		}
	}
	return true
}

// ForPipeline returns a request to the pipeline that created it, which proves it with the poll
// token.
func (s *Service) ForPipeline(ctx context.Context, id, poll string) (*Request, error) {
	r, err := s.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	if err := answersTo(r, poll); err != nil {
		return nil, err
	}
	return r, nil
}

// answersTo has nothing against a poll token that is the request's.
func answersTo(r *Request, poll string) error {
	if subtle.ConstantTimeCompare([]byte(digest(poll)), []byte(r.PollHash)) != 1 {
		return refuse(404, "no such request")
	}
	return nil
}

// Decide records an approver's decision. The approver's identity has been verified by the
// caller (passkey or one-time code). When enough approvals are in, it grants.
// The policy in force at the moment of the decision applies: an approver removed since the
// request was made may not decide, and their earlier approvals stop counting.
func (s *Service) Decide(ctx context.Context, id string, d Decision, approve bool, hash string) (*Request, error) {
	r, err := s.decide(ctx, id, d, approve, hash)
	// Whatever the decision came to, a job GitHub holds for this request is told. Where the
	// decision ended in an error and no request came back, the sweep tells it.
	s.settleRequest(ctx, r)
	return r, err
}

func (s *Service) decide(ctx context.Context, id string, d Decision, approve bool, hash string) (*Request, error) {
	p, err := s.Policy(ctx)
	if err != nil {
		return nil, err
	}
	if cur, err := s.Get(ctx, id); err != nil {
		return nil, err
	} else if cur.Kind == KindPolicy {
		return s.decidePolicy(ctx, p, id, d, approve, hash)
	}
	// Who decides, under the policy in force (a team member is checked against the team now).
	var who *person
	if d.Approver != "policy" {
		if who, err = s.person(ctx, p, d.Approver); err != nil {
			return nil, err
		}
	}
	if d.At.IsZero() {
		// When a decision was taken is told by the service's own clock. The time an approval
		// stands counts from it, and a denial ends what was decided before it.
		d.At = s.now()
	}
	// Which enrolment decides is noted now, by the service, whatever the caller put there.
	d.Enrolment = ""
	if who != nil {
		d.Enrolment = who.Enrolment
	}
	t := (*Target)(nil)
	grantNow, tookBack := false, false
	r, err := update(ctx, s.Store, "requests/"+id+".json", func(r *Request) error {
		grantNow = false
		t = p.Target(r.Target)
		now := s.now()
		if r.Status == StatusPending && now.After(r.Deadline) {
			r.end(now, StatusExpired, "expired without a decision")
			return nil
		}
		if r.Status != StatusPending {
			return refuse(409, "this request is %s", r.Status)
		}
		if hash != r.Hash {
			return refuse(409, "the request changed since the page was loaded; reload it")
		}
		why, err := s.lapsed(ctx, p, r)
		if err != nil {
			return err
		}
		if why != "" {
			r.end(now, StatusSuperseded, why)
			return nil
		}
		auto := d.Approver == "policy" && s.autoGrantable(t, r)
		var earlier *repeat
		if d.Approver == "policy" && !auto {
			// The other rule the policy may decide by. It is looked at here, on the request
			// as it is stored and under the policy in force now, and what is written down is
			// what was found here.
			if earlier = s.repeatOf(ctx, p, t, r); earlier != nil {
				auto = true
				d.Method = "repeat_within: request " + earlier.Request
			}
		}
		if !auto && !p.MayDecide(t, who) {
			return refuse(403, "%s may not decide on target %s", d.Approver, t.Name)
		}
		if !approve {
			if d.Approver != "policy" {
				// What stood for the target ends, and that comes first: a denial that is
				// recorded has taken hold. If it cannot be done on a target with the rule,
				// the denial is not recorded and the approver is told to try again, in words
				// they can read. The cause is the store's and goes to the log.
				//
				// On a target without the rule nothing stands, and a denial is not held up
				// by the rule's own record: it is recorded, and the log says what could not
				// be written.
				switch err := s.forgetTarget(ctx, t); {
				case err == nil:
					tookBack = true
				case t.RepeatWithin > 0:
					s.Log.Warn("a denial could not take back what stood for the target", "event", "denial.unrecorded", "request", r.ID,
						"target", t.Name, "approver", d.Approver, "error", err.Error())
					return refuse(503, "the denial could not be recorded, try again")
				default:
					s.Log.Warn("a denial on a target without the repeat rule could not write down its time", "event", "denial.unmarked", "request", r.ID,
						"target", t.Name, "approver", d.Approver, "error", err.Error())
				}
			}
			r.Denial = &d
			r.end(now, StatusDenied, d.Approver+" denied with "+d.Method)
			return nil
		}
		if t.DistinctApprover && !auto {
			switch same, unknown := s.startedBy(who, r); {
			case unknown:
				return refuse(403, "distinct_approver: cannot tell who started this run, so nobody may approve it here")
			case same:
				return refuse(403, "%s started this run and may not approve it (distinct_approver)", d.Approver)
			}
		}
		if r.Approved(d.Approver) {
			return refuse(409, "%s has already approved", d.Approver)
		}
		r.Approvals = append(r.Approvals, d)
		r.event(now, d.Approver+" approved with "+d.Method)
		if earlier != nil {
			r.RepeatOf = earlier.Request
			r.event(now, repeatNote(earlier))
		}
		r.Needed = t.Approvals
		if r.Risky > 0 {
			r.Needed = t.ApprovalsRisky
		}
		valid, err := s.countValid(ctx, p, r)
		if err != nil {
			return err
		}
		if valid >= r.Needed || auto {
			r.Status = StatusGranting
			grantNow = true
		}
		return nil
	})
	if tookBack && (err != nil || r.Status != StatusDenied) {
		// The take-back comes first, so that a denial that is recorded has taken hold. This
		// one was not recorded after all: another decision on the request came in at the same
		// moment, or the request could not be written. A person did try to deny, and what stood
		// for the target has ended. No request shows it, so it is said here.
		why := "the request was decided otherwise at the same moment"
		if err != nil {
			why = err.Error()
		}
		s.Log.Warn("a denial was not recorded, and what stood for the target has ended all the same", "event", "denial.lost", "request", id,
			"approver", d.Approver, "reason", why)
	}
	if err != nil {
		return nil, err
	}
	s.Log.Info("decision", "event", "request.decision", "request", id, "approver", d.Approver, "method", d.Method,
		"approve", approve, "status", r.Status)
	if !grantNow {
		if r.Status == StatusDenied || r.Status == StatusSuperseded {
			if err := s.endPrevious(ctx, r, "the job's later request was "+r.Status); err != nil {
				s.Log.Error("revoking the job's earlier grant", "event", "request.revoke_failed", "request", id, "error", err.Error())
			}
			if r.Status == StatusDenied && s.Notify != nil {
				s.Notify(ctx, r, fmt.Sprintf("upds: %s denied the request of %s for %s.", d.Approver, r.Repository(), r.Target))
			}
		}
		return r, nil
	}
	// The approver's page may close while the grant is made; finish it regardless.
	gctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	defer cancel()
	return s.grant(gctx, t, r)
}

// lapsed says why a pending grant request can no longer be decided under a policy: its target
// is gone, or what it grants or who may ask for it changed since the request was made. "" if
// it still stands.
//
// For a target with require_lock, the pull request must still hold the lock, and an apply must
// still be of the plan it keeps: a lock released, taken by another pull request or given a new
// plan while the request waited lets the request lapse.
func (s *Service) lapsed(ctx context.Context, p *Policy, r *Request) (string, error) {
	if r.Kind == KindPolicy {
		if r.Policy.From != p.Version {
			return fmt.Sprintf("the policy became version %d after this proposal; propose again", p.Version), nil
		}
		return "", nil
	}
	t := p.Target(r.Target)
	switch {
	case t == nil:
		return fmt.Sprintf("target %s is no longer in the policy", r.Target), nil
	case r.TargetDigest != "" && r.TargetDigest != t.Digest():
		return fmt.Sprintf("target %s changed since this request (policy version %d); run again", r.Target, p.Version), nil
	case !t.RequireLock:
		return "", nil
	}
	l, _, err := s.lock(ctx, t.Name)
	if err != nil {
		return "", err
	}
	switch {
	case l == nil:
		return fmt.Sprintf("the lock of target %s was released; run /upds plan again", t.Name), nil
	case l.PR != r.PR || l.Repo != r.Run["repository"]:
		return fmt.Sprintf("target %s is now held by pull request #%d", t.Name, l.PR), nil
	case r.Phase == PhaseApply && l.PlanSHA256 != r.PlanSHA256:
		return fmt.Sprintf("pull request #%d has a newer plan; run /upds apply again", r.PR), nil
	}
	return "", nil
}

// lease holds a grant slot of a target for one request.
type lease struct {
	Request string    `json:"request"`
	Until   time.Time `json:"until"`
}

func slotKey(target string, slot int) string { return fmt.Sprintf("slots/%s/%d.json", target, slot) }

// acquireSlot takes a free grant slot of the target. A slot is free when nobody holds it, or its
// holder's request has ended, or its lease ran out. The store's conditional writes make sure two
// broker instances never take the same slot.
func (s *Service) acquireSlot(ctx context.Context, t *Target, r *Request) (int, error) {
	now := s.now()
	mine := lease{Request: r.ID, Until: now.Add(time.Duration(r.TTL)*time.Second + 10*time.Minute)}
	for slot := 0; slot < t.Slots; slot++ {
		key := slotKey(t.Name, slot)
		var held lease
		ver, err := getJSON(ctx, s.Store, key, &held)
		switch {
		case errors.Is(err, ErrNotFound):
			ver = ""
		case err != nil:
			return 0, err
		case held.Request == r.ID:
			return slot, nil
		case now.Before(held.Until):
			if h, err := s.Get(ctx, held.Request); err == nil && !Final(h.Status) {
				continue // in use
			}
		}
		if _, err := putJSON(ctx, s.Store, key, mine, ver); errors.Is(err, ErrConflict) {
			continue // another instance took it
		} else if err != nil {
			return 0, err
		}
		return slot, nil
	}
	return 0, fmt.Errorf("all %d grant slots of target %s are in use by runs holding grants; wait for one to finish (or raise slots)", t.Slots, t.Name)
}

// releaseSlot frees a slot if this request still holds it.
func (s *Service) releaseSlot(ctx context.Context, target string, slot int, id string) {
	var held lease
	if _, err := getJSON(ctx, s.Store, slotKey(target, slot), &held); err == nil && held.Request == id {
		s.Store.Delete(ctx, slotKey(target, slot))
	}
}

// endPrevious takes away the grants of the job's earlier requests.
func (s *Service) endPrevious(ctx context.Context, r *Request, why string) error {
	var errs []error
	id := r.Previous
	for hops := 0; id != "" && hops < 16; hops++ {
		p, err := s.Get(ctx, id)
		if err != nil {
			errs = append(errs, err)
			break
		}
		if err := s.revokeRequest(ctx, p.ID, why); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", p.ID, err))
		}
		id = p.Previous
	}
	return errors.Join(errs...)
}

// grant takes away the job's earlier grants, if any, then makes this one.
func (s *Service) grant(ctx context.Context, t *Target, r *Request) (*Request, error) {
	if err := s.endPrevious(ctx, r, "replaced by "+r.ID); err != nil {
		return s.fail(ctx, r.ID, fmt.Errorf("revoking the job's earlier grant: %w", err))
	}
	slot, err := s.acquireSlot(ctx, t, r)
	if err != nil {
		return s.fail(ctx, r.ID, err)
	}
	r.Slot = slot
	if _, err := update(ctx, s.Store, "requests/"+r.ID+".json", func(x *Request) error { x.Slot = slot; return nil }); err != nil {
		s.releaseSlot(ctx, t.Name, slot, r.ID)
		return s.fail(ctx, r.ID, err)
	}
	rec, err := s.Granter.Grant(ctx, t, r)
	// What is written from here on gets time of its own: the time for the grant may be what is
	// over. A request that is left as one whose grant is being made keeps its run waiting, and a
	// job at a gate with it.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	if err != nil {
		s.releaseSlot(ctx, t.Name, slot, r.ID)
		return s.fail(ctx, r.ID, err)
	}
	out, err := update(ctx, s.Store, "requests/"+r.ID+".json", func(x *Request) error {
		x.Grant = rec
		x.Status = StatusGranted
		x.event(s.now(), fmt.Sprintf("granted %d permissions to %s until %s", len(rec.Permissions), x.Grantee, rec.Expires.Format(time.RFC3339)))
		return nil
	})
	if err != nil {
		// The grant exists but could not be recorded: take it away rather than leave it unseen.
		if rerr := s.Granter.Revoke(ctx, rec); rerr != nil {
			// It is there still, so the request is not written off: nothing would look at a
			// request that has failed again.
			s.Log.Error("grant made but not recorded, and revoking it failed", "event", "grant.orphan", "request", r.ID, "error", rerr.Error())
			return nil, err
		}
		s.releaseSlot(ctx, t.Name, slot, r.ID)
		return s.fail(ctx, r.ID, fmt.Errorf("the grant was made and could not be written down, so it was taken away again: %w", err))
	}
	s.Log.Info("granted", "event", "request.granted", "request", r.ID, "grantee", r.Grantee, "permissions", len(rec.Permissions), "expires", rec.Expires,
		"repeat_of", out.RepeatOf)
	s.remember(ctx, t, out)
	if out.EndRequested {
		// The run said it was done while the grant was being made: take it away at once.
		if err := s.revokeRequest(ctx, r.ID, "the run ended while the grant was made"); err != nil {
			return nil, err
		}
		return s.Get(ctx, r.ID)
	}
	return out, nil
}

func (s *Service) fail(ctx context.Context, id string, cause error) (*Request, error) {
	s.Log.Error("grant failed", "event", "request.failed", "request", id, "error", cause.Error())
	r, err := update(ctx, s.Store, "requests/"+id+".json", func(x *Request) error {
		x.Error = cause.Error()
		x.end(s.now(), StatusFailed, "grant failed: "+cause.Error())
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err := s.endPrevious(ctx, r, "the job's later request failed"); err != nil {
		s.Log.Error("revoking the job's earlier grant", "event", "request.revoke_failed", "request", id, "error", err.Error())
	}
	// A grant that was ordered from a grantor may still be written, or was written just now.
	s.giveUp(ctx, r)
	return r, nil
}

// Done is called by the pipeline when its run is over: the request's grant and the grants of
// the job's earlier requests are taken away, an undecided request is withdrawn, and a grant being
// made right now is taken away as soon as it exists.
func (s *Service) Done(ctx context.Context, id, poll string) (*Request, error) {
	if _, err := s.ForPipeline(ctx, id, poll); err != nil {
		return nil, err
	}
	// The token is looked at again when the request is written: the job that applies may take the
	// request over at this very moment, and it is that job's then.
	r, err := s.leave(ctx, id, StatusWithdrawn, "withdrawn by the run", "the run is done", func(x *Request) error { return answersTo(x, poll) })
	// A job GitHub holds for a request that was withdrawn is told.
	s.settleRequest(ctx, r)
	return r, err
}

// takeBack withdraws a request that was stored a moment ago and could not be made whole. It
// touches nothing else: not the grant of the job's earlier request, which a request that ends
// in any other way takes with it.
func (s *Service) takeBack(ctx context.Context, id, what string) {
	if _, err := update(ctx, s.Store, "requests/"+id+".json", func(x *Request) error {
		if x.Status == StatusPending {
			x.end(s.now(), StatusWithdrawn, what)
		}
		return nil
	}); err != nil {
		s.Log.Error("a request that could not be made whole could not be taken back", "event", "request.left", "request", id, "error", err.Error())
	}
}

// leave ends a request its run has no use for any more. An undecided request gets the given
// status, with what as its last line. A grant that is being made is taken away as soon as it
// exists, and a grant that exists is taken away now, for the reason why. The grants of the job's
// earlier requests go with it.
//
// The request is ended only if may has nothing against it. That is asked of the request as it is
// when it is written, so nothing can come in between. From then on the request says that it is
// being ended, and no job can take it over while its grant is taken away.
func (s *Service) leave(ctx context.Context, id, status, what, why string, may func(*Request) error) (*Request, error) {
	r, err := update(ctx, s.Store, "requests/"+id+".json", func(x *Request) error {
		if !Final(x.Status) {
			if err := may(x); err != nil {
				return err
			}
		}
		switch x.Status {
		case StatusPending:
			x.end(s.now(), status, what)
		case StatusGranting:
			x.EndRequested = true
			x.event(s.now(), "the run ended while the grant was being made")
		case StatusGranted:
			x.EndRequested = true
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	var errs []error
	if r.Status == StatusGranted {
		errs = append(errs, s.revokeRequest(ctx, id, why))
	}
	errs = append(errs, s.endPrevious(ctx, r, why))
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return s.Get(ctx, id)
}

// revokeRequest takes a request's grant away and records it.
func (s *Service) revokeRequest(ctx context.Context, id, why string) error {
	r, err := s.Get(ctx, id)
	if err != nil {
		return err
	}
	if r.Status != StatusGranted || r.Grant == nil {
		return nil
	}
	if err := s.Granter.Revoke(ctx, r.Grant); err != nil {
		return err
	}
	s.releaseSlot(ctx, r.Target, r.Slot, r.ID)
	status := StatusRevoked
	if s.now().After(r.Grant.Expires) {
		status = StatusExpired
	}
	_, err = update(ctx, s.Store, "requests/"+id+".json", func(x *Request) error {
		if x.Status == StatusGranted {
			x.end(s.now(), status, "grant taken away: "+why)
		}
		return nil
	})
	if err == nil {
		s.Log.Info("revoked", "event", "request.revoked", "request", id, "why", why)
	}
	return err
}

// Sweep expires undecided requests past their deadline and cleans up expired grants. The IAM
// condition already makes an expired grant useless; the sweep removes its traces.
func (s *Service) Sweep(ctx context.Context) error {
	release, err := s.sweepTurn(ctx)
	if err != nil {
		return err
	}
	defer release()
	return s.sweepNow(ctx)
}

// sweepLimit is the longest one sweep takes. A sweep holds the turn, and a call that never
// came back would hold it for good: what a sweep did not get to is done by the next.
var sweepLimit = 10 * time.Minute

// sweepTurn waits for the sweep that is under way, if one is, and takes the next turn. It
// gives up when the caller's time is over.
func (s *Service) sweepTurn(ctx context.Context) (release func(), err error) {
	s.sweepOnce.Do(func() { s.sweeping = make(chan struct{}, 1) })
	select {
	case s.sweeping <- struct{}{}:
		return func() { <-s.sweeping }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// sweepOne is the longest the sweep spends on one request: on a cloud that does not answer, say.
var sweepOne = 30 * time.Second

// sweepNow is a sweep, by whoever holds the turn.
func (s *Service) sweepNow(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, sweepLimit)
	defer cancel()
	s.swept = s.now()
	var errs []error
	// The requests get half of the time at the most. A cloud that does not answer for some of
	// them does not keep the jobs waiting that GitHub holds for the others.
	deadline, _ := ctx.Deadline()
	half, cancel := context.WithTimeout(ctx, time.Until(deadline)/2)
	defer cancel()
	if err := s.sweepRequests(half); err != nil {
		errs = append(errs, err)
	}
	if err := s.sweepOrders(ctx); err != nil {
		errs = append(errs, err)
	}
	// After the requests, so that a request that ended just now is told to GitHub in the same
	// round.
	if err := s.sweepGates(ctx); err != nil {
		errs = append(errs, err)
	}
	// Once an hour is often enough to clear out approvals that no rule may rest on any more, and
	// plans that were left behind.
	s.forgetMu.Lock()
	due := s.now().Sub(s.forgotten) >= time.Hour
	s.forgetMu.Unlock()
	if due {
		if err := errors.Join(s.forgetApprovals(ctx), s.forgetLeftPlans(ctx)); err != nil {
			errs = append(errs, err) // tried again at the next sweep
		} else {
			s.forgetMu.Lock()
			s.forgotten = s.now()
			s.forgetMu.Unlock()
		}
	}
	return errors.Join(errs...)
}

// sweepRequests ends the requests whose time is over, and takes the ones that have ended out of the
// list. Each gets a time of its own. What there is no time for is looked at first the next time.
func (s *Service) sweepRequests(ctx context.Context) error {
	keys, err := s.Store.List(ctx, "open/")
	if err != nil {
		return err
	}
	var errs []error
	for _, key := range inTurn(keys, &s.sweepFrom) {
		if ctx.Err() != nil {
			s.sweepFrom = key
			errs = append(errs, fmt.Errorf("no time for the other requests: %w", ctx.Err()))
			break
		}
		one, cancel := context.WithTimeout(ctx, sweepOne)
		if err := s.sweepRequest(one, key); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", strings.TrimPrefix(key, "open/"), err))
		}
		cancel()
	}
	return errors.Join(errs...)
}

// inTurn puts the keys in the order the sweep looks at them: from where the last sweep had no
// time left, and then around. It clears that place: a sweep that gets through all sets none.
func inTurn(keys []string, from *string) []string {
	slices.Sort(keys)
	i, _ := slices.BinarySearch(keys, *from)
	*from = ""
	return append(slices.Clone(keys[i:]), keys[:i]...)
}

// sweepRequest looks at one request of the sweep's list, by its key there.
func (s *Service) sweepRequest(ctx context.Context, key string) error {
	id := strings.TrimPrefix(key, "open/")
	r, err := s.Get(ctx, id)
	if err != nil {
		var e *Error
		if errors.As(err, &e) && e.Status == 404 {
			return s.Store.Delete(ctx, key)
		}
		return err
	}
	now := s.now()
	switch {
	case r.Status == StatusPending && now.After(r.Deadline):
		if _, err = update(ctx, s.Store, "requests/"+id+".json", func(x *Request) error {
			if x.Status == StatusPending {
				x.end(now, StatusExpired, "expired without a decision")
			}
			return nil
		}); err == nil {
			err = s.endPrevious(ctx, r, "the job's later request expired")
		}
	case r.Status == StatusPending && r.Gate != nil && s.Config.InStore():
		// A change of the policy may have made it a request nobody can approve any more. The
		// page says so, and the job GitHub holds for it has to hear it as well. Only with the
		// policy in the store, which is one for all instances: with a policy in a file, an
		// instance that is about to be replaced would end what was asked for under the new one.
		err = s.sweepLapsed(ctx, r)
	case r.Status == StatusGranted && r.Grant != nil && now.After(r.Grant.Expires):
		err = s.revokeRequest(ctx, id, "expired")
	case r.Status == StatusGranted && r.EndRequested:
		// Its run is over, and the cloud did not take the grant away when it was asked to.
		err = s.revokeRequest(ctx, id, "asked to end earlier")
	case r.Status == StatusGranting && r.Kind == KindPolicy && now.Sub(r.Created) > time.Duration(s.Config.ApprovalWindow)+10*time.Minute:
		err = s.sweepPolicy(ctx, r)
	case r.Status == StatusGranting && r.Kind != KindPolicy && now.Sub(r.decided()) > 10*time.Minute:
		// Making a grant is given two minutes. Nothing makes this one any more.
		_, err = s.fail(ctx, id, errors.New("the grant did not finish; any binding it made carries its own expiry"))
	}
	if err != nil {
		return err
	}
	if r, err = s.Get(ctx, id); err != nil || !Final(r.Status) {
		return err
	}
	if s.forgetPlanOf(ctx, r) != nil {
		// The log says so, and the request stays in the list: the next sweep tries again. It is
		// no failure of the sweep. In a bucket that keeps everything for a time it would be one
		// every minute.
		return nil
	}
	return s.Store.Delete(ctx, key)
}

// sweepLapsed ends a request that nobody can approve any more, because the policy changed.
func (s *Service) sweepLapsed(ctx context.Context, r *Request) error {
	p, err := s.Policy(ctx)
	if err != nil {
		return err
	}
	why, err := s.lapsed(ctx, p, r)
	if err != nil || why == "" {
		return err
	}
	if _, err := update(ctx, s.Store, "requests/"+r.ID+".json", func(x *Request) error {
		if x.Status == StatusPending {
			x.end(s.now(), StatusSuperseded, why)
		}
		return nil
	}); err != nil {
		return err
	}
	return s.endPrevious(ctx, r, "the job's later request was superseded")
}

// SweepIfDue sweeps if the last sweep began at least so long ago, and says whether it did. It is
// for a host that gives the service no time of its own between requests, where something
// outside has to call the sweep: whoever calls it more often than that gets nothing done twice.
//
// It waits for a sweep that is under way. Of many callers at one moment one sweeps, and the
// others return when it is done. And where the service began a sweep by its own clock the
// moment this call woke it, the call does not return before that sweep is over: on such a host
// the sweep would stop half-way when the call was answered.
func (s *Service) SweepIfDue(ctx context.Context, every time.Duration) (bool, error) {
	release, err := s.sweepTurn(ctx)
	if err != nil {
		return false, nil // the caller's time is over, and the sweep under way goes on
	}
	defer release()
	if !s.swept.IsZero() && s.now().Sub(s.swept) < every {
		return false, nil
	}
	return true, s.sweepNow(ctx)
}

// announce is the notification text for a new request.
func (s *Service) announce(r *Request) string {
	var b strings.Builder
	if r.Kind == KindPolicy {
		fmt.Fprintf(&b, "upds: %s proposes policy version %d: %d change(s)", r.Repository(), r.Policy.From+1, len(r.Policy.Notes))
		if w := r.Policy.Weakens(); w > 0 {
			fmt.Fprintf(&b, ", %d loosen it", w)
		}
		if a := r.Actor(); a != "" {
			fmt.Fprintf(&b, ", by %s", a)
		}
		fmt.Fprintf(&b, ". Review: %s", s.ApproveURL(r.ID))
		return b.String()
	}
	fmt.Fprintf(&b, "upds: %s asks for %d %s permissions on target %s", r.Repository(), len(r.Permissions), r.Platform, r.Target)
	if r.Risky > 0 {
		fmt.Fprintf(&b, " (%d risky)", r.Risky)
	}
	if len(r.Destructive) > 0 {
		fmt.Fprintf(&b, ", destroys %d resource(s)", len(r.Destructive))
	}
	if len(r.Unlisted) > 0 {
		fmt.Fprintf(&b, ", %d not in Google's list of permissions", len(r.Unlisted))
	}
	if a := r.Actor(); a != "" {
		fmt.Fprintf(&b, ", started by %s", a)
	}
	if said := reportedNote(r); said != "" {
		// Not proven by the runner's token, and said as such.
		fmt.Fprintf(&b, ". The runner reports: %s", said)
	}
	fmt.Fprintf(&b, ". Review: %s", s.ApproveURL(r.ID))
	return b.String()
}

// ApproveURL is the page where approvers decide.
func (s *Service) ApproveURL(id string) string {
	return s.Config.PublicURL + "/r/" + id
}

// reason is the grant's description, at most 200 characters.
func reason(r *Request) string {
	approvers := make([]string, 0, len(r.Approvals))
	for _, d := range r.Approvals {
		approvers = append(approvers, d.Approver)
	}
	s := fmt.Sprintf("upds %s %s run %s approved by %s", r.ID, r.Repository(), r.Run["run_id"]+r.Run["pipeline_id"], strings.Join(approvers, ","))
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// CloudGranter grants on Google Cloud and AWS with the broker's own credentials.
type CloudGranter struct {
	GCP *grant.GCP
	AWS *grant.AWS
}

// Grant implements Granter.
func (g CloudGranter) Grant(ctx context.Context, t *Target, r *Request) (*grant.Record, error) {
	ttl := time.Duration(r.TTL) * time.Second
	switch t.Platform {
	case "gcp":
		if g.GCP == nil {
			return nil, errors.New("no Google Cloud credentials")
		}
		return g.GCP.Grant(ctx, grant.GCPRequest{Project: t.GCP.Project, Member: r.Grantee, RoleID: t.GCP.SlotRole(r.Slot),
			Permissions: r.Permissions, TTL: ttl, Reason: reason(r)})
	case "aws":
		if g.AWS == nil {
			return nil, errors.New("no AWS credentials")
		}
		return g.AWS.Grant(ctx, grant.AWSRequest{Role: t.AWS.Role, PolicyName: t.AWS.SlotPolicy(r.Slot), Actions: r.Permissions,
			TTL: ttl, Reason: reason(r)})
	}
	return nil, fmt.Errorf("platform %q", t.Platform)
}

// Revoke implements Granter.
func (g CloudGranter) Revoke(ctx context.Context, rec *grant.Record) error {
	switch rec.Platform {
	case "gcp":
		if g.GCP == nil {
			return errors.New("no Google Cloud credentials")
		}
		_, err := g.GCP.Revoke(ctx, rec)
		return err
	case "aws":
		if g.AWS == nil {
			return errors.New("no AWS credentials")
		}
		return g.AWS.Revoke(ctx, rec)
	}
	return fmt.Errorf("platform %q", rec.Platform)
}
